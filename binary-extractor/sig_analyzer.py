"""Shared x86 Lua CFunction signature analyzer for both isaac-ng.exe (LuaBridge) and zhlREPENTOGON.dll."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from capstone import x86_const

from extract_libzhl import normalize_cpp_name
from pe_utils import BinaryImage

LUA_TNONE = -1
LUA_TNIL = 0
LUA_TBOOLEAN = 1
LUA_TLIGHTUSERDATA = 2
LUA_TNUMBER = 3
LUA_TSTRING = 4
LUA_TTABLE = 5
LUA_TFUNCTION = 6
LUA_TUSERDATA = 7
LUA_TTHREAD = 8

LUA_TYPE_NAMES = {
    0: "nil",
    1: "boolean",
    2: "userdata",
    3: "number",
    4: "string",
    5: "table",
    6: "function",
    7: "userdata",
    8: "thread",
}

LUA_REGISTRYINDEX = 0xFFF0B9D8  # -1001000
LUA_UPVALUE_1 = 0xFFF0B9D7      # -1001001

REG_MAP = {
    x86_const.X86_REG_EAX: "eax", x86_const.X86_REG_AX: "eax", x86_const.X86_REG_AL: "eax",
    x86_const.X86_REG_ECX: "ecx", x86_const.X86_REG_CX: "ecx", x86_const.X86_REG_CL: "ecx",
    x86_const.X86_REG_EDX: "edx", x86_const.X86_REG_DX: "edx", x86_const.X86_REG_DL: "edx",
    x86_const.X86_REG_EBX: "ebx", x86_const.X86_REG_BX: "ebx", x86_const.X86_REG_BL: "ebx",
    x86_const.X86_REG_ESI: "esi", x86_const.X86_REG_SI: "esi",
    x86_const.X86_REG_EDI: "edi", x86_const.X86_REG_DI: "edi",
    x86_const.X86_REG_EBP: "ebp",
    x86_const.X86_REG_ESP: "esp",
}


@dataclass
class Val:
    """Abstract tracked value in register, stack slot, or memory."""
    kind: str  # 'imm', 'str', 'iat_str', 'lua_state', 'mt_key', 'ud_ptr', 'stack_ptr', 'arg1', 'gettop', 'lua_type', 'unknown'
    val: Any = None


@dataclass
class ParamInfo:
    index: int  # 1-based Lua stack index (before self-stripping)
    types: list[str] = field(default_factory=list)
    required: bool = True
    default: Optional[str] = None
    source: str = ""

    def add_type(self, t: str) -> None:
        if t and t not in self.types:
            self.types.append(t)


@dataclass
class SigResult:
    params: list[dict] = field(default_factory=list)
    returns: list[str] = field(default_factory=lambda: ["void"])
    is_method: Optional[bool] = None
    self_type: Optional[str] = None
    resolved: bool = True
    notes: list[str] = field(default_factory=list)


def _signed32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


class AnalyzerContext:
    """Shared context & caches across all CFunctions in one BinaryImage."""

    def __init__(
        self,
        img: BinaryImage,
        *,
        metatables_enum: Optional[dict[int, dict]] = None,
        metatable_exports: Optional[dict[str, str]] = None,
        global_exports: Optional[dict[str, str]] = None,
        rtti_vtables: Optional[dict[int, str]] = None,
        class_key_map: Optional[dict[int, str]] = None,
        get_class_helper_va: Optional[int] = None,
    ):
        self.img = img
        self.metatables_enum = metatables_enum or {}
        self.metatable_exports = metatable_exports or {}
        self.global_exports = global_exports or {}
        self.rtti_vtables = rtti_vtables or {}
        self.class_key_map = class_key_map or {}
        self.get_class_helper_va = get_class_helper_va

        # Map IAT addresses in this image to dereferenced libzhl MT / global names
        self.iat_const_str: dict[int, str] = {}
        for iat_va, (dll, sym) in img.iat_map.items():
            if sym in self.metatable_exports:
                self.iat_const_str[iat_va] = self.metatable_exports[sym]
            elif sym in self.global_exports:
                self.iat_const_str[iat_va] = self.global_exports[sym]

        self.helper_cache: dict[int, dict] = {}
        self.sig_cache: dict[tuple[int, Optional[str], Optional[bool]], SigResult] = {}

    def resolve_mt_id(self, mt_id: int) -> str:
        info = self.metatables_enum.get(mt_id)
        if info:
            return normalize_cpp_name(info["name"])
        return "userdata"

    def resolve_class_key(self, key_va: int) -> Optional[str]:
        if key_va in self.class_key_map:
            return self.class_key_map[key_va]
        return None


def _simplify_type_name(t: str) -> str:
    t = t.strip()
    if t.startswith("const "):
        t = t[6:].strip()
    return normalize_cpp_name(t)


def _format_default(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return str(val)
        if val.is_integer():
            return str(int(val))
        return f"{val:.4g}"
    return str(val)


class _BlockState:
    """Lightweight symbolic state inside one basic block / function."""

    def __init__(self, lua_state_init: Optional[Val] = None):
        self.regs: dict[str, Val] = {
            "eax": Val("unknown"), "ecx": Val("unknown"), "edx": Val("unknown"),
            "ebx": Val("unknown"), "esi": Val("unknown"), "edi": Val("unknown"),
        }
        self.ebp_slots: dict[int, Val] = {}
        self.esp_slots: dict[int, Val] = {}
        self.stack: list[Val] = []
        self.ud_vtables: dict[int, str] = {}
        self.last_cmp: Optional[tuple[Val, int]] = None  # (lhs, imm)
        if lua_state_init:
            self.ebp_slots[8] = lua_state_init
            self.esp_slots[4] = lua_state_init

    def clone(self) -> "_BlockState":
        s = _BlockState()
        s.regs = dict(self.regs)
        s.ebp_slots = dict(self.ebp_slots)
        s.esp_slots = dict(self.esp_slots)
        s.stack = list(self.stack)
        s.ud_vtables = dict(self.ud_vtables)
        s.last_cmp = self.last_cmp
        return s


def _eval_mem_str(ctx: AnalyzerContext, disp: int) -> Optional[Val]:
    if disp in ctx.iat_const_str:
        return Val("str", ctx.iat_const_str[disp])
    if ctx.img.in_data(disp):
        # Could be pointer to string or float/double constant
        return Val("data_mem", disp)
    return None


def _val_as_int(v: Optional[Val]) -> Optional[int]:
    if v and v.kind == "imm":
        return _signed32(v.val)
    return None


def _val_as_u32(v: Optional[Val]) -> Optional[int]:
    if v and v.kind == "imm":
        return v.val & 0xFFFFFFFF
    return None


def _val_as_str(ctx: AnalyzerContext, v: Optional[Val]) -> Optional[str]:
    if not v:
        return None
    if v.kind == "str":
        return v.val
    if v.kind == "data_mem":
        return ctx.class_key_map.get(v.val & 0xFFFFFFFF)
    if v.kind == "imm":
        return ctx.img.read_cstr(v.val & 0xFFFFFFFF, max_len=128)
    return None


def _summarize_internal_helper(ctx: AnalyzerContext, helper_va: int, depth: int) -> dict:
    """Summarize what a small internal helper does to Lua stack (checks params, pushes return, or getClass)."""
    if helper_va in ctx.helper_cache:
        return ctx.helper_cache[helper_va]
    # Prevent recursion cycles
    stub = {"kind": "unknown", "checks": [], "pushes": []}
    ctx.helper_cache[helper_va] = stub
    if depth <= 0 or not ctx.img.in_text(helper_va):
        return stub

    blocks = ctx.img.disasm_function_blocks(helper_va, max_bytes=2048, max_blocks=40)
    if not blocks:
        return stub

    # Detect LuaBridge Userdata::getClass pattern: lua_rawgetp(L, REGISTRYINDEX, key) + lua_isuserdata
    calls_rawgetp_reg = False
    calls_isuserdata = False
    for insns in blocks.values():
        for ins in insns:
            if ins.mnemonic == "call":
                k, tgt = ctx.img.resolve_call(ins)
                if k == "import":
                    if tgt[1] == "lua_rawgetp":
                        calls_rawgetp_reg = True
                    elif tgt[1] == "lua_isuserdata":
                        calls_isuserdata = True
    if calls_rawgetp_reg and calls_isuserdata:
        res = {"kind": "get_class", "checks": [], "pushes": []}
        ctx.helper_cache[helper_va] = res
        return res

    # Otherwise analyze as a small CFunction/Stack<T>::get / Stack<T>::push helper
    sub = analyze_cfunction(ctx, helper_va, depth=depth - 1, init_edx=Val("imm", 1))
    # Collect explicit param checks and return pushes
    checks = []
    for p in sub.params:
        checks.append((p["index"], p["type"].split("|"), p["optional"], p.get("default")))
    pushes = [r for r in sub.returns if r != "void"]
    res = {"kind": "helper", "checks": checks, "pushes": pushes}
    ctx.helper_cache[helper_va] = res
    return res


def analyze_cfunction(
    ctx: AnalyzerContext,
    entry_va: int,
    *,
    owner_class: Optional[str] = None,
    expect_method: Optional[bool] = None,
    depth: int = 2,
    init_edx: Optional[Val] = None,
) -> SigResult:
    """Analyze a lua_CFunction (or LuaBridge thunk) to extract Lua params and return types."""
    cache_key = (entry_va, owner_class, expect_method)
    if depth == 2 and cache_key in ctx.sig_cache:
        return ctx.sig_cache[cache_key]

    blocks = ctx.img.disasm_function_blocks(entry_va, max_bytes=16384, max_blocks=220)
    if not blocks:
        return SigResult(resolved=False, notes=["disassembly failed"])

    # Detect whether this function uses EBP frame or ESP-relative args
    uses_ebp_frame = False
    entry_insns = blocks.get(entry_va, [])
    for ins in entry_insns[:6]:
        if ins.mnemonic == "mov" and ins.op_str.replace(" ", "") == "ebp,esp":
            uses_ebp_frame = True
            break

    params_map: dict[int, ParamInfo] = {}
    ret_paths: list[tuple[Optional[int], list[str]]] = []
    # Track blocks that terminate in error functions (do not count as valid returns)
    block_successors: dict[int, list[tuple[int, _BlockState]]] = {}

    def get_param(idx: int) -> ParamInfo:
        if idx not in params_map:
            params_map[idx] = ParamInfo(index=idx)
        return params_map[idx]

    def read_arg(st: _BlockState, n: int) -> Optional[Val]:
        """Read n-th pushed stack arg (0 = last pushed before call)."""
        if n < len(st.stack):
            return st.stack[-1 - n]
        return None

    # BFS over basic blocks in CFG
    init_state = _BlockState(lua_state_init=Val("lua_state"))
    if init_edx is not None:
        init_state.regs["edx"] = init_edx
        init_state.regs["ecx"] = Val("lua_state")
    queue: list[tuple[int, _BlockState, list[str]]] = [(entry_va, init_state, [])]
    visited_states: dict[int, int] = {}
    has_gettop_guard = False

    while queue:
        bva, st, pushed_types = queue.pop(0)
        visit_cnt = visited_states.get(bva, 0)
        if visit_cnt >= 2:
            continue
        visited_states[bva] = visit_cnt + 1

        insns = blocks.get(bva)
        if not insns:
            continue

        aborted_error = False
        next_targets: list[int] = []
        branch_on_type_idx: Optional[int] = None

        for ins in insns:
            mn = ins.mnemonic
            ops = ins.operands

            # Track push / pop
            if mn == "push" and ops:
                op = ops[0]
                v = Val("unknown")
                if op.type == x86_const.X86_OP_IMM:
                    imm = op.imm & 0xFFFFFFFF
                    s = ctx.img.read_cstr(imm, max_len=128)
                    v = Val("imm", imm)
                    if s and len(s) >= 2:
                        # keep imm value, string can also be read from imm
                        pass
                elif op.type == x86_const.X86_OP_REG:
                    rn = REG_MAP.get(op.reg)
                    v = st.regs.get(rn, Val("unknown")) if rn else Val("unknown")
                elif op.type == x86_const.X86_OP_MEM:
                    if op.mem.base == x86_const.X86_REG_EBP:
                        v = st.ebp_slots.get(op.mem.disp, Val("unknown"))
                    elif op.mem.base == x86_const.X86_REG_ESP:
                        v = st.esp_slots.get(op.mem.disp, Val("unknown"))
                    elif op.mem.base == 0 and op.mem.index == 0:
                        disp = op.mem.disp & 0xFFFFFFFF
                        if disp in ctx.iat_const_str:
                            v = Val("str", ctx.iat_const_str[disp])
                        elif disp in ctx.class_key_map:
                            v = Val("str", ctx.class_key_map[disp])
                    elif op.mem.base == x86_const.X86_REG_EAX and op.mem.disp == 0:
                        if st.regs["eax"].kind == "str":
                            v = st.regs["eax"]
                st.stack.append(v)
                continue

            if mn == "pop" and ops:
                val = st.stack.pop() if st.stack else Val("unknown")
                if ops[0].type == x86_const.X86_OP_REG:
                    rn = REG_MAP.get(ops[0].reg)
                    if rn and rn not in ("ebp", "esp"):
                        st.regs[rn] = val
                continue

            if mn == "add" and len(ops) == 2:
                if ops[0].type == x86_const.X86_OP_REG and ops[0].reg == x86_const.X86_REG_ESP and ops[1].type == x86_const.X86_OP_IMM:
                    pop_n = (ops[1].imm & 0xFFFFFFFF) // 4
                    for _ in range(min(pop_n, len(st.stack))):
                        st.stack.pop()
                    continue

            if mn in ("xor", "sub") and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[1].type == x86_const.X86_OP_REG:
                if ops[0].reg == ops[1].reg:
                    rn = REG_MAP.get(ops[0].reg)
                    if rn and rn not in ("ebp", "esp"):
                        st.regs[rn] = Val("imm", 0)
                    continue

            if mn == "mov" and len(ops) == 2:
                dst, src = ops
                sval = Val("unknown")
                if src.type == x86_const.X86_OP_IMM:
                    sval = Val("imm", src.imm & 0xFFFFFFFF)
                elif src.type == x86_const.X86_OP_REG:
                    srn = REG_MAP.get(src.reg)
                    sval = st.regs.get(srn, Val("unknown")) if srn else Val("unknown")
                elif src.type == x86_const.X86_OP_MEM:
                    if src.mem.base == x86_const.X86_REG_EBP:
                        sval = st.ebp_slots.get(src.mem.disp, Val("unknown"))
                    elif src.mem.base == x86_const.X86_REG_ESP:
                        sval = st.esp_slots.get(src.mem.disp, Val("unknown"))
                    elif src.mem.base == 0 and src.mem.index == 0:
                        disp = src.mem.disp & 0xFFFFFFFF
                        if disp in ctx.iat_const_str:
                            sval = Val("str", ctx.iat_const_str[disp])
                        elif disp in ctx.img.iat_map:
                            sval = Val("iat", ctx.img.iat_map[disp])
                        else:
                            sval = Val("data_mem", disp)
                    elif src.mem.base == x86_const.X86_REG_EAX and src.mem.disp == 0:
                        # deref pointer e.g. *AnimationDataMT
                        if st.regs["eax"].kind == "str":
                            sval = st.regs["eax"]

                if dst.type == x86_const.X86_OP_REG:
                    drn = REG_MAP.get(dst.reg)
                    if drn and drn not in ("ebp", "esp"):
                        st.regs[drn] = sval
                elif dst.type == x86_const.X86_OP_MEM:
                    if dst.mem.base == x86_const.X86_REG_EBP:
                        st.ebp_slots[dst.mem.disp] = sval
                    elif dst.mem.base == x86_const.X86_REG_ESP:
                        st.esp_slots[dst.mem.disp] = sval
                    elif dst.mem.disp == 0 and dst.mem.base in (
                        x86_const.X86_REG_EAX, x86_const.X86_REG_EBX, x86_const.X86_REG_ECX,
                        x86_const.X86_REG_EDX, x86_const.X86_REG_ESI, x86_const.X86_REG_EDI,
                    ):
                        # Detect vtable write to UserdataValue<T>
                        imm_vt = _val_as_u32(sval)
                        if imm_vt and imm_vt in ctx.rtti_vtables:
                            cpp_t = normalize_cpp_name(ctx.rtti_vtables[imm_vt])
                            # Replace last userdata push if recent
                            for pi in range(len(pushed_types) - 1, -1, -1):
                                if pushed_types[pi] == "userdata":
                                    pushed_types[pi] = cpp_t
                                    break
                continue

            if mn == "lea" and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[1].type == x86_const.X86_OP_MEM:
                drn = REG_MAP.get(ops[0].reg)
                if drn and ops[1].mem.base == x86_const.X86_REG_EBP:
                    st.regs[drn] = Val("stack_ptr", ops[1].mem.disp)
                continue

            if mn == "cmp" and len(ops) == 2:
                lhs = Val("unknown")
                if ops[0].type == x86_const.X86_OP_REG:
                    rn = REG_MAP.get(ops[0].reg)
                    lhs = st.regs.get(rn, Val("unknown")) if rn else Val("unknown")
                if ops[1].type == x86_const.X86_OP_IMM:
                    st.last_cmp = (lhs, _signed32(ops[1].imm))
                    if lhs.kind == "gettop":
                        has_gettop_guard = True
                    elif lhs.kind == "lua_type" and isinstance(lhs.val, int):
                        tname = LUA_TYPE_NAMES.get(_signed32(ops[1].imm))
                        if tname:
                            p = get_param(lhs.val)
                            p.add_type(tname)
                            p.required = False
                continue

            if mn == "call":
                ckind, ctgt = ctx.img.resolve_call(ins)
                if ckind == "indirect" and ops and ops[0].type == x86_const.X86_OP_REG:
                    rv = st.regs.get(REG_MAP.get(ops[0].reg, ""))
                    if rv and rv.kind == "iat":
                        ckind = "import"
                        ctgt = rv.val
                elif ckind == "internal":
                    exp_nm = ctx.img.export_va_map.get(ctgt)
                    if exp_nm and (
                        exp_nm.startswith("?LuaCheck")
                        or exp_nm.startswith("?LuaGetLayerFrame")
                        or exp_nm.startswith("?Push")
                        or exp_nm.startswith("?GetHistoryHUDItems")
                    ):
                        ckind = "import"
                        ctgt = (ctx.img.name, exp_nm)

                if ckind == "import":
                    _, fn = ctgt
                    # ---- Error / noreturn paths ----
                    if fn in ("luaL_error", "luaL_argerror", "luaL_typeerror", "lua_error"):
                        aborted_error = True
                        break

                    # ---- Parameter checks ----
                    elif fn in ("luaL_checkinteger", "luaL_optinteger"):
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("integer")
                            if fn == "luaL_optinteger":
                                p.required = False
                                dval = _val_as_int(read_arg(st, 2))
                                if dval is not None:
                                    p.default = str(dval)
                        st.regs["eax"] = Val("unknown")

                    elif fn in ("luaL_checknumber", "luaL_optnumber"):
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("number")
                            if fn == "luaL_optnumber":
                                p.required = False
                                # default is 8-byte double on stack (arg 2..3)
                        st.regs["eax"] = Val("unknown")

                    elif fn in ("luaL_checklstring", "luaL_optlstring"):
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("string")
                            if fn == "luaL_optlstring":
                                p.required = False
                                ds = _val_as_str(ctx, read_arg(st, 2))
                                if ds is not None:
                                    p.default = repr(ds)
                        st.regs["eax"] = Val("unknown")

                    elif fn in ("?luaL_checkboolean@lua@@YA_NPAUlua_State@@HW4BoolCheckModes@1@@Z",
                                "?luaL_optboolean@lua@@YA_NPAUlua_State@@H_N@Z"):
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("boolean")
                            if "optboolean" in fn:
                                p.required = False
                                dv = _val_as_int(read_arg(st, 2))
                                if dv is not None:
                                    p.default = "true" if dv else "false"
                        st.regs["eax"] = Val("unknown")

                    elif fn == "?CheckUserdata@lua@@YAPAXPAUlua_State@@HW4Metatables@1@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        mt_id = _val_as_int(read_arg(st, 2))
                        if idx and 1 <= idx <= 20 and mt_id is not None:
                            p = get_param(idx)
                            p.add_type(ctx.resolve_mt_id(mt_id))
                        st.regs["eax"] = Val("ud_ptr")

                    elif fn == "?CheckUserdata@lua@@YAPAXPAUlua_State@@HW4Metatables@1@1ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        mt1 = _val_as_int(read_arg(st, 2))
                        mt2 = _val_as_int(read_arg(st, 3))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            if mt1 is not None:
                                p.add_type(ctx.resolve_mt_id(mt1))
                            if mt2 is not None:
                                p.add_type(ctx.resolve_mt_id(mt2))
                        st.regs["eax"] = Val("ud_ptr")

                    elif fn == "?TestUserdata@lua@@YAPAXPAUlua_State@@HW4Metatables@1@@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        mt_id = _val_as_int(read_arg(st, 2))
                        if idx and 1 <= idx <= 20 and mt_id is not None:
                            p = get_param(idx)
                            p.add_type(ctx.resolve_mt_id(mt_id))
                            p.required = False
                        st.regs["eax"] = Val("ud_ptr")

                    elif fn in ("luaL_checkudata", "luaL_testudata"):
                        idx = _val_as_int(read_arg(st, 1))
                        mt_name = _val_as_str(ctx, read_arg(st, 2))
                        if idx and 1 <= idx <= 20 and mt_name:
                            p = get_param(idx)
                            p.add_type(_simplify_type_name(mt_name))
                            if fn == "luaL_testudata":
                                p.required = False
                        st.regs["eax"] = Val("ud_ptr")

                    elif fn == "luaL_checktype":
                        idx = _val_as_int(read_arg(st, 1))
                        t_id = _val_as_int(read_arg(st, 2))
                        if idx and 1 <= idx <= 20 and t_id is not None and t_id in LUA_TYPE_NAMES:
                            get_param(idx).add_type(LUA_TYPE_NAMES[t_id])
                        st.regs["eax"] = Val("unknown")

                    elif fn == "lua_gettop":
                        st.regs["eax"] = Val("gettop")

                    elif fn == "lua_type":
                        idx = _val_as_int(read_arg(st, 1))
                        st.regs["eax"] = Val("lua_type", idx)
                        if idx == -1 and "last_luaref_idx" in st.regs:
                            lidx = _val_as_int(st.regs["last_luaref_idx"])
                            if lidx and 1 <= lidx <= 20:
                                get_param(lidx).required = False

                    elif fn == "luaL_ref":
                        if "last_pushvalue_idx" in st.regs:
                            p_ref_idx = _val_as_int(st.regs["last_pushvalue_idx"])
                            if p_ref_idx and 1 <= p_ref_idx <= 20:
                                p = get_param(p_ref_idx)
                                p.required = False
                                st.regs["last_luaref_idx"] = Val("imm", p_ref_idx)
                        st.regs["eax"] = Val("unknown")

                    elif fn == "lua_isinteger":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("integer")
                            p.required = False
                    elif fn == "lua_isnumber":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("number")
                            p.required = False
                    elif fn == "lua_isstring":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type("string")
                            p.required = False
                    elif fn == "lua_isuserdata":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20 and idx not in params_map:
                            p = get_param(idx)
                            p.add_type("userdata")
                            p.required = False

                    elif fn in ("lua_tointegerx", "lua_tonumberx", "lua_tolstring", "lua_toboolean"):
                        arg1 = read_arg(st, 1)
                        idx = _val_as_int(arg1)
                        tmap = {
                            "lua_tointegerx": "integer",
                            "lua_tonumberx": "number",
                            "lua_tolstring": "string",
                            "lua_toboolean": "boolean",
                        }
                        if idx and 1 <= idx <= 20:
                            p = get_param(idx)
                            p.add_type(tmap[fn])
                            if has_gettop_guard or fn == "lua_toboolean":
                                p.required = False
                        elif arg1 and arg1.kind == "gettop" and depth < 2:
                            p = get_param(1)
                            p.add_type(tmap[fn])
                            p.required = False

                    # ---- Return pushes ----
                    elif fn == "lua_pushnil":
                        pushed_types.append("nil")
                    elif fn == "lua_pushboolean":
                        pushed_types.append("boolean")
                    elif fn == "lua_pushinteger":
                        pushed_types.append("integer")
                    elif fn == "lua_pushnumber":
                        pushed_types.append("number")
                    elif fn in ("lua_pushstring", "lua_pushlstring", "lua_pushfstring", "lua_pushvfstring"):
                        pushed_types.append("string")
                    elif fn == "lua_createtable":
                        pushed_types.append("table")
                    elif fn == "lua_pushcclosure":
                        pushed_types.append("function")
                    elif fn == "lua_pushlightuserdata":
                        pushed_types.append("userdata")
                    elif fn in ("lua_newuserdata", "lua_newuserdatauv"):
                        pushed_types.append("userdata")
                    elif fn in ("lua_rawset", "lua_settable"):
                        if len(pushed_types) >= 2:
                            pushed_types.pop()
                            pushed_types.pop()
                    elif fn in ("lua_setfield", "lua_rawseti", "lua_rawsetp"):
                        if len(pushed_types) >= 1:
                            pushed_types.pop()
                    elif fn == "lua_settop":
                        top_i = _val_as_int(read_arg(st, 1))
                        if top_i is not None and top_i < -1:
                            pops = (-top_i) - 1
                            for _ in range(min(pops, len(pushed_types))):
                                pushed_types.pop()
                    elif fn == "lua_pushvalue":
                        p_idx = _val_as_int(read_arg(st, 1))
                        if p_idx and 1 <= p_idx <= 20:
                            st.regs["last_pushvalue_idx"] = Val("imm", p_idx)
                        if p_idx == 1 and owner_class:
                            pushed_types.append(normalize_cpp_name(owner_class))
                        elif p_idx is not None and p_idx < 0 and (-p_idx) <= len(pushed_types):
                            pushed_types.append(pushed_types[p_idx])
                        else:
                            pushed_types.append("any")
                    elif fn in ("lua_rawgeti", "lua_gettable", "lua_getfield"):
                        # Often used for GetData() registry table lookup or reading from a table
                        idx_a = _val_as_int(read_arg(st, 1))
                        if fn == "lua_rawgeti" and idx_a == _signed32(LUA_REGISTRYINDEX):
                            pushed_types.append("table")
                        else:
                            pushed_types.append("any")
                    elif fn in ("lua_setmetatable", "luaL_setmetatable"):
                        # luaL_setmetatable(L, tname): tname is arg 1
                        if fn == "luaL_setmetatable":
                            mt_name = _val_as_str(ctx, read_arg(st, 1))
                            if mt_name:
                                replaced = False
                                for pi in range(len(pushed_types) - 1, -1, -1):
                                    if pushed_types[pi] in ("userdata", "table"):
                                        pushed_types[pi] = _simplify_type_name(mt_name)
                                        replaced = True
                                        break
                                if not replaced:
                                    pushed_types.append(_simplify_type_name(mt_name))
                        elif fn == "lua_setmetatable":
                            # Look at previous GetMetatableKey or luaL_newmetatable if tracked in regs
                            pass
                    elif fn == "?GetMetatableKey@lua@@YAPAXW4Metatables@1@@Z":
                        mt_id = _val_as_int(read_arg(st, 0))
                        if mt_id is not None:
                            st.regs["eax"] = Val("mt_key", ctx.resolve_mt_id(mt_id))
                    elif fn == "lua_rawgetp":
                        kval = read_arg(st, 2)
                        if kval and kval.kind == "mt_key":
                            # Likely pushing metatable to stack for lua_setmetatable
                            st.regs["last_mt_pushed"] = kval
                        elif kval and kval.kind == "imm":
                            cname = ctx.resolve_class_key(kval.val & 0xFFFFFFFF)
                            if cname:
                                st.regs["last_mt_pushed"] = Val("mt_key", cname)

                    elif fn in ("?push@UserdataPtr@luabridge@lua@@SAXPAUlua_State@@QAXPBD@Z",
                                "?push@UserdataPtr@luabridge@lua@@SAXPAUlua_State@@QAXQBX@Z"):
                        arg2 = read_arg(st, 2)
                        if arg2 and arg2.kind == "mt_key":
                            pushed_types.append(_simplify_type_name(arg2.val))
                        else:
                            mt_s = _val_as_str(ctx, arg2)
                            pushed_types.append(_simplify_type_name(mt_s) if mt_s else "userdata")
                    elif fn == "?push@UserdataPtr@luabridge@lua@@SAXPAUlua_State@@QAXW4Metatables@3@@Z":
                        mt_id = _val_as_int(read_arg(st, 2))
                        pushed_types.append(ctx.resolve_mt_id(mt_id) if mt_id is not None else "userdata")
                    elif fn in ("?push@LuaCaller@lua@@QAEAAV12@PAXW4Metatables@2@@Z",):
                        mt_id = _val_as_int(read_arg(st, 1))
                        pushed_types.append(ctx.resolve_mt_id(mt_id) if mt_id is not None else "userdata")

                    # Check REPENTOGON exported helpers
                    elif fn == "?LuaCheckActiveSlot@@YAHPAUlua_State@@H_N@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            get_param(idx).add_type("ActiveSlot")
                    elif fn == "?LuaCheckDimension@@YAHPAUlua_State@@H@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            get_param(idx).add_type("Dimension")
                    elif fn == "?LuaCheckEntityType@@YAIPAUlua_State@@H@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            get_param(idx).add_type("EntityType")
                    elif fn == "?LuaCheckChampionId@@YAHPAUlua_State@@H@Z":
                        idx = _val_as_int(read_arg(st, 1))
                        if idx and 1 <= idx <= 20:
                            get_param(idx).add_type("integer")
                    elif fn == "?LuaCheckRoomPlacementSeed@@YAIPAUlua_State@@HHHH@Z":
                        pass
                    elif fn == "?LuaGetLayerFrameDataInternal@@YAXPAUlua_State@@PAUAnimationState@@H@Z":
                        pushed_types.append("AnimationFrame")
                    elif fn == "?PushCompletionMarksTable@@YAXPAUlua_State@@HABV?$array@H$0P@@std@@@Z":
                        pushed_types.append("table")
                    elif fn == "?PushSmeltedTrinketDesc@@YAXPAUlua_State@@ABUSmeltedTrinketDesc@@@Z":
                        pushed_types.append("table")
                    elif fn == "?GetHistoryHUDItems@@YAHPAUlua_State@@H_N111V?$optional@V?$set@HU?$less@H@std@@V?$allocator@H@2@@std@@@std@@@Z":
                        pushed_types.append("table")

                    # Update last lua_setmetatable if we noticed a mt_key via rawgetp
                    if fn == "lua_setmetatable" and "last_mt_pushed" in st.regs:
                        mt_t = st.regs["last_mt_pushed"].val
                        for pi in range(len(pushed_types) - 1, -1, -1):
                            if pushed_types[pi] in ("userdata", "table"):
                                pushed_types[pi] = _simplify_type_name(mt_t)
                                break

                elif ckind == "internal" and depth > 0:
                    # Check if this is Userdata::getClass(L, idx, classKey, canBeConst) or Stack<T>::get/push
                    hsum = _summarize_internal_helper(ctx, ctgt, depth)
                    if hsum["kind"] == "get_class":
                        # fastcall/thiscall: ecx = L, edx = idx, [esp+0] = classKey
                        idx = _val_as_int(st.regs.get("edx"))
                        key_va = _val_as_u32(read_arg(st, 0))
                        if idx and 1 <= idx <= 20:
                            cname = ctx.resolve_class_key(key_va) if key_va else None
                            get_param(idx).add_type(cname or "userdata")
                    elif hsum["kind"] == "helper":
                        # Check if edx holds a small constant stack index (LuaBridge Stack<T>::get passes L in ecx, idx in edx or arg 1)
                        edx_idx = _val_as_int(st.regs.get("edx"))
                        luaref_idx = _val_as_int(st.regs.get("last_luaref_idx"))
                        for c_idx, c_types, c_opt, c_def in hsum["checks"]:
                            if c_idx == 1 and edx_idx and 1 <= edx_idx <= 20:
                                target_idx = edx_idx
                            elif c_idx == 1 and luaref_idx and 1 <= luaref_idx <= 20 and c_opt:
                                target_idx = luaref_idx
                            else:
                                target_idx = c_idx
                            if 1 <= target_idx <= 20:
                                p = get_param(target_idx)
                                for t in c_types:
                                    p.add_type(t)
                                if c_opt:
                                    p.required = False
                                if c_def is not None and p.default is None:
                                    p.default = c_def
                        for pt in hsum["pushes"]:
                            pushed_types.append(pt)

                # Standard x86 cdecl caller cleanup doesn't happen inside call, only stdcall/thiscall
                continue

            # Control flow at end of block
            if mn in ("ret", "retn"):
                if not aborted_error:
                    ret_cnt = _val_as_int(st.regs.get("eax"))
                    ret_paths.append((ret_cnt, list(pushed_types)))
                break

            if mn == "jmp":
                if ops and ops[0].type == x86_const.X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFF
                    if tgt in blocks:
                        queue.append((tgt, st.clone(), list(pushed_types)))
                break

            if mn.startswith("j"):
                if ops and ops[0].type == x86_const.X86_OP_IMM:
                    tgt = ops[0].imm & 0xFFFFFFFF
                    if tgt in blocks:
                        queue.append((tgt, st.clone(), list(pushed_types)))
                fall = ins.address + ins.size
                if fall in blocks:
                    queue.append((fall, st.clone(), list(pushed_types)))
                break

    # ---- Post-process parameters ----
    is_method = expect_method
    self_type = None
    p1 = params_map.get(1)
    if p1 and owner_class:
        norm_owner = normalize_cpp_name(owner_class)
        # Check if arg 1 checks owner_class (or Entity / EntityNPC / EntitySlot / GridEntity base class)
        if any(
            t == norm_owner
            or (norm_owner.startswith("Entity") and t in ("Entity", "EntityNPC", "EntitySlot"))
            or (norm_owner.startswith("GridEntity") and t == "GridEntity")
            or (expect_method is True and t.startswith(("Entity", "GridEntity")) and norm_owner.startswith(("Entity", "GridEntity")))
            for t in p1.types
        ):
            is_method = True
            self_type = "|".join(p1.types)
        elif expect_method is False:
            is_method = False
        else:
            # Even if arg 1 wasn't matched (e.g. userdata check didn't resolve), keep hint if provided
            is_method = expect_method
    elif p1 and expect_method is None:
        is_method = False

    start_idx = 2 if is_method else 1
    out_params: list[dict] = []
    for idx in sorted(params_map):
        if idx < start_idx:
            continue
        pi = params_map[idx]
        t_str = "|".join(pi.types) if pi.types else "any"
        p_entry: dict[str, Any] = {
            "index": idx - start_idx + 1,
            "type": t_str,
            "optional": not pi.required,
        }
        if pi.default is not None:
            p_entry["default"] = pi.default
        out_params.append(p_entry)

    # ---- Post-process returns ----
    # Group non-empty paths
    slot_types: dict[int, list[str]] = {}
    max_ret_cnt = 0
    saw_zero_or_nil = False
    saw_nonnil = False

    for rcnt, ptypes in ret_paths:
        if rcnt == 0 or (rcnt is None and not ptypes):
            saw_zero_or_nil = True
            continue
        # Determine effective return count
        cnt = rcnt if (rcnt is not None and 0 < rcnt <= 8) else (1 if ptypes else 0)
        if cnt == 0:
            saw_zero_or_nil = True
            continue
        tail = ptypes[-cnt:] if len(ptypes) >= cnt else ptypes
        if tail == ["nil"]:
            saw_zero_or_nil = True
            continue
        saw_nonnil = True
        max_ret_cnt = max(max_ret_cnt, len(tail))
        for si, rt in enumerate(tail):
            lst = slot_types.setdefault(si, [])
            if rt not in lst:
                lst.append(rt)

    if not saw_nonnil:
        returns = ["void"]
    else:
        returns = []
        for si in range(max_ret_cnt):
            ts = [t for t in slot_types.get(si, ["any"]) if t != "nil"]
            has_nil = "nil" in slot_types.get(si, []) or (si == 0 and saw_zero_or_nil)
            if not ts:
                returns.append("nil")
            else:
                joined = "|".join(ts)
                if has_nil:
                    joined += "?"
                returns.append(joined)

    res = SigResult(
        params=out_params,
        returns=returns,
        is_method=is_method,
        self_type=self_type,
        resolved=True,
    )
    if depth == 2:
        ctx.sig_cache[cache_key] = res
    return res
