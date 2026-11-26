"""Reverse-engineer all vanilla LuaBridge classes, methods, properties, operators, constructors, and globals from isaac-ng.exe."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from capstone import x86_const

from extract_libzhl import normalize_cpp_name
from pe_utils import BinaryImage
from sig_analyzer import LUA_REGISTRYINDEX, AnalyzerContext, analyze_cfunction

OPERATOR_NAMES = frozenset({
    "__add", "__sub", "__mul", "__div", "__mod", "__pow", "__unm", "__idiv",
    "__band", "__bor", "__bxor", "__bnot", "__shl", "__shr",
    "__concat", "__len", "__eq", "__lt", "__le", "__tostring", "__call", "__index", "__newindex",
})


@dataclass
class BuilderInfo:
    """Classification of a LuaBridge helper/builder function in isaac-ng.exe."""
    va: int
    kind: str  # 'get_global_ns', 'begin_ns', 'begin_class', 'derive_class', 'end_class', 'end_ns',
               # 'add_prop', 'add_fn', 'add_cfn', 'add_ctor', 'dtor', 'noop', 'unknown'
    ret_bytes: int = 0
    stack_args: int = 0
    hardcoded_name: Optional[str] = None
    arg_name_off: Optional[int] = None        # [ebp + off]
    arg_name_in_edx: bool = False             # LTCG custom fastcall passes name in edx
    arg_fn_off: Optional[int] = None          # [ebp + off]
    arg_setter_off: Optional[int] = None      # [ebp + off] or writable flag offset
    arg_parent_key_off: Optional[int] = None  # [ebp + off]
    hardcoded_fn: Optional[int] = None
    hardcoded_setter: Optional[int] = None
    getter_thunk: Optional[int] = None
    setter_thunk: Optional[int] = None
    fn_thunk: Optional[int] = None
    cfn_target: Optional[int] = None
    class_keys: list[int] = field(default_factory=list)
    parent_key: Optional[int] = None
    is_static: bool = False
    has_propset: bool = False
    conditional_propset: bool = False


def _find_cstr_vas(img: BinaryImage, needle: bytes) -> list[int]:
    out = []
    pat = b"\x00" + needle + b"\x00"
    pos = 0
    while True:
        p = img.raw.find(pat, pos)
        if p == -1:
            break
        pos = p + 1
        va = img.off_to_va(p + 1)
        if va and img.in_data(va):
            out.append(va)
    return out


def _classify_builder(img: BinaryImage, va: int, cache: dict[int, BuilderInfo]) -> BuilderInfo:
    if va in cache:
        return cache[va]
    # Stub to avoid recursion
    stub = BuilderInfo(va=va, kind="unknown")
    cache[va] = stub

    blocks = img.disasm_function_blocks(va, max_bytes=3072, max_blocks=60)
    if not blocks:
        return stub

    all_insns = [ins for bva in sorted(blocks) for ins in blocks[bva]]
    ret_bytes = 0
    pushed_strs: list[str] = []
    ebp_arg_offs: set[int] = set()
    imports_called: list[str] = []
    internal_calls: list[int] = []
    cclosures: list[tuple[Optional[int], Optional[int], Optional[int]]] = []  # (fn_va, nup, ins_addr)
    ud_writes: list[tuple[Optional[int], Optional[int]]] = []  # (imm_val, ebp_off)
    rawset_indices: list[int] = []
    rawsetp_reg_keys: list[int] = []
    rawgetp_reg_keys: list[tuple[Optional[int], Optional[int]]] = []  # (imm, ebp_off)
    has_cond_branch = False
    edx_used_as_name = False

    pushed_imm_args: list[int] = []
    forwarded_ebp_to_sub: dict[int, int] = {}  # sub_arg_idx (0-based) -> wrapper ebp_off
    edx_imm_str: Optional[str] = None
    has_g_str = False
    has_cpp_container_str = False

    # Lightweight per-block value tracking to resolve arguments to pushcclosure / newuserdata / rawsetp / pushstring
    for bva, insns in blocks.items():
        regs: dict[str, tuple[str, Any]] = {"edx": ("reg_edx", None)}
        stack: list[tuple[str, Any]] = []
        last_ud_write: Optional[tuple[Optional[int], Optional[int]]] = None

        for ins in insns:
            mn = ins.mnemonic
            ops = ins.operands
            if mn in ("ret", "retn"):
                if ops and ops[0].type == x86_const.X86_OP_IMM:
                    ret_bytes = ops[0].imm & 0xFFFF
            elif mn.startswith("j") and mn != "jmp":
                has_cond_branch = True

            if mn == "push" and ops:
                op = ops[0]
                v: tuple[str, Any] = ("unk", None)
                if op.type == x86_const.X86_OP_IMM:
                    imm = op.imm & 0xFFFFFFFF
                    v = ("imm", imm)
                    pushed_imm_args.append(imm)
                    s = img.read_cstr(imm, max_len=128)
                    if s:
                        pushed_strs.append(s)
                        if s == "_G":
                            has_g_str = True
                        elif s == "CppContainer":
                            has_cpp_container_str = True
                elif op.type == x86_const.X86_OP_REG:
                    rname = ins.reg_name(op.reg)
                    v = regs.get(rname, ("unk", None))
                elif op.type == x86_const.X86_OP_MEM:
                    if op.mem.base == x86_const.X86_REG_EBP and op.mem.disp >= 8:
                        ebp_arg_offs.add(op.mem.disp)
                        v = ("ebp_arg", op.mem.disp)
                    elif op.mem.base == 0 and op.mem.index == 0:
                        disp = op.mem.disp & 0xFFFFFFFF
                        if disp in img.iat_map:
                            v = ("iat", img.iat_map[disp][1])
                        else:
                            v = ("mem", disp)
                stack.append(v)

            elif mn == "pop" and ops:
                val = stack.pop() if stack else ("unk", None)
                if ops[0].type == x86_const.X86_OP_REG:
                    regs[ins.reg_name(ops[0].reg)] = val

            elif mn == "add" and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[0].reg == x86_const.X86_REG_ESP:
                if ops[1].type == x86_const.X86_OP_IMM:
                    n = (ops[1].imm & 0xFFFFFFFF) // 4
                    for _ in range(min(n, len(stack))):
                        stack.pop()

            elif mn == "mov" and len(ops) == 2:
                dst, src = ops
                sv: tuple[str, Any] = ("unk", None)
                if src.type == x86_const.X86_OP_IMM:
                    imm = src.imm & 0xFFFFFFFF
                    sv = ("imm", imm)
                    if dst.type == x86_const.X86_OP_REG and ins.reg_name(dst.reg) == "edx":
                        s = img.read_cstr(imm, max_len=128)
                        if s:
                            edx_imm_str = s
                elif src.type == x86_const.X86_OP_REG:
                    sv = regs.get(ins.reg_name(src.reg), ("unk", None))
                elif src.type == x86_const.X86_OP_MEM:
                    if src.mem.base == x86_const.X86_REG_EBP and src.mem.disp >= 8:
                        ebp_arg_offs.add(src.mem.disp)
                        sv = ("ebp_arg", src.mem.disp)
                    elif src.mem.base == 0 and src.mem.index == 0:
                        disp = src.mem.disp & 0xFFFFFFFF
                        if disp in img.iat_map:
                            sv = ("iat", img.iat_map[disp][1])

                if dst.type == x86_const.X86_OP_REG:
                    regs[ins.reg_name(dst.reg)] = sv
                elif dst.type == x86_const.X86_OP_MEM and dst.mem.base == x86_const.X86_REG_EAX and dst.mem.disp == 0:
                    if sv[0] == "imm":
                        last_ud_write = (sv[1], None)
                        ud_writes.append(last_ud_write)
                    elif sv[0] == "ebp_arg":
                        last_ud_write = (None, sv[1])
                        ud_writes.append(last_ud_write)

            elif mn == "call":
                k, tgt = img.resolve_call(ins)
                if k == "indirect" and ops and ops[0].type == x86_const.X86_OP_REG:
                    rv = regs.get(ins.reg_name(ops[0].reg))
                    if rv and rv[0] == "iat":
                        k = "import"
                        tgt = ("lua5.3.3r.dll", rv[1])

                if k == "import":
                    fn = tgt[1]
                    imports_called.append(fn)
                    if fn == "lua_absindex":
                        idx_arg = stack[-2] if len(stack) >= 2 else ("unk", None)
                        if idx_arg[0] == "imm":
                            v_s = idx_arg[1] - 0x100000000 if idx_arg[1] & 0x80000000 else idx_arg[1]
                            regs["last_absidx"] = ("imm", v_s)
                    elif fn == "lua_rawset":
                        if "last_absidx" in regs:
                            rawset_indices.append(regs["last_absidx"][1])
                    elif fn == "lua_pushcclosure":
                        fn_arg = stack[-2] if len(stack) >= 2 else ("unk", None)
                        n_arg = stack[-3] if len(stack) >= 3 else ("unk", None)
                        fn_va = fn_arg[1] if fn_arg[0] == "imm" else None
                        fn_ebp = fn_arg[1] if fn_arg[0] == "ebp_arg" else None
                        nup = n_arg[1] if n_arg[0] == "imm" else None
                        cclosures.append((fn_va, nup, fn_ebp))
                    elif fn == "lua_rawsetp":
                        idx_arg = stack[-2] if len(stack) >= 2 else ("unk", None)
                        key_arg = stack[-3] if len(stack) >= 3 else ("unk", None)
                        if idx_arg == ("imm", LUA_REGISTRYINDEX) and key_arg[0] == "imm":
                            rawsetp_reg_keys.append(key_arg[1])
                    elif fn == "lua_rawgetp":
                        idx_arg = stack[-2] if len(stack) >= 2 else ("unk", None)
                        key_arg = stack[-3] if len(stack) >= 3 else ("unk", None)
                        if idx_arg == ("imm", LUA_REGISTRYINDEX):
                            if key_arg[0] == "imm":
                                rawgetp_reg_keys.append((key_arg[1], None))
                            elif key_arg[0] == "ebp_arg":
                                rawgetp_reg_keys.append((None, key_arg[1]))
                    elif fn == "lua_pushstring":
                        s_arg = stack[-2] if len(stack) >= 2 else ("unk", None)
                        if s_arg[0] == "reg_edx":
                            edx_used_as_name = True
                        elif s_arg[0] == "imm":
                            s = img.read_cstr(s_arg[1], max_len=128)
                            if s and s not in pushed_strs:
                                pushed_strs.append(s)
                elif k == "internal":
                    internal_calls.append(tgt)
                    for si in range(min(4, len(stack))):
                        sv = stack[-1 - si]
                        if sv[0] == "ebp_arg":
                            forwarded_ebp_to_sub.setdefault(si, sv[1])
                        elif sv[0] == "reg_edx":
                            edx_used_as_name = True
                    edx_v = regs.get("edx")
                    if edx_v and edx_v[0] == "imm":
                        s = img.read_cstr(edx_v[1], max_len=128)
                        if s and s not in pushed_strs:
                            pushed_strs.append(s)
                        if tgt == 0x842520:
                            v_s = edx_v[1] - 0x100000000 if edx_v[1] & 0x80000000 else edx_v[1]
                            if -10 <= v_s <= -1:
                                rawset_indices.append(v_s)

    info = BuilderInfo(va=va, kind="unknown", ret_bytes=ret_bytes, stack_args=ret_bytes // 4)
    str_set = set(pushed_strs)

    # Classify!
    if has_g_str and has_cpp_container_str and "lua_getglobal" in imports_called:
        info.kind = "sub_register"
    elif "lua_getglobal" in imports_called and "_G" in str_set and len(imports_called) == 1:
        info.kind = "get_global_ns"
    elif "lua_settop" in imports_called and len(imports_called) <= 2 and "lua_gettop" in imports_called:
        info.kind = "end_class"
    elif "lua_settop" in imports_called and len(imports_called) == 1:
        info.kind = "end_ns"
    elif len(internal_calls) == 1 and not imports_called:
        sub = _classify_builder(img, internal_calls[0], cache)
        if sub.kind != "unknown":
            info.kind = sub.kind
            info.hardcoded_name = sub.hardcoded_name
            info.arg_name_in_edx = sub.arg_name_in_edx
            info.class_keys = list(sub.class_keys)
            info.parent_key = sub.parent_key
            info.getter_thunk = sub.getter_thunk
            info.setter_thunk = sub.setter_thunk
            info.fn_thunk = sub.fn_thunk
            info.cfn_target = sub.cfn_target
            info.hardcoded_fn = sub.hardcoded_fn
            info.hardcoded_setter = sub.hardcoded_setter
            info.is_static = sub.is_static
            info.has_propset = sub.has_propset
            info.conditional_propset = sub.conditional_propset
            if sub.arg_name_in_edx and edx_imm_str:
                info.hardcoded_name = edx_imm_str
                info.arg_name_in_edx = False
            elif sub.arg_name_off is not None:
                sub_idx = (sub.arg_name_off - 8) // 4
                if pushed_strs and not info.hardcoded_name:
                    info.hardcoded_name = pushed_strs[0]
                else:
                    info.arg_name_off = forwarded_ebp_to_sub.get(sub_idx, sub.arg_name_off)
            if sub.arg_fn_off is not None and info.hardcoded_fn is None:
                for imm in pushed_imm_args:
                    if img.in_text(imm):
                        info.hardcoded_fn = imm
                        break
                if info.hardcoded_fn is None:
                    sub_idx = (sub.arg_fn_off - 8) // 4
                    info.arg_fn_off = forwarded_ebp_to_sub.get(sub_idx, sub.arg_fn_off)
            if sub.arg_parent_key_off is not None and not info.parent_key:
                for imm in pushed_imm_args:
                    if img.in_data(imm):
                        info.parent_key = imm
                        break
    elif "__type" in str_set or "__gc" in str_set or "__parent" in str_set or 0x843640 in internal_calls or 0x8438c0 in internal_calls or 0x843b00 in internal_calls:
        is_derived = "__parent" in str_set or any(k != 0xbeca40 for k, _ in rawgetp_reg_keys) or any(e is not None for _, e in rawgetp_reg_keys)
        info.kind = "derive_class" if is_derived else "begin_class"
        info.class_keys = list(dict.fromkeys(rawsetp_reg_keys))
        non_meta_strs = [s for s in pushed_strs if not s.startswith("__") and s != "invalid stack"]
        if non_meta_strs:
            info.hardcoded_name = non_meta_strs[0]
        elif 8 in ebp_arg_offs:
            info.arg_name_off = 8
        for imm_k, ebp_k in rawgetp_reg_keys:
            if imm_k and imm_k != 0xbeca40:
                info.parent_key = imm_k
            elif ebp_k:
                info.arg_parent_key_off = ebp_k

    elif "lua_createtable" in imports_called and ("lua_rawget" in imports_called or "__propget" in str_set):
        info.kind = "begin_ns"
        non_meta_strs = [s for s in pushed_strs if not s.startswith("__")]
        if non_meta_strs:
            info.hardcoded_name = non_meta_strs[0]
        elif 8 in ebp_arg_offs:
            info.arg_name_off = 8
        elif 0xc in ebp_arg_offs:
            info.arg_name_off = 0xc

    elif "__propget" in str_set or "__propset" in str_set:
        info.kind = "add_prop"
        info.has_propset = "__propset" in str_set
        info.conditional_propset = info.has_propset and has_cond_branch
        non_meta_strs = [s for s in pushed_strs if not s.startswith("__")]
        if edx_used_as_name:
            info.arg_name_in_edx = True
        elif non_meta_strs:
            info.hardcoded_name = non_meta_strs[0]
        elif 8 in ebp_arg_offs:
            info.arg_name_off = 8
        if len(cclosures) >= 1:
            info.getter_thunk = cclosures[0][0]
        if len(cclosures) >= 2:
            info.setter_thunk = cclosures[1][0]
        if ud_writes:
            if ud_writes[0][0] is not None:
                info.hardcoded_fn = ud_writes[0][0]
            elif ud_writes[0][1] is not None:
                info.arg_fn_off = ud_writes[0][1]
        if len(ud_writes) >= 2:
            if ud_writes[1][0] is not None:
                info.hardcoded_setter = ud_writes[1][0]
            elif ud_writes[1][1] is not None:
                info.arg_setter_off = ud_writes[1][1]
        elif info.conditional_propset and 0x10 in ebp_arg_offs:
            info.arg_setter_off = 0x10

    elif "__call" in str_set and cclosures:
        info.kind = "add_ctor"
        info.cfn_target = cclosures[0][0]

    elif "lua_newuserdata" in imports_called and cclosures:
        info.kind = "add_fn"
        info.fn_thunk = cclosures[0][0]
        info.is_static = (rawset_indices == [-2])
        non_meta_strs = [s for s in pushed_strs if s != "__call"]
        if edx_used_as_name:
            info.arg_name_in_edx = True
        elif non_meta_strs:
            info.hardcoded_name = non_meta_strs[0]
        elif 8 in ebp_arg_offs:
            info.arg_name_off = 8
        if ud_writes:
            if ud_writes[0][0] is not None:
                info.hardcoded_fn = ud_writes[0][0]
            elif ud_writes[0][1] is not None:
                info.arg_fn_off = ud_writes[0][1]

    elif cclosures and cclosures[0][1] == 0:
        info.kind = "add_cfn"
        info.cfn_target = cclosures[0][0]
        if cclosures[0][2] is not None:
            info.arg_fn_off = cclosures[0][2]
        info.is_static = (rawset_indices == [-2])
        if edx_used_as_name:
            info.arg_name_in_edx = True
        elif pushed_strs:
            info.hardcoded_name = pushed_strs[0]
        elif 8 in ebp_arg_offs:
            info.arg_name_off = 8

    elif "lua_createtable" in imports_called and "lua_rawget" in imports_called:
        info.kind = "begin_ns"
        if pushed_strs:
            info.hardcoded_name = pushed_strs[0]
        elif 0xc in ebp_arg_offs:
            info.arg_name_off = 0xc
        elif 8 in ebp_arg_offs:
            info.arg_name_off = 8

    elif "lua_settop" in imports_called:
        info.kind = "end_ns"

    cache[va] = info
    return info


def _find_register_classes_funcs(img: BinaryImage) -> list[int]:
    """Locate LuaEngine::RegisterClasses (and any standalone class registration helpers)."""
    # Find functions referencing __propget / __parent
    pg_vas = _find_cstr_vas(img, b"__propget")
    parent_vas = _find_cstr_vas(img, b"__parent")
    # Also find the big function calling getGlobalNamespace (`_G`) many times
    g_vas = _find_cstr_vas(img, b"_G")
    # Locate the function that calls 0x8440b0 (or whichever func references `_G` via lua_getglobal)
    # In RegisterClasses, we know it starts around 0x84d340 and has hundreds of calls.
    # Find all callers of `getGlobalNamespace` helper
    t_va, t_end = img.text_range
    t_off = img.va_to_off(t_va)
    assert t_off is not None
    t_bytes = img.raw[t_off:t_off + (t_end - t_va)]

    # Find getGlobalNamespace helper: small func pushing `_G` and calling lua_getglobal
    g_helpers: set[int] = set()
    for gva in g_vas:
        pat = struct.pack("<I", gva)
        pos = 0
        while True:
            p = t_bytes.find(pat, pos)
            if p == -1:
                break
            pos = p + 1
            fva = img.find_function_start(t_va + p, max_back=0x400)
            if fva:
                g_helpers.add(fva)

    callers: dict[int, int] = {}
    for gh in g_helpers:
        # scan E8 calls to gh
        for i in range(len(t_bytes) - 5):
            if t_bytes[i] == 0xE8:
                rel = struct.unpack_from("<i", t_bytes, i + 1)[0]
                if (t_va + i + 5 + rel) == gh:
                    cf = img.find_function_start(t_va + i, max_back=0x10000)
                    if cf:
                        callers[cf] = callers.get(cf, 0) + 1

    # Primary RegisterClasses is the top caller (many getGlobalNamespace calls)
    return [va for va, _ in sorted(callers.items(), key=lambda x: -x[1])]


def extract_vanilla_api(game_dlls_dir: Path) -> dict:
    """Extract all vanilla Lua classes, methods, properties, constructors, operators, and globals."""
    img = BinaryImage(game_dlls_dir / "isaac-ng.exe")
    reg_funcs = _find_register_classes_funcs(img)
    builder_cache: dict[int, BuilderInfo] = {}

    classes: dict[str, dict] = {}
    globals_fns: dict[str, dict] = {}
    class_key_map: dict[int, str] = {}
    pending_parent_keys: list[tuple[str, int]] = []
    unresolved_builders: list[str] = []

    def ensure_cls(name: str, is_ns: bool = False) -> dict:
        if name not in classes:
            classes[name] = {
                "name": name,
                "parent": None,
                "is_global_namespace": is_ns,
                "source": "vanilla",
                "constructors": [],
                "methods": {},
                "static_methods": {},
                "properties": {},
                "operators": {},
                "constants": {},
            }
        return classes[name]

    # Simulate stack in each registration function (and recursively sub_register helpers like CppContainer)
    def simulate_reg_func(rf_va: int, injected_args: Optional[list[Optional[int]]] = None, max_bytes: int = 0x9000) -> None:
        insns = img.disasm_linear(rf_va, max_bytes=max_bytes)
        fn_insns = []
        for ins in insns:
            fn_insns.append(ins)
            if ins.mnemonic in ("ret", "retn"):
                break

        arg_stack: list[Optional[int]] = []
        regs: dict[str, Optional[int]] = {}
        reg_iat: dict[str, str] = {}
        ns_stack: list[str] = []
        active_class: Optional[str] = None
        pending_inline_cclosure: Optional[tuple[Optional[int], Optional[int]]] = None
        pending_inline_ud_val: Optional[int] = None
        lua_pushed_strs: list[str] = []
        inline_prop_mode = False

        for ins in fn_insns:
            mn = ins.mnemonic
            ops = ins.operands

            if mn == "push" and ops:
                op = ops[0]
                if op.type == x86_const.X86_OP_IMM:
                    arg_stack.append(op.imm & 0xFFFFFFFF)
                elif op.type == x86_const.X86_OP_REG:
                    arg_stack.append(regs.get(ins.reg_name(op.reg)))
                elif op.type == x86_const.X86_OP_MEM and op.mem.base == x86_const.X86_REG_EBP and op.mem.disp >= 8 and injected_args:
                    ai = (op.mem.disp - 8) // 4
                    arg_stack.append(injected_args[ai] if ai < len(injected_args) else None)
                else:
                    arg_stack.append(None)

            elif mn == "pop" and ops:
                val = arg_stack.pop() if arg_stack else None
                if ops[0].type == x86_const.X86_OP_REG:
                    rn = ins.reg_name(ops[0].reg)
                    regs[rn] = val
                    reg_iat.pop(rn, None)

            elif mn == "add" and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[0].reg == x86_const.X86_REG_ESP:
                if ops[1].type == x86_const.X86_OP_IMM:
                    n = (ops[1].imm & 0xFFFFFFFF) // 4
                    for _ in range(min(n, len(arg_stack))):
                        arg_stack.pop()

            elif mn == "mov" and len(ops) == 2:
                dst, src = ops
                if dst.type == x86_const.X86_OP_REG:
                    rname = ins.reg_name(dst.reg)
                    reg_iat.pop(rname, None)
                    if src.type == x86_const.X86_OP_IMM:
                        regs[rname] = src.imm & 0xFFFFFFFF
                    elif src.type == x86_const.X86_OP_REG:
                        srn = ins.reg_name(src.reg)
                        regs[rname] = regs.get(srn)
                        if srn in reg_iat:
                            reg_iat[rname] = reg_iat[srn]
                    elif src.type == x86_const.X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0:
                        disp = src.mem.disp & 0xFFFFFFFF
                        regs[rname] = None
                        if disp in img.iat_map:
                            reg_iat[rname] = img.iat_map[disp][1]
                    elif src.type == x86_const.X86_OP_MEM and src.mem.base == x86_const.X86_REG_EBP and src.mem.disp >= 8 and injected_args:
                        ai = (src.mem.disp - 8) // 4
                        regs[rname] = injected_args[ai] if ai < len(injected_args) else None
                    else:
                        regs[rname] = None
                elif dst.type == x86_const.X86_OP_MEM and dst.mem.base == x86_const.X86_REG_EAX and dst.mem.disp == 0:
                    if src.type == x86_const.X86_OP_IMM:
                        pending_inline_ud_val = src.imm & 0xFFFFFFFF

            elif mn == "lea" and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG:
                rn = ins.reg_name(ops[0].reg)
                regs[rn] = None
                reg_iat.pop(rn, None)

            elif mn == "call":
                k, tgt = img.resolve_call(ins)
                if k == "indirect" and ops and ops[0].type == x86_const.X86_OP_REG:
                    rn = ins.reg_name(ops[0].reg)
                    if rn in reg_iat:
                        k = "import"
                        tgt = ("lua5.3.3r.dll", reg_iat[rn])

                if k == "import":
                    fn = tgt[1]
                    if fn == "lua_pushcclosure":
                        fn_va = arg_stack[-2] if len(arg_stack) >= 2 else None
                        nup = arg_stack[-3] if len(arg_stack) >= 3 else None
                        if fn_va and img.in_text(fn_va):
                            pending_inline_cclosure = (fn_va, nup)
                    elif fn == "lua_getglobal":
                        g_va = arg_stack[-2] if len(arg_stack) >= 2 else None
                        if g_va and img.read_cstr(g_va) == "_G":
                            ns_stack = []
                            active_class = None
                    elif fn == "lua_setglobal":
                        g_va = arg_stack[-2] if len(arg_stack) >= 2 else None
                        gname = img.read_cstr(g_va) if g_va else None
                        if gname and pending_inline_cclosure and gname not in ("require", "include", "print"):
                            cfn_va, _ = pending_inline_cclosure
                            globals_fns[gname] = {
                                "name": gname,
                                "va": cfn_va,
                                "member_ptr": None,
                                "is_cfunction": True,
                                "source": "vanilla",
                            }
                        pending_inline_cclosure = None
                    elif fn == "lua_pushstring":
                        s_va = arg_stack[-2] if len(arg_stack) >= 2 else None
                        if s_va:
                            s = img.read_cstr(s_va)
                            if s:
                                lua_pushed_strs.append(s)
                                if s == "__propget":
                                    inline_prop_mode = True
                    elif fn == "lua_settop":
                        inline_prop_mode = False
                    elif fn == "lua_rawset":
                        if active_class and pending_inline_cclosure and lua_pushed_strs:
                            nm = lua_pushed_strs[-1]
                            cfn_va, nup = pending_inline_cclosure
                            if nm and not nm.startswith("__") or nm in OPERATOR_NAMES:
                                cls_obj = ensure_cls(active_class)
                                if inline_prop_mode:
                                    cls_obj["properties"][nm] = {
                                        "name": nm, "type": "any", "readable": True, "writable": False,
                                        "getter_va": cfn_va, "setter_va": None,
                                        "field_val": pending_inline_ud_val, "source": "vanilla",
                                    }
                                    inline_prop_mode = False
                                elif nm in OPERATOR_NAMES:
                                    cls_obj["operators"][nm] = {
                                        "name": nm, "va": cfn_va, "member_ptr": pending_inline_ud_val,
                                        "is_cfunction": (nup == 0), "source": "vanilla",
                                    }
                                elif nm not in cls_obj["methods"]:
                                    cls_obj["methods"][nm] = {
                                        "name": nm, "va": cfn_va, "member_ptr": pending_inline_ud_val,
                                        "is_cfunction": (nup == 0), "source": "vanilla",
                                    }
                        pending_inline_cclosure = None
                        pending_inline_ud_val = None
                    continue

                if k != "internal":
                    continue

                # Inline binding helper (e.g. 0x842520: binds pushed cclosure on edx=slot_idx, [esp]=name)
                if tgt == 0x842520:
                    nm_va = arg_stack.pop() if arg_stack else None
                    nm = img.read_cstr(nm_va) if nm_va else None
                    slot_idx = regs.get("edx")
                    if slot_idx is not None:
                        slot_idx = slot_idx - 0x100000000 if slot_idx & 0x80000000 else slot_idx
                    if active_class and nm and pending_inline_cclosure:
                        cfn_va, nup = pending_inline_cclosure
                        cls_obj = ensure_cls(active_class)
                        if nm == "__call":
                            cls_obj["constructors"].append({"va": cfn_va, "source": "vanilla"})
                        else:
                            entry = {
                                "name": nm,
                                "va": cfn_va,
                                "member_ptr": pending_inline_ud_val if nup == 1 else None,
                                "is_cfunction": (nup == 0),
                                "source": "vanilla",
                            }
                            if nm in OPERATOR_NAMES:
                                cls_obj["operators"][nm] = entry
                            elif slot_idx == -2:
                                cls_obj["static_methods"][nm] = entry
                            else:
                                cls_obj["methods"][nm] = entry
                    pending_inline_cclosure = None
                    pending_inline_ud_val = None
                    continue

                b = _classify_builder(img, tgt, builder_cache)
                popped: list[Optional[int]] = []
                for _ in range(b.stack_args):
                    popped.append(arg_stack.pop() if arg_stack else None)

                if b.kind == "sub_register":
                    # e.g. CppContainer list class registration helper (takes name arg on stack)
                    sub_args = list(popped)
                    if not sub_args and arg_stack:
                        sub_args = [arg_stack.pop()]
                    simulate_reg_func(tgt, injected_args=sub_args, max_bytes=2048)
                    continue

                def arg_at(ebp_off: Optional[int]) -> Optional[int]:
                    if ebp_off is None or ebp_off < 8:
                        return None
                    idx = (ebp_off - 8) // 4
                    return popped[idx] if idx < len(popped) else None

                def resolve_name() -> Optional[str]:
                    if b.arg_name_in_edx and regs.get("edx"):
                        s = img.read_cstr(regs["edx"])
                        if s:
                            return s
                    if b.hardcoded_name:
                        return b.hardcoded_name
                    if b.arg_name_off:
                        v = arg_at(b.arg_name_off)
                        if v:
                            return img.read_cstr(v)
                    return None

                if b.kind == "get_global_ns":
                    ns_stack = []
                    active_class = None

                elif b.kind == "begin_ns":
                    nm = resolve_name()
                    if nm:
                        ns_stack.append(nm)
                        if nm not in ("CppContainer", "RoomConfig", "ItemConfig", "PlayerTypes"):
                            ensure_cls(nm, is_ns=True)
                    active_class = None

                elif b.kind in ("begin_class", "derive_class"):
                    nm = resolve_name()
                    if nm:
                        # Avoid namespace collision e.g. RoomConfig.Room vs top-level Room
                        full_nm = nm
                        if ns_stack:
                            if ns_stack[-1] == "RoomConfig" and nm == "Room":
                                full_nm = "RoomConfigRoom"
                            elif nm in classes and classes[nm].get("namespace") != ".".join(ns_stack):
                                full_nm = f"{ns_stack[-1]}{nm}"
                        active_class = full_nm
                        cobj = ensure_cls(full_nm, is_ns=False)
                        if ns_stack:
                            cobj["namespace"] = ".".join(ns_stack)
                        for ck in b.class_keys:
                            class_key_map[ck] = full_nm
                        if b.kind == "derive_class":
                            pk = b.parent_key or arg_at(b.arg_parent_key_off)
                            if pk:
                                pending_parent_keys.append((full_nm, pk))

                elif b.kind == "end_class":
                    active_class = None

                elif b.kind == "end_ns":
                    if active_class is None and ns_stack:
                        ns_stack.pop()

                elif b.kind == "add_ctor" and active_class:
                    cls_obj = ensure_cls(active_class)
                    if b.cfn_target:
                        cls_obj["constructors"].append({
                            "va": b.cfn_target,
                            "source": "vanilla",
                        })

                elif b.kind == "add_prop":
                    nm = resolve_name()
                    if not nm:
                        continue
                    writable = False
                    if b.has_propset:
                        if b.conditional_propset and b.arg_setter_off:
                            wflag = arg_at(b.arg_setter_off)
                            writable = bool(wflag) if wflag is not None else False
                        else:
                            writable = True
                    target_owner = active_class or (ns_stack[-1] if ns_stack else None)
                    if target_owner:
                        cls_obj = ensure_cls(target_owner)
                        cls_obj["properties"][nm] = {
                            "name": nm,
                            "type": "any",
                            "readable": True,
                            "writable": writable,
                            "getter_va": b.getter_thunk,
                            "setter_va": b.setter_thunk if writable else None,
                            "field_val": b.hardcoded_fn or arg_at(b.arg_fn_off),
                            "source": "vanilla",
                        }

                elif b.kind in ("add_fn", "add_cfn"):
                    nm = resolve_name()
                    if not nm:
                        continue

                    if b.kind == "add_fn":
                        fn_va = b.fn_thunk
                        member_ptr = b.hardcoded_fn or arg_at(b.arg_fn_off)
                        is_cfn = False
                    else:
                        fn_va = b.cfn_target or arg_at(b.arg_fn_off)
                        member_ptr = None
                        is_cfn = True

                    entry = {
                        "name": nm,
                        "va": fn_va,
                        "member_ptr": member_ptr,
                        "is_cfunction": is_cfn,
                        "source": "vanilla",
                    }
                    if active_class:
                        cls_obj = ensure_cls(active_class)
                        if nm in OPERATOR_NAMES:
                            cls_obj["operators"][nm] = entry
                        elif b.is_static:
                            cls_obj["static_methods"][nm] = entry
                        else:
                            cls_obj["methods"][nm] = entry
                    elif ns_stack:
                        ns_name = ns_stack[-1]
                        cls_obj = ensure_cls(ns_name, is_ns=True)
                        cls_obj["static_methods"][nm] = entry
                    else:
                        globals_fns[nm] = entry

                elif b.kind == "unknown" and b.va not in (0x842520,):
                    if len(popped) > 0:
                        unresolved_builders.append(hex(b.va))

    for rf_va in reg_funcs:
        simulate_reg_func(rf_va)

    # Resolve parent relationships
    for cls_name, pk in pending_parent_keys:
        parent_name = class_key_map.get(pk)
        if parent_name and cls_name in classes:
            classes[cls_name]["parent"] = parent_name

    # Now analyze signatures using AnalyzerContext with complete class_key_map!
    ctx = AnalyzerContext(img, class_key_map=class_key_map)

    for gname, ginfo in globals_fns.items():
        if ginfo.get("va"):
            sig = analyze_cfunction(ctx, ginfo["va"], expect_method=False)
            ginfo["params"] = sig.params
            ginfo["returns"] = sig.returns

    for cname, cobj in classes.items():
        for ctor in cobj["constructors"]:
            if ctor.get("va"):
                sig = analyze_cfunction(ctx, ctor["va"], owner_class=cname, expect_method=False)
                ctor["params"] = sig.params
                ctor["returns"] = [cname] if sig.returns == ["void"] or sig.returns == ["userdata"] else sig.returns

        for mname, minfo in cobj["methods"].items():
            if minfo.get("va"):
                sig = analyze_cfunction(ctx, minfo["va"], owner_class=cname, expect_method=True)
                minfo["params"] = sig.params
                minfo["returns"] = sig.returns

        for mname, minfo in cobj["static_methods"].items():
            if minfo.get("va"):
                sig = analyze_cfunction(ctx, minfo["va"], owner_class=cname, expect_method=False)
                minfo["params"] = sig.params
                minfo["returns"] = sig.returns

        for oname, oinfo in cobj["operators"].items():
            if oinfo.get("va"):
                sig = analyze_cfunction(ctx, oinfo["va"], owner_class=cname, expect_method=True)
                oinfo["params"] = sig.params
                oinfo["returns"] = sig.returns

        for pname, pinfo in cobj["properties"].items():
            ptype = "any"
            if pinfo.get("getter_va"):
                gsig = analyze_cfunction(ctx, pinfo["getter_va"], owner_class=cname, expect_method=True)
                if gsig.returns and gsig.returns != ["void"]:
                    ptype = gsig.returns[0]
            if ptype in ("any", "userdata") and pinfo.get("setter_va"):
                ssig = analyze_cfunction(ctx, pinfo["setter_va"], owner_class=cname, expect_method=True)
                if ssig.params:
                    ptype = ssig.params[0]["type"]
            pinfo["type"] = ptype

    return {
        "classes": classes,
        "globals": globals_fns,
        "class_key_map": {hex(k): v for k, v in class_key_map.items()},
        "unresolved_builders": sorted(set(unresolved_builders)),
        "register_funcs": [hex(v) for v in reg_funcs],
    }


if __name__ == "__main__":
    res = extract_vanilla_api(Path(r"c:\Users\Richard\Documents\Projects\Isaac improved\game-dlls"))
    print("register_funcs:", res["register_funcs"])
    print("classes:", len(res["classes"]), "globals:", len(res["globals"]), "class_keys:", len(res["class_key_map"]))
    print("unresolved_builders:", len(res["unresolved_builders"]), res["unresolved_builders"][:20])
    for cn in ("EntityPlayer", "Entity", "Game", "Room", "Level", "Vector", "Isaac"):
        c = res["classes"].get(cn)
        if c:
            print(f"  {cn}: parent={c['parent']}, ns={c['is_global_namespace']}, ctors={len(c['constructors'])}, methods={len(c['methods'])}, static={len(c['static_methods'])}, props={len(c['properties'])}, ops={len(c['operators'])}")
    print("  Global fns:", sorted(res["globals"].keys()))
