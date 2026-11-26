"""Reverse-engineer all REPENTOGON Lua additions & overrides from zhlREPENTOGON.dll + libzhl.dll."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Optional

from capstone import x86_const

from extract_libzhl import extract_libzhl_metadata, normalize_cpp_name
from pe_utils import BinaryImage
from sig_analyzer import AnalyzerContext, analyze_cfunction

OPERATOR_NAMES = frozenset({
    "__add", "__sub", "__mul", "__div", "__mod", "__pow", "__unm", "__idiv",
    "__band", "__bor", "__bxor", "__bnot", "__shl", "__shr",
    "__concat", "__len", "__eq", "__lt", "__le", "__tostring", "__call", "__index", "__newindex",
})

INTERNAL_PLUMBING_GLOBALS = frozenset({
    "_CBindings", "_LuaBindings", "DumpRegistry", "ExtractFunctions", "Benchmark",
})


def _signed32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


def _read_lua_reg_array(
    img: BinaryImage,
    ptr_kind: str,
    ptr_val: Any,
    ebp_dwords: dict[int, tuple[str, Any]],
) -> list[tuple[str, int]]:
    """Read a null-terminated luaL_Reg[] array from either stack [ebp + disp] or static .rdata/.data VA."""
    out: list[tuple[str, int]] = []
    if ptr_kind == "ebp_ptr":
        off = ptr_val
        for _ in range(512):
            nm_entry = ebp_dwords.get(off)
            fn_entry = ebp_dwords.get(off + 4)
            if not nm_entry or not fn_entry:
                break
            nm_k, nm_v = nm_entry
            fn_k, fn_v = fn_entry
            if nm_k == "imm" and nm_v == 0 and fn_k == "imm" and fn_v == 0:
                break
            name = None
            if nm_k == "str":
                name = nm_v
            elif nm_k == "imm":
                name = img.read_cstr(nm_v, max_len=128)
            fn_va = fn_v if (fn_k == "imm" and img.in_text(fn_v)) else None
            if name and fn_va:
                out.append((name, fn_va))
            elif (nm_k == "imm" and nm_v == 0) or (fn_k == "imm" and fn_v == 0):
                break
            off += 8
    elif ptr_kind == "imm" and img.section_of(ptr_val):
        va = ptr_val
        for _ in range(512):
            nm_ptr = img.read_u32(va)
            fn_ptr = img.read_u32(va + 4)
            if not nm_ptr and not fn_ptr:
                break
            if not nm_ptr or not fn_ptr:
                break
            name = img.read_cstr(nm_ptr, max_len=128)
            if not name or not img.in_text(fn_ptr):
                break
            out.append((name, fn_ptr))
            va += 8
    return out


def extract_repentogon_api(game_dlls_dir: Path, libzhl_meta: Optional[dict] = None) -> dict:
    """Extract all REPENTOGON classes, methods, properties, globals, constants, and callback refs."""
    if libzhl_meta is None:
        libzhl_meta = extract_libzhl_metadata(game_dlls_dir)

    rep = BinaryImage(game_dlls_dir / "zhlREPENTOGON.dll")
    mt_enum: dict[int, dict] = libzhl_meta["metatables_enum"]
    mt_exports: dict[str, str] = libzhl_meta["metatable_exports"]
    global_exports: dict[str, str] = libzhl_meta["global_class_exports"]
    rtti_vtables: dict[int, str] = libzhl_meta["build_meta"]["rtti_userdata_values_repentogon"]

    # Map IAT VA -> string literal for libzhl metatables::*MT & GlobalClasses::*
    iat_str_map: dict[int, str] = {}
    for iat_va, (_, sym) in rep.iat_map.items():
        if sym in mt_exports:
            iat_str_map[iat_va] = mt_exports[sym]
        elif sym in global_exports:
            iat_str_map[iat_va] = global_exports[sym]
    data_mt_names: dict[int, str] = {}  # .data pointer VA -> resolved __type name (e.g. EntityDelirium)

    def mt_id_to_class(mt_id: int) -> str:
        info = mt_enum.get(mt_id)
        if info:
            return normalize_cpp_name(info["name"])
        return f"Metatable#{mt_id}"

    # Find all call sites of registration / global / metatable / callback APIs
    reg_sites = rep.find_call_sites(lambda d, n: (
        ("Register" in n and "@lua@@" in n)
        or n in ("lua_setglobal", "luaL_setfuncs", "luaL_newmetatable", "lua_setfield")
        or "PushMetatable" in n
        or "TableAssoc" in n
        or "PushCallbackID" in n
        or "pushCallbackID" in n
    ))

    # Group by enclosing function VA
    func_vas: set[int] = set()
    for va, _, _ in reg_sites:
        fva = rep.find_function_start(va, max_back=0x8000)
        if fva:
            func_vas.add(fva)

    # First pass: detect wrapper functions around RegisterVariable* / RegisterFunction*
    wrapper_specs: dict[int, dict] = {}
    for fva in sorted(func_vas):
        insns = rep.disasm_linear(fva, max_bytes=256)
        uses_ebp_args = False
        reg_calls = []
        for ins in insns:
            if ins.mnemonic in ("ret", "retn"):
                break
            if ins.mnemonic == "push" and ins.operands and ins.operands[0].type == x86_const.X86_OP_MEM:
                if ins.operands[0].mem.base == x86_const.X86_REG_EBP and ins.operands[0].mem.disp >= 0xc:
                    uses_ebp_args = True
            if ins.mnemonic == "call":
                k, tgt = rep.resolve_call(ins)
                if k == "import" and "Register" in tgt[1] and "@lua@@" in tgt[1]:
                    reg_calls.append(tgt[1])
        if uses_ebp_args and reg_calls and len(insns) < 60:
            wrapper_specs[fva] = {"calls": reg_calls}

    # Find all callers of wrapper_specs and add them to func_vas
    if wrapper_specs:
        t_va, t_end = rep.text_range
        t_off = rep.va_to_off(t_va)
        assert t_off is not None
        t_bytes = rep.raw[t_off:t_off + (t_end - t_va)]
        for i in range(len(t_bytes) - 5):
            if t_bytes[i] == 0xE8:
                rel = struct.unpack_from("<i", t_bytes, i + 1)[0]
                tgt = t_va + i + 5 + rel
                if tgt in wrapper_specs:
                    cf = rep.find_function_start(t_va + i, max_back=0x8000)
                    if cf:
                        func_vas.add(cf)

    # State collected
    classes: dict[str, dict] = {}
    globals_fns: dict[str, dict] = {}
    globals_consts: dict[str, dict] = {}
    callbacks_in_binary: list[dict] = []
    unresolved_sites: list[dict] = []

    def ensure_cls(name: str, is_ns: bool = False, metatable: Optional[str] = None) -> dict:
        name = normalize_cpp_name(name)
        if name not in classes:
            classes[name] = {
                "name": name,
                "metatable": metatable or name,
                "parent": None,
                "is_global_namespace": is_ns,
                "source": "repentogon_added",
                "constructors": [],
                "methods": {},
                "static_methods": {},
                "properties": {},
                "operators": {},
                "constants": {},
            }
        elif metatable and not classes[name].get("metatable"):
            classes[name]["metatable"] = metatable
        return classes[name]

    def add_method_to_class(cls_name: str, mname: str, fn_va: int, is_static: bool = False, is_ns: bool = False) -> None:
        cobj = ensure_cls(cls_name, is_ns=is_ns)
        entry = {
            "name": mname,
            "va": fn_va,
            "is_cfunction": True,
            "source": "repentogon",
        }
        if mname == "__call":
            cobj["constructors"].append({"va": fn_va, "source": "repentogon"})
        elif mname in OPERATOR_NAMES:
            cobj["operators"][mname] = entry
        elif is_static or cobj["is_global_namespace"]:
            cobj["static_methods"][mname] = entry
        else:
            cobj["methods"][mname] = entry

    def add_prop_to_class(cls_name: str, pname: str, getter_va: Optional[int], setter_va: Optional[int]) -> None:
        cobj = ensure_cls(cls_name)
        prop = cobj["properties"].setdefault(pname, {
            "name": pname,
            "type": "any",
            "readable": False,
            "writable": False,
            "getter_va": None,
            "setter_va": None,
            "source": "repentogon",
        })
        if getter_va:
            prop["readable"] = True
            prop["getter_va"] = getter_va
        if setter_va:
            prop["writable"] = True
            prop["setter_va"] = setter_va

    def analyze_reg_function(fva: int, injected_ebp_args: Optional[dict[int, tuple[str, Any]]] = None) -> None:
        if fva in wrapper_specs and injected_ebp_args is None:
            # Analyzed via callers instead
            return

        blocks = rep.disasm_function_blocks(fva, max_bytes=65536, max_blocks=1000)
        if not blocks:
            return

        # Linear/BFS simulation over blocks
        init_ebp: dict[int, tuple[str, Any]] = dict(injected_ebp_args or {})
        visited: set[int] = set()
        queue: list[tuple[int, dict[str, tuple[str, Any]], dict[int, tuple[str, Any]], list[tuple[str, Any]], Optional[str], list[tuple[str, Any]]]] = [
            (fva, {}, init_ebp, [], None, [])
        ]

        while queue:
            bva, regs, ebp_mem, stack, current_mt_or_table, lua_stack_items = queue.pop(0)
            if bva in visited:
                continue
            visited.add(bva)
            insns = blocks.get(bva, [])
            recent_rdata_vas: list[int] = []
            ebp_bytes: dict[int, int] = {}

            def resolve_std_string_at(disp: int) -> Optional[str]:
                # 1. Explicit std::string(cstr) stored at ebp_mem[disp]
                em = ebp_mem.get(disp)
                if em and em[0] == "str":
                    return em[1]
                # 2. Inline immediate bytes written to [ebp + disp .. disp+15]
                if disp in ebp_bytes:
                    bs = bytearray()
                    for k in range(16):
                        if (disp + k) in ebp_bytes:
                            b = ebp_bytes[disp + k]
                            if b == 0:
                                break
                            bs.append(b)
                        else:
                            break
                    if bs and all(32 <= b < 127 for b in bs):
                        return bs.decode("ascii")
                # 3. SSO / heap copy from .rdata right before call
                if recent_rdata_vas:
                    s = rep.read_cstr(min(recent_rdata_vas), max_len=128)
                    if s:
                        return s
                return None

            for ins in insns:
                mn = ins.mnemonic
                ops = ins.operands

                if mn in ("movq", "movups", "movdqu", "movsd", "mov", "movzx") and len(ops) == 2:
                    src = ops[1]
                    if src.type == x86_const.X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0:
                        va_r = src.mem.disp & 0xFFFFFFFF
                        if rep.in_data(va_r) and va_r not in rep.iat_map:
                            recent_rdata_vas.append(va_r)

                if mn == "movups" and len(ops) == 2 and ops[0].type == x86_const.X86_OP_MEM and ops[0].mem.base == x86_const.X86_REG_EBP:
                    if ops[1].type == x86_const.X86_OP_REG and regs.get(ins.reg_name(ops[1].reg)) == ("imm", 0):
                        # xorps xmm0, xmm0; movups [ebp-xx], xmm0 resets buffer
                        for k in range(16):
                            ebp_bytes.pop(ops[0].mem.disp + k, None)

                if mn in ("xorps", "pxor") and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[0].reg == ops[1].reg:
                    regs[ins.reg_name(ops[0].reg)] = ("imm", 0)
                    continue

                if mn == "push" and ops:
                    op = ops[0]
                    v: tuple[str, Any] = ("unk", None)
                    if op.type == x86_const.X86_OP_IMM:
                        imm = op.imm & 0xFFFFFFFF
                        s = rep.read_cstr(imm, max_len=128)
                        v = ("str", s) if s else ("imm", imm)
                    elif op.type == x86_const.X86_OP_REG:
                        v = regs.get(ins.reg_name(op.reg), ("unk", None))
                    elif op.type == x86_const.X86_OP_MEM:
                        if op.mem.base == x86_const.X86_REG_EBP:
                            v = ebp_mem.get(op.mem.disp, ("unk", None))
                        elif op.mem.base == 0 and op.mem.index == 0:
                            disp = op.mem.disp & 0xFFFFFFFF
                            if disp in iat_str_map:
                                v = ("str", iat_str_map[disp])
                            elif disp in data_mt_names:
                                v = ("str", data_mt_names[disp])
                            elif disp in rep.iat_map:
                                v = ("iat", rep.iat_map[disp][1])
                            elif rep.in_data(disp):
                                v = ("data_mem", disp)
                        elif op.mem.base == x86_const.X86_REG_EAX and op.mem.disp == 0:
                            ev = regs.get("eax", ("unk", None))
                            if ev[0] == "str":
                                v = ev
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

                elif mn in ("xor", "sub") and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[1].type == x86_const.X86_OP_REG:
                    if ops[0].reg == ops[1].reg:
                        regs[ins.reg_name(ops[0].reg)] = ("imm", 0)

                elif mn == "mov" and len(ops) == 2:
                    dst, src = ops
                    sv: tuple[str, Any] = ("unk", None)
                    if src.type == x86_const.X86_OP_IMM:
                        imm = src.imm & 0xFFFFFFFF
                        s = rep.read_cstr(imm, max_len=128)
                        sv = ("str", s) if s else ("imm", imm)
                    elif src.type == x86_const.X86_OP_REG:
                        sv = regs.get(ins.reg_name(src.reg), ("unk", None))
                    elif src.type == x86_const.X86_OP_MEM:
                        if src.mem.base == x86_const.X86_REG_EBP:
                            sv = ebp_mem.get(src.mem.disp, ("unk", None))
                        elif src.mem.base == 0 and src.mem.index == 0:
                            disp = src.mem.disp & 0xFFFFFFFF
                            if disp in iat_str_map:
                                sv = ("str", iat_str_map[disp])
                            elif disp in data_mt_names:
                                sv = ("str", data_mt_names[disp])
                            elif disp in rep.iat_map:
                                sv = ("iat", rep.iat_map[disp][1])
                            elif rep.in_data(disp):
                                sv = ("data_mem", disp)
                        elif src.mem.base == x86_const.X86_REG_EAX and src.mem.disp == 0:
                            ev = regs.get("eax", ("unk", None))
                            if ev[0] == "str":
                                sv = ev

                    if dst.type == x86_const.X86_OP_REG:
                        regs[ins.reg_name(dst.reg)] = sv
                    elif dst.type == x86_const.X86_OP_MEM and dst.mem.base == x86_const.X86_REG_EBP:
                        if dst.size == 4:
                            ebp_mem[dst.mem.disp] = sv
                        if src.type == x86_const.X86_OP_IMM and dst.size in (1, 2, 4):
                            raw_b = (src.imm & 0xFFFFFFFF).to_bytes(4, "little")[:dst.size]
                            for bi, bv in enumerate(raw_b):
                                ebp_bytes[dst.mem.disp + bi] = bv

                elif mn == "lea" and len(ops) == 2 and ops[0].type == x86_const.X86_OP_REG and ops[1].type == x86_const.X86_OP_MEM:
                    if ops[1].mem.base == x86_const.X86_REG_EBP:
                        regs[ins.reg_name(ops[0].reg)] = ("ebp_ptr", ops[1].mem.disp)

                elif mn == "call":
                    k, tgt = rep.resolve_call(ins)
                    if k == "indirect" and ops and ops[0].type == x86_const.X86_OP_REG:
                        rv = regs.get(ins.reg_name(ops[0].reg))
                        if rv and rv[0] == "iat":
                            k = "import"
                            tgt = ("", rv[1])

                    if k == "internal":
                        # Check if this is std::string(const char*) ctor into ecx = ebp_ptr
                        ecx_v = regs.get("ecx")
                        if ecx_v and ecx_v[0] == "ebp_ptr" and stack:
                            top_v = stack[-1]
                            if top_v[0] == "str":
                                ebp_mem[ecx_v[1]] = top_v
                        # Check if calling a RegisterVariable* wrapper!
                        if tgt in wrapper_specs and len(stack) >= 3:
                            inj = {}
                            for si in range(min(6, len(stack))):
                                inj[8 + si * 4] = stack[-1 - si]
                            analyze_reg_function(tgt, injected_ebp_args=inj)
                        continue

                    if k != "import":
                        continue
                    fn = tgt[1]

                    def arg(i: int) -> tuple[str, Any]:
                        return stack[-1 - i] if i < len(stack) else ("unk", None)

                    def arg_str(i: int) -> Optional[str]:
                        ak, av = arg(i)
                        if ak == "str":
                            return av
                        if ak == "imm":
                            return rep.read_cstr(av, max_len=128)
                        return None

                    def arg_int(i: int) -> Optional[int]:
                        ak, av = arg(i)
                        return _signed32(av) if ak == "imm" else None

                    def arg_va(i: int) -> Optional[int]:
                        ak, av = arg(i)
                        return av if (ak == "imm" and rep.in_text(av)) else None

                    # ---- libzhl Register* API ----
                    if fn == "?RegisterNewClass@lua@@YAXPAUlua_State@@PBD1PAUluaL_Reg@@P6AH0@Z@Z":
                        cname = arg_str(1)
                        mname = arg_str(2)
                        rk, rv = arg(3)
                        reg_list = _read_lua_reg_array(rep, rk, rv, ebp_mem)
                        if cname:
                            ensure_cls(cname, is_ns=False, metatable=mname or cname)
                            for m_nm, m_va in reg_list:
                                add_method_to_class(cname, m_nm, m_va, is_static=False)
                        else:
                            unresolved_sites.append({"va": hex(ins.address), "fn": "RegisterNewClass", "args": [arg(1), arg(2)]})

                    elif fn == "?RegisterFunctions@lua@@YAXPAUlua_State@@W4Metatables@1@PAUluaL_Reg@@@Z":
                        mt_id = arg_int(1)
                        rk, rv = arg(2)
                        reg_list = _read_lua_reg_array(rep, rk, rv, ebp_mem)
                        if mt_id is not None:
                            cname = mt_id_to_class(mt_id)
                            for m_nm, m_va in reg_list:
                                add_method_to_class(cname, m_nm, m_va, is_static=False)
                        else:
                            unresolved_sites.append({"va": hex(ins.address), "fn": "RegisterFunctions"})

                    elif fn == "?RegisterFunction@lua@@YAXPAUlua_State@@W4Metatables@1@PBDP6AH0@Z@Z":
                        mt_id = arg_int(1)
                        mname = arg_str(2)
                        cfn = arg_va(3)
                        if mt_id is not None and mname and cfn:
                            cname = mt_id_to_class(mt_id)
                            add_method_to_class(cname, mname, cfn, is_static=False)
                        else:
                            unresolved_sites.append({"va": hex(ins.address), "fn": "RegisterFunction", "mt": mt_id, "name": mname})

                    elif fn == "?RegisterGlobalClassFunction@lua@@YAXPAUlua_State@@PBD1P6AH0@Z@Z":
                        cname = arg_str(1)
                        mname = arg_str(2)
                        cfn = arg_va(3)
                        if cname and mname and cfn:
                            add_method_to_class(cname, mname, cfn, is_static=True, is_ns=True)
                        else:
                            unresolved_sites.append({"va": hex(ins.address), "fn": "RegisterGlobalClassFunction", "cls": cname, "name": mname})

                    elif fn == "?RegisterVariable@lua@@YAXPAUlua_State@@W4Metatables@1@PBDP6AH0@Z3@Z":
                        mt_id = arg_int(1)
                        pname = arg_str(2)
                        gva = arg_va(3)
                        sva = arg_va(4)
                        if mt_id is not None and pname:
                            add_prop_to_class(mt_id_to_class(mt_id), pname, gva, sva)

                    elif fn == "?RegisterVariableGetter@lua@@YAXPAUlua_State@@W4Metatables@1@PBDP6AH0@Z@Z":
                        mt_id = arg_int(1)
                        pname = arg_str(2)
                        gva = arg_va(3)
                        if mt_id is not None and pname:
                            add_prop_to_class(mt_id_to_class(mt_id), pname, gva, None)

                    elif fn == "?RegisterVariableSetter@lua@@YAXPAUlua_State@@W4Metatables@1@PBDP6AH0@Z@Z":
                        mt_id = arg_int(1)
                        pname = arg_str(2)
                        sva = arg_va(3)
                        if mt_id is not None and pname:
                            add_prop_to_class(mt_id_to_class(mt_id), pname, None, sva)

                    elif fn == "?RegisterGlobalClassVariableSetter@lua@@YAXPAUlua_State@@PBD1P6AH0@Z@Z":
                        cname = arg_str(1)
                        pname = arg_str(2)
                        sva = arg_va(3)
                        if cname and pname:
                            add_prop_to_class(cname, pname, None, sva)

                    elif fn == "?RegisterGlobalClassVariableGetter@lua@@YAXPAUlua_State@@PBD1P6AH0@Z@Z":
                        cname = arg_str(1)
                        pname = arg_str(2)
                        gva = arg_va(3)
                        if cname and pname:
                            add_prop_to_class(cname, pname, gva, None)

                    elif fn == "?RegisterGlobalClassVariable@lua@@YAXPAUlua_State@@PBD1P6AH0@Z2@Z":
                        cname = arg_str(1)
                        pname = arg_str(2)
                        gva = arg_va(3)
                        sva = arg_va(4)
                        if cname and pname:
                            add_prop_to_class(cname, pname, gva, sva)

                    # ---- Direct Lua table / metatable / global registrations ----
                    elif fn == "?PushMetatable@lua@@YAXPAUlua_State@@W4Metatables@1@@Z":
                        mt_id = arg_int(1)
                        if mt_id is not None:
                            cname = mt_id_to_class(mt_id)
                            is_parent_val = bool(lua_stack_items and lua_stack_items[-1] == ("str", "__parent"))
                            if not is_parent_val:
                                current_mt_or_table = cname
                            lua_stack_items.append(("mt", cname))

                    elif fn == "luaL_newmetatable":
                        ak, av = arg(1)
                        mt_s = arg_str(1)
                        if mt_s:
                            mt_norm = normalize_cpp_name(mt_s)
                            current_mt_or_table = mt_norm
                            lua_stack_items.append(("mt", mt_norm))
                        elif ak == "data_mem":
                            if av in data_mt_names:
                                mt_norm = normalize_cpp_name(data_mt_names[av])
                                current_mt_or_table = mt_norm
                                lua_stack_items.append(("mt", mt_norm))
                            else:
                                lua_stack_items.append(("mt_ptr", av))

                    elif fn == "lua_createtable":
                        recent_rdata_vas.clear()
                        lua_stack_items.append(("table", {
                            "methods": [], "ctors": [], "props_get": [], "props_set": [], "consts": [], "subtables": {},
                        }))

                    elif fn == "lua_getglobal":
                        recent_rdata_vas.clear()
                        g_s = arg_str(1)
                        if g_s:
                            current_mt_or_table = g_s
                            lua_stack_items.append(("mt", g_s))

                    elif fn == "lua_pushcclosure":
                        cfn = arg_va(1)
                        if cfn:
                            lua_stack_items.append(("cfn", cfn))
                        else:
                            lua_stack_items.append(("unk_item", None))

                    elif fn == "lua_pushboolean":
                        bv = arg_int(1)
                        lua_stack_items.append(("const", ("boolean", "true" if bv else "false")))

                    elif fn == "lua_pushinteger":
                        iv = arg_int(1)
                        if iv is not None:
                            lua_stack_items.append(("const", ("integer", str(iv))))

                    elif fn == "lua_pushstring":
                        sv = arg_str(1)
                        if sv is not None:
                            lua_stack_items.append(("str", sv))

                    elif fn == "lua_rawget":
                        if len(lua_stack_items) >= 2 and lua_stack_items[-1][0] == "str":
                            k_str = lua_stack_items.pop()[1]
                            tgt_item = lua_stack_items[-1]
                            if tgt_item[0] == "mt":
                                lua_stack_items.append(("mt_sub", (tgt_item[1], k_str)))
                            else:
                                lua_stack_items.append(("unk_item", None))

                    elif fn == "lua_settop":
                        top_i = arg_int(1)
                        if top_i is not None and top_i < 0:
                            pops = (-top_i) - 1
                            for _ in range(min(pops, len(lua_stack_items))):
                                lua_stack_items.pop()

                    elif fn == "lua_rawsetp":
                        if lua_stack_items:
                            lua_stack_items.pop()

                    elif fn == "lua_rawset":
                        if len(lua_stack_items) >= 2:
                            val_item = lua_stack_items.pop()
                            key_item = lua_stack_items.pop()
                            k_str = key_item[1] if key_item[0] == "str" else None
                            tgt_item = lua_stack_items[-1] if lua_stack_items else ("mt", current_mt_or_table)
                            if k_str:
                                if tgt_item[0] == "mt_ptr" and k_str == "__type" and val_item[0] == "str":
                                    ptr_va = tgt_item[1]
                                    resolved_mt = normalize_cpp_name(val_item[1])
                                    data_mt_names[ptr_va] = resolved_mt
                                    # Upgrade stack entry & replay buffered items if any
                                    lua_stack_items[-1] = ("mt", resolved_mt)
                                    current_mt_or_table = resolved_mt
                                    ensure_cls(resolved_mt)
                                    # Check if __parent was set earlier on this mt_ptr
                                    if hasattr(tgt_item, "__len__") and len(tgt_item) > 2:
                                        pass
                                elif tgt_item[0] == "mt_ptr" and k_str == "__parent" and val_item[0] == "mt":
                                    # Remember parent until __type resolves mt_ptr
                                    lua_stack_items[-1] = ("mt_ptr", tgt_item[1])
                                    data_mt_names[-tgt_item[1]] = val_item[1]  # temp parent store
                                elif tgt_item[0] == "table":
                                    tbl = tgt_item[1]
                                    if val_item[0] == "cfn":
                                        tbl["methods"].append((k_str, val_item[1]))
                                    elif val_item[0] == "table" and k_str == "__propget":
                                        tbl["props_get"].extend(val_item[1]["methods"])
                                    elif val_item[0] == "table" and k_str == "__propset":
                                        tbl["props_set"].extend(val_item[1]["methods"])
                                    elif val_item[0] == "table":
                                        tbl["subtables"][k_str] = val_item[1]
                                elif tgt_item[0] == "mt" and tgt_item[1]:
                                    cname = tgt_item[1]
                                    if k_str == "__parent" and val_item[0] == "mt":
                                        ensure_cls(cname)["parent"] = val_item[1]
                                    elif val_item[0] == "cfn" and k_str not in ("__index", "__newindex", "__gc", "__name"):
                                        add_method_to_class(cname, k_str, val_item[1])
                                    elif val_item[0] == "table" and k_str == "__propget":
                                        for pnm, gva in val_item[1]["methods"]:
                                            add_prop_to_class(cname, pnm, gva, None)
                                    elif val_item[0] == "table" and k_str == "__propset":
                                        for pnm, sva in val_item[1]["methods"]:
                                            add_prop_to_class(cname, pnm, None, sva)
                                elif tgt_item[0] == "mt_sub":
                                    cname, sub_k = tgt_item[1]
                                    if val_item[0] == "cfn":
                                        if sub_k == "__propget":
                                            add_prop_to_class(cname, k_str, val_item[1], None)
                                        elif sub_k == "__propset":
                                            add_prop_to_class(cname, k_str, None, val_item[1])
                            if lua_stack_items and lua_stack_items[-1][0] == "mt" and lua_stack_items[-1][1]:
                                current_mt_or_table = lua_stack_items[-1][1]

                    elif fn == "lua_setmetatable":
                        if len(lua_stack_items) >= 2 and lua_stack_items[-1][0] == "table" and lua_stack_items[-2][0] == "table":
                            mt_tbl = lua_stack_items.pop()[1]
                            obj_tbl = lua_stack_items[-1][1]
                            obj_tbl["ctors"].extend(mt_tbl["ctors"])
                            obj_tbl["methods"].extend(mt_tbl["methods"])

                    elif fn == "luaL_setfuncs":
                        rk, rv = arg(1)
                        reg_list = _read_lua_reg_array(rep, rk, rv, ebp_mem)
                        if reg_list:
                            if lua_stack_items and lua_stack_items[-1][0] == "table":
                                lua_stack_items[-1][1]["methods"].extend(reg_list)
                            elif current_mt_or_table:
                                for m_nm, m_va in reg_list:
                                    add_method_to_class(current_mt_or_table, m_nm, m_va)

                    elif fn == "?TableAssoc@lua@@YAXPAUlua_State@@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@P6AH0@Z@Z":
                        ak, av = arg(1)
                        mname = av if ak == "str" else (resolve_std_string_at(av) if ak == "ebp_ptr" else None)
                        recent_rdata_vas.clear()
                        cfn = arg_va(2)
                        if isinstance(mname, str) and cfn:
                            if lua_stack_items and lua_stack_items[-1][0] == "table":
                                lua_stack_items[-1][1]["methods"].append((mname, cfn))
                            elif current_mt_or_table:
                                add_method_to_class(current_mt_or_table, mname, cfn, is_static=True, is_ns=True)

                    elif fn == "?TableAssoc@lua@@YAXPAUlua_State@@ABV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@H@Z":
                        ak, av = arg(1)
                        cname_k = av if ak == "str" else (resolve_std_string_at(av) if ak == "ebp_ptr" else None)
                        recent_rdata_vas.clear()
                        ival = arg_int(2)
                        if isinstance(cname_k, str) and ival is not None:
                            if lua_stack_items and lua_stack_items[-1][0] == "table":
                                lua_stack_items[-1][1]["consts"].append((cname_k, "integer", str(ival)))
                            elif current_mt_or_table:
                                ensure_cls(current_mt_or_table, is_ns=True)["constants"][cname_k] = {
                                    "name": cname_k, "type": "integer", "value": str(ival), "source": "repentogon",
                                }

                    elif fn == "lua_setfield":
                        fname = arg_str(2)
                        if fname and lua_stack_items:
                            top_kind, top_val = lua_stack_items.pop()
                            parent_item = lua_stack_items[-1] if lua_stack_items else ("mt", current_mt_or_table)
                            if parent_item[0] == "table":
                                tbl = parent_item[1]
                                if top_kind == "cfn":
                                    if fname == "__call":
                                        tbl["ctors"].append(top_val)
                                    else:
                                        tbl["methods"].append((fname, top_val))
                                elif top_kind == "const":
                                    tbl["consts"].append((fname, top_val[0], top_val[1]))
                                elif top_kind == "str":
                                    tbl["consts"].append((fname, "string", repr(top_val)))
                                elif top_kind == "table":
                                    if fname == "__propget":
                                        tbl["props_get"].extend(top_val["methods"])
                                    elif fname == "__propset":
                                        tbl["props_set"].extend(top_val["methods"])
                                    else:
                                        tbl["subtables"][fname] = top_val
                            elif parent_item[0] == "mt" and parent_item[1]:
                                cname = parent_item[1]
                                if top_kind == "cfn" and fname not in ("__index", "__newindex", "__gc", "__name"):
                                    add_method_to_class(cname, fname, top_val, is_static=True)
                                elif top_kind == "const":
                                    ensure_cls(cname, is_ns=True)["constants"][fname] = {
                                        "name": fname, "type": top_val[0], "value": top_val[1], "source": "repentogon",
                                    }
                                elif top_kind == "table" and fname == "__propget":
                                    for pnm, gva in top_val["methods"]:
                                        add_prop_to_class(cname, pnm, gva, None)
                                elif top_kind == "table" and fname == "__propset":
                                    for pnm, sva in top_val["methods"]:
                                        add_prop_to_class(cname, pnm, None, sva)

                    elif fn == "lua_setglobal":
                        recent_rdata_vas.clear()
                        gname = arg_str(1)
                        if not gname or gname in INTERNAL_PLUMBING_GLOBALS:
                            if lua_stack_items:
                                lua_stack_items.pop()
                            continue
                        if lua_stack_items:
                            top_kind, top_val = lua_stack_items.pop()
                            if top_kind == "cfn":
                                globals_fns[gname] = {
                                    "name": gname,
                                    "va": top_val,
                                    "is_cfunction": True,
                                    "source": "repentogon",
                                }
                            elif top_kind in ("const", "str"):
                                tname, tval = top_val if top_kind == "const" else ("string", repr(top_val))
                                globals_consts[gname] = {
                                    "name": gname,
                                    "type": tname,
                                    "value": tval,
                                    "source": "repentogon",
                                }
                            elif top_kind == "table":
                                cobj = ensure_cls(gname, is_ns=True)
                                for ctor_va in top_val["ctors"]:
                                    cobj["constructors"].append({"va": ctor_va, "source": "repentogon"})
                                for m_nm, m_va in top_val["methods"]:
                                    add_method_to_class(gname, m_nm, m_va, is_static=True, is_ns=True)
                                for pnm, gva in top_val["props_get"]:
                                    add_prop_to_class(gname, pnm, gva, None)
                                for pnm, sva in top_val["props_set"]:
                                    add_prop_to_class(gname, pnm, None, sva)
                                for cnm, ct, cv in top_val["consts"]:
                                    cobj["constants"][cnm] = {"name": cnm, "type": ct, "value": cv, "source": "repentogon"}
                                for sub_nm, sub_tbl in top_val["subtables"].items():
                                    for cnm, ct, cv in sub_tbl["consts"]:
                                        cobj["constants"][f"{sub_nm}.{cnm}"] = {"name": f"{sub_nm}.{cnm}", "type": ct, "value": cv, "source": "repentogon"}
                            elif top_kind == "mt":
                                ensure_cls(gname, is_ns=True)

                    elif fn in ("?PushCallbackID@lua@@YAXPAUlua_State@@PBD1@Z",
                                "?pushCallbackID@LuaCaller@lua@@QAEAAV12@PBD0@Z"):
                        cb1 = arg_str(0) or arg_str(1)
                        cb2 = arg_str(1) or arg_str(2)
                        callbacks_in_binary.append({"va": hex(ins.address), "id": cb1 or cb2})

                # Branch handling at block end
                if mn in ("ret", "retn", "int3", "ud2"):
                    break
                elif mn == "jmp":
                    if ops and ops[0].type == x86_const.X86_OP_IMM:
                        tgt = ops[0].imm & 0xFFFFFFFF
                        if tgt in blocks:
                            queue.append((tgt, dict(regs), dict(ebp_mem), list(stack), current_mt_or_table, list(lua_stack_items)))
                    break
                elif mn.startswith("j"):
                    if ops and ops[0].type == x86_const.X86_OP_IMM:
                        tgt = ops[0].imm & 0xFFFFFFFF
                        if tgt in blocks:
                            queue.append((tgt, dict(regs), dict(ebp_mem), list(stack), current_mt_or_table, list(lua_stack_items)))
                    fall = ins.address + ins.size
                    if fall in blocks:
                        queue.append((fall, dict(regs), dict(ebp_mem), list(stack), current_mt_or_table, list(lua_stack_items)))
                    break

    for fva in sorted(func_vas):
        analyze_reg_function(fva)

    # Apply any deferred __parent from mt_ptr
    for k, v in list(data_mt_names.items()):
        if k < 0 and (-k) in data_mt_names:
            cname = data_mt_names[-k]
            if cname in classes and not classes[cname].get("parent"):
                classes[cname]["parent"] = v
            del data_mt_names[k]

    # Analyze all extracted CFunctions with sig_analyzer
    ctx = AnalyzerContext(
        rep,
        metatables_enum=mt_enum,
        metatable_exports={**mt_exports},
        global_exports=global_exports,
        rtti_vtables=rtti_vtables,
        class_key_map=data_mt_names,
    )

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
                ctor["returns"] = [cname] if sig.returns in (["void"], ["userdata"]) else sig.returns

        # Note: methods in luaL_Reg might actually be static or instance; sig_analyzer detects self at arg 1!
        reclassify_static = []
        for mname, minfo in list(cobj["methods"].items()):
            if minfo.get("va"):
                sig = analyze_cfunction(ctx, minfo["va"], owner_class=cname, expect_method=None)
                minfo["params"] = sig.params
                minfo["returns"] = sig.returns
                if sig.is_method is False:
                    reclassify_static.append(mname)
        for mname in reclassify_static:
            cobj["static_methods"][mname] = cobj["methods"].pop(mname)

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
        "globals_functions": globals_fns,
        "globals_constants": globals_consts,
        "callbacks_in_binary": callbacks_in_binary,
        "unresolved_sites": unresolved_sites,
    }


if __name__ == "__main__":
    res = extract_repentogon_api(Path(r"c:\Users\Richard\Documents\Projects\Isaac improved\game-dlls"))
    print("classes:", len(res["classes"]))
    print("globals_functions:", sorted(res["globals_functions"].keys()))
    print("globals_constants:", res["globals_constants"])
    print("unresolved_sites:", len(res["unresolved_sites"]), res["unresolved_sites"][:10])
    for cn in ("EntityPlayer", "Entity", "Room", "Level", "ImGui", "AnimationState", "AnimationData", "Console", "EntityConfig", "Minimap", "Beam", "WeightedOutcomePicker", "DebugRenderer"):
        c = res["classes"].get(cn)
        if c:
            print(f"  {cn}: ns={c['is_global_namespace']}, ctors={len(c['constructors'])}, methods={len(c['methods'])}, static={len(c['static_methods'])}, props={len(c['properties'])}, ops={len(c['operators'])}, consts={len(c['constants'])}")
        else:
            print(f"  {cn}: MISSING")
