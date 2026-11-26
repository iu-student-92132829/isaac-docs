"""Extract metadata, metatable enum mapping, GlobalClasses, and build info from libzhl.dll & binaries."""
from __future__ import annotations

import re
import struct
from pathlib import Path

from capstone import x86_const

from pe_utils import BinaryImage

# C++ struct/class name normalization -> Lua API class name
CPP_TO_LUA_CLASS = {
    "Entity_Player": "EntityPlayer",
    "Entity_NPC": "EntityNPC",
    "Entity_Pickup": "EntityPickup",
    "Entity_Tear": "EntityTear",
    "Entity_Familiar": "EntityFamiliar",
    "Entity_Bomb": "EntityBomb",
    "Entity_Laser": "EntityLaser",
    "Entity_Knife": "EntityKnife",
    "Entity_Projectile": "EntityProjectile",
    "Entity_Effect": "EntityEffect",
    "Entity_Slot": "EntitySlot",
    "GridEntity_Door": "GridEntityDoor",
    "GridEntity_Pit": "GridEntityPit",
    "GridEntity_Poop": "GridEntityPoop",
    "GridEntity_Rock": "GridEntityRock",
    "GridEntity_Spikes": "GridEntitySpikes",
    "GridEntity_TNT": "GridEntityTNT",
    "GridEntity_PressurePlate": "GridEntityPressurePlate",
    "DeliriumMT": "EntityDelirium",
    "KColor": "KColor",
    "ColorMod": "Color",
    "ANM2": "Sprite",
    "PosVel": "PosVel",
}


def normalize_cpp_name(name: str) -> str:
    return CPP_TO_LUA_CLASS.get(name, name)


def _extract_sso_or_ptr_string(
    img: BinaryImage,
    insns: list,
    call_idx: int,
) -> str | None:
    """Recover the std::string literal passed right before `call unordered_map::operator[]` in libzhl init.

    MSVC x86 constructs std::string either via:
      - std::string(const char* ptr) -> `push imm32` (string VA)
      - inlined SSO copy -> `movq xmm0, qword ptr [rdata_va]` (+ optional `mov eax/ax/al, [rdata_va2]`)
    """
    # Look back up to 24 instructions before the map insert call
    lo = max(0, call_idx - 24)
    window = insns[lo:call_idx]

    # Case 1: push <string_va> followed by string constructor call (or direct push into map lookup)
    for k in range(len(window) - 1, -1, -1):
        ins = window[k]
        if ins.mnemonic == "push" and ins.operands and ins.operands[0].type == x86_const.X86_OP_IMM:
            imm = ins.operands[0].imm & 0xFFFFFFFF
            s = img.read_cstr(imm, max_len=128)
            if s and len(s) >= 2 and all(c.isalnum() or c in " _:" for c in s):
                return s

    # Case 2: inlined SSO: look for movq xmm0, qword ptr [addr] / movsd / movups / mov dword ptr [ebp-..], imm
    # In libzhl, MSVC copies 8 bytes via movq xmm0, qword ptr [addr] and 1/2/4 tail bytes from addr+8
    rdata_vas: list[int] = []
    for ins in window:
        if ins.mnemonic in ("movq", "movsd", "movups", "movdqu", "mov", "movzx") and len(ins.operands) == 2:
            src = ins.operands[1]
            if src.type == x86_const.X86_OP_MEM and src.mem.base == 0 and src.mem.index == 0:
                va = src.mem.disp & 0xFFFFFFFF
                if img.in_data(va):
                    rdata_vas.append(va)
    if rdata_vas:
        # Lowest VA is the start of the string literal in .rdata
        base_va = min(rdata_vas)
        s = img.read_cstr(base_va, max_len=128)
        if s:
            return s

    # Case 3: immediate char bytes written directly to [ebp - x]
    # e.g., mov dword ptr [ebp-0x28], 0x524e47... (rare)
    buf: dict[int, bytes] = {}
    for ins in window:
        if ins.mnemonic == "mov" and len(ins.operands) == 2:
            dst, src = ins.operands
            if (
                dst.type == x86_const.X86_OP_MEM
                and dst.mem.base == x86_const.X86_REG_EBP
                and src.type == x86_const.X86_OP_IMM
            ):
                disp = dst.mem.disp
                if -0x40 <= disp <= -0x10:
                    val = src.imm & 0xFFFFFFFF
                    if dst.size == 4:
                        buf[disp] = struct.pack("<I", val)
                    elif dst.size == 2:
                        buf[disp] = struct.pack("<H", val & 0xFFFF)
                    elif dst.size == 1:
                        buf[disp] = bytes([val & 0xFF])
    if buf:
        start_d = min(buf)
        raw = b""
        cur = start_d
        while cur in buf:
            raw += buf[cur]
            cur += len(buf[cur])
        raw = raw.split(b"\x00")[0]
        if raw and all(32 <= b < 127 for b in raw):
            return raw.decode("ascii")
    return None


def extract_libzhl_metadata(game_dlls_dir: Path) -> dict:
    """Extract metatable exports, GlobalClasses exports, Metatables enum table, and build metadata."""
    libzhl = BinaryImage(game_dlls_dir / "libzhl.dll")
    rep = BinaryImage(game_dlls_dir / "zhlREPENTOGON.dll")
    isaac = BinaryImage(game_dlls_dir / "isaac-ng.exe")
    loader = BinaryImage(game_dlls_dir / "zhlLoader.dll")

    # 1. @metatables@lua@@ exports
    metatable_exports: dict[str, str] = {}
    for sym, va in libzhl.export_map.items():
        if "@metatables@lua@@" in sym:
            s = libzhl.read_ptr_cstr(va, max_len=128)
            if s:
                metatable_exports[sym] = s

    # 2. @GlobalClasses@lua@@ exports
    global_class_exports: dict[str, str] = {}
    for sym, va in libzhl.export_map.items():
        if "@GlobalClasses@lua@@" in sym:
            s = libzhl.read_ptr_cstr(va, max_len=128)
            if s:
                global_class_exports[sym] = s

    # 3. GetMetatableIdxFromName -> map initializer -> enum lua::Metatables IDs
    metatables_enum: dict[int, dict] = {}
    getter_sym = next((k for k in libzhl.export_map if "GetMetatableIdxFromName" in k), None)
    if getter_sym:
        getter_va = libzhl.export_map[getter_sym]
        getter_insns = libzhl.disasm_linear(getter_va, max_bytes=256)
        init_va = None
        for ins in getter_insns:
            if ins.mnemonic == "call":
                kind, tgt = libzhl.resolve_call(ins)
                if kind == "internal":
                    init_va = tgt
                    break
        if init_va:
            init_insns = libzhl.disasm_linear(init_va, max_bytes=0x5000)
            # Identify the map insert helper (first call inside init_va before `mov dword ptr [eax], <int>`)
            insert_calls = []
            for idx, ins in enumerate(init_insns):
                if ins.mnemonic == "ret":
                    break
                if ins.mnemonic == "call":
                    kind, tgt = libzhl.resolve_call(ins)
                    if kind == "internal" and idx + 1 < len(init_insns):
                        # Check next few instructions for `mov dword ptr [eax], <imm>`
                        for k in range(idx + 1, min(len(init_insns), idx + 5)):
                            nxt = init_insns[k]
                            if (
                                nxt.mnemonic == "mov"
                                and len(nxt.operands) == 2
                                and nxt.operands[0].type == x86_const.X86_OP_MEM
                                and nxt.operands[0].mem.base == x86_const.X86_REG_EAX
                                and nxt.operands[0].mem.disp == 0
                                and nxt.operands[1].type == x86_const.X86_OP_IMM
                            ):
                                enum_id = nxt.operands[1].imm & 0xFFFFFFFF
                                raw_name = _extract_sso_or_ptr_string(libzhl, init_insns, idx)
                                if raw_name:
                                    is_const = raw_name.startswith("const ")
                                    base_name = raw_name[6:] if is_const else raw_name
                                    metatables_enum[enum_id] = {
                                        "id": enum_id,
                                        "raw_name": raw_name,
                                        "name": base_name,
                                        "const": is_const,
                                    }
                                insert_calls.append(tgt)
                                break

    # 4. REPENTOGON version + helper exports in zhlREPENTOGON.dll
    rep_version = ""
    if "__REPENTOGON_VERSION" in rep.export_map:
        v = rep.read_ptr_cstr(rep.export_map["__REPENTOGON_VERSION"], max_len=64)
        if v:
            rep_version = v

    # 5. Lua imports check on zhlLoader.dll
    loader_lua_imports = [v for v in loader.iat_map.values() if "lua" in v[0] or "lua" in v[1].lower()]

    return {
        "metatable_exports": metatable_exports,
        "global_class_exports": global_class_exports,
        "metatables_enum": metatables_enum,
        "build_meta": {
            "repentogon_version": rep_version,
            "isaac_pdb": isaac.pdbs[0] if isaac.pdbs else "",
            "isaac_timestamp": isaac.timestamp,
            "zhl_loader_lua_imports": len(loader_lua_imports),
            "rtti_userdata_values_repentogon": rep.extract_rtti_userdata_vtables(),
            "rtti_userdata_values_vanilla": isaac.extract_rtti_userdata_vtables(),
        },
    }


if __name__ == "__main__":
    import json
    meta = extract_libzhl_metadata(Path(r"c:\Users\Richard\Documents\Projects\Isaac improved\game-dlls"))
    print("repentogon_version:", meta["build_meta"]["repentogon_version"])
    print("metatable_exports:", len(meta["metatable_exports"]))
    print("global_class_exports:", meta["global_class_exports"])
    print("metatables_enum count:", len(meta["metatables_enum"]))
    for k in sorted(meta["metatables_enum"])[:15]:
        print(" ", k, meta["metatables_enum"][k])
    print("rtti rep:", meta["build_meta"]["rtti_userdata_values_repentogon"])
    print("rtti van:", meta["build_meta"]["rtti_userdata_values_vanilla"])
