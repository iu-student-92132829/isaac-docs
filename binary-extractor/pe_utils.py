"""32-bit x86 PE & Capstone disassembly utilities for Isaac / REPENTOGON binary extraction."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Callable, Optional

import capstone
import pefile
from capstone import x86_const


class BinaryImage:
    """Loaded 32-bit x86 PE image with fast VA/offset translation, IAT/thunk resolution, and CFG disassembly."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.name = self.path.name
        self.raw: bytes = self.path.read_bytes()
        self.pe = pefile.PE(data=self.raw, fast_load=True)
        self.pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ])
        self.image_base: int = self.pe.OPTIONAL_HEADER.ImageBase

        # Section table: (name, va_start, va_end, raw_off, raw_size)
        self.sections: list[tuple[str, int, int, int, int]] = []
        self.text_range: tuple[int, int] = (0, 0)
        for sec in self.pe.sections:
            sname = sec.Name.decode("ascii", errors="ignore").rstrip("\x00")
            va_start = self.image_base + sec.VirtualAddress
            vsize = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            va_end = va_start + vsize
            self.sections.append((sname, va_start, va_end, sec.PointerToRawData, sec.SizeOfRawData))
            if sname == ".text":
                self.text_range = (va_start, va_start + sec.SizeOfRawData)

        # Imports: IAT VA -> (dll_lower, func_name)
        self.iat_map: dict[int, tuple[str, str]] = {}
        self.iat_by_name: dict[str, list[int]] = {}
        if hasattr(self.pe, "DIRECTORY_ENTRY_IMPORT"):
            for imp in self.pe.DIRECTORY_ENTRY_IMPORT:
                dll = imp.dll.decode("ascii", errors="ignore").lower()
                for entry in imp.imports:
                    if entry.name:
                        fname = entry.name.decode("ascii", errors="ignore")
                        self.iat_map[entry.address] = (dll, fname)
                        self.iat_by_name.setdefault(fname, []).append(entry.address)

        # Exports: name -> VA, VA -> name
        self.export_map: dict[str, int] = {}
        self.export_va_map: dict[int, str] = {}
        if hasattr(self.pe, "DIRECTORY_ENTRY_EXPORT"):
            for sym in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if sym.name:
                    sname = sym.name.decode("ascii", errors="ignore")
                    va = self.image_base + sym.address
                    self.export_map[sname] = va
                    self.export_va_map[va] = sname

        # Debug PDBs
        self.pdbs: list[str] = []
        if hasattr(self.pe, "DIRECTORY_ENTRY_DEBUG"):
            for dbg in self.pe.DIRECTORY_ENTRY_DEBUG:
                if hasattr(dbg, "entry") and hasattr(dbg.entry, "PdbFileName"):
                    self.pdbs.append(dbg.entry.PdbFileName.decode("ascii", errors="ignore").rstrip("\x00"))
        self.timestamp: int = self.pe.FILE_HEADER.TimeDateStamp

        # Disassembler (detail=True for operand inspection)
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.md.detail = True

        # Scan .text for FF 25 <iat_va> jump thunks and 1-hop E9 <rel32> thunks
        self.thunk_map: dict[int, tuple[str, str]] = {}
        self._scan_thunks()

    def _scan_thunks(self) -> None:
        t_va, t_end = self.text_range
        if not t_va:
            return
        t_off = self.va_to_off(t_va)
        assert t_off is not None
        t_bytes = self.raw[t_off:t_off + (t_end - t_va)]
        n = len(t_bytes)
        for i in range(n - 6):
            if t_bytes[i] == 0xFF and t_bytes[i + 1] == 0x25:
                tgt = struct.unpack_from("<I", t_bytes, i + 2)[0]
                if tgt in self.iat_map:
                    self.thunk_map[t_va + i] = self.iat_map[tgt]
        # 1-hop E9 jumps to jump thunks
        for i in range(n - 5):
            if t_bytes[i] == 0xE9:
                rel = struct.unpack_from("<i", t_bytes, i + 1)[0]
                tgt = t_va + i + 5 + rel
                if tgt in self.thunk_map and (t_va + i) not in self.thunk_map:
                    self.thunk_map[t_va + i] = self.thunk_map[tgt]

    def va_to_off(self, va: int) -> Optional[int]:
        for _, vs, ve, roff, rsz in self.sections:
            if vs <= va < ve:
                delta = va - vs
                if delta < rsz:
                    return roff + delta
                return None
        return None

    def off_to_va(self, off: int) -> Optional[int]:
        for _, vs, _, roff, rsz in self.sections:
            if roff <= off < roff + rsz:
                return vs + (off - roff)
        return None

    def section_of(self, va: int) -> Optional[str]:
        for name, vs, ve, _, _ in self.sections:
            if vs <= va < ve:
                return name
        return None

    def in_text(self, va: int) -> bool:
        return self.text_range[0] <= va < self.text_range[1]

    def in_data(self, va: int) -> bool:
        sec = self.section_of(va)
        return sec in (".rdata", ".data")

    def read_bytes(self, va: int, size: int) -> bytes:
        off = self.va_to_off(va)
        if off is None:
            return b""
        return self.raw[off:off + size]

    def read_u32(self, va: int) -> Optional[int]:
        b = self.read_bytes(va, 4)
        return struct.unpack("<I", b)[0] if len(b) == 4 else None

    def read_i32(self, va: int) -> Optional[int]:
        b = self.read_bytes(va, 4)
        return struct.unpack("<i", b)[0] if len(b) == 4 else None

    def read_f32(self, va: int) -> Optional[float]:
        b = self.read_bytes(va, 4)
        return struct.unpack("<f", b)[0] if len(b) == 4 else None

    def read_f64(self, va: int) -> Optional[float]:
        b = self.read_bytes(va, 8)
        return struct.unpack("<d", b)[0] if len(b) == 8 else None

    def read_cstr(self, va: int, max_len: int = 256, allow_empty: bool = False) -> Optional[str]:
        if not self.section_of(va):
            return None
        off = self.va_to_off(va)
        if off is None:
            return None
        end = self.raw.find(b"\x00", off, min(len(self.raw), off + max_len))
        if end == -1:
            return None
        raw_s = self.raw[off:end]
        if not raw_s and not allow_empty:
            return None
        if all(b in (9, 10, 13) or 32 <= b < 127 for b in raw_s):
            return raw_s.decode("ascii")
        return None

    def read_ptr_cstr(self, va: int, max_len: int = 256) -> Optional[str]:
        ptr = self.read_u32(va)
        if ptr is None:
            return None
        return self.read_cstr(ptr, max_len=max_len)

    def resolve_import_target(self, insn: capstone.CsInsn) -> Optional[tuple[str, str]]:
        """If `insn` calls/jumps directly to an import or import thunk, return (dll, func_name)."""
        if not insn.operands:
            return None
        op = insn.operands[0]
        if op.type == x86_const.X86_OP_IMM:
            return self.thunk_map.get(op.imm & 0xFFFFFFFF)
        if op.type == x86_const.X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            return self.iat_map.get(op.mem.disp & 0xFFFFFFFF)
        return None

    def resolve_call(self, insn: capstone.CsInsn) -> tuple[str, object]:
        """Classify a call instruction -> ('import', (dll, name)) | ('internal', va) | ('indirect', None)."""
        imp = self.resolve_import_target(insn)
        if imp is not None:
            return ("import", imp)
        if insn.operands and insn.operands[0].type == x86_const.X86_OP_IMM:
            tgt = insn.operands[0].imm & 0xFFFFFFFF
            if self.in_text(tgt):
                return ("internal", tgt)
        return ("indirect", None)

    def find_call_sites(self, predicate: Callable[[str, str], bool]) -> list[tuple[int, str, str]]:
        """Scan .text for FF 15 <iat>, E8 <thunk>, and mov reg, [iat] refs matching predicate(dll, name)."""
        t_va, t_end = self.text_range
        t_off = self.va_to_off(t_va)
        assert t_off is not None
        t_bytes = self.raw[t_off:t_off + (t_end - t_va)]
        iat_match = {va: v for va, v in self.iat_map.items() if predicate(v[0], v[1])}
        thunk_match = {va: v for va, v in self.thunk_map.items() if predicate(v[0], v[1])}
        hits: list[tuple[int, str, str]] = []
        n = len(t_bytes)
        modrm_disp32 = (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D)
        for i in range(n - 6):
            b0 = t_bytes[i]
            if b0 == 0xFF and t_bytes[i + 1] == 0x15:
                tgt = struct.unpack_from("<I", t_bytes, i + 2)[0]
                if tgt in iat_match:
                    dll, nm = iat_match[tgt]
                    hits.append((t_va + i, dll, nm))
            elif b0 == 0xE8:
                rel = struct.unpack_from("<i", t_bytes, i + 1)[0]
                tgt = t_va + i + 5 + rel
                if tgt in thunk_match:
                    dll, nm = thunk_match[tgt]
                    hits.append((t_va + i, dll, nm))
            elif b0 == 0xA1:
                tgt = struct.unpack_from("<I", t_bytes, i + 1)[0]
                if tgt in iat_match:
                    dll, nm = iat_match[tgt]
                    hits.append((t_va + i, dll, nm))
            elif b0 == 0x8B and t_bytes[i + 1] in modrm_disp32:
                tgt = struct.unpack_from("<I", t_bytes, i + 2)[0]
                if tgt in iat_match:
                    dll, nm = iat_match[tgt]
                    hits.append((t_va + i, dll, nm))
        return hits

    def find_function_start(self, va: int, max_back: int = 0x8000) -> Optional[int]:
        """Find the enclosing function start before `va`, stopping at inter-function 0xCC padding."""
        off = self.va_to_off(va)
        if off is None:
            return None
        t_va, _ = self.text_range
        t_off = self.va_to_off(t_va)
        assert t_off is not None
        lo = max(t_off, off - max_back)
        chunk = self.raw[lo:off + 4]

        # 1. Scan backwards for the nearest real inter-function padding boundary (>= 2x 0xCC, or 0xC3 0xCC)
        #    before `off`, so we never cross into an earlier function when the current function is FPO.
        plausible_start = (0x55, 0x53, 0x56, 0x57, 0x83, 0x81, 0x8B, 0x6A, 0xA1, 0xB8, 0x8D)
        pad_bound: Optional[int] = None
        rel_off = off - lo
        for p in range(min(rel_off - 1, len(chunk) - 2), 1, -1):
            if chunk[p] == 0xCC and chunk[p + 1] != 0xCC and chunk[p + 1] in plausible_start:
                if chunk[p - 1] == 0xCC or chunk[p - 1] == 0xC3 or (p >= 3 and chunk[p - 3] == 0xC2):
                    pad_bound = lo + p + 1
                    break

        # 2. Check for standard prologue `55 8b ec` AFTER `pad_bound` (or anywhere in chunk if no pad_bound)
        search_lo = (pad_bound - lo) if pad_bound is not None else 0
        sub = chunk[search_lo:]
        for pat in (b"\xcc\x55\x8b\xec", b"\xc3\x55\x8b\xec"):
            idx = sub.rfind(pat)
            if idx != -1:
                cand = self.off_to_va(lo + search_lo + idx + 1)
                if cand is not None:
                    return cand
        if pad_bound is not None:
            cand = self.off_to_va(pad_bound)
            if cand is not None:
                return cand
        idx = sub.rfind(b"\x55\x8b\xec")
        if idx != -1:
            cand = self.off_to_va(lo + search_lo + idx)
            if cand is not None:
                return cand
        return None

    def disasm_linear(self, start_va: int, max_bytes: int = 4096) -> list[capstone.CsInsn]:
        off = self.va_to_off(start_va)
        if off is None:
            return []
        return list(self.md.disasm(self.raw[off:off + max_bytes], start_va))

    def disasm_function_blocks(
        self,
        entry_va: int,
        max_bytes: int = 24576,
        max_blocks: int = 400,
    ) -> dict[int, list[capstone.CsInsn]]:
        """CFG-guided basic-block disassembly from `entry_va`. Returns {block_va: [CsInsn, ...]}."""
        if not self.in_text(entry_va):
            return {}
        lo_va = max(self.text_range[0], entry_va - 0x800)
        hi_va = min(self.text_range[1], entry_va + max_bytes)
        blocks: dict[int, list[capstone.CsInsn]] = {}
        worklist = [entry_va]
        seen_starts = set()

        while worklist and len(blocks) < max_blocks:
            bva = worklist.pop(0)
            if bva in seen_starts or not (lo_va <= bva < hi_va):
                continue
            seen_starts.add(bva)
            off = self.va_to_off(bva)
            if off is None:
                continue
            insns: list[capstone.CsInsn] = []
            # Disassemble up to 16384 bytes per block (large registration functions have >2KB linear blocks)
            chunk = self.raw[off:min(len(self.raw), off + 16384)]
            for ins in self.md.disasm(chunk, bva):
                insns.append(ins)
                mn = ins.mnemonic
                if mn in ("ret", "retn", "retf", "int3", "ud2"):
                    break
                if mn == "jmp":
                    if ins.operands and ins.operands[0].type == x86_const.X86_OP_IMM:
                        tgt = ins.operands[0].imm & 0xFFFFFFFF
                        if tgt not in self.thunk_map and lo_va <= tgt < hi_va:
                            worklist.append(tgt)
                    break
                if mn.startswith("j"):
                    if ins.operands and ins.operands[0].type == x86_const.X86_OP_IMM:
                        tgt = ins.operands[0].imm & 0xFFFFFFFF
                        if lo_va <= tgt < hi_va:
                            worklist.append(tgt)
                    fall = ins.address + ins.size
                    if lo_va <= fall < hi_va:
                        worklist.append(fall)
                    break
            if insns:
                blocks[bva] = insns
        return blocks

    def extract_rtti_userdata_vtables(self) -> dict[int, str]:
        """Map UserdataValue<T> vtable VAs (in .rdata) to C++ struct/class name T."""
        out: dict[int, str] = {}
        # Find RTTI TypeDescriptor strings: .?AV?$UserdataValue@U<Name>@@@luabridge@lua@@
        rtti_pat = re.compile(rb"\.\?AV\?\$(?:UserdataValue|UserdataPtr)@[UV]([^@]+)@@@luabridge@lua@@\x00")
        for m in rtti_pat.finditer(self.raw):
            cpp_name = m.group(1).decode("ascii", errors="ignore")
            td_off = m.start() - 8  # TypeDescriptor starts with pVFTable(4) + spare(4) + name
            td_va = self.off_to_va(td_off)
            if td_va is None:
                continue
            # Find COL (RTTICompleteObjectLocator) in .rdata referencing td_va at offset +12
            td_bytes = struct.pack("<I", td_va)
            pos = 0
            while True:
                p = self.raw.find(td_bytes, pos)
                if p == -1:
                    break
                pos = p + 1
                col_off = p - 12
                if col_off < 0:
                    continue
                sig = struct.unpack_from("<I", self.raw, col_off)[0]
                if sig != 0:  # x86 COL signature is 0
                    continue
                col_va = self.off_to_va(col_off)
                if col_va is None:
                    continue
                # vtable[-1] == col_va, so vtable[0] is at +4
                col_bytes = struct.pack("<I", col_va)
                vp = 0
                while True:
                    voff = self.raw.find(col_bytes, vp)
                    if voff == -1:
                        break
                    vp = voff + 1
                    vt_va = self.off_to_va(voff + 4)
                    if vt_va is not None and self.section_of(vt_va) == ".rdata":
                        out[vt_va] = cpp_name
        return out
