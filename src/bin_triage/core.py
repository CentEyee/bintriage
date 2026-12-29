#!/usr/bin/env python3
"""
bin_triage - a fast, purpose-built ELF/PE triage CLI.

Maps raw file bytes into structured metadata and virtual addresses,
prints structural facts in milliseconds, and surfaces triage heuristics
(writable + executable memory, odd section names, suspicious entry points,
overlapping ranges, high-entropy sections, appended overlay data, and
suspicious strings) before you open Ghidra, IDA, or Binary Ninja.

Also displays the output of `file` for instant context.

stdlib only: struct, argparse, subprocess, sys, os, math, re, collections.

Usage:
    python3 triage.py /bin/ls
    python3 triage.py some_binary.exe --full --no-color
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import struct
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

__version__ = "0.2.0"

# ---------------------------------------------------------------------------
# Minimal ANSI color support
# ---------------------------------------------------------------------------

COLOR = True


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if COLOR else text


def red(t):   return _c("31", t)
def green(t): return _c("32", t)
def yellow(t): return _c("33", t)
def cyan(t):   return _c("36", t)
def bold(t):   return _c("1", t)


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class Range:
    """A file or virtual-memory range with a human-readable label."""
    label: str
    start: int
    end: int
    kind: str  # "file" or "vaddr"

    def overlaps(self, other: "Range") -> bool:
        return self.start < other.end and other.start < self.end


@dataclass
class Segment:
    """ELF program header: how the OS loader maps a chunk into virtual memory."""
    index: int
    type_name: str
    offset: int          # file offset
    vaddr: int           # virtual address
    filesz: int          # bytes in file
    memsz: int           # bytes in memory
    flags: int           # PF_R/PF_W/PF_X
    align: int

    @property
    def readable(self) -> bool:  return bool(self.flags & 0x4)
    @property
    def writable(self) -> bool:  return bool(self.flags & 0x2)
    @property
    def executable(self) -> bool: return bool(self.flags & 0x1)

    @property
    def file_range(self) -> Range:
        return Range(f"segment #{self.index}", self.offset,
                     self.offset + self.filesz, "file")

    @property
    def mem_range(self) -> Range:
        return Range(f"segment #{self.index}", self.vaddr,
                     self.vaddr + max(self.memsz, self.filesz), "vaddr")


@dataclass
class Section:
    """ELF section header / PE section table entry."""
    name: str
    type_name: str
    offset: int          # file offset (PointerToRawData in PE)
    vaddr: int           # virtual address (RVA in PE)
    size: int            # virtual/memory size
    file_size: int       # bytes actually present in file
    flags: int           # SHF_* in ELF, IMAGE_SCN_* in PE
    entsize: int

    @property
    def writable(self) -> bool:
        if self.flags & 0x80000000:   # IMAGE_SCN_MEM_WRITE
            return True
        return bool(self.flags & 0x1)  # SHF_WRITE

    @property
    def executable(self) -> bool:
        if self.flags & 0x20000000:   # IMAGE_SCN_MEM_EXECUTE
            return True
        return bool(self.flags & 0x4)  # SHF_EXECINSTR

    @property
    def file_range(self) -> Range:
        return Range(f"section '{self.name}'", self.offset,
                     self.offset + (self.file_size or self.size), "file")

    @property
    def mem_range(self) -> Range:
        return Range(f"section '{self.name}'", self.vaddr,
                     self.vaddr + self.size, "vaddr")


@dataclass
class Import:
    library: str
    function: str
    ordinal: Optional[int] = None


@dataclass
class BinaryInfo:
    path: str
    format: str          # "ELF" or "PE"
    arch: str            # e.g. "x86-64", "i386", "AMD64"
    bits: int            # 32 or 64
    endian: str          # "little-endian" or "big-endian"
    entry: int           # virtual entry point
    segments: list[Segment] = field(default_factory=list)
    sections: list[Section] = field(default_factory=list)
    imports: list[Import] = field(default_factory=list)
    symbols: list[tuple[str, int]] = field(default_factory=list)  # (name, addr)
    anomalies: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)  # extra header fields for verbose mode
    overlay_offset: int = 0
    overlay_size: int = 0
    suspicious_strings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Low-level reader
# ---------------------------------------------------------------------------

def _read(f, fmt: str):
    size = struct.calcsize(fmt)
    data = f.read(size)
    if len(data) < size:
        raise EOFError("unexpected end of file while reading header")
    return struct.unpack(fmt, data)


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte. 8.0 = fully random / encrypted."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ---------------------------------------------------------------------------
# ELF parsing
# ---------------------------------------------------------------------------

ELF_MAGIC = b"\x7fELF"
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_PHDR = 6
PT_TLS = 7
PT_GNU_STACK = 0x6474e551
PT_GNU_RELRO = 0x6474e552
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

PT_NAMES = {
    0: "PT_NULL", PT_LOAD: "PT_LOAD", PT_DYNAMIC: "PT_DYNAMIC",
    PT_INTERP: "PT_INTERP", PT_NOTE: "PT_NOTE", 5: "PT_SHLIB",
    PT_PHDR: "PT_PHDR", PT_TLS: "PT_TLS", PT_GNU_STACK: "PT_GNU_STACK",
    PT_GNU_RELRO: "PT_GNU_RELRO",
}

MACHINE_NAMES = {
    0x03: "i386", 0x3e: "x86-64", 0x28: "ARM", 0xb7: "AArch64", 0xf3: "RISC-V",
}

ET_NAMES = {
    0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE",
}

PT_NAMES.update({
    0x6474e550: "PT_GNU_ATTRIBUTE", PT_GNU_STACK: "PT_GNU_STACK",
    PT_GNU_RELRO: "PT_GNU_RELRO", 0x6474e553: "PT_GNU_EHFRAME",
    0x6474e554: "PT_GNU_PROPERTY",
})

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

STANDARD_SECTION_NAMES = {
    ".text", ".rodata", ".data", ".bss", ".dynsym", ".dynstr", ".symtab",
    ".strtab", ".plt", ".plt.sec", ".plt.got", ".init", ".fini", ".interp",
    ".note.gnu.build-id", ".note.ABI-tag", ".gnu.hash", ".gnu.version",
    ".gnu.version_r", ".gnu.version_d", ".rel.dyn", ".rela.dyn", ".rel.plt",
    ".rela.plt", ".dynamic", ".got", ".got.plt", ".data.rel.ro", ".tbss",
    ".tdata", ".shstrtab", ".eh_frame", ".eh_frame_hdr", ".comment",
}

SUSPICIOUS_SECTION_PREFIXES = (
    ".n0", ".n1", ".packed", ".upack", ".themida", ".vmp", ".vmp0", ".vmp1",
    ".vmp2", ".aspack", ".pepack", ".little", ".ite", ".ice", ".rlpack",
)


def parse_elf(path: str) -> BinaryInfo:
    with open(path, "rb") as f:
        ident = f.read(16)
        if len(ident) < 16 or ident[:4] != ELF_MAGIC:
            raise ValueError("not an ELF file")

        ei_class = ident[4]   # 1 = 32-bit, 2 = 64-bit
        ei_data = ident[5]    # 1 = little-endian, 2 = big-endian
        endian = "<" if ei_data == 1 else ">"
        endian_str = "little-endian" if ei_data == 1 else "big-endian"
        bits = 64 if ei_class == 2 else 32

        if ei_class == 2:
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
             e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
             e_shstrndx) = _read(f, endian + "HHIQQQIHHHHHH")
        else:
            (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
             e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum,
             e_shstrndx) = _read(f, endian + "HHIIIIIHHHHHH")

        arch = MACHINE_NAMES.get(e_machine, f"machine 0x{e_machine:x}")

        # ---- program headers -------------------------------------------
        segments: list[Segment] = []
        f.seek(e_phoff)
        for i in range(e_phnum):
            if ei_class == 2:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, \
                    p_memsz, p_align = _read(f, endian + "IIQQQQQQ")
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, \
                    p_flags, p_align = _read(f, endian + "IIIIIIII")
            segments.append(Segment(
                index=i, type_name=PT_NAMES.get(p_type, f"PT_{p_type}"),
                offset=p_offset, vaddr=p_vaddr, filesz=p_filesz, memsz=p_memsz,
                flags=p_flags, align=p_align,
            ))

        # ---- section headers -------------------------------------------
        sections: list[Section] = []
        shstrtab_offset = 0
        raw_secs = []
        if e_shoff and e_shnum:
            f.seek(e_shoff)
            for _ in range(e_shnum):
                if ei_class == 2:
                    vals = _read(f, endian + "IIQQQQIIQQ")
                else:
                    vals = _read(f, endian + "IIIIIIIIII")
                raw_secs.append(vals)

            if 0 < e_shstrndx < e_shnum:
                shstrtab_offset = raw_secs[e_shstrndx][4]  # sh_offset

            def sec_name(idx: int) -> str:
                if shstrtab_offset == 0 or idx == 0:
                    return ""
                f.seek(shstrtab_offset + idx)
                chars = []
                while True:
                    b = f.read(1)
                    if not b or b == b"\x00":
                        break
                    chars.append(b.decode("ascii", "replace"))
                return "".join(chars)

            SHT_NAMES = {
                0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB",
                3: "SHT_STRTAB", 4: "SHT_RELA", 5: "SHT_HASH",
                6: "SHT_DYNAMIC", 7: "SHT_NOTE", 8: "SHT_NOBITS",
                9: "SHT_REL", 11: "SHT_DYNSYM", 14: "SHT_INIT_ARRAY",
                15: "SHT_FINI_ARRAY", 16: "SHT_PREINIT_ARRAY",
                17: "SHT_GROUP", 18: "SHT_SYMTAB_SHNDX",
            0x6ffffff5: "SHT_RELR", 0x6ffffff6: "SHT_GNU_HASH",
            0x6ffffff7: "SHT_GNU_VERDEF", 0x6ffffff8: "SHT_GNU_VERNEED",
            0x6ffffff9: "SHT_GNU_VERSYM", 0x6ffffffa: "SHT_GNU_LIBLIST",
            }
            for vals in raw_secs:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = vals[:6]
                # SHT_NOBITS sections (.bss) occupy no file space
                file_size = 0 if sh_type == 8 else sh_size
                sections.append(Section(
                    name=sec_name(sh_name),
                    type_name=SHT_NAMES.get(sh_type, f"SHT_{sh_type}"),
                    offset=sh_offset, vaddr=sh_addr, size=sh_size,
                    file_size=file_size, flags=sh_flags, entsize=vals[9],
                ))

        info = BinaryInfo(
            path=path, format="ELF", arch=arch, bits=bits, endian=endian_str,
            entry=e_entry, segments=segments, sections=sections,
            raw={
                "e_type": e_type, "e_machine": e_machine, "e_version": e_version,
                "e_phoff": e_phoff, "e_shoff": e_shoff, "e_flags": e_flags,
                "e_ehsize": e_ehsize, "e_phentsize": e_phentsize,
                "e_phnum": e_phnum, "e_shentsize": e_shentsize,
                "e_shnum": e_shnum, "e_shstrndx": e_shstrndx,
            },
        )

        # ---- dynamic symbols & imports ---------------------------------
        dynsym = next((s for s in sections if s.type_name == "SHT_DYNSYM"), None)
        dynstr = next((s for s in sections if s.name == ".dynstr"), None)
        if dynsym and dynstr and dynstr.size:
            if ei_class == 2:
                sym_fmt = endian + "IBBHQQ"   # Elf64_Sym: 24 bytes
                st_shndx_idx, st_value_idx = 3, 4
            else:
                sym_fmt = endian + "IIIIBBH"  # Elf32_Sym: 16 bytes
                st_shndx_idx, st_value_idx = 5, 1
            sym_size = struct.calcsize(sym_fmt)
            count = dynsym.size // sym_size
            f.seek(dynstr.offset)
            strtab = f.read(dynstr.size)
            f.seek(dynsym.offset)
            for _ in range(count):
                vals = _read(f, sym_fmt)
                st_name, st_value = vals[0], vals[st_value_idx]
                st_shndx = vals[st_shndx_idx]
                if 0 < st_name < len(strtab):
                    end = strtab.find(b"\x00", st_name)
                    name = (strtab[st_name:end].decode("utf-8", "replace")
                            if end >= 0 else "")
                    if name:
                        info.symbols.append((name, st_value))
                        # st_shndx == 0 (SHN_UNDEF) => undefined symbol = import
                        if st_shndx == 0:
                            info.imports.append(
                                Import(library="(dynamic)", function=name))

        analyze(info)
        return info


# ---------------------------------------------------------------------------
# PE parsing
# ---------------------------------------------------------------------------

IMAGE_FILE_MACHINE_NAMES = {
    0x014c: "i386", 0x01c2: "ARM", 0x01c6: "MIPS R4000", 0x0166: "MIPS-FPU",
    0x0168: "MIPS-FPU16", 0x01a2: "SH3", 0x01a3: "SH3E", 0x01a6: "SH4",
    0x01a8: "SH5", 0x01c0: "MIPS", 0x01c4: "MIPS16", 0x01d3: "ARM Thumb",
    0x01f0: "PowerPC", 0x01f1: "PowerPC FP", 0x0200: "IA64", 0x0266: "RISC-V 32",
    0x0268: "RISC-V 64", 0x8664: "AMD64",
}

PE32 = 0x10b
PE32_PLUS = 0x20b

SCN_CNT_CODE = 0x00000020
SCN_MEM_EXECUTE = 0x20000000
SCN_MEM_READ = 0x40000000
SCN_MEM_WRITE = 0x80000000


def _pe_rva_to_offset(info: BinaryInfo, rva: int) -> Optional[int]:
    """Convert a PE RVA to a file offset using section mappings."""
    for sec in info.sections:
        sec_end = sec.vaddr + max(sec.size, sec.file_size or 0)
        if sec.vaddr <= rva < sec_end:
            return sec.offset + (rva - sec.vaddr)
    return None


def parse_pe(path: str) -> BinaryInfo:
    with open(path, "rb") as f:
        dos = f.read(64)
        if len(dos) < 64 or dos[:2] != b"MZ":
            raise ValueError("not a PE file (no MZ signature)")

        e_lfanew = struct.unpack_from("<I", dos, 0x3c)[0]
        f.seek(e_lfanew)
        sig = f.read(4)
        if sig != b"PE\x00\x00":
            raise ValueError("not a PE file (no PE\\0\\0 signature)")

        machine, num_sections, _, _, _, size_opt_header, characteristics = \
            _read(f, "<HHIIIHH")

        arch = IMAGE_FILE_MACHINE_NAMES.get(machine, f"machine 0x{machine:x}")

        opt_start = f.tell()  # first byte of the Optional Header (Magic)
        opt_magic = _read(f, "<H")[0]

        entry = 0
        image_base = 0
        section_alignment = 0
        file_alignment = 0
        import_dir_rva = 0
        import_dir_size = 0
        bits = 32

        if opt_magic == PE32_PLUS:
            bits = 64
            _read(f, "<BBIII")            # linker versions + sizes
            entry = _read(f, "<I")[0]     # AddressOfEntryPoint
            _read(f, "<I")                # BaseOfCode
            image_base = _read(f, "<Q")[0]
            section_alignment = _read(f, "<I")[0]
            file_alignment = _read(f, "<I")[0]
            f.seek(opt_start + 108)       # NumberOfRvaAndSizes (PE32+)
            num_dd = _read(f, "<I")[0]
            dd_off = opt_start + 112
        elif opt_magic == PE32:
            bits = 32
            _read(f, "<BBIII")            # linker versions + sizes
            entry = _read(f, "<I")[0]     # AddressOfEntryPoint
            _read(f, "<I")                # BaseOfCode
            _read(f, "<I")                # BaseOfData (PE32 only)
            image_base = _read(f, "<I")[0]
            section_alignment = _read(f, "<I")[0]
            file_alignment = _read(f, "<I")[0]
            f.seek(opt_start + 92)        # NumberOfRvaAndSizes (PE32)
            num_dd = _read(f, "<I")[0]
            dd_off = opt_start + 96
        else:
            raise ValueError(f"unknown PE optional header magic 0x{opt_magic:x}")

        # Data directories: index 1 = Import Directory (RVA, Size) x 8 bytes.
        f.seek(dd_off)
        for i in range(num_dd):
            dd_rva, dd_size = _read(f, "<II")
            if i == 1:
                import_dir_rva, import_dir_size = dd_rva, dd_size

        # ---- section headers ------------------------------------------
        sections: list[Section] = []
        f.seek(e_lfanew + 24 + size_opt_header)  # sig(4) + COFF(20) + opt hdr
        for i in range(num_sections):
            name_raw = f.read(8)
            name = name_raw.split(b"\x00")[0].decode("ascii", "replace")
            vsize, vaddr, rsize, rptr, _ptrreloc, _ptrline, _nrel, _nline, characteristics = _read(f, "<IIIIIIHHI")
            sections.append(Section(
                name=name,
                type_name="IMAGE_SECTION_HEADER",
                offset=rptr, vaddr=vaddr, size=vsize,
                file_size=rsize if rsize else vsize, flags=characteristics,
                entsize=0,
            ))

        info = BinaryInfo(
            path=path, format="PE", arch=arch, bits=bits, endian="little-endian",
            entry=entry, sections=sections,
            raw={
                "e_lfanew": e_lfanew, "machine": machine,
                "num_sections": num_sections, "size_opt_header": size_opt_header,
                "characteristics": characteristics, "opt_magic": opt_magic,
                "image_base": image_base, "section_alignment": section_alignment,
                "file_alignment": file_alignment,
                "import_dir_rva": import_dir_rva,
                "import_dir_size": import_dir_size,
            },
        )

        # ---- imports: Import Directory Table + IAT/ILT -----------------
        if import_dir_rva:
            off = _pe_rva_to_offset(info, import_dir_rva)
            if off is not None:
                f.seek(off)
                is_pe32p = bits == 64
                thunk_fmt = "<Q" if is_pe32p else "<I"
                ordinal_flag = (0x8000000000000000 if is_pe32p
                                else 0x80000000)
                desc_table_off = off
                idx = 0
                while True:
                    f.seek(desc_table_off + idx * 20)
                    desc = _read(f, "<IIIII")  # IMAGE_IMPORT_DESCRIPTOR (20 bytes)
                    ilt_rva, _td, _fc, name_rva, iat_rva = desc
                    if ilt_rva == 0 and name_rva == 0 and iat_rva == 0:
                        break
                    idx += 1

                    library = ""
                    lib_off = _pe_rva_to_offset(info, name_rva)
                    if lib_off is not None:
                        f.seek(lib_off)
                        chars = []
                        while True:
                            b = f.read(1)
                            if not b or b == b"\x00":
                                break
                            chars.append(b.decode("ascii", "replace"))
                        library = "".join(chars)

                    thunk_rva = ilt_rva if ilt_rva else iat_rva
                    thunk_off = _pe_rva_to_offset(info, thunk_rva) if thunk_rva else None
                    if thunk_off is not None:
                        thunk_stride = struct.calcsize(thunk_fmt)
                        t_idx = 0
                        while True:
                            f.seek(thunk_off + t_idx * thunk_stride)
                            thunk = _read(f, thunk_fmt)[0]
                            if thunk == 0:
                                break
                            if thunk & ordinal_flag:
                                info.imports.append(Import(
                                    library=library, function="",
                                    ordinal=thunk & ~ordinal_flag))
                            else:
                                name_off = _pe_rva_to_offset(info, thunk)
                                func_name = ""
                                if name_off is not None:
                                    f.seek(name_off + 2)  # skip hint
                                    fn = []
                                    while True:
                                        b = f.read(1)
                                        if not b or b == b"\x00":
                                            break
                                        fn.append(b.decode("ascii", "replace"))
                                    func_name = "".join(fn)
                                info.imports.append(Import(
                                    library=library, function=func_name))
                            t_idx += 1

        analyze(info)
        return info


# ---------------------------------------------------------------------------
# Triage heuristics
# ---------------------------------------------------------------------------

def analyze(info: BinaryInfo) -> None:
    """Populate info.anomalies with triage-relevant header findings."""
    a = info.anomalies

    # 1) W^X violations: segments/sections both writable and executable
    for seg in info.segments:
        if seg.writable and seg.executable:
            a.append(
                f"W+X segment '{seg.type_name}' #{seg.index}: "
                f"vaddr=0x{seg.vaddr:x} filesz={seg.filesz} memsz={seg.memsz} "
                f"(flags R={seg.readable} W={seg.writable} X={seg.executable})"
            )
    for sec in info.sections:
        if sec.writable and sec.executable:
            a.append(
                f"W+X section '{sec.name}': vaddr=0x{sec.vaddr:x} "
                f"size={sec.size} (potential shellcode / JIT / staging area)"
            )

    # 2) Non-standard or oddly-named sections
    for sec in info.sections:
        if not sec.name:
            continue
        base = sec.name.split(".")[-1] if "." in sec.name else sec.name
        if sec.name in STANDARD_SECTION_NAMES:
            continue
        if sec.name.startswith((".debug", ".note", ".gnu")):
            continue
        if (sec.name.startswith(SUSPICIOUS_SECTION_PREFIXES)
                or any(ch.isdigit() for ch in base.strip("."))):
            a.append(f"non-standard section name: '{sec.name}'")

    # 3) Entry-point sanity
    if info.entry == 0:
        a.append("entry point is 0x0 (suspicious / possibly invalid)")
    else:
        in_exec_range = False
        for seg in info.segments:
            if seg.executable and seg.vaddr <= info.entry < seg.vaddr + max(seg.memsz, seg.filesz):
                in_exec_range = True
                break
        if not in_exec_range:
            for sec in info.sections:
                if sec.executable and sec.vaddr <= info.entry < sec.vaddr + sec.size:
                    in_exec_range = True
                    break
        if not in_exec_range and (info.segments or info.sections):
            a.append(
                f"entry point 0x{info.entry:x} is not inside any executable "
                f"segment or section"
            )

    # 4) Overlapping file and memory ranges
    #    A section living inside its owning segment is normal loader behavior,
    #    so we only compare segment<->segment and section<->section.
    def report_overlaps(ranges: list[Range], what: str) -> None:
        seen = set()
        for i in range(len(ranges)):
            for j in range(i + 1, len(ranges)):
                r1, r2 = ranges[i], ranges[j]
                if r1.overlaps(r2):
                    key = (r1.label, r2.label)
                    if key in seen:
                        continue
                    seen.add(key)
                    a.append(
                        f"overlapping {what} ranges: {r1.label} "
                        f"[0x{r1.start:x}-0x{r1.end:x}] vs {r2.label} "
                        f"[0x{r2.start:x}-0x{r2.end:x}]"
                    )

    load_segments = [s for s in info.segments if s.type_name == "PT_LOAD"]
    seg_file = [s.file_range for s in load_segments if s.filesz]
    seg_mem = [s.mem_range for s in load_segments]

    alloc_secs = [s for s in info.sections
                  if s.flags & SHF_ALLOC and s.size and s.vaddr]
    sec_file = [s.file_range for s in alloc_secs if s.file_size]
    sec_mem = [s.mem_range for s in alloc_secs]

    report_overlaps(seg_file, "file")
    report_overlaps(seg_mem, "virtual-memory")
    report_overlaps(sec_file, "file")
    report_overlaps(sec_mem, "virtual-memory")

    # 5) High-entropy sections (possible packing / encryption)
    for sec in info.sections:
        if sec.file_size == 0:
            continue
        try:
            with open(info.path, "rb") as f:
                f.seek(sec.offset)
                data = f.read(sec.file_size)
            ent = shannon_entropy(data)
            if ent > 7.5:
                a.append(
                    f"high-entropy section '{sec.name}': {ent:.2f} bits/byte "
                    f"(possible packing or encryption)"
                )
        except OSError:
            pass


# ---------------------------------------------------------------------------
# External tool output: `file`
# ---------------------------------------------------------------------------

def run_external(cmd: list[str]) -> str:
    """Run an external command and return its combined output, or a note."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        out = result.stdout or ""
        err = result.stderr or ""
        combined = out + (f"\n{err}" if err else "")
        return combined.strip() if combined else "(no output)"
    except FileNotFoundError:
        return f"(command not found: {cmd[0]})"
    except subprocess.TimeoutExpired:
        return f"(command timed out: {' '.join(cmd)})"
    except Exception as exc:  # pragma: no cover - defensive
        return f"(error running {cmd[0]}: {exc})"


def section_entropy(path: str, sec: Section) -> float:
    """Shannon entropy of a section's file bytes (-1 = NOBITS / no data)."""
    if sec.file_size == 0:
        return -1.0
    try:
        with open(path, "rb") as f:
            f.seek(sec.offset)
            data = f.read(sec.file_size)
    except OSError:
        return -1.0
    return shannon_entropy(data)


SUSPICIOUS_STRING_PATTERNS = [
    re.compile(rb"https?://[^\s\"'<>\x00]+"),
    re.compile(rb"www\.[^\s\"'<>\x00]+"),
    re.compile(rb"\d{1,3}(?:\.\d{1,3}){3}"),
    re.compile(rb"\.onion\b"),
    re.compile(rb"cmd\.exe", re.IGNORECASE),
    re.compile(rb"powershell", re.IGNORECASE),
    re.compile(rb"CreateRemoteThread", re.IGNORECASE),
    re.compile(rb"VirtualAlloc", re.IGNORECASE),
    re.compile(rb"VirtualProtect", re.IGNORECASE),
    re.compile(rb"WriteProcessMemory", re.IGNORECASE),
    re.compile(rb"WinExec", re.IGNORECASE),
    re.compile(rb"ShellExecute", re.IGNORECASE),
    re.compile(rb"regsvr32", re.IGNORECASE),
    re.compile(rb"certutil", re.IGNORECASE),
    re.compile(rb"bitsadmin", re.IGNORECASE),
    re.compile(rb"schtasks", re.IGNORECASE),
    re.compile(rb"netsh", re.IGNORECASE),
    re.compile(rb"ftp://", re.IGNORECASE),
]


def scan_suspicious_strings(path: str, max_bytes: int = 50 * 1024 * 1024) -> list[str]:
    """Extract printable strings and return those matching suspicious patterns."""
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes)
    except OSError:
        return []
    results: list[str] = []
    seen = set()
    for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
        raw = m.group(0)
        s = raw.decode("ascii", "replace")
        if s in seen:
            continue
        for pat in SUSPICIOUS_STRING_PATTERNS:
            if pat.search(raw):
                seen.add(s)
                results.append(s)
                break
    return results[:50]


def detect_overlay(info: BinaryInfo, path: str) -> None:
    """Flag appended data beyond declared headers/sections/segments."""
    try:
        file_size = os.path.getsize(path)
    except OSError:
        return

    candidates: list[int] = []

    if info.format == "PE":
        r = info.raw
        header_end = r.get("e_lfanew", 0) + 4 + 20 + r.get("size_opt_header", 0)
        section_table_end = header_end + r.get("num_sections", 0) * 40
        candidates.append(header_end)
        candidates.append(section_table_end)
        for sec in info.sections:
            candidates.append(sec.offset + sec.file_size)
    else:  # ELF
        r = info.raw
        candidates.append(r.get("e_shoff", 0) + r.get("e_shnum", 0) * r.get("e_shentsize", 0))
        for seg in info.segments:
            if seg.filesz:
                candidates.append(seg.offset + seg.filesz)
        for sec in info.sections:
            candidates.append(sec.offset + sec.file_size)

    overlay_offset = max(candidates) if candidates else 0
    if file_size > overlay_offset:
        info.overlay_offset = overlay_offset
        info.overlay_size = file_size - overlay_offset
        info.anomalies.append(
            f"overlay data present: {info.overlay_size} bytes appended at "
            f"file offset 0x{info.overlay_offset:x}"
        )


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def _format_section_name(name: str) -> str:
    return name if name else "(unnamed)"


def print_report(info: BinaryInfo, full: bool) -> None:
    print(bold("=" * 72))
    print(bold(f"bin_triage — {os.path.basename(info.path)}"))
    print(bold("=" * 72))
    print(f"{'format:':<14} {info.format}  {info.bits}-bit  {info.endian}")
    print(f"{'architecture:':<14} {info.arch}")
    print(f"{'entry point:':<14} 0x{info.entry:x}")
    print(f"{'path:':<14} {info.path}")
    print()

    # --- external tool output: triage context ---------------------------
    print(bold(cyan("[file output]")))
    print(run_external(["file", "-b", info.path]))
    print()

    if info.format == "ELF":
        r = info.raw
        print(bold(cyan("[ELF header]")))
        print(f"  e_type        : {ET_NAMES.get(r.get('e_type'), r.get('e_type'))}")
        print(f"  e_machine     : {MACHINE_NAMES.get(r.get('e_machine'), r.get('e_machine'))}")
        print(f"  e_phnum       : {r.get('e_phnum')} program headers")
        print(f"  e_shnum       : {r.get('e_shnum')} section headers")
        print(f"  e_phoff       : 0x{r.get('e_phoff', 0):x}")
        print(f"  e_shoff       : 0x{r.get('e_shoff', 0):x}")
        print()

        print(bold(cyan("[program headers — how the OS loader maps the file]")))
        print(f"  {'#':<3} {'type':<16} {'file off':<11} {'vaddr':<12} "
              f"{'filesz':<9} {'memsz':<9} flags align")
        for seg in info.segments:
            flags = "".join(["R" if seg.readable else "-",
                             "W" if seg.writable else "-",
                             "X" if seg.executable else "-"])
            mark = red("  <== W+X") if (seg.writable and seg.executable) else ""
            print(f"  {seg.index:<3} {seg.type_name:<16} 0x{seg.offset:<10x} "
                  f"0x{seg.vaddr:<11x} {seg.filesz:<9} {seg.memsz:<9} "
                  f"{flags:<6} {seg.align}{mark}")
        print()

        print(bold(cyan("[section headers — linking / inspection layout]")))
        print(f"  {'name':<20} {'type':<16} {'file off':<11} {'vaddr':<12} "
              f"{'size':<9} {'entropy':<8} flags")
        for sec in info.sections:
            ent = section_entropy(info.path, sec)
            ent_str = f"{ent:6.2f}" if ent >= 0 else "   n/a"
            flags = "".join(["W" if sec.writable else "-",
                             "A" if sec.flags & SHF_ALLOC else "-",
                             "X" if sec.executable else "-"])
            mark = red("  <== W+X") if (sec.writable and sec.executable) else ""
            print(f"  {_format_section_name(sec.name):<20} {sec.type_name:<16} "
                  f"0x{sec.offset:<10x} 0x{sec.vaddr:<11x} {sec.size:<9} "
                  f"{ent_str} {flags}{mark}")
        print()

        print(bold(cyan("[symbols / imports]")))
        print(f"  symbols parsed : {len(info.symbols)}")
        if info.imports:
            print("  imported functions (undefined dynamic symbols):")
            for imp in info.imports[:60]:
                print(f"    {imp.library:<24} {imp.function}")
            if len(info.imports) > 60:
                print(f"    ... and {len(info.imports) - 60} more (use --full)")
        else:
            print("  no dynamic imports parsed (statically linked or no .dynsym)")
        print()

    else:  # PE
        r = info.raw
        print(bold(cyan("[PE header]")))
        print(f"  e_lfanew        : 0x{r.get('e_lfanew', 0):x}")
        print(f"  machine         : 0x{r.get('machine', 0):x} ({info.arch})")
        print(f"  sections        : {r.get('num_sections')}")
        print(f"  opt magic       : 0x{r.get('opt_magic', 0):x} ({info.bits}-bit)")
        print(f"  image base      : 0x{r.get('image_base', 0):x}")
        print(f"  entry point     : 0x{info.entry:x}")
        print(f"  section align   : 0x{r.get('section_alignment', 0):x}")
        print(f"  file alignment  : 0x{r.get('file_alignment', 0):x}")
        print(f"  import dir RVA  : 0x{r.get('import_dir_rva', 0):x} "
              f"size={r.get('import_dir_size')}")
        print()

        print(bold(cyan("[section headers — RVA -> raw file offset mapping]")))
        print(f"  {'name':<16} {'vsize':<9} {'vaddr':<12} {'rawsz':<9} "
              f"{'ptr raw':<10} {'entropy':<8} characteristics")
        for sec in info.sections:
            ent = section_entropy(info.path, sec)
            ent_str = f"{ent:6.2f}" if ent >= 0 else "   n/a"
            chars = []
            fl = sec.flags
            if fl & SCN_CNT_CODE: chars.append("CODE")
            if fl & SCN_MEM_EXECUTE: chars.append("EXECUTE")
            if fl & SCN_MEM_READ: chars.append("READ")
            if fl & SCN_MEM_WRITE: chars.append("WRITE")
            char_str = "|".join(chars) if chars else "-"
            mark = red("  <== W+X") if (sec.writable and sec.executable) else ""
            print(f"  {_format_section_name(sec.name):<16} {sec.size:<9} "
                  f"0x{sec.vaddr:<11x} {sec.file_size:<9} 0x{sec.offset:<9x} "
                  f"{ent_str} {char_str}{mark}")
        print()

        print(bold(cyan("[imports — Import Directory Table / IAT]")))
        if info.imports:
            by_lib: dict[str, list[Import]] = {}
            for imp in info.imports:
                by_lib.setdefault(imp.library, []).append(imp)
            for lib, imps in by_lib.items():
                print(f"  {lib}:")
                for imp in imps[:40]:
                    disp = imp.function if imp.function else f"ordinal {imp.ordinal}"
                    print(f"    {disp}")
                if len(imps) > 40:
                    print(f"    ... and {len(imps) - 40} more (use --full)")
        else:
            print("  no imports parsed")
        print()

    # --- overlay / appended data ----------------------------------------
    if info.overlay_size:
        print(bold(cyan("[overlay / appended data]")))
        print(f"  overlay starts at file offset 0x{info.overlay_offset:x} "
              f"({info.overlay_size} bytes beyond declared headers/sections)")
    print()

    # --- suspicious strings ---------------------------------------------
    print(bold(cyan("[suspicious strings]")))
    if info.suspicious_strings:
        for s in info.suspicious_strings:
            print(f"  {red('!')} {s}")
    else:
        print("  " + green("no suspicious strings detected"))
    print()

    # --- anomalies ------------------------------------------------------
    print(bold(cyan("[triage anomalies / heuristics]")))
    if info.anomalies:
        for i, note in enumerate(info.anomalies, 1):
            print(f"  {i}. {red('!')} {note}")
    else:
        print("  " + green("no W^X, overlapping-range, or entry-point anomalies detected"))
    print()

    # --- verdict --------------------------------------------------------
    print(bold(cyan("[triage verdict]")))
    w_x = any("W+X" in n for n in info.anomalies)
    if w_x:
        print("  " + red("REVIEW: writable+executable memory present — "
                       "inspect before deeper reversing."))
    elif info.anomalies:
        print("  " + yellow("CAUTION: minor anomalies flagged — verify "
                            "context manually."))
    else:
        print("  " + green("CLEAN: no obvious structural anomalies from "
                           "static headers alone."))
    print(bold("=" * 72))


# ---------------------------------------------------------------------------
# Severity / verdict + JSON serialization
# ---------------------------------------------------------------------------

# Exit-code / severity contract, shared by the text report, JSON output and
# the process exit status so all three agree.
SEV_CLEAN = 0     # no obvious structural anomalies
SEV_CAUTION = 1   # minor anomalies flagged
SEV_REVIEW = 2    # W+X memory or other serious signal


def severity(info: BinaryInfo) -> int:
    """Return the triage severity (SEV_CLEAN / SEV_CAUTION / SEV_REVIEW)."""
    if any("W+X" in n for n in info.anomalies):
        return SEV_REVIEW
    if info.anomalies:
        return SEV_CAUTION
    return SEV_CLEAN


VERDICT_LABEL = {SEV_CLEAN: "CLEAN", SEV_CAUTION: "CAUTION", SEV_REVIEW: "REVIEW"}


def to_dict(info: BinaryInfo) -> dict:
    """Serialize a BinaryInfo into a stable, machine-readable dict for --json."""
    sev = severity(info)
    return {
        "path": info.path,
        "format": info.format,
        "arch": info.arch,
        "bits": info.bits,
        "endian": info.endian,
        "entry": info.entry,
        "file_output": run_external(["file", "-b", info.path]),
        "segments": [
            {
                "index": s.index,
                "type": s.type_name,
                "offset": s.offset,
                "vaddr": s.vaddr,
                "filesz": s.filesz,
                "memsz": s.memsz,
                "readable": s.readable,
                "writable": s.writable,
                "executable": s.executable,
            }
            for s in info.segments
        ],
        "sections": [
            {
                "name": s.name,
                "type": s.type_name,
                "offset": s.offset,
                "vaddr": s.vaddr,
                "size": s.size,
                "file_size": s.file_size,
                "writable": s.writable,
                "executable": s.executable,
                "entropy": (None if section_entropy(info.path, s) < 0
                            else round(section_entropy(info.path, s), 4)),
            }
            for s in info.sections
        ],
        "imports": [
            {"library": i.library, "function": i.function, "ordinal": i.ordinal}
            for i in info.imports
        ],
        "symbol_count": len(info.symbols),
        "overlay": (
            {"offset": info.overlay_offset, "size": info.overlay_size}
            if info.overlay_size else None
        ),
        "suspicious_strings": info.suspicious_strings,
        "anomalies": info.anomalies,
        "severity": sev,
        "verdict": VERDICT_LABEL[sev],
    }


# ---------------------------------------------------------------------------
# Loading / dispatch
# ---------------------------------------------------------------------------

def triage_file(path: str) -> BinaryInfo:
    """Parse a single ELF or PE file and run all heuristics on it.

    Raises ValueError for unrecognized formats and the usual OSError/EOFError
    for unreadable or truncated files.
    """
    with open(path, "rb") as f:
        head = f.read(4)
    if head[:4] == b"\x7fELF":
        info = parse_elf(path)
    elif head[:2] == b"MZ":
        info = parse_pe(path)
    else:
        raise ValueError("unrecognized format (not ELF or PE)")

    detect_overlay(info, path)
    info.suspicious_strings = scan_suspicious_strings(path)
    return info


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _want_color(mode: str) -> bool:
    """Resolve the color mode. 'auto' honors NO_COLOR and a non-TTY stdout."""
    if mode == "always":
        return True
    if mode == "never":
        return False
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="bin-triage",
        description="Fast ELF/PE structural triage tool (prints file output, "
                    "headers, imports, entropy, overlay, and suspicious strings).")
    p.add_argument("binary", nargs="+",
                   help="path(s) to ELF or PE binaries to triage")
    p.add_argument("--full", action="store_true",
                   help="show complete import lists (no truncation)")
    p.add_argument("--json", action="store_true",
                   help="emit machine-readable JSON instead of the text report")
    p.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                   help="colorize text output (default: auto)")
    p.add_argument("--no-color", action="store_true",
                   help="alias for --color=never")
    p.add_argument("--version", action="version",
                   version=f"%(prog)s {__version__}")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    global COLOR
    args = build_parser().parse_args(argv)
    COLOR = False if args.no_color else _want_color(args.color)

    worst = SEV_CLEAN
    had_error = False
    results = []

    for path in args.binary:
        if not os.path.isfile(path):
            print(red(f"error: not a file: {path}"), file=sys.stderr)
            had_error = True
            continue
        try:
            info = triage_file(path)
        except (EOFError, ValueError, OSError) as exc:
            print(red(f"error: {path}: {exc}"), file=sys.stderr)
            had_error = True
            continue

        worst = max(worst, severity(info))
        if args.json:
            results.append(to_dict(info))
        else:
            print_report(info, args.full)

    if args.json:
        payload = results[0] if len(results) == 1 else results
        print(json.dumps(payload, indent=2))

    # Exit status: a hard error always wins; otherwise the worst severity seen.
    if had_error and worst < SEV_CAUTION:
        return SEV_REVIEW
    return worst


if __name__ == "__main__":
    sys.exit(main())
