#!/usr/bin/env python3
"""Generates a minimal, hand-crafted PE32+ (x64) binary for testing triage.py.

Layout (all values are file offsets unless noted):
  0x000-0x080   DOS header + stub   (e_lfanew -> 0x100)
  0x100         "PE\0\0" signature
  0x104         COFF header (20 bytes)
  0x118         Optional header PE32+ (240 bytes + 128 bytes of data dirs)
  0x1f8         Section headers (2 x 40 bytes)
  0x400         .text raw data (endbr64; ret)
  0x500         .data raw data: import directory / ILT / IAT / name strings

The .data section is marked WRITE | EXECUTE so triage.py should flag W+X.
This file will not execute on Linux; it is a parser fixture only.
"""

import struct


def build_pe() -> bytes:
    """Return the bytes of a minimal PE32+ fixture with a W+X .data section."""
    FA = 0x200          # file alignment
    SA = 0x1000         # section alignment

    # ---------- section contents ----------
    text_code = bytes([0xF3, 0x0F, 0x1E, 0xFA, 0xC3])  # endbr64; ret

    # Import-by-name entry: hint(2) + name
    dll_name = b"KERNEL32.DLL\0"
    func_name = b"\x00\x00GetStdHandle\0"  # hint=0

    # File layout inside .data (VA 0x2000 == file offset 0x500); all RVAs
    # are computed from offsets so descriptors and tables agree.
    base_rva = 0x2000
    dll_rva = base_rva + 40          # after descriptor + null terminator
    ilt_rva = dll_rva + len(dll_name)
    iat_rva = ilt_rva + 16
    iname_rva = iat_rva + 16         # import-by-name: hint(2) + name\0

    import_dir = struct.pack("<IIIII",
                             ilt_rva, 0, 0, dll_rva, iat_rva) + b"\x00" * 20
    ilt = struct.pack("<Q", iname_rva) + b"\x00" * 8   # one import-by-name + end
    iat = struct.pack("<Q", iname_rva) + b"\x00" * 8   # mirror of ILT

    data_section = import_dir + dll_name + ilt + iat + func_name

    # ---------- headers ----------
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3c, 0x100)  # e_lfanew

    pe = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH",
                       0x8664,      # Machine = AMD64
                       2,           # NumberOfSections
                       0,           # TimeDateStamp
                       0, 0,        # PointerToSymbolTable, NumberOfSymbols
                       240 + 128,   # SizeOfOptionalHeader
                       0)           # Characteristics

    opt = bytearray(240 + 128)  # fixed part + 16 data directories
    struct.pack_into("<H", opt, 0, 0x20b)         # Magic = PE32+
    opt[2] = 2  # MajorLinkerVersion
    struct.pack_into("<IIII", opt, 4, 0x1000, 0x1000, 0, 0x1000)  # sizes + entry
    struct.pack_into("<I", opt, 20, 0x1000)       # BaseOfCode
    struct.pack_into("<Q", opt, 24, 0x140000000)  # ImageBase
    struct.pack_into("<II", opt, 32, SA, FA)      # SectionAlignment, FileAlignment
    struct.pack_into("<II", opt, 56, 0x3000, 0x400)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", opt, 68, 3)            # Subsystem = CUI
    struct.pack_into("<QQQQ", opt, 72, 0x1000, 0x1000, 0x1000, 0x1000)  # stack/heap
    struct.pack_into("<I", opt, 108, 16)          # NumberOfRvaAndSizes
    # Data directories start at opt offset 112 (PE32+); index 1 = Import Directory
    struct.pack_into("<II", opt, 112 + 1 * 8, 0x2000, len(data_section))

    sec_text = struct.pack("<8sIIIIIIHHI",
                           b".text", len(text_code), 0x1000, len(text_code),
                           0x400, 0, 0, 0, 0, 0x60000020)  # CODE|EXECUTE|READ
    sec_data = struct.pack("<8sIIIIIIHHI",
                           b".data", len(data_section), 0x2000,
                           len(data_section), 0x500, 0, 0, 0, 0,
                           0xa0000000)  # WRITE|EXECUTE  <- W+X

    buf = bytearray()
    buf += dos
    buf += b"\x00" * (0x100 - len(buf))        # pad DOS stub area
    buf += pe + coff + opt + sec_text + sec_data
    buf += b"\x00" * (0x400 - len(buf))
    buf += text_code
    buf += b"\x00" * (0x500 - len(buf))
    buf += data_section
    return bytes(buf)


if __name__ == "__main__":
    data = build_pe()
    with open("fixture.exe", "wb") as f:
        f.write(data)
    print("wrote fixture.exe:", len(data), "bytes")
