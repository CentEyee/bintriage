"""Tests for bin_triage.

Run with: python -m pytest   (or just: python tests/test_triage.py)

The ELF tests triage a real system binary (/bin/ls or this interpreter);
the PE tests use a hand-crafted in-memory fixture, so no network or external
sample is needed.
"""

import io
import json
import os
import struct
import sys
import time
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

import pytest

from bin_triage import core
from gen_pe import build_pe


# --------------------------------------------------------------------------
# Fixtures
# --------------------------------------------------------------------------

def _an_elf() -> str:
    """Path to some ELF we can read on this machine."""
    for cand in ("/bin/ls", "/usr/bin/ls", sys.executable):
        if cand and os.path.isfile(cand):
            with open(cand, "rb") as f:
                if f.read(4) == b"\x7fELF":
                    return cand
    pytest.skip("no ELF binary available on this platform")


@pytest.fixture
def pe_path(tmp_path):
    p = tmp_path / "fixture.exe"
    p.write_bytes(build_pe())
    return str(p)


# --------------------------------------------------------------------------
# ELF parsing
# --------------------------------------------------------------------------

def test_elf_parses_basic_fields():
    info = core.triage_file(_an_elf())
    assert info.format == "ELF"
    assert info.bits in (32, 64)
    assert info.endian in ("little-endian", "big-endian")
    assert info.entry >= 0
    assert info.segments or info.sections


def test_elf_severity_is_valid():
    info = core.triage_file(_an_elf())
    assert core.severity(info) in (core.SEV_CLEAN, core.SEV_CAUTION, core.SEV_REVIEW)


# --------------------------------------------------------------------------
# PE parsing + the W+X heuristic
# --------------------------------------------------------------------------

def test_pe_parses_and_flags_wx(pe_path):
    info = core.triage_file(pe_path)
    assert info.format == "PE"
    assert info.bits == 64
    assert info.arch == "AMD64"
    # The fixture's .data is WRITE|EXECUTE, so it must trip the W+X heuristic.
    assert any("W+X" in a for a in info.anomalies)
    assert core.severity(info) == core.SEV_REVIEW


def test_pe_imports_resolved(pe_path):
    info = core.triage_file(pe_path)
    funcs = {imp.function for imp in info.imports}
    assert "GetStdHandle" in funcs
    assert any(imp.library.upper() == "KERNEL32.DLL" for imp in info.imports)


# --------------------------------------------------------------------------
# Format detection / error handling
# --------------------------------------------------------------------------

def test_unrecognized_format_raises(tmp_path):
    p = tmp_path / "junk.bin"
    p.write_bytes(b"not a binary at all" * 10)
    with pytest.raises(ValueError):
        core.triage_file(str(p))


def test_entropy_bounds():
    assert core.shannon_entropy(b"") == 0.0
    assert core.shannon_entropy(b"\x00" * 1000) == 0.0
    assert core.shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


# --------------------------------------------------------------------------
# JSON output contract
# --------------------------------------------------------------------------

def test_json_output_is_valid_and_stable(pe_path):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = core.main([pe_path, "--json"])
    assert rc == core.SEV_REVIEW  # W+X fixture
    doc = json.loads(buf.getvalue())
    for key in ("path", "format", "arch", "severity", "verdict",
                "sections", "imports", "anomalies"):
        assert key in doc
    assert doc["format"] == "PE"
    assert doc["verdict"] == "REVIEW"
    assert isinstance(doc["sections"], list)


def test_json_multiple_files_is_a_list(pe_path):
    buf = io.StringIO()
    with redirect_stdout(buf):
        core.main([pe_path, _an_elf(), "--json"])
    doc = json.loads(buf.getvalue())
    assert isinstance(doc, list)
    assert len(doc) == 2


# --------------------------------------------------------------------------
# Exit codes
# --------------------------------------------------------------------------

def test_exit_code_missing_file():
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = core.main(["/no/such/file/anywhere", "--no-color"])
    assert rc == core.SEV_REVIEW  # a hard error maps to the strongest signal


def test_text_report_runs(pe_path):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = core.main([pe_path, "--no-color"])
    out = buf.getvalue()
    assert "bin_triage" in out
    assert "REVIEW" in out
    assert rc == core.SEV_REVIEW


# --------------------------------------------------------------------------
# Regressions
# --------------------------------------------------------------------------

SEC_DATA = 0x118 + 368 + 40       # fixture's .data section header
IMPORT_DIR = 0x118 + 112 + 8      # fixture's import data directory


def _run(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = core.main(list(argv))
    return rc, buf.getvalue()


def _patched_pe(tmp_path, *patches, tail=b""):
    data = bytearray(build_pe())
    for fmt, off, *vals in patches:
        struct.pack_into(fmt, data, off, *vals)
    p = tmp_path / "patched.exe"
    p.write_bytes(bytes(data) + tail)
    return str(p)


def _build_elf(bits, names, sections=True, hash_kind="sysv", tail=b""):
    """A tiny ELF importing `names`, optionally without section headers."""
    wide = bits == 64
    ehsize, phsize, shsize = (64, 56, 64) if wide else (52, 32, 40)
    strtab, syms = b"\0", bytes(24 if wide else 16)
    for n in names:
        syms += (struct.pack("<IBBHQQ", len(strtab), 18, 0, 0, 0, 0) if wide
                 else struct.pack("<IIIBBH", len(strtab), 0, 0, 18, 0, 0))
        strtab += n.encode() + b"\0"
    count = len(names) + 1
    if hash_kind == "sysv":
        tag, table = 4, struct.pack("<2I", 1, count) + bytes(4 * (1 + count))
    else:  # GNU hash with one empty bucket: every symbol is undefined
        tag = 0x6ffffef5
        table = struct.pack("<4I", 1, count, 1, 0) + bytes(bits // 8 + 4)

    sym_off = ehsize + 2 * phsize
    str_off = sym_off + len(syms)
    hash_off = str_off + len(strtab)
    dyn_off = hash_off + len(table)
    dyn = b"".join(struct.pack("<qQ" if wide else "<iI", t, v) for t, v in
                   [(5, str_off), (6, sym_off), (10, len(strtab)),
                    (tag, hash_off), (0, 0)])
    shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0"
    shstr_off = dyn_off + len(dyn)
    sh_off = shstr_off + len(shstr)

    def ph(kind, off, size):
        if wide:
            return struct.pack("<IIQQQQQQ", kind, 5, off, off, off, size, size, 1)
        return struct.pack("<8I", kind, off, off, off, size, size, 5, 1)

    def sh(name, kind, flags, off, size):
        return struct.pack("<IIQQQQIIQQ" if wide else "<10I", name, kind, flags,
                           off, off, size, 0, 0, 1, 0)

    head = b"\x7fELF" + bytes([2 if wide else 1, 1, 1]) + bytes(9)
    head += struct.pack("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH",
                        3, 0x3e if wide else 3, 1, sym_off, ehsize,
                        sh_off if sections else 0, 0, ehsize, phsize, 2,
                        shsize, 4 if sections else 0, 3 if sections else 0)
    body = (head + ph(1, 0, sh_off) + ph(2, dyn_off, len(dyn))
            + syms + strtab + table + dyn + shstr)
    if sections:
        body += (bytes(shsize) + sh(1, 11, 2, sym_off, len(syms))
                 + sh(9, 3, 2, str_off, len(strtab))
                 + sh(17, 3, 0, shstr_off, len(shstr)))
    return body + tail


@pytest.mark.parametrize("bits", [32, 64])
@pytest.mark.parametrize("sections, hash_kind",
                         [(True, "sysv"), (False, "sysv"), (False, "gnu")])
def test_elf_imports(tmp_path, bits, sections, hash_kind):
    p = tmp_path / "a.elf"
    p.write_bytes(_build_elf(bits, ["puts", "exit"], sections, hash_kind))
    info = core.triage_file(str(p))
    assert [i.function for i in info.imports] == ["puts", "exit"]


def test_full_lists_every_elf_import(tmp_path):
    p = tmp_path / "a.elf"
    p.write_bytes(_build_elf(64, [f"func_{i:03}" for i in range(80)]))
    _, short = _run(str(p), "--no-color")
    _, full = _run(str(p), "--no-color", "--full")
    assert "func_079" not in short and "20 more" in short
    assert "func_079" in full and "use --full" not in full


def test_full_lists_every_pe_import(pe_path, capsys):
    info = core.triage_file(pe_path)
    info.imports = [core.Import("X.DLL", f"func_{i:03}") for i in range(50)]
    core.print_report(info, False)
    short = capsys.readouterr().out
    core.print_report(info, True)
    full = capsys.readouterr().out
    assert "func_049" not in short and "10 more" in short
    assert "func_049" in full and "use --full" not in full


def test_pe_overlay_found_despite_uninitialized_section(tmp_path):
    path = _patched_pe(tmp_path, ("<II", IMPORT_DIR, 0, 0),
                       ("<I", SEC_DATA + 8, 0x100000),    # VirtualSize
                       ("<II", SEC_DATA + 16, 0, 0),      # no raw data
                       tail=b"OVERLAY" * 50)
    info = core.triage_file(path)
    assert info.sections[1].file_size == 0
    assert info.overlay_offset + info.overlay_size == os.path.getsize(path)
    assert info.overlay_size >= 350


def test_pe_overlapping_sections_flagged(tmp_path, pe_path):
    path = _patched_pe(tmp_path, ("<II", IMPORT_DIR, 0, 0),
                       ("<I", SEC_DATA + 12, 0x1000))
    assert any("overlapping virtual" in a for a in core.triage_file(path).anomalies)
    assert not any("overlapping" in a for a in core.triage_file(pe_path).anomalies)


def test_tbss_is_not_an_overlap():
    def overlaps(name, flags):
        info = core.BinaryInfo("", "ELF", "x86-64", 64, "little-endian", 0x1000)
        info.sections = [
            core.Section(name, "SHT_NOBITS", 0, 0x2000, 16, 0, flags, 0),
            core.Section(".init_array", "SHT_INIT_ARRAY", 0, 0x2000, 8, 0, 0x3, 0),
        ]
        core.analyze(info)
        return any("overlapping" in a for a in info.anomalies)

    assert not overlaps(".tbss", 0x403)
    assert overlaps(".bss", 0x3)  # a genuine overlap is still reported


def test_section_flags_follow_the_format():
    def sec(flags, fmt):
        return core.Section("x", "", 0, 0, 1, 1, flags, 0, fmt)
    assert not sec(0x80000000, "ELF").writable     # SHF_EXCLUDE
    assert not sec(0x20000000, "ELF").executable
    assert not sec(0x40000005, "PE").writable
    assert not sec(0x40000005, "PE").executable
    assert sec(0x1, "ELF").writable and sec(0x4, "ELF").executable
    assert sec(0x80000000, "PE").writable and sec(0x20000000, "PE").executable


@pytest.mark.parametrize("machine, name", [
    (0xaa64, "ARM64"), (0x1c4, "ARM Thumb-2"), (0x1c0, "ARM"),
    (0x5064, "RISC-V 64"), (0x14c, "i386")])
def test_pe_machine_names(tmp_path, machine, name):
    path = _patched_pe(tmp_path, ("<H", 0x104, machine))
    assert core.triage_file(path).arch == name


@pytest.mark.parametrize("kind, name", [
    (19, "SHT_RELR"), (0x6ffffff6, "SHT_GNU_HASH"),
    (0x6ffffffd, "SHT_GNU_VERDEF"), (0x6ffffffe, "SHT_GNU_VERNEED"),
    (0x6fffffff, "SHT_GNU_VERSYM")])
def test_elf_section_type_names(tmp_path, kind, name):
    data = bytearray(_build_elf(64, ["puts"]))
    struct.pack_into("<I", data, len(data) - 64 + 4, kind)
    p = tmp_path / "a.elf"
    p.write_bytes(bytes(data))
    assert core.triage_file(str(p)).sections[-1].type_name == name


def test_error_outranks_caution(tmp_path):
    p = tmp_path / "a.elf"
    p.write_bytes(_build_elf(64, ["puts"], tail=b"extra"))
    assert _run(str(p), "--json")[0] == core.SEV_CAUTION
    assert _run(str(p), "/no/such/file", "--json")[0] == core.SEV_REVIEW


def test_json_shape_depends_on_request(pe_path):
    assert isinstance(json.loads(_run(pe_path, "--json")[1]), dict)
    mixed = json.loads(_run(pe_path, "/no/such/file", "--json")[1])
    assert isinstance(mixed, list) and len(mixed) == 1
    assert _run("/no/such/file", "--json")[1] == ""


def _write(tmp_path, data, name="sample"):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


@pytest.mark.parametrize("fmt", ["elf", "pe"])
def test_control_characters_never_reach_the_terminal(tmp_path, fmt):
    if fmt == "elf":
        path = _write(tmp_path, _build_elf(64, ["\x1b]0;pwned\x07\x1b[2J"]))
    else:
        path = _patched_pe(tmp_path, ("8s", SEC_DATA, b"\x1b[2J.a1"))
    out = _run(path, "--color=never")[1]
    assert "\x1b" not in out and "\x07" not in out
    assert "\\x1b" in out


def test_zero_entry_point_only_flagged_for_programs(tmp_path):
    def flagged(path):
        return any("entry point is 0x0" in a for a in core.triage_file(path).anomalies)
    elf = bytearray(_build_elf(64, ["puts"]))
    struct.pack_into("<Q", elf, 24, 0)
    assert not flagged(_write(tmp_path, elf))           # shared library
    struct.pack_into("<H", elf, 16, 2)
    assert flagged(_write(tmp_path, elf))               # ET_EXEC
    entry, chars = 0x118 + 16, 0x104 + 18
    assert flagged(_patched_pe(tmp_path, ("<I", entry, 0)))
    assert not flagged(_patched_pe(tmp_path, ("<I", entry, 0), ("<H", chars, 0x2000)))


def test_signature_is_not_an_overlay(tmp_path):
    size = len(build_pe())
    pad = -size % 8
    cert = ("<II", 0x118 + 112 + 4 * 8, size + pad, 64)
    signed = bytes(pad + 64)
    assert core.triage_file(_patched_pe(tmp_path, cert, tail=signed)).overlay_size == 0
    info = core.triage_file(_patched_pe(tmp_path, cert, tail=signed + b"extra"))
    assert info.overlay_size == 5


def test_strings_wide_ips_and_no_silent_cap(tmp_path):
    data = (b"\0" + "run powershell".encode("utf-16le") + b"\0\0host 10.0.0.255\0"
            b"ver 999.888.777.666\0ver 1.2.3.4.5\0"
            + b"".join(b"http://h%03d/\0" % i for i in range(80)))
    path = _patched_pe(tmp_path, tail=data)
    found = core.triage_file(path).suspicious_strings
    assert "run powershell" in found and "host 10.0.0.255" in found
    assert not any(s.startswith("ver ") for s in found)
    assert "http://h079/" in found
    assert "more (use --full)" in _run(path, "--no-color")[1]
    assert "http://h079/" in _run(path, "--no-color", "--full")[1]


def test_corrupt_tables_still_give_a_report(tmp_path):
    pe = core.triage_file(_patched_pe(tmp_path, ("<I", 0x118 + 108, 0xffffffff)))
    assert pe.imports                                   # NumberOfRvaAndSizes lies
    pe = core.triage_file(_write(tmp_path, build_pe()[:0x510]))
    assert any("import table" in a for a in pe.anomalies)
    elf = bytearray(_build_elf(64, ["puts"]))
    struct.pack_into("<Q", elf, 40, 2 ** 64 - 1)        # e_shoff
    info = core.triage_file(_write(tmp_path, elf))
    assert any("section header" in a for a in info.anomalies)
    assert [i.function for i in info.imports] == ["puts"]
    elf = bytearray(_build_elf(64, ["puts"]))
    for sec in (1, 2, 3):                               # absurd sizes
        struct.pack_into("<Q", elf, len(elf) - 64 * (4 - sec) + 32, 2 ** 63)
    assert _run(_write(tmp_path, elf), "--json")[0] in (0, 1)


def test_crafted_tables_cannot_hang(tmp_path):
    start = time.time()
    # 3000 DLL entries all sharing one 3000-entry thunk table = 9M imports
    n, rva = 3000, 0x2000
    thunks = rva + 20 * (n + 1)
    body = (struct.pack("<IIIII", thunks, 0, 0, thunks, 0) * n + bytes(20)
            + struct.pack("<Q", (1 << 63) | 1) * n + bytes(8))
    pe = bytearray(build_pe()[:0x500]) + body
    struct.pack_into("<I", pe, SEC_DATA + 8, len(body))
    struct.pack_into("<I", pe, SEC_DATA + 16, len(body))
    info = core.triage_file(_write(tmp_path, pe))
    assert len(info.imports) == core.MAX_IMPORTS
    # 20000 sections that all cover the whole file
    elf = bytearray(_build_elf(64, ["puts"], sections=False))
    off, count = len(elf), 20000
    struct.pack_into("<Q", elf, 40, off)
    struct.pack_into("<HHH", elf, 58, 64, count, 0)
    size = off + 64 * count
    elf += struct.pack("<IIQQQQIIQQ", 0, 1, 2, 0x1000, 0, size, 0, 0, 1, 0) * count
    info = core.triage_file(_write(tmp_path, elf))
    assert len(info.anomalies) < 3 * core.MAX_OVERLAPS
    assert time.time() - start < 20


def test_file_command_gets_dash_paths_safely(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _write(tmp_path, build_pe(), "-x")
    seen = []
    monkeypatch.setattr(core, "run_external", lambda cmd: seen.append(cmd) or "")
    core.to_dict(core.triage_file("-x"))
    assert seen == [["file", "-b", "--", "-x"]]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
