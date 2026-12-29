"""Tests for bin_triage.

Run with: python -m pytest   (or just: python tests/test_triage.py)

The ELF tests triage a real system binary (/bin/ls or this interpreter);
the PE tests use a hand-crafted in-memory fixture, so no network or external
sample is needed.
"""

import io
import json
import os
import sys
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


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
