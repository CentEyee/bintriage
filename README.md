<p align="center">
  <h1 align="center">🔍 bin_triage</h1>
  <p align="center">
    <b>Fast terminal triage for ELF & PE binaries</b><br>
    Structural facts in milliseconds — before you open Ghidra, IDA, or Binary Ninja.
  </p>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/language-Python%203-blue?logo=python" />
  <img src="https://img.shields.io/badge/format-ELF%20%7C%20PE-green" />
  <img src="https://img.shields.io/badge/dependency-stdlib-lightgrey" />
  <img src="https://img.shields.io/badge/speed-ms-brightgreen" />
</p>

---

## What it does

`bin_triage` parses an executable's raw bytes and prints the structural facts you
actually need during initial triage — W^X segments, imports, section entropy,
overlays, suspicious strings, and `file` output — in ~70 ms.

No emulation, no flow analysis, no heavy disassembler startup. Just headers,
virtual addresses, and triage signals.

## Features

| Feature | ELF | PE | What it tells you |
|---------|:---:|:--:|-------------------|
| Magic & arch validation | ✅ | ✅ | 32/64-bit, endianness, target machine |
| Segments / sections | ✅ | ✅ | Loader mapping vs. linking layout |
| Symbol & import resolution | ✅ | ✅ | `.dynsym`/`.dynstr` or Import Directory + IAT |
| Section entropy | ✅ | ✅ | High entropy ≈ packing/encryption |
| Writable + executable (W^X) | ✅ | ✅ | Classic shellcode / JIT / staging signal |
| Non-standard section names | ✅ | ✅ | Possible packing or obfuscation |
| Entry-point sanity | ✅ | ✅ | Zero or out-of-range entry point |
| Overlapping ranges | ✅ | ✅ | Segment↔segment / section↔section |
| Overlay / appended data | ✅ | ✅ | Bytes beyond declared headers/sections |
| Suspicious strings | ✅ | ✅ | URLs, IPs, `cmd.exe`, `powershell`, `VirtualAlloc`, … |
| `file` command output | ✅ | ✅ | Instant file-type context |
| Severity exit codes | ✅ | ✅ | `0` clean / `1` caution / `2` review |

## Quick start

```bash
# Triage an ELF binary
python3 triage.py /bin/ls

# Triage a Windows PE in Downloads
python3 triage.py ~/Downloads/malware.exe --no-color

# See complete import lists (no truncation)
python3 triage.py suspicious.bin --full
```

### Exit codes (great for scripting)

```bash
python3 triage.py binary.exe
echo $?
# 0 = CLEAN      → no obvious structural anomalies
# 1 = CAUTION    → minor anomalies flagged
# 2 = REVIEW     → W+X memory or other serious signals
```

## Example output

```
$ python3 triage.py /bin/ls --no-color
========================================================================
bin_triage — ls
========================================================================
format:        ELF  64-bit  little-endian
architecture:  x86-64
entry point:   0x5620
path:          /bin/ls

[file output]
ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped

[section headers — linking / inspection layout]
  name           type           file off    vaddr        size      entropy  flags
  .text          SHT_PROGBITS   0x3040      0x3040       106291    6.28     -AX
  .data          SHT_PROGBITS   0x28000     0x28000        608     2.13     WA-
  .bss           SHT_NOBITS     0x28260     0x28260        4888     n/a      WA-

[symbols / imports]
  imported functions (undefined dynamic symbols):
    (dynamic)                getenv
    (dynamic)                free
    (dynamic)                getopt_long
    ...

[suspicious strings]
  no suspicious strings detected

[triage anomalies / heuristics]
  no W^X, overlapping-range, or entry-point anomalies detected

[triage verdict]
  CLEAN: no obvious structural anomalies from static headers alone.
========================================================================
```

And when something's wrong:

```
[triage anomalies / heuristics]
  1. ! W+X section '.data': vaddr=0x2000 size=100 (potential shellcode / JIT / staging area)
  2. ! overlay data present: 43 bytes appended at file offset 0x564
  3. ! high-entropy section '.text': 7.83 bits/byte (possible packing or encryption)

[triage verdict]
  REVIEW: writable+executable memory present — inspect before deeper reversing.
```

## Requirements

- Python 3 (3.8+)
- Standard library only — no `pyelftools`, `pefile`, `capstone`, etc.
- `file` command (optional; report degrades gracefully if missing)

## Limitations (by design)

- **Static headers only** — no emulation, flow control, unpacking, or signature scanning.
- PE import walk follows the Import Directory Table; manually resolved APIs are invisible.
- Overlap reporting skips section↔segment containment (normal loader behavior).

This tool is intentionally narrow: map bytes → headers → virtual addresses → anomaly signals, print them, and get out of the way.

## Files

| File | Purpose |
|------|---------|
| `triage.py` | The triage tool |
| `gen_pe.py` | Generates a minimal hand-crafted PE32+ test fixture (`fixture.exe`) |
| `README.md` | This file |

---

<p align="center">
  <b>Fast. Stdlib-only. Triage-first.</b> 🚀
</p>