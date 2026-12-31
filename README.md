<p align="center">
  <h1 align="center">🔍 bin_triage</h1>
  <p align="center">
    <b>Fast structural triage for ELF &amp; PE binaries</b><br>
    The facts you need in milliseconds — before you open Ghidra, IDA, or Binary Ninja.
  </p>
</p>

<p align="center">
  <a href="https://github.com/CentEyee/bintriage/actions/workflows/ci.yml"><img src="https://github.com/CentEyee/bintriage/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.8+-blue?logo=python&logoColor=white" alt="Python 3.8+">
  <img src="https://img.shields.io/badge/dependencies-stdlib%20only-lightgrey" alt="stdlib only">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT">
</p>

---

`bin_triage` parses a binary's raw bytes and prints the structural facts that
matter during first-look triage — W^X memory, imports, section entropy, overlays,
suspicious strings, and anomaly heuristics — in **~70 ms**. No emulation, no flow
analysis, no heavy disassembler startup. Just headers → virtual addresses →
signals, then it gets out of your way.

It's **pure Python standard library** — no `pyelftools`, `pefile`, or `capstone` —
so it installs in one line and runs anywhere Python does.

## Install

```bash
pipx install git+https://github.com/CentEyee/bintriage      # recommended (isolated)
# or
pip install git+https://github.com/CentEyee/bintriage
```

Then:

```bash
bin-triage /bin/ls
bin-triage suspicious.exe --full
```

No install? Run it straight from a clone:

```bash
git clone https://github.com/CentEyee/bintriage && cd bintriage
python3 triage.py /bin/ls
```

## Why use it

- **Instant.** Headers and signals in milliseconds — triage 500 samples in a loop
  without waiting on a disassembler.
- **Scriptable.** `--json` emits a stable schema you can pipe to `jq`, diff, or gate
  CI on. Exit codes encode severity (`0`/`1`/`2`).
- **Zero dependencies.** Stdlib only. Drops into any box, container, or CI runner.
- **Honest scope.** It tells you *what the headers say*, flags what looks off, and
  points you at the right heavier tool — it doesn't pretend to unpack or emulate.

## `--json` — built for pipelines

```bash
# Is anything in this directory writable+executable?
for f in ./samples/*; do
  bin-triage "$f" --json | jq -r 'select(.severity==2) | "\(.verdict)\t\(.path)"'
done

# Pull every imported API across a sample
bin-triage sample.exe --json | jq -r '.imports[] | "\(.library)\t\(if .function == "" then "#\(.ordinal)" else .function end)"'

# Gate a build: fail if the artifact has W+X memory
bin-triage ./build/app --json | jq -e '.severity < 2' >/dev/null
```

Each record contains `path`, `format`, `arch`, `bits`, `endian`, `entry`, `segments`,
`sections` (with per-section `entropy`), `imports`, `overlay`, `suspicious_strings`,
`anomalies`, and a stable `severity` + `verdict`. One path → one object; multiple
paths → always a JSON array. Errors go to stderr.

## Features

| Feature | ELF | PE | What it tells you |
|---------|:---:|:--:|-------------------|
| Magic &amp; arch validation | ✅ | ✅ | 32/64-bit, endianness, target machine |
| Segments / sections | ✅ | ✅ | Loader mapping vs. linking layout |
| Symbol &amp; import resolution | ✅ | ✅ | `.dynsym` (or `PT_DYNAMIC` if sections are stripped), Import Directory + IAT |
| Section entropy | ✅ | ✅ | High entropy ≈ packing/encryption |
| Writable + executable (W^X) | ✅ | ✅ | Classic shellcode / JIT / staging signal |
| Non-standard section names | ✅ | ✅ | Possible packing or obfuscation |
| Entry-point sanity | ✅ | ✅ | Missing (programs only) or out-of-range entry point |
| Overlapping ranges | ✅ | ✅ | Segment↔segment / section↔section |
| Overlay / appended data | ✅ | ✅ | Bytes beyond declared headers/sections (signatures excluded) |
| Suspicious strings | ✅ | ✅ | ASCII and UTF-16: URLs, IPs, `cmd.exe`, `powershell`, `VirtualAlloc`, … |
| `file` command output | ✅ | ✅ | Instant file-type context |
| JSON output | ✅ | ✅ | `--json` for automation |
| Severity exit codes | ✅ | ✅ | `0` clean / `1` caution / `2` review |

## Exit codes (great for scripting)

```bash
bin-triage binary.exe; echo $?
# 0 = CLEAN      → no obvious structural anomalies
# 1 = CAUTION    → minor anomalies flagged
# 2 = REVIEW     → W+X memory or other serious signal (or a hard error)
```

With multiple files, the exit code is the worst severity seen; any error gives `2`.

## Example output

Trimmed for length:

```
$ bin-triage /bin/ls
========================================================================
bin_triage — ls
========================================================================
format:        ELF  64-bit  little-endian
architecture:  x86-64
entry point:   0x5620
path:          /bin/ls

[section headers — linking / inspection layout]
  name           type           file off    vaddr        size      entropy  flags
  .text          SHT_PROGBITS   0x3040      0x3040       106291    6.30     -AX
  .data          SHT_PROGBITS   0x28000     0x28000        608     1.45     WA-
  ...

[triage verdict]
  CLEAN: no obvious structural anomalies from static headers alone.
========================================================================
```

When something's wrong (illustrative):

```
[triage anomalies / heuristics]
  1. ! W+X section '.data': vaddr=0x2000 size=100 (potential shellcode / JIT / staging area)
  2. ! overlay data present: 43 bytes appended at file offset 0x564
  3. ! high-entropy section '.text': 7.83 bits/byte (possible packing or encryption)

[triage verdict]
  REVIEW: writable+executable memory present — inspect before deeper reversing.
```

## Options

```
bin-triage BINARY [BINARY ...] [--full] [--json]
                  [--color {auto,always,never}] [--no-color] [--version]

--full     show complete import and string lists (no truncation)
--json     machine-readable JSON instead of the text report
--color    colorize text output (auto honors NO_COLOR and non-TTY stdout)
```

## Requirements

- Python 3.8+
- Standard library only
- `file` command (optional; the report degrades gracefully if it's missing)

## Limitations (by design)

- **Static headers only** — no emulation, flow control, unpacking, or signatures.
- **CLEAN does not mean safe** — it only means nothing in the headers looked unusual.
- ELF files without section headers get no entropy check.
- Strings are scanned in the first 50 MB of the file only.
- PE import walk follows the Import Directory Table; manually resolved APIs are invisible.
- Overlap reporting skips section↔segment containment (normal loader behavior).

This tool is intentionally narrow: map bytes → headers → virtual addresses →
anomaly signals, print them, and get out of the way.

## Development

```bash
git clone https://github.com/CentEyee/bintriage && cd bintriage
pip install -e .
pip install pytest && pytest
```

Contributions welcome — see [CHANGELOG.md](CHANGELOG.md) for what's landed. Good
first additions: Mach-O support, more packer signatures, and richer `--json` fields.

## License

[MIT](LICENSE) © CentEyee

---

<p align="center">
  <b>Fast. Stdlib-only. Triage-first.</b> 🚀
</p>
