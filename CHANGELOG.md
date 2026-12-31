# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- ELF imports are recovered via `PT_DYNAMIC` when section headers are missing.
- Suspicious strings now include UTF-16 ("wide") strings.

### Security
- Control characters in names from the analyzed file are escaped, so a malicious
  binary can no longer send escape sequences to the terminal.
- Crafted import, section and size fields can no longer cause hangs or huge output.

### Fixed
- Shared libraries, object files and DLLs without an entry point are not flagged.
- Authenticode signatures are no longer reported as overlay data.
- Corrupt section or import tables no longer abort the whole report.
- More than 50 suspicious strings were silently dropped; impossible IP addresses
  are no longer matched.
- Paths starting with `-` were passed to `file` as options.
- 32-bit ELF symbols and imports were not parsed correctly.
- `--full` had no effect.
- PE sections without raw data (e.g. `.bss`) could hide appended overlay data.
- Overlapping PE sections were never reported.
- `.tbss` no longer triggers a false overlap warning.
- ELF and PE section permission flags are no longer mixed up.
- Wrong or missing names for PE machines and ELF section/segment types.
- Project links and install instructions pointed to the wrong place.
- Any file error now exits with `2`, even alongside a CAUTION result.
- `--json` with several paths always prints an array; one unreadable path prints
  nothing to stdout.

## [0.2.0]

### Added
- **Installable package.** Installing with `pipx` or `pip`
  now provides the `bin-triage` command (and a `bintriage` alias). Also runnable
  as `python -m bin_triage`.
- **`--json` output.** Machine-readable report for piping to `jq`, CI gates, and
  pipelines. The schema includes format, arch, segments, sections (with entropy),
  imports, overlay, suspicious strings, anomalies, and a stable `severity`/`verdict`.
- **Multiple files per run.** `bin-triage a.exe b.so c.bin`; the exit code is the
  worst severity seen.
- **Color control.** `--color auto|always|never`; `auto` honors `NO_COLOR` and a
  non-TTY stdout. `--no-color` kept as an alias.
- **`--version` flag.**
- **Test suite + GitHub Actions CI** across Linux/macOS/Windows and Python 3.8–3.13.
- MIT `LICENSE`.

### Changed
- Source moved to a `src/bin_triage/` package layout. `python3 triage.py <binary>`
  still works via a thin back-compat shim.
- The overlay-data anomaly is now recorded during analysis (not at print time), so
  the text report, JSON output, and exit code always agree.

## [0.1.0]
- Initial release: single-file ELF/PE structural triage CLI.
