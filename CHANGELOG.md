# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0]

### Added
- **Installable package.** `pipx install bin-triage` (or `pip install bin-triage`)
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
