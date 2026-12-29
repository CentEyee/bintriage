"""bin_triage — fast, stdlib-only structural triage for ELF and PE binaries."""

from .core import (
    BinaryInfo,
    __version__,
    main,
    parse_elf,
    parse_pe,
    severity,
    to_dict,
    triage_file,
)

__all__ = [
    "BinaryInfo",
    "__version__",
    "main",
    "parse_elf",
    "parse_pe",
    "severity",
    "to_dict",
    "triage_file",
]
