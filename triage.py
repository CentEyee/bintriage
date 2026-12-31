#!/usr/bin/env python3
"""Back-compat shim: `python3 triage.py <binary>` still works.

The implementation now lives in the installable ``bin_triage`` package under
``src/``. Prefer installing the package (see README.md) for the ``bin-triage`` command.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from bin_triage.core import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
