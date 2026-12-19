#!/usr/bin/env python3
"""JAMBO v0.2 launcher. Run: python jambo.py --help"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jambo.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
