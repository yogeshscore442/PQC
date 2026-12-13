"""Creates Windows Desktop and Start Menu shortcuts for QUANT."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.desktop import ensure_windows_shortcuts


def main() -> int:
    parser = argparse.ArgumentParser(description="Create QUANT Windows shortcuts.")
    parser.add_argument("--exe", default=None, help="Explicit path to QUANT.exe")
    parser.add_argument("--no-force", action="store_true", help="Only create shortcuts if missing")
    args = parser.parse_args()

    res = ensure_windows_shortcuts(target_exe=args.exe, force=not args.no_force)
    print(res)
    return 0 if res.get("returncode") == "0" else 1


if __name__ == "__main__":
    raise SystemExit(main())
