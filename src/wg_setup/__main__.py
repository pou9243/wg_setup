"""Module entrypoint for ``python3 -m wg_setup``."""

from __future__ import annotations

from wg_setup.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
