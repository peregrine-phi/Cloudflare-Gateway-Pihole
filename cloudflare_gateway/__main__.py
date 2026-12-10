"""Run with ``python -m cloudflare_gateway <run|leave>``."""

from __future__ import annotations

import sys

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
