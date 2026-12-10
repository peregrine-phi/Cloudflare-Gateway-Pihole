"""Legacy compatibility entrypoint for ``python -m src <run|leave>``."""

from __future__ import annotations

import sys

from cloudflare_gateway.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:], prog="src"))
