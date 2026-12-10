"""Command-line entry point for Cloudflare Gateway DNS/SNI Filter."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from . import state
from .config import ConfigError, require_credentials
from .http_client import AuthException, HTTPException
from .log import fatal
from .manager import CloudflareManager


def build_parser(prog: str = "cloudflare_gateway") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Cloudflare Gateway Zero Trust DNS & SNI Filter Manager (Block + Allow)",
    )
    parser.add_argument(
        "action",
        choices=("run", "leave"),
        help="run: sync lists and rules | leave: delete all managed resources",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    prog: str = "cloudflare_gateway",
) -> int:
    """Execute the CLI command and return the process exit code."""
    args = build_parser(prog=prog).parse_args(argv)

    try:
        require_credentials()
    except ConfigError as exc:
        fatal(str(exc))

    try:
        cache = state.load_cache()
        manager = CloudflareManager(cache)

        if args.action == "run":
            manager.update_resources()
            if state.is_running_in_github_actions():
                state.delete_cache()
        else:
            manager.delete_resources()
    except (AuthException, HTTPException, ConfigError) as exc:
        fatal(str(exc))

    return 0
