"""Project configuration: paths, constants, regexes, quotas, and credentials.

Kept separate from ``__init__.py`` so importing ``cloudflare_gateway`` never
performs network calls or requires Cloudflare secrets at import time.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"

LISTS_DIR = PROJECT_ROOT / "lists"
ADLIST_FILE = LISTS_DIR / "adlist.ini"
WHITELIST_FILE = LISTS_DIR / "whitelist.ini"
DYNAMIC_BLACKLIST_FILE = LISTS_DIR / "dynamic_blacklist.txt"
DYNAMIC_WHITELIST_FILE = LISTS_DIR / "dynamic_whitelist.txt"
SYNCED_BLACKLIST_FILES = (LISTS_DIR / "bytedance_blocklist.txt",)

CACHE_DIR = PROJECT_ROOT / "cloudflare_cache"
CACHE_INDEX_FILE = CACHE_DIR / "index.json"
CACHE_LISTS_DIR = CACHE_DIR / "lists"
CACHE_DESIRED_DIR = CACHE_DIR / "desired"
LEGACY_CACHE_FILE = PROJECT_ROOT / "cloudflare_cache.json"

BLOCK_PREFIX = "AdBlock-DNS-Filters"
ALLOW_PREFIX = "AdAllow-DNS-Filters"
LEGACY_ALLOW_RULE_NAME = f"[{BLOCK_PREFIX}] Allow"

CLOUDFLARE_HOST = "api.cloudflare.com"
CLOUDFLARE_API_PATH = "/client/v4/accounts/{account_id}/gateway"

_PLACEHOLDER_TOKEN = "your CF_API_TOKEN value"
_PLACEHOLDER_IDENTIFIER = "your CF_IDENTIFIER value"


class ConfigError(Exception):
    """Raised when required configuration or credentials are missing/invalid."""


def _bool_env(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes")


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}.") from exc


def load_dotenv(path: Path = ENV_FILE) -> dict[str, str]:
    """Parse a minimal ``.env`` file into a mapping.

    Supports ``KEY=value`` lines, optional ``export `` prefixes, surrounding
    single/double quotes, and ``<placeholder>`` delimiters.
    """
    values: dict[str, str] = {}
    if not path.exists():
        return values

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        if "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("'\"")
        if len(value) >= 2 and value.startswith("<") and value.endswith(">"):
            value = value[1:-1]
        if key:
            values[key] = value

    return values


_DOTENV = load_dotenv()


def _get(name: str) -> str | None:
    return os.getenv(name) or _DOTENV.get(name)


CF_API_TOKEN = _get("CF_API_TOKEN")
CF_IDENTIFIER = _get("CF_IDENTIFIER")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
GITHUB_REPOSITORY = os.getenv("GITHUB_REPOSITORY")

MAX_GATEWAY_DOMAINS = int((os.getenv("MAX_GATEWAY_DOMAINS") or "300000").strip())
MAX_GATEWAY_LISTS = int((os.getenv("MAX_GATEWAY_LISTS") or "300").strip())
GATEWAY_LIST_CAPACITY = int((os.getenv("GATEWAY_LIST_CAPACITY") or "1000").strip())

# Compatibility aliases matching upstream naming.
MAX_TOTAL_LISTS = MAX_GATEWAY_LISTS
DOMAINS_PER_LIST = GATEWAY_LIST_CAPACITY

ENABLE_SNI_FILTER = _bool_env("ENABLE_SNI_FILTER", default=False)
ALLOW_MATCH_MODE = (os.getenv("ALLOW_MATCH_MODE") or "fqdn").strip().lower()

ALLOW_PRECEDENCE = 900
ALLOW_SNI_PRECEDENCE = 901
BLOCK_PRECEDENCE = 1000
BLOCK_SNI_PRECEDENCE = 1001


def validate_runtime_options() -> None:
    """Validate configurable runtime quotas and rule matching options."""
    if ALLOW_MATCH_MODE not in ("fqdn", "domains"):
        raise ConfigError(
            f"Invalid ALLOW_MATCH_MODE {ALLOW_MATCH_MODE!r}. "
            "Expected 'fqdn' (exact hostname match) or 'domains' (domain + subdomains)."
        )
    if MAX_GATEWAY_DOMAINS <= 0:
        raise ConfigError(f"MAX_GATEWAY_DOMAINS must be positive, got {MAX_GATEWAY_DOMAINS}.")
    if MAX_GATEWAY_LISTS <= 0:
        raise ConfigError(f"MAX_GATEWAY_LISTS must be positive, got {MAX_GATEWAY_LISTS}.")
    if GATEWAY_LIST_CAPACITY <= 0 or GATEWAY_LIST_CAPACITY > 1000:
        raise ConfigError(
            f"GATEWAY_LIST_CAPACITY must be between 1 and 1000, got {GATEWAY_LIST_CAPACITY}."
        )


def require_credentials() -> None:
    """Validate that Cloudflare credentials and runtime options are configured."""
    if (
        not CF_API_TOKEN
        or CF_API_TOKEN == _PLACEHOLDER_TOKEN
        or not CF_IDENTIFIER
        or CF_IDENTIFIER == _PLACEHOLDER_IDENTIFIER
    ):
        raise ConfigError(
            "Missing Cloudflare credentials. Set CF_API_TOKEN and CF_IDENTIFIER "
            "as environment variables or in the .env file."
        )
    validate_runtime_options()


IDS_PATTERN = re.compile(r"\$([a-f0-9-]+)")
IP_PATTERN = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
REPLACE_PATTERN = re.compile(r"(^([0-9.]+|[0-9a-fA-F:.]+)\s+|^(\|\||@@\|\||\*\.|\*))")
DOMAIN_PATTERN = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
    r"(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$"
)
