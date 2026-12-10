"""Convert hosts, AdBlock/uBlock, and plain lists into normalized Gateway domains."""

from __future__ import annotations

from .config import DOMAIN_PATTERN, IP_PATTERN
from .log import info

_LOCAL_BLOCK_IPS = frozenset({"0.0.0.0", "127.0.0.1", "::", "::1", "::0"})
_COSMETIC_MARKERS = ("##", "#@#", "#$#", "#%#", "$$", "$@$")
_ALLOWED_DNS_MODIFIERS = frozenset({"important", "all"})


def convert_to_domain_list(
    block_content: str,
    white_content: str = "",
    exception_domains: set[str] | None = None,
) -> list[str]:
    """Compatibility helper matching the legacy two-argument converter."""
    _ = white_content
    return convert_to_block_list(block_content, exception_domains=exception_domains)


def convert_to_block_list(
    block_content: str,
    exception_domains: set[str] | None = None,
) -> list[str]:
    """Convert raw blocklist text into a sorted, deduplicated list of block domains."""
    block_domains: set[str] = set()
    extract_domains(block_content, block_domains, exception_domains=exception_domains)
    info(f"Number of blocked domains: {len(block_domains)}")

    final_domains = sorted(remove_redundant_subdomains(block_domains))
    info(f"Number of final block domains: {len(final_domains)}")
    return final_domains


def convert_to_allow_list(white_content: str) -> list[str]:
    """Convert raw whitelist text into a sorted list of allow domains."""
    white_domains: set[str] = set()
    extract_domains(
        white_content,
        white_domains,
        exception_domains=white_domains,
    )
    info(f"Number of whitelisted domains: {len(white_domains)}")

    final_domains = sorted(white_domains)
    info(f"Number of final allow domains: {len(final_domains)}")
    return final_domains


def _normalize_candidate(raw_token: str) -> str | None:
    token = raw_token.strip().lower().replace("\r", "")
    if not token:
        return None

    if "^" in token:
        host_part, remainder = token.split("^", 1)
        remainder = remainder.rstrip("|")
        if remainder:
            return None
        token = host_part
    else:
        token = token.rstrip("|")

    token = token.removeprefix("||")
    if token.startswith("*."):
        token = token[2:]
    elif token.startswith("*"):
        token = token[1:]

    token = token.rstrip(".")
    if (
        not token
        or "." not in token
        or "/" in token
        or ":" in token
        or "*" in token
    ):
        return None

    try:
        domain = token.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    if len(domain) > 253:
        return None
    if not DOMAIN_PATTERN.match(domain) or IP_PATTERN.match(domain):
        return None
    if domain.rsplit(".", 1)[-1].isdigit():
        return None
    return domain


def extract_domains(
    content: str,
    domains: set[str],
    exception_domains: set[str] | None = None,
) -> None:
    """Extract valid DNS/SNI domains from ``content`` into ``domains``.

    Handles hosts files (including multi-host lines), AdBlock/uBlock domain
    filters, plain domain lists, and ``@@`` exception rules. Unsupported
    modifiers such as ``$badfilter``, ``$dnsrewrite``, ``$dnstype``, ``$client``,
    ``$app``, and cosmetic/HTML rules are ignored rather than misclassified.
    """
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", "!", "/")):
            continue

        if any(marker in line for marker in _COSMETIC_MARKERS):
            continue

        # Strip inline comments safely after cosmetic markers are filtered out.
        line = line.split("#", 1)[0].strip()
        if not line:
            continue

        # Handle AdBlock/uBlock option modifiers.
        if "$" in line:
            line, raw_modifiers = line.split("$", 1)
            line = line.strip()
            modifiers = [m.strip().lower() for m in raw_modifiers.split(",") if m.strip()]
            if not modifiers or any(mod not in _ALLOWED_DNS_MODIFIERS for mod in modifiers):
                continue
            if not line:
                continue

        is_exception = line.startswith("@@")
        if is_exception:
            line = line[2:].strip()
            if not line or line.startswith("/"):
                continue

        parts = line.split()
        candidates: list[str]
        if len(parts) >= 2 and (
            parts[0] in _LOCAL_BLOCK_IPS
            or IP_PATTERN.match(parts[0])
            or ":" in parts[0]
        ):
            if parts[0] not in _LOCAL_BLOCK_IPS:
                continue
            candidates = parts[1:]
        elif len(parts) == 1:
            candidates = [parts[0]]
        else:
            continue

        target = exception_domains if is_exception else domains
        if target is None:
            continue

        for raw_candidate in candidates:
            domain = _normalize_candidate(raw_candidate)
            if domain:
                target.add(domain)


def remove_redundant_subdomains(domains: set[str]) -> set[str]:
    """Drop subdomains already covered by a blocked parent domain."""
    top_level_domains: set[str] = set()

    for domain in domains:
        parts = domain.split(".")
        is_lower_subdomain = any(
            ".".join(parts[index:]) in domains for index in range(1, len(parts))
        )
        if not is_lower_subdomain:
            top_level_domains.add(domain)

    return top_level_domains


def remove_subdomains_if_higher(domains: set[str]) -> set[str]:
    """Backward-compatible alias for :func:`remove_redundant_subdomains`."""
    return remove_redundant_subdomains(domains)
