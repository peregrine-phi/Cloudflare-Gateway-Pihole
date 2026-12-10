"""Collect domain sources from remote URLs, dynamic lists, and synced files."""

from __future__ import annotations

import os
from configparser import ConfigParser
from configparser import Error as ConfigParserError
from pathlib import Path

from . import config
from .converter import convert_to_allow_list, convert_to_block_list
from .http_client import (
    HTTPException,
    RateLimitException,
    get_session,
    parse_retry_after,
    retry,
    retry_config,
)
from .log import info, warn

_DOWNLOAD_HEADERS = {"User-Agent": "Mozilla/5.0"}


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


class BaseDomainConverter:
    """Shared source reader and HTTP downloader for block and allow lists."""

    def read_urls_from_file(self, filename: Path | str) -> list[str]:
        path = Path(filename)
        if not path.exists():
            return []

        content = path.read_text(encoding="utf-8")
        try:
            parser = ConfigParser()
            parser.read_string(content)
        except ConfigParserError:
            return [
                line.strip()
                for line in content.splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]

        return [
            parser.get(section, option).strip()
            for section in parser.sections()
            for option in parser.options(section)
            if parser.get(section, option).strip()
        ]

    def read_urls_from_env(self, env_var: str) -> list[str]:
        raw = os.getenv(env_var, "")
        return [url.strip() for url in raw.split() if url.strip()]

    def read_urls(self, env_var: str, file_path: Path | str) -> list[str]:
        return _dedupe_preserve_order(
            self.read_urls_from_file(file_path) + self.read_urls_from_env(env_var)
        )

    @retry(**retry_config)
    def download_file(
        self, url: str, timeout: int = 15, max_redirects: int = 5
    ) -> str:
        response = get_session().request(
            "GET",
            url,
            headers=dict(_DOWNLOAD_HEADERS),
            timeout=timeout,
            follow_redirects=True,
            max_redirects=max_redirects,
        )

        if response.status_code != 200:
            error_message = (
                f"Failed to download file from {url}, "
                f"status code: {response.status_code}"
            )
            warn(error_message)
            if response.status_code == 429:
                raise RateLimitException(
                    error_message,
                    retry_after=parse_retry_after(response.get_header("Retry-After")),
                    method="GET",
                    url=url,
                    status_code=429,
                    body=response.text,
                )
            raise HTTPException(
                error_message,
                method="GET",
                url=url,
                status_code=response.status_code,
                reason=response.reason,
                body=response.text,
            )

        data = response.text
        info(f"Downloaded file from {url}. File size: {len(data)}")
        return data


class BlockDomainConverter(BaseDomainConverter):
    """Build the deduplicated block domain list and collect ``@@`` exceptions."""

    def __init__(self) -> None:
        self.adlist_urls = self.read_urls("ADLIST_URLS", config.ADLIST_FILE)
        self.synced_blacklists = tuple(config.SYNCED_BLACKLIST_FILES)
        self.auto_whitelist_domains: set[str] = set()

    def process_urls(self) -> list[str]:
        parts: list[str] = [self.download_file(url) for url in self.adlist_urls]

        dynamic_blacklist = os.getenv("DYNAMIC_BLACKLIST", "")
        if dynamic_blacklist:
            parts.append(dynamic_blacklist)
        else:
            file_content = _read_file(config.DYNAMIC_BLACKLIST_FILE)
            if file_content:
                parts.append(file_content)

        for synced_file in self.synced_blacklists:
            synced_content = _read_file(synced_file)
            if synced_content:
                parts.append(synced_content)

        block_content = "\n".join(parts)

        self.auto_whitelist_domains.clear()
        domains = convert_to_block_list(
            block_content, exception_domains=self.auto_whitelist_domains
        )
        info(
            f"Number of auto-whitelisted exceptions: "
            f"{len(self.auto_whitelist_domains)}"
        )
        return domains


class AllowDomainConverter(BaseDomainConverter):
    """Build the allow domain list."""

    def __init__(self) -> None:
        self.whitelist_urls = self.read_urls("WHITELIST_URLS", config.WHITELIST_FILE)

    def process_urls(self, extra_domains: set[str] | None = None) -> list[str]:
        parts: list[str] = [self.download_file(url) for url in self.whitelist_urls]

        dynamic_whitelist = os.getenv("DYNAMIC_WHITELIST", "")
        if dynamic_whitelist:
            parts.append(dynamic_whitelist)
        else:
            file_content = _read_file(config.DYNAMIC_WHITELIST_FILE)
            if file_content:
                parts.append(file_content)

        white_content = "\n".join(parts)
        domains = set(convert_to_allow_list(white_content))
        if extra_domains:
            domains |= extra_domains
            info(
                f"Added {len(extra_domains)} auto-whitelisted "
                f"@@ exceptions to the Allow list"
            )
        return sorted(domains)


def _read_file(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8")
