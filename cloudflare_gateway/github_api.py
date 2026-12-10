"""Minimal GitHub REST API client used for workflow and cache housekeeping."""

from __future__ import annotations

from . import config
from .http_client import HTTPException, NonRetryableHTTPException, get_session


class GithubAPI:
    """Small wrapper around the GitHub REST API."""

    BASE_URL = "https://api.github.com"

    @staticmethod
    def _headers() -> dict[str, str]:
        return {
            "Authorization": f"Bearer {config.GITHUB_TOKEN or ''}",
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "Cloudflare-Gateway-DNS-Filter/2.0",
        }

    @classmethod
    def request(cls, method: str, path: str, body: str | None = None) -> dict:
        url = f"{cls.BASE_URL}{path}"
        response = get_session().request(
            method, url, body=body, headers=cls._headers(), timeout=20
        )
        if response.status_code >= 400:
            exc_cls = (
                NonRetryableHTTPException
                if 400 <= response.status_code < 500 and response.status_code not in (408, 429)
                else HTTPException
            )
            raise exc_cls(
                f"GitHub API request failed: {response.status_code} {response.reason} "
                f"for {method} {url}: {response.text}",
                method=method,
                url=url,
                status_code=response.status_code,
                reason=response.reason,
                body=response.text,
            )
        return response.json() if response.content else {}

    @classmethod
    def get(cls, path: str) -> dict:
        return cls.request("GET", path)

    @classmethod
    def delete(cls, path: str) -> dict:
        return cls.request("DELETE", path)

    @staticmethod
    def repository() -> str | None:
        return config.GITHUB_REPOSITORY
