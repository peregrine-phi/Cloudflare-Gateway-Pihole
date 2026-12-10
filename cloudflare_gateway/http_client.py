"""Minimal standard-library HTTP client for Cloudflare Gateway and list sources."""

from __future__ import annotations

import atexit
import email.utils
import gzip
import http.client
import json
import random
import socket
import ssl
import time
import zlib
from datetime import datetime, timezone
from functools import wraps
from io import BytesIO
from urllib.parse import urljoin, urlparse

from . import config
from .log import error, info, warn


class HTTPException(Exception):
    """Detailed HTTP error carrying request context."""

    def __init__(
        self,
        message: str = "",
        *,
        method: str = "",
        url: str = "",
        status_code: int = 0,
        reason: str = "",
        headers: dict | None = None,
        body: str = "",
    ) -> None:
        super().__init__(message)
        self.method = method
        self.url = url
        self.status_code = status_code
        self.reason = reason
        self.headers = headers or {}
        self.body = body


class NonRetryableHTTPException(HTTPException):
    """Client/auth error that will not succeed on blind retry."""


class BadRequestException(NonRetryableHTTPException):
    """Raised on HTTP 400."""


class AuthException(NonRetryableHTTPException):
    """Raised on HTTP 401 or 403."""


class ConflictException(NonRetryableHTTPException):
    """Raised on HTTP 409."""


class RateLimitException(HTTPException):
    """Raised on HTTP 429."""

    def __init__(
        self,
        message: str = "",
        *,
        retry_after: int | None = None,
        method: str = "",
        url: str = "",
        status_code: int = 429,
        reason: str = "Too Many Requests",
        headers: dict | None = None,
        body: str = "",
    ) -> None:
        super().__init__(
            message,
            method=method,
            url=url,
            status_code=status_code,
            reason=reason,
            headers=headers,
            body=body,
        )
        self.retry_after = retry_after


class NotFoundException(NonRetryableHTTPException):
    """Raised on HTTP 404 for stale cached IDs that callers can self-heal."""


def parse_retry_after(value: str | None) -> int | None:
    """Parse ``Retry-After`` seconds or HTTP-date into whole seconds."""
    if not value:
        return None
    raw = value.strip()
    try:
        return max(1, int(float(raw)))
    except (TypeError, ValueError):
        pass

    try:
        parsed = email.utils.parsedate_to_datetime(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        delta = (parsed - datetime.now(timezone.utc)).total_seconds()
        return max(1, int(delta))
    except (TypeError, ValueError, OverflowError):
        return None


class Response:
    """Minimal stand-in for :class:`requests.Response`."""

    def __init__(
        self, status_code: int, reason: str, header_pairs, raw_content: bytes
    ) -> None:
        self.status_code = status_code
        self.reason = reason
        self._headers = header_pairs
        self._decoded_content: bytes | None = None
        self.raw_content = raw_content

    def get_header(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for key, value in self._headers:
            if key.lower() == target:
                return value
        return default

    @property
    def content(self) -> bytes:
        if self._decoded_content is not None:
            return self._decoded_content

        data = self.raw_content
        encoding = (self.get_header("Content-Encoding") or "").strip().lower()
        if data and encoding == "gzip":
            with gzip.GzipFile(fileobj=BytesIO(data)) as buffer:
                data = buffer.read()
        elif data and encoding == "deflate":
            data = zlib.decompress(data)

        self._decoded_content = data
        return data

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="ignore")

    def json(self) -> dict:
        return json.loads(self.content.decode("utf-8"))

    @property
    def ok(self) -> bool:
        return self.status_code < 400


class Session:
    """Keep-alive connection pool keyed by ``(scheme, netloc)``."""

    _STALE_CONNECTION_ERRORS = (
        http.client.RemoteDisconnected,
        ConnectionResetError,
        BrokenPipeError,
    )
    _NETWORK_ERRORS = (
        http.client.HTTPException,
        ssl.SSLError,
        socket.timeout,
        OSError,
    )

    def __init__(self, default_timeout: int = 20) -> None:
        self.default_timeout = default_timeout
        self._connections: dict[tuple[str, str], http.client.HTTPConnection] = {}

    def _get_connection(
        self, scheme: str, netloc: str, timeout: int
    ) -> http.client.HTTPConnection:
        key = (scheme, netloc)
        connection = self._connections.get(key)
        if connection is None:
            if scheme == "https":
                context = ssl.create_default_context()
                connection = http.client.HTTPSConnection(
                    netloc, context=context, timeout=timeout
                )
            else:
                connection = http.client.HTTPConnection(netloc, timeout=timeout)
            self._connections[key] = connection
        return connection

    def _drop_connection(self, scheme: str, netloc: str) -> None:
        connection = self._connections.pop((scheme, netloc), None)
        if connection is not None:
            connection.close()

    def close(self) -> None:
        for connection in self._connections.values():
            connection.close()
        self._connections.clear()

    def _request_once(
        self, scheme: str, netloc: str, method: str, path: str, body, headers: dict, timeout: int
    ) -> Response:
        display_url = f"{scheme}://{netloc}{path}"
        for attempt in (1, 2):
            connection = self._get_connection(scheme, netloc, timeout)
            try:
                connection.request(method, path, body, headers)
                raw_response = connection.getresponse()
                data = raw_response.read()
                return Response(
                    raw_response.status,
                    raw_response.reason,
                    raw_response.getheaders(),
                    data,
                )
            except self._STALE_CONNECTION_ERRORS as exc:
                self._drop_connection(scheme, netloc)
                if attempt == 2:
                    message = f"Network error while requesting {method} {display_url}: {exc}"
                    warn(message)
                    raise HTTPException(message, method=method, url=display_url) from exc
            except self._NETWORK_ERRORS as exc:
                self._drop_connection(scheme, netloc)
                message = f"Network error while requesting {method} {display_url}: {exc}"
                warn(message)
                raise HTTPException(message, method=method, url=display_url) from exc

        raise HTTPException("Session._request_once exited unexpectedly")

    def request(
        self,
        method: str,
        url: str,
        body=None,
        headers: dict | None = None,
        timeout: int | None = None,
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> Response:
        timeout = timeout or self.default_timeout
        req_headers = dict(headers or {})
        redirects = 0

        while True:
            parsed = urlparse(url)
            scheme = parsed.scheme or "https"
            netloc = parsed.netloc
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"

            response = self._request_once(
                scheme, netloc, method, path, body, req_headers, timeout
            )

            if follow_redirects and response.status_code in (301, 302, 303, 307, 308):
                location = response.get_header("Location")
                if not location:
                    return response
                redirects += 1
                if redirects > max_redirects:
                    raise HTTPException(
                        f"Too many redirects ({redirects}) while fetching {url}",
                        method=method,
                        url=url,
                    )
                if not urlparse(location).netloc:
                    location = urljoin(url, location)
                url = location
                continue

            return response


_shared_session = Session(default_timeout=20)
atexit.register(_shared_session.close)


def get_session() -> Session:
    """Return the shared keep-alive HTTP session."""
    return _shared_session


class RateLimiter:
    """Global token-bucket style interval pacer for Cloudflare API requests."""

    def __init__(self, interval: float = 1.0) -> None:
        self.interval = interval
        self.timestamp = 0.0

    def wait_for_next_request(self) -> None:
        if self.interval <= 0:
            self.timestamp = time.time()
            return
        elapsed = time.time() - self.timestamp
        sleep_time = max(0.0, self.interval - elapsed)
        if sleep_time > 0:
            time.sleep(sleep_time)
        self.timestamp = time.time()


_shared_rate_limiter = RateLimiter(interval=1.0)


def rate_limited_request(func):
    """Decorator pacing outgoing requests through ``_shared_rate_limiter``."""

    @wraps(func)
    def wrapper(*args, **kwargs):
        _shared_rate_limiter.wait_for_next_request()
        return func(*args, **kwargs)

    return wrapper


@rate_limited_request
def cloudflare_gateway_request(
    method: str, endpoint: str, body: str | None = None, timeout: int = 20
) -> tuple[int, dict]:
    """Send a rate-limited request to the Cloudflare Gateway API."""
    headers = {
        "Authorization": f"Bearer {config.CF_API_TOKEN}",
        "Content-Type": "application/json",
        "Accept-Encoding": "gzip, deflate",
    }

    base_path = config.CLOUDFLARE_API_PATH.format(account_id=config.CF_IDENTIFIER)
    url = f"https://{config.CLOUDFLARE_HOST}{base_path}{endpoint}"

    response = get_session().request(
        method, url, body=body, headers=headers, timeout=timeout
    )

    if response.status_code >= 400:
        resp_headers = {key: value for key, value in response._headers}
        error_message = (
            f"Request failed: {response.status_code} {response.reason}, "
            f"Body: {response.text} for URL: {url}"
        )
        if response.status_code == 429:
            retry_after = parse_retry_after(response.get_header("Retry-After"))
            warn(error_message)
            raise RateLimitException(
                error_message,
                retry_after=retry_after,
                method=method,
                url=url,
                status_code=429,
                reason=response.reason or "Too Many Requests",
                headers=resp_headers,
                body=response.text,
            )
        if response.status_code == 404:
            warn(error_message)
            raise NotFoundException(
                error_message,
                method=method,
                url=url,
                status_code=404,
                reason=response.reason or "Not Found",
                headers=resp_headers,
                body=response.text,
            )
        if response.status_code in (401, 403):
            error(error_message)
            raise AuthException(
                error_message,
                method=method,
                url=url,
                status_code=response.status_code,
                reason=response.reason or "Unauthorized",
                headers=resp_headers,
                body=response.text,
            )
        if response.status_code == 409:
            warn(error_message)
            raise ConflictException(
                error_message,
                method=method,
                url=url,
                status_code=409,
                reason=response.reason or "Conflict",
                headers=resp_headers,
                body=response.text,
            )
        if response.status_code == 400:
            error(error_message)
            raise BadRequestException(
                error_message,
                method=method,
                url=url,
                status_code=400,
                reason=response.reason or "Bad Request",
                headers=resp_headers,
                body=response.text,
            )
        if 400 <= response.status_code < 500 and response.status_code != 408:
            error(error_message)
            raise NonRetryableHTTPException(
                error_message,
                method=method,
                url=url,
                status_code=response.status_code,
                reason=response.reason,
                headers=resp_headers,
                body=response.text,
            )

        warn(error_message)
        raise HTTPException(
            error_message,
            method=method,
            url=url,
            status_code=response.status_code,
            reason=response.reason,
            headers=resp_headers,
            body=response.text,
        )

    try:
        return response.status_code, response.json()
    except json.JSONDecodeError as exc:
        error_message = f"Failed to decode JSON response from {method} {url}"
        warn(error_message)
        raise HTTPException(error_message, method=method, url=url) from exc


class Retry:
    """Exponential jittered retry budget."""

    def __init__(
        self, total: int = 5, backoff_factor: float = 1.0, max_backoff: float = 10.0
    ) -> None:
        self.total = total
        self.backoff_factor = backoff_factor
        self.max_backoff = max_backoff

    def is_exhausted(self, attempt_number: int) -> bool:
        return attempt_number >= self.total

    def get_backoff_time(self, attempt_number: int) -> float:
        exponent = max(attempt_number - 1, 0)
        return min(
            self.backoff_factor * (2 ** random.uniform(0, exponent)), self.max_backoff
        )


DEFAULT_RETRY = Retry(total=5, backoff_factor=1.0, max_backoff=10.0)
RATE_LIMIT_RETRY = Retry(total=10, backoff_factor=1.0, max_backoff=10.0)


def is_retryable_exception(exc: BaseException) -> bool:
    if isinstance(exc, NonRetryableHTTPException):
        return False
    return isinstance(exc, HTTPException)


def custom_stop_condition(exception: BaseException, attempt_number: int) -> bool:
    if isinstance(exception, RateLimitException):
        return RATE_LIMIT_RETRY.is_exhausted(attempt_number)
    return DEFAULT_RETRY.is_exhausted(attempt_number)


retry_config = {
    "stop": custom_stop_condition,
    "wait": lambda attempt_number: DEFAULT_RETRY.get_backoff_time(attempt_number),
    "retry": is_retryable_exception,
    "before_sleep": lambda retry_state: info(
        f"[·] Retrying (attempt {retry_state['attempt_number']})"
    ),
}


def retry(stop=None, wait=None, retry=None, after=None, before_sleep=None):
    """Retry decorator with bounded 429 cooldown and non-retryable pass-through."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            attempt_number = 0
            first_rate_limit_encountered = False
            while True:
                try:
                    attempt_number += 1
                    return func(*args, **kwargs)
                except NonRetryableHTTPException:
                    raise
                except RateLimitException as exc:
                    if not first_rate_limit_encountered:
                        first_rate_limit_encountered = True
                        if stop and stop(exc, attempt_number):
                            raise
                        wait_time = exc.retry_after or 120
                        info(
                            f"[·] Rate limited by Cloudflare — sleeping "
                            f"{wait_time}s before retrying"
                        )
                        time.sleep(wait_time)
                    else:
                        if stop and stop(exc, attempt_number):
                            raise
                        if before_sleep:
                            before_sleep({"attempt_number": attempt_number})
                        wait_time = wait(attempt_number) if wait else 1
                        time.sleep(wait_time)
                except Exception as exc:
                    if retry and not retry(exc):
                        raise
                    if after:
                        after({"attempt_number": attempt_number, "outcome": exc})
                    if stop and stop(exc, attempt_number):
                        raise
                    if before_sleep:
                        before_sleep({"attempt_number": attempt_number})
                    wait_time = wait(attempt_number) if wait else 1
                    time.sleep(wait_time)

        return wrapper

    return decorator
