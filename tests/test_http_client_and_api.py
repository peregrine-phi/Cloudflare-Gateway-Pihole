"""Tests for http_client keep-alive query preservation, retries, and Gateway API pagination."""

from __future__ import annotations

import gzip
import json
import unittest
from unittest import mock

from cloudflare_gateway import api, config, http_client


class TestHttpClientAndApi(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_interval = http_client._shared_rate_limiter.interval
        http_client._shared_rate_limiter.interval = 0.0

    def tearDown(self) -> None:
        http_client._shared_rate_limiter.interval = self._orig_interval

    def test_session_preserves_query_string_and_decodes_gzip(self) -> None:
        session = http_client.Session()
        seen_paths: list[str] = []

        def fake_once(scheme, netloc, method, path, body, headers, timeout):
            seen_paths.append(path)
            payload = gzip.compress(b'{"ok":true}')
            return http_client.Response(
                200, "OK", [("Content-Encoding", "gzip")], payload
            )

        with mock.patch.object(session, "_request_once", side_effect=fake_once):
            resp = session.request(
                "GET", "https://api.cloudflare.com/client/v4/lists/1/items?per_page=1000&page=2"
            )
            self.assertEqual(seen_paths, ["/client/v4/lists/1/items?per_page=1000&page=2"])
            self.assertEqual(resp.json(), {"ok": True})

    def test_auth_and_bad_request_fail_fast_without_retrying(self) -> None:
        for status, expected_exc in (
            (401, http_client.AuthException),
            (403, http_client.AuthException),
            (400, http_client.BadRequestException),
            (404, http_client.NotFoundException),
            (409, http_client.ConflictException),
        ):
            call_count = 0

            def fake_request(*args, status_code=status, **kwargs):
                nonlocal call_count
                call_count += 1
                return http_client.Response(status_code, "Err", [], b'{"success":false}')

            @http_client.retry(**http_client.retry_config)
            def call_api():
                return http_client.cloudflare_gateway_request("GET", "/rules")

            with (
                mock.patch.multiple(config, CF_API_TOKEN="tok", CF_IDENTIFIER="acc"),
                mock.patch.object(http_client.get_session(), "request", side_effect=fake_request),
            ):
                with self.assertRaises(expected_exc):
                    call_api()
                self.assertEqual(call_count, 1)

    def test_rate_limit_retries_bounded_up_to_cap(self) -> None:
        attempts = 0

        def fake_request(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            return http_client.Response(
                429, "Too Many Requests", [("Retry-After", "2")], b"rate limit"
            )

        @http_client.retry(**http_client.retry_config)
        def call_api():
            return http_client.cloudflare_gateway_request("GET", "/lists")

        with (
            mock.patch.multiple(config, CF_API_TOKEN="tok", CF_IDENTIFIER="acc"),
            mock.patch.object(http_client.get_session(), "request", side_effect=fake_request),
            mock.patch("cloudflare_gateway.http_client.time.sleep") as mock_sleep,
            self.assertRaises(http_client.RateLimitException),
        ):
            call_api()

        self.assertEqual(attempts, http_client.RATE_LIMIT_RETRY.total)
        # First retry honored Retry-After=2.
        self.assertEqual(mock_sleep.call_args_list[0].args[0], 2)

    def test_get_paginated_supports_page_and_cursor_envelopes(self) -> None:
        pages = [
            (
                200,
                {
                    "result": [{"id": "l1", "name": "A"}],
                    "result_info": {"page": 1, "total_pages": 2},
                },
            ),
            (
                200,
                {
                    "result": [{"id": "l2", "name": "B"}],
                    "result_info": {"page": 2, "total_pages": 2},
                },
            ),
        ]
        seen_endpoints: list[str] = []

        def fake_cf(method, endpoint, body=None, timeout=20):
            seen_endpoints.append(endpoint)
            return pages.pop(0)

        with mock.patch("cloudflare_gateway.api.cloudflare_gateway_request", side_effect=fake_cf):
            result = api.get_paginated("/lists")
        self.assertEqual([x["id"] for x in result], ["l1", "l2"])
        self.assertEqual(seen_endpoints, ["/lists", "/lists?page=2"])

    def test_get_list_items_uses_per_page_and_pagination(self) -> None:
        responses = [
            (
                200,
                {
                    "result": [{"value": "a.com"}, {"value": "b.com"}],
                    "result_info": {"page": 1, "per_page": 2, "total_pages": 2},
                },
            ),
            (
                200,
                {
                    "result": [{"value": "c.com"}],
                    "result_info": {"page": 2, "per_page": 2, "total_pages": 2},
                },
            ),
        ]
        seen: list[str] = []

        def fake_cf(method, endpoint, body=None, timeout=20):
            seen.append(endpoint)
            return responses.pop(0)

        with mock.patch("cloudflare_gateway.api.cloudflare_gateway_request", side_effect=fake_cf):
            items = api.get_list_items("list-1", per_page=2)

        self.assertEqual(items, ["a.com", "b.com", "c.com"])
        self.assertEqual(
            seen,
            [
                "/lists/list-1/items?page=1&per_page=2",
                "/lists/list-1/items?page=2&per_page=2",
            ],
        )

    def test_wirefilter_expressions_and_put_preservation(self) -> None:
        self.assertEqual(
            api.format_traffic_expression(["u1", "u2"], "dns.fqdn"),
            "dns.fqdn in $u1 or dns.fqdn in $u2",
        )
        self.assertEqual(
            api.format_traffic_expression(["u1"], "dns.domains"),
            "any(dns.domains[*] in $u1)",
        )
        self.assertEqual(
            api.format_traffic_expression(["u1"], "net.sni.host"),
            "net.sni.host in $u1",
        )
        self.assertEqual(
            api.format_traffic_expression(["u1"], "net.sni.domains"),
            "any(net.sni.domains[*] in $u1)",
        )
        with self.assertRaises(ValueError):
            api.format_traffic_expression([], "dns.domains")

        captured = {}

        def fake_cf(method, endpoint, body=None, timeout=20):
            captured["method"] = method
            captured["payload"] = json.loads(body)
            return 200, {"result": captured["payload"]}

        existing = {
            "id": "r1",
            "rule_settings": {"block_page_enabled": True},
            "identity": 'user.email == "alice@example.com"',
        }
        with mock.patch("cloudflare_gateway.api.cloudflare_gateway_request", side_effect=fake_cf):
            api.update_rule(
                "[AdAllow-DNS-Filters] Allow",
                "r1",
                ["u1"],
                action="allow",
                priority=900,
                filters=("dns",),
                traffic_field="dns.fqdn",
                existing_rule=existing,
            )

        self.assertEqual(captured["method"], "PUT")
        self.assertEqual(captured["payload"]["filters"], ["dns"])
        self.assertEqual(captured["payload"]["traffic"], "dns.fqdn in $u1")
        self.assertEqual(
            captured["payload"]["rule_settings"], {"block_page_enabled": True}
        )
        self.assertEqual(
            captured["payload"]["identity"], 'user.email == "alice@example.com"'
        )


if __name__ == "__main__":
    unittest.main()
