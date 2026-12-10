"""End-to-end tests for state cache, interrupted resume, precedence, and Gateway ordering invariants."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cloudflare_gateway import config, http_client, state
from cloudflare_gateway.api import format_traffic_expression
from cloudflare_gateway.http_client import (
    BadRequestException,
    ConflictException,
    NotFoundException,
)
from cloudflare_gateway.manager import CloudflareManager


class FakeCloudflareAccount:
    """In-memory Cloudflare Gateway simulator enforcing real API constraints."""

    def __init__(self) -> None:
        self.lists: dict[str, dict] = {}
        self.list_items: dict[str, list[str]] = {}
        self.rules: dict[str, dict] = {}
        self._seq = 0
        self.calls: list[tuple[str, str]] = []

    def _next_id(self, prefix: str) -> str:
        self._seq += 1
        return f"{prefix}-{self._seq:04d}-aaaa-bbbb"

    def _referenced_list_ids(self) -> set[str]:
        referenced: set[str] = set()
        for rule in self.rules.values():
            referenced.update(config.IDS_PATTERN.findall(rule.get("traffic", "")))
        return referenced

    def request(self, method: str, endpoint: str, body=None, timeout=20):
        self.calls.append((method, endpoint))
        payload = json.loads(body) if body else {}

        if method == "GET" and endpoint == "/lists":
            res = []
            for lst in self.lists.values():
                item = dict(lst)
                item["count"] = len(self.list_items[lst["id"]])
                res.append(item)
            return 200, {"result": res}

        if method == "POST" and endpoint == "/lists":
            lid = self._next_id("11111111")
            items = [it["value"] for it in payload.get("items", [])]
            self.list_items[lid] = list(items)
            obj = {
                "id": lid,
                "name": payload["name"],
                "type": payload.get("type", "DOMAIN"),
                "count": len(items),
            }
            self.lists[lid] = obj
            return 200, {"result": dict(obj)}

        if method == "PATCH" and endpoint.startswith("/lists/"):
            lid = endpoint.split("/")[2]
            if lid not in self.lists:
                raise NotFoundException("missing list", status_code=404)
            cur = set(self.list_items[lid])
            cur.difference_update(payload.get("remove", []))
            for item in payload.get("append", []):
                cur.add(item["value"])
            ordered = sorted(cur)
            self.list_items[lid] = ordered
            obj = dict(self.lists[lid])
            obj["count"] = len(ordered)
            self.lists[lid] = obj
            return 200, {"result": dict(obj)}

        if method == "DELETE" and endpoint.startswith("/lists/"):
            lid = endpoint.split("/")[2]
            if lid not in self.lists:
                raise NotFoundException("missing list", status_code=404)
            # Enforce Cloudflare's constraint: cannot delete a list while a rule references it.
            if lid in self._referenced_list_ids():
                raise BadRequestException(
                    f"List {lid} is still referenced by a Gateway rule",
                    status_code=400,
                )
            self.lists.pop(lid)
            self.list_items.pop(lid, None)
            return 200, {"result": {"id": lid}}

        if method == "GET" and "/items?" in endpoint and endpoint.startswith("/lists/"):
            lid = endpoint.split("/")[2]
            if lid not in self.list_items:
                raise NotFoundException("missing list", status_code=404)
            values = self.list_items[lid]
            return 200, {
                "result": [{"value": v} for v in values],
                "result_info": {"page": 1, "per_page": 1000, "total_pages": 1},
            }

        if method == "GET" and endpoint == "/rules":
            return 200, {"result": [dict(r) for r in self.rules.values()]}

        if method == "POST" and endpoint == "/rules":
            if not payload.get("traffic"):
                raise BadRequestException("empty traffic expression", status_code=400)
            prec = payload["precedence"]
            if any(r["precedence"] == prec for r in self.rules.values()):
                raise ConflictException(
                    f"precedence {prec} already in use", status_code=409
                )
            rid = self._next_id("22222222")
            obj = dict(payload)
            obj["id"] = rid
            self.rules[rid] = obj
            return 200, {"result": dict(obj)}

        if method == "PUT" and endpoint.startswith("/rules/"):
            rid = endpoint.split("/")[2]
            if rid not in self.rules:
                raise NotFoundException("missing rule", status_code=404)
            if not payload.get("traffic"):
                raise BadRequestException("empty traffic expression", status_code=400)
            prec = payload["precedence"]
            if any(r["id"] != rid and r["precedence"] == prec for r in self.rules.values()):
                raise ConflictException(
                    f"precedence {prec} already in use", status_code=409
                )
            obj = dict(payload)
            obj["id"] = rid
            self.rules[rid] = obj
            return 200, {"result": dict(obj)}

        if method == "DELETE" and endpoint.startswith("/rules/"):
            rid = endpoint.split("/")[2]
            if rid not in self.rules:
                raise NotFoundException("missing rule", status_code=404)
            self.rules.pop(rid)
            return 200, {"result": {"id": rid}}

        raise AssertionError(f"Unexpected call: {method} {endpoint}")


class TestStateAndManager(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_interval = http_client._shared_rate_limiter.interval
        http_client._shared_rate_limiter.interval = 0.0

    def tearDown(self) -> None:
        http_client._shared_rate_limiter.interval = self._orig_interval

    def test_legacy_cache_migrates_to_split_atomic_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            legacy_file = root / "cloudflare_cache.json"
            legacy_file.write_text(
                json.dumps(
                    {
                        "lists": [{"id": "l-1", "name": "[AdBlock-DNS-Filters] - 001"}],
                        "rules": [],
                        "mapping": {"l-1": ["b.example", "a.example"]},
                        "domain_hashes": {
                            "[AdBlock-DNS-Filters]": {
                                "hash": state.compute_domain_hash(["a.example", "b.example"]),
                                "domains": ["a.example", "b.example"],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.multiple(
                config,
                CACHE_DIR=cache_dir,
                CACHE_INDEX_FILE=cache_dir / "index.json",
                CACHE_LISTS_DIR=cache_dir / "lists",
                CACHE_DESIRED_DIR=cache_dir / "desired",
                LEGACY_CACHE_FILE=legacy_file,
            ):
                loaded = state._read_cache()
                self.assertTrue(loaded.get("__legacy__"))
                state.save_cache(loaded)

                self.assertTrue((cache_dir / "index.json").exists())
                reloaded = state._read_cache()
                self.assertEqual(reloaded["mapping"]["l-1"], ["a.example", "b.example"])
                self.assertTrue(
                    state.is_sync_complete(reloaded, "[AdBlock-DNS-Filters]")
                )
                self.assertEqual(
                    reloaded["reverse_mappings"]["[AdBlock-DNS-Filters]"],
                    {"a.example": "l-1", "b.example": "l-1"},
                )

    def test_interrupted_sync_resumes_against_live_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with mock.patch.multiple(
                config,
                CACHE_DIR=cache_dir,
                CACHE_INDEX_FILE=cache_dir / "index.json",
                CACHE_LISTS_DIR=cache_dir / "lists",
                CACHE_DESIRED_DIR=cache_dir / "desired",
                LEGACY_CACHE_FILE=root / "legacy.json",
            ):
                cache = state._empty_cache()
                cache["lists"] = [{"id": "l-1", "name": "[AdBlock-DNS-Filters] - 001"}]
                cache["mapping"] = {"l-1": ["old.example"]}
                state.set_cached_domain_state(
                    cache, "[AdBlock-DNS-Filters]", ["new.example", "old.example"]
                )
                state.save_cache(cache, changed_list="l-1")

                reloaded = state._read_cache()
                self.assertFalse(
                    state.is_sync_complete(reloaded, "[AdBlock-DNS-Filters]")
                )
                _, base = state.get_cached_domain_state(
                    reloaded, "[AdBlock-DNS-Filters]"
                )
                # Interrupted diff base is what is actually stored in l-1, not desired.
                self.assertEqual(base, {"old.example"})

    def test_github_workflow_and_cache_scoping(self) -> None:
        seen_urls: list[str] = []

        def fake_get(path):
            seen_urls.append(path)
            if "actions/workflows/main.yml/runs" in path:
                return {
                    "workflow_runs": [
                        {"id": 100, "status": "completed", "conclusion": "success"},
                        {"id": 99, "status": "completed", "conclusion": "failure"},
                    ]
                }
            if path == "/repos/o/r/actions/caches":
                return {
                    "actions_caches": [
                        {"id": 1, "key": "Linux-cloudflare-cache-10"},
                        {"id": 2, "key": "pip-cache-main"},
                    ]
                }
            raise AssertionError(path)

        deleted_urls: list[str] = []
        with (
            mock.patch.multiple(config, GITHUB_REPOSITORY="o/r", GITHUB_TOKEN="tok"),
            mock.patch.dict(
                os.environ,
                {
                    "GITHUB_WORKFLOW_REF": "o/r/.github/workflows/main.yml@refs/heads/main",
                    "GITHUB_RUN_ID": "99",
                },
            ),
            mock.patch("cloudflare_gateway.state.GithubAPI.get", side_effect=fake_get),
            mock.patch(
                "cloudflare_gateway.state.GithubAPI.delete",
                side_effect=lambda p: deleted_urls.append(p),
            ),
        ):
            status, run_ids = state.get_latest_workflow_status()
            self.assertEqual(status, "success")
            self.assertEqual(run_ids, [100])
            state.delete_cache()
            self.assertEqual(deleted_urls, ["/repos/o/r/actions/caches/1"])

    def test_end_to_end_sync_unbind_before_delete_sni_allow_and_precedence(self) -> None:
        fake = FakeCloudflareAccount()
        # Seed pre-existing non-managed user rule colliding at 900 & 1000 plus a manual list.
        fake.lists["ext-1"] = {"id": "ext-1", "name": "Manual List", "type": "DOMAIN", "count": 2}
        fake.list_items["ext-1"] = ["keep1.test", "keep2.test"]
        fake.rules["user-r1"] = {
            "id": "user-r1",
            "name": "Custom Corporate Rule",
            "action": "allow",
            "precedence": 900,
            "traffic": "dns.fqdn in $ext-1",
            "filters": ["dns"],
            "enabled": True,
        }
        fake.rules["user-r2"] = {
            "id": "user-r2",
            "name": "Custom Security Rule",
            "action": "block",
            "precedence": 1000,
            "traffic": "dns.fqdn in $ext-1",
            "filters": ["dns"],
            "enabled": True,
        }
        # Seed a legacy Allow rule from older fork versions.
        fake.rules["legacy-allow"] = {
            "id": "legacy-allow",
            "name": "[AdBlock-DNS-Filters] Allow",
            "action": "allow",
            "precedence": 899,
            "traffic": "any(dns.domains[*] in $ext-1)",
            "filters": ["dns"],
            "enabled": True,
        }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"

            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                    GATEWAY_LIST_CAPACITY=2,
                    MAX_GATEWAY_LISTS=6,
                    MAX_GATEWAY_DOMAINS=20,
                    ENABLE_SNI_FILTER=True,
                    ALLOW_MATCH_MODE="fqdn",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=fake.request,
                ),
                mock.patch.object(
                    CloudflareManager,
                    "__init__",
                    CloudflareManager.__init__,
                ),
            ):
                # 1) Cold start with 5 block domains (3 lists) + 2 allow domains (1 list)
                # External uses 1 list -> 3 + 1 + 1 = 5 <= 6 lists!
                with (
                    mock.patch(
                        "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                        return_value=["b1.test", "b2.test", "b3.test", "b4.test", "b5.test"],
                    ),
                    mock.patch(
                        "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                        return_value=["a1.test", "a2.test"],
                    ),
                ):
                    cache = state.load_cache()
                    CloudflareManager(cache).update_resources()

                rules_by_name = {r["name"]: r for r in fake.rules.values()}
                self.assertIn("[AdBlock-DNS-Filters] Block Ads", rules_by_name)
                self.assertIn("[AdBlock-DNS-Filters] Block Ads (SNI)", rules_by_name)
                self.assertIn("[AdAllow-DNS-Filters] Allow", rules_by_name)
                self.assertIn("[AdAllow-DNS-Filters] Allow (SNI)", rules_by_name)
                # Legacy rule was cleaned up cleanly.
                self.assertNotIn("[AdBlock-DNS-Filters] Allow", rules_by_name)

                # Verify exact expressions and filters.
                self.assertEqual(rules_by_name["[AdBlock-DNS-Filters] Block Ads"]["filters"], ["dns"])
                self.assertEqual(rules_by_name["[AdBlock-DNS-Filters] Block Ads (SNI)"]["filters"], ["l4"])
                self.assertIn("dns.fqdn in $", rules_by_name["[AdAllow-DNS-Filters] Allow"]["traffic"])
                self.assertIn("net.sni.host in $", rules_by_name["[AdAllow-DNS-Filters] Allow (SNI)"]["traffic"])
                self.assertEqual(rules_by_name["[AdAllow-DNS-Filters] Allow (SNI)"]["filters"], ["l4"])

                # Verify zero precedence collisions & strict Allow < Block order.
                precs = [r["precedence"] for r in fake.rules.values()]
                self.assertEqual(len(precs), len(set(precs)))
                self.assertLess(
                    rules_by_name["[AdAllow-DNS-Filters] Allow"]["precedence"],
                    rules_by_name["[AdBlock-DNS-Filters] Block Ads"]["precedence"],
                )
                self.assertLess(
                    rules_by_name["[AdAllow-DNS-Filters] Allow (SNI)"]["precedence"],
                    rules_by_name["[AdBlock-DNS-Filters] Block Ads (SNI)"]["precedence"],
                )

                # 2) Toggle ALLOW_MATCH_MODE=domains and ENABLE_SNI_FILTER=False WITHOUT changing domains!
                with (
                    mock.patch.multiple(
                        config,
                        ALLOW_MATCH_MODE="domains",
                        ENABLE_SNI_FILTER=False,
                    ),
                    mock.patch(
                        "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                        return_value=["b1.test", "b2.test", "b3.test", "b4.test", "b5.test"],
                    ),
                    mock.patch(
                        "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                        return_value=["a1.test", "a2.test"],
                    ),
                ):
                    cache2 = state.load_cache()
                    CloudflareManager(cache2).update_resources()

                rules_by_name = {r["name"]: r for r in fake.rules.values()}
                self.assertNotIn("[AdBlock-DNS-Filters] Block Ads (SNI)", rules_by_name)
                self.assertNotIn("[AdAllow-DNS-Filters] Allow (SNI)", rules_by_name)
                self.assertIn(
                    "any(dns.domains[*] in $",
                    rules_by_name["[AdAllow-DNS-Filters] Allow"]["traffic"],
                )

                # 3) Surgical shrink from 5->2 block domains (deletes 2 lists while unbound from rules!)
                # Also drop allow to 0 -> deletes Allow rule first, then deletes Allow list!
                with (
                    mock.patch.multiple(config, ENABLE_SNI_FILTER=False),
                    mock.patch(
                        "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                        return_value=["b1.test", "b6.test"],
                    ),
                    mock.patch(
                        "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                        return_value=[],
                    ),
                ):
                    cache3 = state.load_cache()
                    CloudflareManager(cache3).update_resources()

                managed_lists = [
                    l for l in fake.lists.values() if l["name"].startswith("[Ad")
                ]
                self.assertEqual(len(managed_lists), 1)
                self.assertEqual(sorted(fake.list_items[managed_lists[0]["id"]]), ["b1.test", "b6.test"])
                rules_by_name = {r["name"]: r for r in fake.rules.values()}
                self.assertNotIn("[AdAllow-DNS-Filters] Allow", rules_by_name)
                # External rule & list untouched.
                self.assertIn("ext-1", fake.lists)
                self.assertIn("user-r1", fake.rules)

                # 4) Delete all managed resources via delete_resources() (leave)
                cache4 = state.load_cache()
                CloudflareManager(cache4).delete_resources()
                managed_lists = [
                    l for l in fake.lists.values() if l["name"].startswith("[Ad")
                ]
                self.assertEqual(managed_lists, [])
                self.assertEqual(set(fake.rules), {"user-r1", "user-r2"})

    def test_empty_block_aborts_without_creating_empty_rule(self) -> None:
        fake = FakeCloudflareAccount()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=fake.request,
                ),
                mock.patch(
                    "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                    return_value=[],
                ),
                mock.patch(
                    "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                    return_value=[],
                ),
            ):
                cache = state.load_cache()
                with self.assertRaises(SystemExit) as ctx:
                    CloudflareManager(cache).update_resources()
                self.assertEqual(ctx.exception.code, 1)
                self.assertEqual(fake.rules, {})
                self.assertEqual(fake.lists, {})

    def test_quota_counts_external_lists_and_shrinks_before_growing(self) -> None:
        fake = FakeCloudflareAccount()
        # Start with 2 Allow lists + 2 Block lists = 4 total (max limit 4).
        # Next sync changes to 1 Allow list + 3 Block lists = 4 total -> must shrink Allow first!
        for idx, (prefix, doms) in enumerate(
            [
                ("[AdAllow-DNS-Filters] - 001", ["a1.test", "a2.test"]),
                ("[AdAllow-DNS-Filters] - 002", ["a3.test"]),
                ("[AdBlock-DNS-Filters] - 001", ["b1.test", "b2.test"]),
                ("[AdBlock-DNS-Filters] - 002", ["b3.test"]),
            ],
            start=1,
        ):
            lid = f"00000000-0000-0000-0000-00000000000{idx}"
            fake.lists[lid] = {"id": lid, "name": prefix, "type": "DOMAIN", "count": len(doms)}
            fake.list_items[lid] = doms
        fake.rules["r-allow"] = {
            "id": "r-allow",
            "name": "[AdAllow-DNS-Filters] Allow",
            "action": "allow",
            "precedence": 900,
            "filters": ["dns"],
            "enabled": True,
            "traffic": format_traffic_expression(
                [
                    "00000000-0000-0000-0000-000000000001",
                    "00000000-0000-0000-0000-000000000002",
                ],
                "dns.fqdn",
            ),
        }
        fake.rules["r-block"] = {
            "id": "r-block",
            "name": "[AdBlock-DNS-Filters] Block Ads",
            "action": "block",
            "precedence": 1000,
            "filters": ["dns"],
            "enabled": True,
            "traffic": format_traffic_expression(
                [
                    "00000000-0000-0000-0000-000000000003",
                    "00000000-0000-0000-0000-000000000004",
                ],
                "dns.domains",
            ),
        }

        peak_lists = 0
        orig_request = fake.request

        def tracking_request(method, endpoint, body=None, timeout=20):
            nonlocal peak_lists
            res = orig_request(method, endpoint, body=body, timeout=timeout)
            peak_lists = max(peak_lists, len(fake.lists))
            if len(fake.lists) > 4:
                raise AssertionError(f"Exceeded max list cap mid-sync: {len(fake.lists)}")
            return res

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                    GATEWAY_LIST_CAPACITY=2,
                    MAX_GATEWAY_LISTS=4,
                    MAX_GATEWAY_DOMAINS=20,
                    ENABLE_SNI_FILTER=False,
                    ALLOW_MATCH_MODE="fqdn",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=tracking_request,
                ),
                mock.patch(
                    "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                    return_value=["b1.test", "b2.test", "b3.test", "b4.test", "b5.test"],
                ),
                mock.patch(
                    "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                    return_value=["a1.test"],
                ),
            ):
                cache = state.load_cache()
                CloudflareManager(cache).update_resources()

        self.assertLessEqual(peak_lists, 4)
        self.assertEqual(len(fake.lists), 4)

    def test_reconcile_detects_external_item_count_drift(self) -> None:
        fake = FakeCloudflareAccount()
        lid = "00000000-0000-0000-0000-000000000099"
        fake.lists[lid] = {"id": lid, "name": "[AdBlock-DNS-Filters] - 001", "type": "DOMAIN", "count": 2}
        fake.list_items[lid] = ["a.test", "drifted.test"]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=fake.request,
                ),
            ):
                cache = state._empty_cache()
                cache["lists"] = [{"id": lid, "name": "[AdBlock-DNS-Filters] - 001"}]
                cache["mapping"] = {lid: ["a.test"]}  # count 1 != live count 2
                state.set_cached_domain_state(cache, "[AdBlock-DNS-Filters]", ["a.test"])
                state.set_sync_phase(cache, "[AdBlock-DNS-Filters]", "done")

                state.reconcile_live_state(cache, managed_prefixes=("[AdBlock-DNS-Filters]",))
                self.assertNotIn(lid, cache["mapping"])
                self.assertFalse(state.is_sync_complete(cache, "[AdBlock-DNS-Filters]"))
                self.assertEqual(state.get_cached_reverse_mapping(cache, "[AdBlock-DNS-Filters]"), {})

    def test_legacy_allow_rule_migrates_in_place_without_409(self) -> None:
        fake = FakeCloudflareAccount()
        blk_id = "11111111-0001-aaaa-bbbb"
        allow_id = "11111111-0002-aaaa-bbbb"
        fake.lists[blk_id] = {
            "id": blk_id,
            "name": "[AdBlock-DNS-Filters] - 001",
            "type": "DOMAIN",
            "count": 1,
        }
        fake.list_items[blk_id] = ["old-b.test"]
        fake.lists[allow_id] = {
            "id": allow_id,
            "name": "[AdAllow-DNS-Filters] - 001",
            "type": "DOMAIN",
            "count": 1,
        }
        fake.list_items[allow_id] = ["old-a.test"]

        fake.rules["r-block"] = {
            "id": "r-block",
            "name": "[AdBlock-DNS-Filters] Block Ads",
            "action": "block",
            "precedence": 1000,
            "traffic": f"any(dns.domains[*] in ${blk_id})",
            "filters": ["dns"],
            "enabled": True,
        }
        fake.rules["legacy-allow"] = {
            "id": "legacy-allow",
            "name": "[AdBlock-DNS-Filters] Allow",
            "action": "allow",
            "precedence": 900,
            "traffic": f"any(dns.domains[*] in ${allow_id})",
            "filters": ["dns"],
            "enabled": True,
        }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                    GATEWAY_LIST_CAPACITY=10,
                    MAX_GATEWAY_LISTS=6,
                    MAX_GATEWAY_DOMAINS=40,
                    ENABLE_SNI_FILTER=False,
                    ALLOW_MATCH_MODE="domains",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=fake.request,
                ),
                mock.patch(
                    "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                    return_value=["b1.test", "b2.test"],
                ),
                mock.patch(
                    "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                    return_value=["a1.test", "a2.test"],
                ),
            ):
                CloudflareManager(state.load_cache()).update_resources()

        rules_by_name = {r["name"]: r for r in fake.rules.values()}
        self.assertIn("[AdAllow-DNS-Filters] Allow", rules_by_name)
        self.assertNotIn("[AdBlock-DNS-Filters] Allow", rules_by_name)
        self.assertEqual(len(fake.rules), 2)
        self.assertEqual(rules_by_name["[AdAllow-DNS-Filters] Allow"]["id"], "legacy-allow")
        self.assertEqual(rules_by_name["[AdAllow-DNS-Filters] Allow"]["precedence"], 900)
        self.assertEqual(rules_by_name["[AdBlock-DNS-Filters] Block Ads"]["precedence"], 1000)

    def test_fragmented_lists_compact_in_full_and_surgical_sync(self) -> None:
        fake = FakeCloudflareAccount()
        b1, b2, b3 = (
            "11111111-1001-aaaa-bbbb",
            "11111111-1002-aaaa-bbbb",
            "11111111-1003-aaaa-bbbb",
        )
        a1, a2 = "11111111-2001-aaaa-bbbb", "11111111-2002-aaaa-bbbb"
        fake.lists[b1] = {"id": b1, "name": "[AdBlock-DNS-Filters] - 001", "type": "DOMAIN", "count": 3}
        fake.list_items[b1] = ["b1.test", "b2.test", "b3.test"]
        fake.lists[b2] = {"id": b2, "name": "[AdBlock-DNS-Filters] - 002", "type": "DOMAIN", "count": 3}
        fake.list_items[b2] = ["b4.test", "b5.test", "b6.test"]
        fake.lists[b3] = {"id": b3, "name": "[AdBlock-DNS-Filters] - 003", "type": "DOMAIN", "count": 3}
        fake.list_items[b3] = ["b7.test", "b8.test", "b9.test"]
        fake.lists[a1] = {"id": a1, "name": "[AdAllow-DNS-Filters] - 001", "type": "DOMAIN", "count": 2}
        fake.list_items[a1] = ["a1.test", "a2.test"]
        fake.lists[a2] = {"id": a2, "name": "[AdAllow-DNS-Filters] - 002", "type": "DOMAIN", "count": 1}
        fake.list_items[a2] = ["a3.test"]

        fake.rules["r-block"] = {
            "id": "r-block",
            "name": "[AdBlock-DNS-Filters] Block Ads",
            "action": "block",
            "precedence": 1000,
            "traffic": f"any(dns.domains[*] in ${b1}) or any(dns.domains[*] in ${b2}) or any(dns.domains[*] in ${b3})",
            "filters": ["dns"],
            "enabled": True,
        }
        fake.rules["r-allow"] = {
            "id": "r-allow",
            "name": "[AdAllow-DNS-Filters] Allow",
            "action": "allow",
            "precedence": 900,
            "traffic": f"any(dns.domains[*] in ${a1}) or any(dns.domains[*] in ${a2})",
            "filters": ["dns"],
            "enabled": True,
        }

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                    GATEWAY_LIST_CAPACITY=3,
                    MAX_GATEWAY_LISTS=6,
                    MAX_GATEWAY_DOMAINS=18,
                    ENABLE_SNI_FILTER=False,
                    ALLOW_MATCH_MODE="domains",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=fake.request,
                ),
            ):
                # 1) Cold start (full sync): Allow [a1+a2] + [a3] compacts into single slot a1; a2 is deleted.
                with (
                    mock.patch(
                        "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                        return_value=[f"b{i}.test" for i in range(1, 10)],
                    ),
                    mock.patch(
                        "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                        return_value=["a1.test", "a2.test", "a3.test"],
                    ),
                ):
                    CloudflareManager(state.load_cache()).update_resources()

                allow_lists = [
                    lst
                    for lst in fake.lists.values()
                    if lst["name"].startswith("[AdAllow-DNS-Filters]")
                ]
                self.assertEqual(len(allow_lists), 1)
                self.assertEqual(set(fake.list_items[allow_lists[0]["id"]]), {"a1.test", "a2.test", "a3.test"})
                self.assertNotIn(a2, fake.lists)

                # 2) Warm cache (surgical sync): shrink 9 block domains across 3 lists down to 4 -> compacts to 2 lists.
                with (
                    mock.patch(
                        "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                        return_value=["b3.test", "b6.test", "b8.test", "b9.test"],
                    ),
                    mock.patch(
                        "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                        return_value=["a1.test", "a2.test", "a3.test"],
                    ),
                ):
                    CloudflareManager(state.load_cache()).update_resources()

                block_lists = sorted(
                    (
                        lst
                        for lst in fake.lists.values()
                        if lst["name"].startswith("[AdBlock-DNS-Filters]")
                    ),
                    key=lambda lst: lst["name"],
                )
                self.assertEqual(len(block_lists), 2)
                self.assertEqual(len(fake.list_items[block_lists[0]["id"]]), 3)
                self.assertEqual(len(fake.list_items[block_lists[1]["id"]]), 1)
                self.assertNotIn(b3, fake.lists)
                self.assertNotIn(b3, fake.rules["r-block"]["traffic"])

    def test_conflict_409_refreshes_rules_and_retries_on_free_precedence(self) -> None:
        fake = FakeCloudflareAccount()
        b1 = "11111111-3001-aaaa-bbbb"
        ext1 = "11111111-3999-aaaa-bbbb"
        fake.lists[b1] = {"id": b1, "name": "[AdBlock-DNS-Filters] - 001", "type": "DOMAIN", "count": 1}
        fake.list_items[b1] = ["b1.test"]
        fake.lists[ext1] = {"id": ext1, "name": "Manual List", "type": "DOMAIN", "count": 1}
        fake.list_items[ext1] = ["ext.test"]

        fake.rules["r-block"] = {
            "id": "r-block",
            "name": "[AdBlock-DNS-Filters] Block Ads",
            "action": "block",
            "precedence": 1000,
            "traffic": f"any(dns.domains[*] in ${b1})",
            "filters": ["dns"],
            "enabled": True,
        }
        # Hidden rule occupying precedence 900 that the first GET /rules snapshot omits, forcing 409 on POST.
        fake.rules["ext-hidden"] = {
            "id": "ext-hidden",
            "name": "External Hidden Rule",
            "action": "allow",
            "precedence": 900,
            "traffic": f"dns.fqdn in ${ext1}",
            "filters": ["dns"],
            "enabled": True,
        }

        get_rules_calls = 0

        def stale_then_live_request(method: str, endpoint: str, body=None, timeout=20):
            nonlocal get_rules_calls
            if method == "GET" and endpoint == "/rules":
                get_rules_calls += 1
                status, data = fake.request(method, endpoint, body=body, timeout=timeout)
                if get_rules_calls == 1:
                    data["result"] = [r for r in data["result"] if r["id"] != "ext-hidden"]
                return status, data
            return fake.request(method, endpoint, body=body, timeout=timeout)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cache_dir = root / "cloudflare_cache"
            with (
                mock.patch.multiple(
                    config,
                    CF_API_TOKEN="tok",
                    CF_IDENTIFIER="acc",
                    CACHE_DIR=cache_dir,
                    CACHE_INDEX_FILE=cache_dir / "index.json",
                    CACHE_LISTS_DIR=cache_dir / "lists",
                    CACHE_DESIRED_DIR=cache_dir / "desired",
                    LEGACY_CACHE_FILE=root / "legacy.json",
                    GATEWAY_LIST_CAPACITY=10,
                    MAX_GATEWAY_LISTS=6,
                    MAX_GATEWAY_DOMAINS=40,
                    ENABLE_SNI_FILTER=False,
                    ALLOW_MATCH_MODE="domains",
                ),
                mock.patch(
                    "cloudflare_gateway.api.cloudflare_gateway_request",
                    side_effect=stale_then_live_request,
                ),
                mock.patch(
                    "cloudflare_gateway.manager.BlockDomainConverter.process_urls",
                    return_value=["b1.test"],
                ),
                mock.patch(
                    "cloudflare_gateway.manager.AllowDomainConverter.process_urls",
                    return_value=["a1.test"],
                ),
            ):
                CloudflareManager(state.load_cache()).update_resources()

        rules_by_name = {r["name"]: r for r in fake.rules.values()}
        self.assertIn("[AdAllow-DNS-Filters] Allow", rules_by_name)
        self.assertNotEqual(rules_by_name["[AdAllow-DNS-Filters] Allow"]["precedence"], 900)
        self.assertEqual(rules_by_name["External Hidden Rule"]["precedence"], 900)
        self.assertGreater(get_rules_calls, 1)
        self.assertGreaterEqual(fake.calls.count(("POST", "/rules")), 2)


if __name__ == "__main__":
    unittest.main()
