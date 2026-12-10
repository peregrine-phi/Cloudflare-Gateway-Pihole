"""Thin wrapper around the Cloudflare Gateway lists and rules REST API."""

from __future__ import annotations

import json
from collections.abc import Sequence
from urllib.parse import urlencode

from .http_client import (
    RateLimitException,  # noqa: F401
    cloudflare_gateway_request,
    retry,
    retry_config,
)

API_DESCRIPTION = "Managed by Cloudflare-Gateway-DNS-Filter"

_SCALAR_HOST_FIELDS = frozenset({"dns.fqdn", "net.sni.host"})
_PRESERVED_PUT_RULE_FIELDS = (
    "rule_settings",
    "identity",
    "device_posture",
    "schedule",
    "expiration",
)


def format_traffic_expression(
    list_ids: Sequence[str],
    traffic_field: str = "dns.domains",
) -> str:
    """Build a Cloudflare wirefilter expression referencing ``list_ids``."""
    if not list_ids:
        raise ValueError("Gateway rule expression requires at least one list ID.")

    if traffic_field in _SCALAR_HOST_FIELDS:
        return " or ".join(f"{traffic_field} in ${lst}" for lst in list_ids)
    return " or ".join(f"any({traffic_field}[*] in ${lst})" for lst in list_ids)


def build_rule_payload(
    rule_name: str,
    list_ids: Sequence[str],
    action: str = "block",
    priority: int = 1000,
    filters: Sequence[str] | None = None,
    traffic_field: str = "dns.domains",
    existing_rule: dict | None = None,
) -> dict:
    """Construct a Gateway rule request payload for create/update calls."""
    payload: dict = {
        "name": rule_name,
        "description": f"{API_DESCRIPTION} ({action})",
        "action": action,
        "precedence": priority,
        "traffic": format_traffic_expression(list_ids, traffic_field=traffic_field),
        "enabled": True,
    }
    if filters:
        payload["filters"] = list(filters)

    if existing_rule:
        for field in _PRESERVED_PUT_RULE_FIELDS:
            value = existing_rule.get(field)
            if value:
                payload[field] = value

    return payload


@retry(**retry_config)
def create_list(name: str, domains: Sequence[str]) -> dict:
    data = {
        "name": name,
        "description": API_DESCRIPTION,
        "type": "DOMAIN",
        "items": [{"value": domain} for domain in domains],
    }
    _, response = cloudflare_gateway_request("POST", "/lists", body=json.dumps(data))
    return response["result"]


@retry(**retry_config)
def update_list(
    list_id: str, remove_items: Sequence[str], append_items: Sequence[str]
) -> dict:
    data = {
        "remove": list(remove_items),
        "append": [{"value": domain} for domain in append_items],
    }
    _, response = cloudflare_gateway_request(
        "PATCH", f"/lists/{list_id}", body=json.dumps(data)
    )
    return response["result"]


@retry(**retry_config)
def create_rule(
    rule_name: str,
    list_ids: Sequence[str],
    action: str = "block",
    priority: int = 1000,
    filters: Sequence[str] | None = ("dns",),
    traffic_field: str = "dns.domains",
) -> dict:
    data = build_rule_payload(
        rule_name,
        list_ids,
        action=action,
        priority=priority,
        filters=filters,
        traffic_field=traffic_field,
    )
    _, response = cloudflare_gateway_request("POST", "/rules", body=json.dumps(data))
    return response["result"]


@retry(**retry_config)
def update_rule(
    rule_name: str,
    rule_id: str,
    list_ids: Sequence[str],
    action: str = "block",
    priority: int = 1000,
    filters: Sequence[str] | None = ("dns",),
    traffic_field: str = "dns.domains",
    existing_rule: dict | None = None,
) -> dict:
    data = build_rule_payload(
        rule_name,
        list_ids,
        action=action,
        priority=priority,
        filters=filters,
        traffic_field=traffic_field,
        existing_rule=existing_rule,
    )
    _, response = cloudflare_gateway_request(
        "PUT", f"/rules/{rule_id}", body=json.dumps(data)
    )
    return response["result"]


@retry(**retry_config)
def _get_page(endpoint: str) -> dict:
    _, response = cloudflare_gateway_request("GET", endpoint)
    return response


def get_paginated(base_endpoint: str) -> list[dict]:
    """Fetch all items from ``/lists`` or ``/rules``, following pagination if present."""
    results: list[dict] = []
    page = 1
    cursor: str | None = None
    seen_cursors: set[str] = set()

    while True:
        if page == 1 and cursor is None:
            endpoint = base_endpoint
        else:
            sep = "&" if "?" in base_endpoint else "?"
            params = {"cursor": cursor} if cursor else {"page": page}
            endpoint = f"{base_endpoint}{sep}{urlencode(params)}"

        response = _get_page(endpoint)
        batch = response.get("result") or []
        results.extend(batch)

        info_meta = response.get("result_info") or {}
        cursors = info_meta.get("cursors") or {}
        next_cursor = cursors.get("after")
        if next_cursor and next_cursor not in seen_cursors and batch:
            seen_cursors.add(next_cursor)
            cursor = next_cursor
            continue

        total_pages = info_meta.get("total_pages")
        current_page = info_meta.get("page") or page
        if total_pages and current_page < total_pages and batch:
            page = current_page + 1
            continue

        break

    return results


def get_lists(prefix_name: str = "") -> list[dict]:
    lists = get_paginated("/lists")
    if not prefix_name:
        return lists
    return [lst for lst in lists if lst["name"].startswith(prefix_name)]


def get_rules(rule_name_prefix: str = "") -> list[dict]:
    rules = get_paginated("/rules")
    if not rule_name_prefix:
        return rules
    return [rule for rule in rules if rule["name"].startswith(rule_name_prefix)]


@retry(**retry_config)
def delete_list(list_id: str) -> dict:
    _, response = cloudflare_gateway_request("DELETE", f"/lists/{list_id}")
    return response["result"]


@retry(**retry_config)
def delete_rule(rule_id: str) -> dict:
    _, response = cloudflare_gateway_request("DELETE", f"/rules/{rule_id}")
    return response["result"]


def get_list_items(list_id: str, per_page: int = 1000) -> list[str]:
    """Fetch every item in a Gateway list across all pages/cursors."""
    items: list[str] = []
    page = 1
    cursor: str | None = None
    seen_cursors: set[str] = set()

    while True:
        if cursor:
            query = urlencode({"per_page": per_page, "cursor": cursor})
        else:
            query = urlencode({"page": page, "per_page": per_page})
        response = _get_page(f"/lists/{list_id}/items?{query}")
        batch = response.get("result") or []
        items.extend(item["value"] for item in batch)

        info_meta = response.get("result_info") or {}
        cursors = info_meta.get("cursors") or {}
        next_cursor = cursors.get("after")
        if next_cursor and next_cursor not in seen_cursors and batch:
            seen_cursors.add(next_cursor)
            cursor = next_cursor
            continue

        total_pages = info_meta.get("total_pages")
        current_page = info_meta.get("page") or page
        if total_pages is not None:
            if current_page >= total_pages or not batch:
                break
            page = current_page + 1
            continue

        # Fallback if result_info omits total_pages: stop once a partial/empty page arrives.
        if len(batch) < per_page:
            break
        page += 1

    return items
