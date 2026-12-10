"""Reconcile local block/allow domain sources with Cloudflare Gateway."""

from __future__ import annotations

import math
import re
from collections.abc import Sequence

from . import config, state
from .api import (
    build_rule_payload,
    create_list,
    create_rule,
    delete_list,
    delete_rule,
    get_rules,
    update_list,
    update_rule,
)
from .http_client import ConflictException, NotFoundException
from .log import fatal, info, warn
from .sources import AllowDomainConverter, BlockDomainConverter

_WHITESPACE_RE = re.compile(r"\s+")


def _traffic_signature(traffic: str | None) -> str:
    """Order-insensitive signature of a Gateway wirefilter expression."""
    if not traffic:
        return ""
    clauses = [
        _WHITESPACE_RE.sub(" ", part.strip())
        for part in traffic.split(" or ")
        if part.strip()
    ]
    return " or ".join(sorted(clauses))


def _pick_precedence(
    preferred: int,
    existing_rule: dict | None,
    taken: set[int],
    *,
    strict_after: int | None = None,
    strict_before: int | None = None,
) -> int:
    """Pick an unused Gateway rule precedence integer respecting ordering bounds."""
    min_allowed = max(1, (strict_after + 1) if strict_after is not None else 1)

    def _valid(candidate: int) -> bool:
        if candidate < min_allowed:
            return False
        if strict_before is not None and candidate >= strict_before:
            return False
        return candidate not in taken

    if existing_rule is not None:
        existing_prec = existing_rule.get("precedence")
        if isinstance(existing_prec, int) and _valid(existing_prec):
            return existing_prec

    if _valid(preferred):
        return preferred

    candidate = max(preferred, min_allowed)
    upper_limit = strict_before if strict_before is not None else candidate + 10000
    while candidate < upper_limit:
        if _valid(candidate):
            return candidate
        candidate += 1

    # Search downward between min_allowed and preferred when tightly bounded.
    candidate = min(preferred - 1, upper_limit - 1)
    while candidate >= min_allowed:
        if _valid(candidate):
            return candidate
        candidate -= 1

    # Unbounded fallback above everything already used.
    candidate = max([min_allowed, *taken], default=preferred) + 1
    while candidate in taken:
        candidate += 1
    return candidate


def _extract_index(list_name: str) -> int | None:
    tail = list_name.rsplit("-", 1)[-1].strip()
    return int(tail) if tail.isdigit() else None


class CloudflareManager:
    """Orchestrate Cloudflare Gateway Domain lists and DNS/L4 rules."""

    def __init__(self, cache: state.Cache) -> None:
        self.cache = cache

        self.block_list_name = f"[{config.BLOCK_PREFIX}]"
        self.block_rule_name = f"[{config.BLOCK_PREFIX}] Block Ads"
        self.block_sni_rule_name = f"[{config.BLOCK_PREFIX}] Block Ads (SNI)"

        self.allow_list_name = f"[{config.ALLOW_PREFIX}]"
        self.allow_rule_name = f"[{config.ALLOW_PREFIX}] Allow"
        self.allow_sni_rule_name = f"[{config.ALLOW_PREFIX}] Allow (SNI)"
        self.legacy_allow_rule_name = config.LEGACY_ALLOW_RULE_NAME

    def _allow_traffic_fields(self) -> tuple[str, str]:
        if config.ALLOW_MATCH_MODE == "domains":
            return "dns.domains", "net.sni.domains"
        return "dns.fqdn", "net.sni.host"

    def _managed_rule_names(self) -> set[str]:
        return {
            self.block_rule_name,
            self.block_sni_rule_name,
            self.allow_rule_name,
            self.allow_sni_rule_name,
            self.legacy_allow_rule_name,
        }

    def _find_exact_rule(self, rule_name: str) -> dict | None:
        return next(
            (rule for rule in self.cache.get("rules", []) if rule.get("name") == rule_name),
            None,
        )

    def _plan_precedences(self, has_allow: bool) -> dict[str, int]:
        """Compute unique, non-colliding precedences across the entire account."""
        block_dns_rule = self._find_exact_rule(self.block_rule_name)
        block_sni_rule = (
            self._find_exact_rule(self.block_sni_rule_name)
            if config.ENABLE_SNI_FILTER
            else None
        )
        allow_dns_rule = (
            self._find_exact_rule(self.allow_rule_name)
            or self._find_exact_rule(self.legacy_allow_rule_name)
            if has_allow
            else None
        )
        allow_sni_rule = (
            self._find_exact_rule(self.allow_sni_rule_name)
            if has_allow and config.ENABLE_SNI_FILTER
            else None
        )

        # Preserve every live rule's current precedence in `all_live` except
        # the exact rule being updated in place, preventing 409 conflicts even
        # when Block and Allow or legacy rules swap/rename in the same run.
        live_by_id = {
            rule["id"]: rule["precedence"]
            for rule in self.cache.get("rules", [])
            if not rule.get("deleted_at")
            and isinstance(rule.get("precedence"), int)
            and rule.get("id")
        }

        assigned_targets: set[int] = set()
        plan: dict[str, int] = {}
        allow_ceiling = 0

        def _taken_for(existing_rule: dict | None) -> set[int]:
            own_id = existing_rule.get("id") if existing_rule else None
            live_other = {
                prec for rid, prec in live_by_id.items() if rid != own_id
            }
            return live_other | assigned_targets

        if has_allow:
            allow_dns_prec = _pick_precedence(
                config.ALLOW_PRECEDENCE, allow_dns_rule, _taken_for(allow_dns_rule)
            )
            assigned_targets.add(allow_dns_prec)
            plan[self.allow_rule_name] = allow_dns_prec
            allow_ceiling = allow_dns_prec

            if config.ENABLE_SNI_FILTER:
                allow_sni_prec = _pick_precedence(
                    config.ALLOW_SNI_PRECEDENCE,
                    allow_sni_rule,
                    _taken_for(allow_sni_rule),
                )
                assigned_targets.add(allow_sni_prec)
                plan[self.allow_sni_rule_name] = allow_sni_prec
                allow_ceiling = max(allow_ceiling, allow_sni_prec)

        block_dns_prec = _pick_precedence(
            config.BLOCK_PRECEDENCE,
            block_dns_rule,
            _taken_for(block_dns_rule),
            strict_after=allow_ceiling if has_allow else None,
        )
        assigned_targets.add(block_dns_prec)
        plan[self.block_rule_name] = block_dns_prec

        if config.ENABLE_SNI_FILTER:
            block_sni_prec = _pick_precedence(
                config.BLOCK_SNI_PRECEDENCE,
                block_sni_rule,
                _taken_for(block_sni_rule),
                strict_after=allow_ceiling if has_allow else None,
            )
            assigned_targets.add(block_sni_prec)
            plan[self.block_sni_rule_name] = block_sni_prec

        return plan

    def _rule_needs_update(
        self, existing_rule: dict, desired_payload: dict, list_ids: Sequence[str]
    ) -> bool:
        if existing_rule.get("name") != desired_payload["name"]:
            return True
        if state.extract_list_ids(existing_rule) != set(list_ids):
            return True
        if _traffic_signature(existing_rule.get("traffic")) != _traffic_signature(
            desired_payload["traffic"]
        ):
            return True
        if (existing_rule.get("filters") or []) != (
            desired_payload.get("filters") or []
        ):
            return True
        if existing_rule.get("action") != desired_payload["action"]:
            return True
        if existing_rule.get("precedence") != desired_payload["precedence"]:
            return True
        return existing_rule.get("enabled") is not True

    def _resolve_conflict_precedence(
        self,
        rule_name: str,
        rule_action: str,
        conflicting_priority: int,
        existing_id: str | None = None,
    ) -> int:
        """Refresh live rules on HTTP 409 and choose a verified free precedence."""
        live_rules = get_rules("")
        self.cache["rules"] = live_rules
        taken = {
            rule["precedence"]
            for rule in live_rules
            if not rule.get("deleted_at")
            and rule.get("id") != existing_id
            and isinstance(rule.get("precedence"), int)
        }
        # Never retry the exact precedence value that just returned 409.
        taken.add(conflicting_priority)

        strict_before: int | None = None
        strict_after: int | None = None
        if rule_action == "allow":
            block_precs = [
                rule["precedence"]
                for rule in live_rules
                if rule.get("name") in (self.block_rule_name, self.block_sni_rule_name)
                and isinstance(rule.get("precedence"), int)
            ]
            if block_precs:
                strict_before = min(block_precs)
        else:
            allow_precs = [
                rule["precedence"]
                for rule in live_rules
                if rule.get("name")
                in (self.allow_rule_name, self.allow_sni_rule_name, self.legacy_allow_rule_name)
                and isinstance(rule.get("precedence"), int)
            ]
            if allow_precs:
                strict_after = max(allow_precs)

        return _pick_precedence(
            conflicting_priority,
            None,
            taken,
            strict_after=strict_after,
            strict_before=strict_before,
        )

    def _find_target_rule(
        self, rule_name: str, legacy_names: Sequence[str] = ()
    ) -> dict | None:
        found = self._find_exact_rule(rule_name)
        if found is not None:
            return found
        for legacy_name in legacy_names:
            found = self._find_exact_rule(legacy_name)
            if found is not None:
                return found
        return None

    def _sync_rule(
        self,
        list_ids: Sequence[str],
        rule_name: str,
        rule_action: str,
        rule_priority: int,
        filters: Sequence[str] = ("dns",),
        traffic_field: str = "dns.domains",
        legacy_names: Sequence[str] = (),
    ) -> None:
        if not list_ids:
            raise ValueError(f"Refusing to create/update rule {rule_name!r} without list IDs.")

        def _commit(priority: int) -> None:
            existing_rule = self._find_target_rule(rule_name, legacy_names)
            desired_payload = build_rule_payload(
                rule_name,
                list_ids,
                action=rule_action,
                priority=priority,
                filters=filters,
                traffic_field=traffic_field,
                existing_rule=existing_rule,
            )
            if existing_rule:
                if not self._rule_needs_update(existing_rule, desired_payload, list_ids):
                    warn(f"[·] Skipping rule update (unchanged): {rule_name}")
                    return
                try:
                    updated = update_rule(
                        rule_name,
                        existing_rule["id"],
                        list_ids,
                        action=rule_action,
                        priority=priority,
                        filters=filters,
                        traffic_field=traffic_field,
                        existing_rule=existing_rule,
                    )
                    info(f"[~] Updated rule: {updated['name']}")
                    self.cache["rules"] = [
                        rule
                        for rule in self.cache["rules"]
                        if rule["id"] != existing_rule["id"]
                    ]
                    self.cache["rules"].append(updated)
                except NotFoundException:
                    warn(
                        f"[·] Rule {rule_name} ({existing_rule['id']}) missing on "
                        f"Cloudflare — recreating"
                    )
                    self.cache["rules"] = [
                        rule
                        for rule in self.cache["rules"]
                        if rule["id"] != existing_rule["id"]
                    ]
                    created = create_rule(
                        rule_name,
                        list_ids,
                        action=rule_action,
                        priority=priority,
                        filters=filters,
                        traffic_field=traffic_field,
                    )
                    info(f"[+] Recreated rule: {created['name']}")
                    self.cache["rules"].append(created)
            else:
                created = create_rule(
                    rule_name,
                    list_ids,
                    action=rule_action,
                    priority=priority,
                    filters=filters,
                    traffic_field=traffic_field,
                )
                info(f"[+] Created rule: {created['name']}")
                self.cache["rules"].append(created)

        try:
            _commit(rule_priority)
        except ConflictException:
            current_existing = self._find_target_rule(rule_name, legacy_names)
            fallback_priority = self._resolve_conflict_precedence(
                rule_name,
                rule_action,
                rule_priority,
                existing_id=current_existing.get("id") if current_existing else None,
            )
            warn(
                f"[·] Precedence {rule_priority} conflicted for {rule_name} "
                f"— retrying with free precedence {fallback_priority}"
            )
            _commit(fallback_priority)

        state.save_cache(self.cache)

    def _delete_rule_by_name(self, rule_name: str) -> None:
        current_rules = [
            rule
            for rule in state.get_current_rules(self.cache, rule_name)
            if rule["name"] == rule_name
        ]
        for rule in current_rules:
            try:
                delete_rule(rule["id"])
                info(f"[−] Deleted rule: {rule['name']}")
            except NotFoundException:
                warn(f"[·] Rule {rule['name']} already gone on Cloudflare — skipping")
            self.cache["rules"] = [
                item for item in self.cache["rules"] if item["id"] != rule["id"]
            ]
            state.save_cache(self.cache)

    def _delete_obsolete_lists(self, list_ids: Sequence[str], name_by_id: dict[str, str]) -> None:
        for list_id in list_ids:
            list_name = name_by_id.get(list_id, list_id)
            try:
                delete_list(list_id)
                info(f"[−] Deleted list: {list_name}")
            except NotFoundException:
                warn(f"[·] List {list_name} already gone on Cloudflare — skipping")
            self.cache["lists"] = [
                item for item in self.cache.get("lists", []) if item["id"] != list_id
            ]
            self.cache.get("mapping", {}).pop(list_id, None)
            state.save_cache(self.cache, changed_list=list_id)

    def _delete_by_prefix(self, list_name_prefix: str, rule_names: Sequence[str]) -> None:
        for rule_name in rule_names:
            self._delete_rule_by_name(rule_name)

        current_lists = sorted(
            state.get_current_lists(self.cache, list_name_prefix),
            key=state.safe_sort_key,
        )
        self._delete_obsolete_lists(
            [lst["id"] for lst in current_lists],
            {lst["id"]: lst["name"] for lst in current_lists},
        )
        state.clear_cached_domain_state(self.cache, list_name_prefix)
        state.save_cache(self.cache)

    def _next_available_list_name(self, prefix: str, used_indexes: set[int]) -> str:
        index = 1
        while index in used_indexes:
            index += 1
        used_indexes.add(index)
        return f"{prefix} - {index:03d}"

    def _sync_rules_for_prefix(
        self,
        list_ids: Sequence[str],
        *,
        dns_rule_name: str,
        dns_traffic_field: str,
        sni_rule_name: str,
        sni_traffic_field: str,
        rule_action: str,
        precedence_plan: dict[str, int],
        extra_cleanup_rules: Sequence[str] = (),
    ) -> None:
        dns_prec = precedence_plan[dns_rule_name]
        self._sync_rule(
            list_ids,
            dns_rule_name,
            rule_action,
            dns_prec,
            filters=("dns",),
            traffic_field=dns_traffic_field,
            legacy_names=extra_cleanup_rules,
        )

        if config.ENABLE_SNI_FILTER:
            sni_prec = precedence_plan[sni_rule_name]
            self._sync_rule(
                list_ids,
                sni_rule_name,
                rule_action,
                sni_prec,
                filters=("l4",),
                traffic_field=sni_traffic_field,
            )
        else:
            self._delete_rule_by_name(sni_rule_name)

        for cleanup_rule in extra_cleanup_rules:
            self._delete_rule_by_name(cleanup_rule)

    def _sync_lists(
        self,
        domains: Sequence[str],
        *,
        list_name_prefix: str,
        dns_rule_name: str,
        dns_traffic_field: str,
        sni_rule_name: str,
        sni_traffic_field: str,
        rule_action: str,
        precedence_plan: dict[str, int],
        delete_when_empty: bool = False,
        extra_cleanup_rules: Sequence[str] = (),
    ) -> list[str]:
        if not domains:
            if delete_when_empty:
                info(f"[·] {list_name_prefix} is empty — cleaning up allow rules and lists")
                self._delete_by_prefix(
                    list_name_prefix,
                    [dns_rule_name, sni_rule_name, *extra_cleanup_rules],
                )
                return []
            fatal(
                f"Domain source for {list_name_prefix} produced 0 domains. "
                "Aborting before modifying Cloudflare rules or lists."
            )

        current_lists = sorted(
            state.get_current_lists(self.cache, list_name_prefix),
            key=state.safe_sort_key,
        )

        # --- Fast path: skip list mutations if desired domains & cache match live state ---
        cached_hash, cached_domains = state.get_cached_domain_state(
            self.cache, list_name_prefix
        )
        current_hash = state.compute_domain_hash(domains)
        mapping = self.cache.get("mapping", {})
        all_cached = bool(current_lists) and all(
            lst["id"] in mapping for lst in current_lists
        )
        if (
            state.is_sync_complete(self.cache, list_name_prefix)
            and cached_hash is not None
            and cached_hash == current_hash
            and all_cached
        ):
            info(
                f"[·] No changes detected for {list_name_prefix} "
                f"({len(domains)} domains) — skipping list updates"
            )
            existing_ids = [lst["id"] for lst in current_lists]
            self._sync_rules_for_prefix(
                existing_ids,
                dns_rule_name=dns_rule_name,
                dns_traffic_field=dns_traffic_field,
                sni_rule_name=sni_rule_name,
                sni_traffic_field=sni_traffic_field,
                rule_action=rule_action,
                precedence_plan=precedence_plan,
                extra_cleanup_rules=extra_cleanup_rules,
            )
            return existing_ids

        to_add, to_remove = state.get_domain_diff(domains, cached_domains)
        if cached_hash is None:
            info(f"[+] First sync for {list_name_prefix} — uploading {len(domains)} domains")
        else:
            info(
                f"[⟳] {list_name_prefix} changed: "
                f"+{len(to_add)} / -{len(to_remove)} domains"
            )

        state.set_cached_domain_state(self.cache, list_name_prefix, domains)
        state.save_cache(self.cache)

        reverse_map = state.get_cached_reverse_mapping(self.cache, list_name_prefix)
        if reverse_map and all_cached:
            info(
                f"[↓] Using reverse mapping ({len(reverse_map)} entries) "
                "for surgical list sync"
            )
            new_list_ids, obsolete_list_ids = self._sync_lists_surgical(
                current_lists, to_add, to_remove, reverse_map, list_name_prefix
            )
        else:
            info("[⟳] Falling back to full per-list sync")
            new_list_ids, obsolete_list_ids = self._sync_lists_full(
                domains, current_lists, list_name_prefix
            )

        new_reverse = state.build_reverse_mapping(
            self.cache, new_list_ids, list_name_prefix
        )
        state.set_cached_reverse_mapping(self.cache, list_name_prefix, new_reverse)

        # IMPORTANT: Always update/delete rules FIRST so obsolete list IDs are unbound
        # on Cloudflare before deleting those lists.
        self._sync_rules_for_prefix(
            new_list_ids,
            dns_rule_name=dns_rule_name,
            dns_traffic_field=dns_traffic_field,
            sni_rule_name=sni_rule_name,
            sni_traffic_field=sni_traffic_field,
            rule_action=rule_action,
            precedence_plan=precedence_plan,
            extra_cleanup_rules=extra_cleanup_rules,
        )

        if obsolete_list_ids:
            name_by_id = {lst["id"]: lst["name"] for lst in current_lists}
            self._delete_obsolete_lists(obsolete_list_ids, name_by_id)

        state.set_sync_phase(self.cache, list_name_prefix, "done")
        state.save_cache(self.cache)
        return new_list_ids

    def _reconcile_list_slots(
        self,
        list_name_prefix: str,
        current_lists: list[dict],
        current_map: dict[str, set[str]],
        desired_map: dict[str, set[str]],
        remaining_add: list[str],
    ) -> tuple[list[str], list[str]]:
        """Apply compacted list diffs and return ``(active_list_ids, obsolete_list_ids)``."""
        capacity = config.GATEWAY_LIST_CAPACITY
        used_indexes: set[int] = set()
        for lst in current_lists:
            idx = _extract_index(lst["name"])
            if idx is not None:
                used_indexes.add(idx)

            chunk = desired_map[lst["id"]]
            if len(chunk) < capacity and remaining_add:
                needed = capacity - len(chunk)
                added = remaining_add[:needed]
                remaining_add = remaining_add[needed:]
                chunk.update(added)

        # Compact trailing partial lists into earlier under-full slots when everything
        # already fits inside existing lists, eliminating fragmented partial lists.
        if not remaining_add and len(current_lists) > 1:
            ordered_ids = [lst["id"] for lst in current_lists]
            left = 0
            right = len(ordered_ids) - 1
            while left < right:
                while left < right and len(desired_map[ordered_ids[left]]) >= capacity:
                    left += 1
                while left < right and not desired_map[ordered_ids[right]]:
                    right -= 1
                if left >= right:
                    break
                left_set = desired_map[ordered_ids[left]]
                right_set = desired_map[ordered_ids[right]]
                need = capacity - len(left_set)
                if need <= 0:
                    left += 1
                    continue
                moved = sorted(right_set)[:need]
                right_set.difference_update(moved)
                left_set.update(moved)

        new_list_ids: list[str] = []
        obsolete_list_ids: list[str] = []

        for lst in current_lists:
            list_id = lst["id"]
            current_values = current_map[list_id]
            desired_chunk = desired_map[list_id]

            if not desired_chunk:
                obsolete_list_ids.append(list_id)
                continue

            remove_items = current_values - desired_chunk
            append_items = desired_chunk - current_values

            if remove_items or append_items:
                try:
                    update_list(list_id, sorted(remove_items), sorted(append_items))
                    info(
                        f"[~] Updated list: {lst['name']} "
                        f"| Added {len(append_items)}, Removed {len(remove_items)} "
                        f"| Total: {len(desired_chunk)}"
                    )
                    self.cache["mapping"][list_id] = sorted(desired_chunk)
                except NotFoundException:
                    warn(
                        f"[·] List {lst['name']} ({list_id}) missing on Cloudflare "
                        "— evicting from cache and recreating"
                    )
                    self.cache["lists"] = [
                        item for item in self.cache["lists"] if item["id"] != list_id
                    ]
                    self.cache["mapping"].pop(list_id, None)
                    created = create_list(lst["name"], sorted(desired_chunk))
                    info(
                        f"[+] Recreated list: {created['name']} "
                        f"with {len(desired_chunk)} domains"
                    )
                    self.cache["lists"].append(created)
                    self.cache["mapping"][created["id"]] = sorted(desired_chunk)
                    list_id = created["id"]
                state.save_cache(self.cache, changed_list=list_id)
            else:
                warn(
                    f"[·] Skipped (no changes): {lst['name']} | Total: {len(desired_chunk)}"
                )

            new_list_ids.append(list_id)

        while remaining_add:
            new_items = remaining_add[:capacity]
            remaining_add = remaining_add[capacity:]
            list_name = self._next_available_list_name(list_name_prefix, used_indexes)
            created = create_list(list_name, new_items)
            info(f"[+] Created list: {created['name']} with {len(new_items)} domains")
            self.cache["lists"].append(created)
            self.cache["mapping"][created["id"]] = list(new_items)
            state.save_cache(self.cache, changed_list=created["id"])
            new_list_ids.append(created["id"])

        return new_list_ids, obsolete_list_ids

    def _sync_lists_surgical(
        self,
        current_lists: list[dict],
        to_add: set[str],
        to_remove: set[str],
        reverse_map: dict[str, str],
        list_name_prefix: str,
    ) -> tuple[list[str], list[str]]:
        list_removes: dict[str, set[str]] = {}
        for domain in to_remove:
            list_id = reverse_map.get(domain)
            if list_id is not None:
                list_removes.setdefault(list_id, set()).add(domain)

        current_map: dict[str, set[str]] = {}
        desired_map: dict[str, set[str]] = {}
        for lst in current_lists:
            lid = lst["id"]
            current_values = set(self.cache.get("mapping", {}).get(lid, []))
            current_map[lid] = current_values
            desired_map[lid] = current_values - list_removes.get(lid, set())

        return self._reconcile_list_slots(
            list_name_prefix,
            current_lists,
            current_map,
            desired_map,
            sorted(to_add),
        )

    def _sync_lists_full(
        self,
        domains: Sequence[str],
        current_lists: list[dict],
        list_name_prefix: str,
    ) -> tuple[list[str], list[str]]:
        target_set = set(domains)

        current_map: dict[str, set[str]] = {}
        for lst in current_lists:
            current_map[lst["id"]] = set(
                state.get_list_items_cached(self.cache, lst["id"])
            )

        desired_map: dict[str, set[str]] = {}
        remaining_candidates = set(target_set)
        for lst in current_lists:
            lid = lst["id"]
            kept = current_map[lid] & remaining_candidates
            desired_map[lid] = kept
            remaining_candidates.difference_update(kept)

        return self._reconcile_list_slots(
            list_name_prefix,
            current_lists,
            current_map,
            desired_map,
            sorted(remaining_candidates),
        )

    def _check_limits(
        self,
        domains_to_block: Sequence[str],
        domains_to_allow: Sequence[str],
        live_lists: Sequence[dict],
    ) -> tuple[int, int]:
        capacity = config.GATEWAY_LIST_CAPACITY
        block_lists_needed = (
            math.ceil(len(domains_to_block) / capacity) if domains_to_block else 0
        )
        allow_lists_needed = (
            math.ceil(len(domains_to_allow) / capacity) if domains_to_allow else 0
        )

        external_lists = [
            lst
            for lst in live_lists
            if not (
                lst["name"].startswith(self.block_list_name)
                or lst["name"].startswith(self.allow_list_name)
            )
        ]
        external_domains = sum(int(lst.get("count") or 0) for lst in external_lists)

        managed_domains_needed = len(domains_to_block) + len(domains_to_allow)
        total_domains_needed = managed_domains_needed + external_domains
        total_lists_needed = block_lists_needed + allow_lists_needed + len(external_lists)

        info(
            f"Domains → Block: {len(domains_to_block)}, Allow: {len(domains_to_allow)}, "
            f"Other account lists: {external_domains}, Total: {total_domains_needed} / "
            f"{config.MAX_GATEWAY_DOMAINS}"
        )
        info(
            f"Lists needed → Block: {block_lists_needed}, Allow: {allow_lists_needed}, "
            f"Other account lists: {len(external_lists)}, "
            f"Total: {total_lists_needed} / {config.MAX_GATEWAY_LISTS}"
        )

        if not domains_to_block:
            fatal(
                "No valid block domains were extracted from sources. "
                "Aborting before modifying Cloudflare Gateway."
            )

        if total_domains_needed > config.MAX_GATEWAY_DOMAINS:
            fatal(
                f"Total domains ({total_domains_needed}) exceed "
                f"MAX_GATEWAY_DOMAINS={config.MAX_GATEWAY_DOMAINS}. "
                "Reduce your blocklists/whitelists or raise MAX_GATEWAY_DOMAINS."
            )

        if total_lists_needed > config.MAX_GATEWAY_LISTS:
            fatal(
                f"Total lists needed ({total_lists_needed}) exceed "
                f"MAX_GATEWAY_LISTS={config.MAX_GATEWAY_LISTS}. "
                "Reduce your adlists/whitelists, clean up external lists, or raise MAX_GATEWAY_LISTS."
            )

        return block_lists_needed, allow_lists_needed

    def update_resources(self) -> None:
        info("=== [1/3] Reconciling live Cloudflare Gateway state ===")
        live_lists, _ = state.reconcile_live_state(
            self.cache,
            managed_prefixes=(self.block_list_name, self.allow_list_name),
        )

        info("=== [2/3] Processing BLOCK & ALLOW domain sources ===")
        block_converter = BlockDomainConverter()
        domains_to_block = block_converter.process_urls()

        domains_to_allow = AllowDomainConverter().process_urls(
            extra_domains=block_converter.auto_whitelist_domains
        )

        block_lists_needed, allow_lists_needed = self._check_limits(
            domains_to_block, domains_to_allow, live_lists
        )

        precedence_plan = self._plan_precedences(has_allow=bool(domains_to_allow))
        allow_dns_field, allow_sni_field = self._allow_traffic_fields()

        current_block_lists = [
            lst for lst in live_lists if lst["name"].startswith(self.block_list_name)
        ]
        current_allow_lists = [
            lst for lst in live_lists if lst["name"].startswith(self.allow_list_name)
        ]
        block_delta = block_lists_needed - len(current_block_lists)
        allow_delta = allow_lists_needed - len(current_allow_lists)

        def _sync_block() -> None:
            info("=== Syncing BLOCK lists & rules ===")
            self._sync_lists(
                domains_to_block,
                list_name_prefix=self.block_list_name,
                dns_rule_name=self.block_rule_name,
                dns_traffic_field="dns.domains",
                sni_rule_name=self.block_sni_rule_name,
                sni_traffic_field="net.sni.domains",
                rule_action="block",
                precedence_plan=precedence_plan,
                delete_when_empty=False,
            )

        def _sync_allow() -> None:
            info("=== Syncing ALLOW lists & rules ===")
            self._sync_lists(
                domains_to_allow,
                list_name_prefix=self.allow_list_name,
                dns_rule_name=self.allow_rule_name,
                dns_traffic_field=allow_dns_field,
                sni_rule_name=self.allow_sni_rule_name,
                sni_traffic_field=allow_sni_field,
                rule_action="allow",
                precedence_plan=precedence_plan,
                delete_when_empty=True,
                extra_cleanup_rules=(self.legacy_allow_rule_name,),
            )

        info("=== [3/3] Reconciling Cloudflare Gateway lists & policies ===")
        # Shrink before growing so transitioning at full quota (e.g. 300/300 lists) succeeds.
        if allow_delta < 0 and block_delta > 0:
            _sync_allow()
            _sync_block()
        else:
            _sync_block()
            _sync_allow()

        info("=== Done ===")

    def delete_resources(self) -> None:
        state.reconcile_live_state(
            self.cache,
            managed_prefixes=(self.block_list_name, self.allow_list_name),
        )
        info("=== Deleting BLOCK resources ===")
        self._delete_by_prefix(
            self.block_list_name,
            [self.block_rule_name, self.block_sni_rule_name],
        )
        info("=== Deleting ALLOW resources ===")
        self._delete_by_prefix(
            self.allow_list_name,
            [self.allow_rule_name, self.allow_sni_rule_name, self.legacy_allow_rule_name],
        )
