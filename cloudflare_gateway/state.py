"""Split atomic JSON cache, interrupted-sync resume, and GitHub Actions helpers."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable
from pathlib import Path

from . import config
from .api import get_list_items, get_lists, get_rules
from .github_api import GithubAPI
from .http_client import HTTPException
from .log import warn

Cache = dict


def _empty_cache() -> Cache:
    return {
        "lists": [],
        "rules": [],
        "mapping": {},
        "domain_hashes": {},
        "reverse_mappings": {},
    }


def _safe_name(value: str) -> str:
    """Stable filesystem-safe filename for a list ID or prefix."""
    safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in value)
    digest = hashlib.sha1(value.encode("utf-8")).hexdigest()[:8]
    return f"{safe}-{digest}"


def _list_path(list_id: str) -> Path:
    return config.CACHE_LISTS_DIR / f"{_safe_name(list_id)}.json"


def _desired_path(prefix: str) -> Path:
    return config.CACHE_DESIRED_DIR / f"{_safe_name(prefix)}.json"


def _read_json(path: Path):
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError, UnicodeError):
        return None


def _atomic_write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with tmp.open("w", encoding="utf-8") as file:
        json.dump(value, file)
        file.flush()
        os.fsync(file.fileno())
    os.replace(tmp, path)


def _remove_file(path: Path) -> None:
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _hash_domains(domains: Iterable[str]) -> str:
    return hashlib.sha256(
        json.dumps(sorted(domains), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _prefix_domains(cache: Cache, prefix: str) -> set[str]:
    """Domains currently stored on Cloudflare for ``prefix``."""
    ids = {lst["id"] for lst in cache.get("lists", []) if lst["name"].startswith(prefix)}
    domains: set[str] = set()
    for list_id in ids:
        domains.update(cache.get("mapping", {}).get(list_id, []))
    return domains


def _read_index() -> dict | None:
    data = _read_json(config.CACHE_INDEX_FILE)
    return data if isinstance(data, dict) else None


def _read_cache() -> Cache:
    """Load cache from split atomic files, or migrate from legacy single-file cache."""
    index = _read_index()
    if index is not None:
        cache = _empty_cache()
        cache["lists"] = index.get("lists", [])
        cache["rules"] = index.get("rules", [])

        for lst in cache["lists"]:
            domains = _read_json(_list_path(lst["id"]))
            if domains is not None:
                cache["mapping"][lst["id"]] = domains

        for prefix, entry in index.get("domain_hashes", {}).items():
            cache["domain_hashes"][prefix] = {
                "hash": entry.get("hash"),
                "phase": entry.get("phase", "done"),
                "domains": _read_json(_desired_path(prefix)) or [],
            }

        for prefix in cache["domain_hashes"]:
            list_ids = [
                lst["id"] for lst in cache["lists"] if lst["name"].startswith(prefix)
            ]
            cache["reverse_mappings"][prefix] = build_reverse_mapping(
                cache, list_ids, prefix
            )
        return cache

    legacy = _read_json(config.LEGACY_CACHE_FILE)
    if isinstance(legacy, dict):
        cache = _empty_cache()
        cache.update(legacy)
        for key, default in (("lists", []), ("rules", []), ("mapping", {})):
            cache.setdefault(key, default)
        cache.setdefault("domain_hashes", {})
        cache.setdefault("reverse_mappings", {})
        for entry in cache["domain_hashes"].values():
            entry.setdefault("phase", "done")
        cache["__legacy__"] = True
        return cache

    return _empty_cache()


def load_cache() -> Cache:
    """Load cache from disk, checking CI workflow health in GitHub Actions."""
    if is_running_in_github_actions():
        status, completed_run_ids = get_latest_workflow_status()
        delete_completed_workflows(completed_run_ids)
        if status == "success":
            return _read_cache()
        return _empty_cache()
    return _read_cache()


def save_cache(cache: Cache, changed_list: str | None = None) -> None:
    """Persist cache state atomically to ``cloudflare_cache/``."""
    previous_index = _read_index()
    migrate_all = bool(cache.pop("__legacy__", False)) or previous_index is None
    dirty_desired = set(cache.pop("__dirty_desired__", set()))
    removed_lists = set(cache.pop("__removed_lists__", set()))

    for directory in (
        config.CACHE_DIR,
        config.CACHE_LISTS_DIR,
        config.CACHE_DESIRED_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)

    desired = cache.get("domain_hashes", {})
    if migrate_all:
        dirty_desired.update(desired)
    for prefix in dirty_desired:
        entry = desired.get(prefix)
        if entry is not None:
            _atomic_write_json(_desired_path(prefix), sorted(entry.get("domains", [])))
        else:
            _remove_file(_desired_path(prefix))

    mapping = cache.get("mapping", {})
    if migrate_all:
        to_write = set(mapping) | removed_lists
    elif changed_list is not None:
        to_write = {changed_list} | removed_lists
    else:
        to_write = set(removed_lists)

    list_hashes: dict[str, str] = {}
    for list_id in to_write:
        domains = mapping.get(list_id)
        if domains is None:
            _remove_file(_list_path(list_id))
            continue
        ordered = sorted(domains)
        _atomic_write_json(_list_path(list_id), ordered)
        list_hashes[list_id] = _hash_domains(ordered)

    previous_hashes = (previous_index or {}).get("list_hashes") or {}
    for list_id, digest in previous_hashes.items():
        if list_id in mapping and list_id not in list_hashes:
            list_hashes[list_id] = digest

    index = {
        "version": 2,
        "lists": cache.get("lists", []),
        "rules": cache.get("rules", []),
        "list_hashes": list_hashes,
        "domain_hashes": {
            prefix: {
                "hash": entry.get("hash"),
                "phase": entry.get("phase", "done"),
            }
            for prefix, entry in desired.items()
        },
    }
    _atomic_write_json(config.CACHE_INDEX_FILE, index)


def reconcile_live_state(cache: Cache, managed_prefixes: tuple[str, ...] = ()) -> tuple[list[dict], list[dict]]:
    """Fetch live account lists and rules once and invalidate drifted cache entries."""
    live_lists = get_lists("")
    live_rules = get_rules("")

    live_ids = {lst["id"] for lst in live_lists}
    cached_mapping = cache.setdefault("mapping", {})
    stale_ids = [list_id for list_id in cached_mapping if list_id not in live_ids]
    if stale_ids:
        removed = cache.setdefault("__removed_lists__", set())
        for stale_id in stale_ids:
            cached_mapping.pop(stale_id, None)
            removed.add(stale_id)

    drifted_prefixes: set[str] = set()
    for lst in live_lists:
        list_id = lst["id"]
        live_count = lst.get("count")
        matched_prefix = next(
            (prefix for prefix in managed_prefixes if lst["name"].startswith(prefix)),
            None,
        )
        if list_id in cached_mapping and live_count is not None:
            if len(cached_mapping[list_id]) != int(live_count):
                cached_mapping.pop(list_id, None)
                cache.setdefault("__removed_lists__", set()).add(list_id)
                if matched_prefix:
                    drifted_prefixes.add(matched_prefix)
        elif list_id not in cached_mapping and matched_prefix:
            drifted_prefixes.add(matched_prefix)

    # Also detect if any cached prefix lost lists on Cloudflare externally.
    old_lists_by_prefix = {
        prefix: {
            lst["id"]
            for lst in cache.get("lists", [])
            if lst["name"].startswith(prefix)
        }
        for prefix in managed_prefixes
    }
    live_lists_by_prefix = {
        prefix: {
            lst["id"]
            for lst in live_lists
            if lst["name"].startswith(prefix)
        }
        for prefix in managed_prefixes
    }
    for prefix in managed_prefixes:
        if old_lists_by_prefix[prefix] != live_lists_by_prefix[prefix] and old_lists_by_prefix[prefix]:
            drifted_prefixes.add(prefix)

    cache["lists"] = live_lists
    cache["rules"] = live_rules
    cache["__account_synced__"] = True

    for prefix in managed_prefixes:
        if prefix in drifted_prefixes:
            cache.setdefault("reverse_mappings", {}).pop(prefix, None)
            entry = cache.get("domain_hashes", {}).get(prefix)
            if entry is not None:
                entry["phase"] = "lists"
        else:
            list_ids = [
                lst["id"] for lst in live_lists if lst["name"].startswith(prefix)
            ]
            cache.setdefault("reverse_mappings", {})[prefix] = build_reverse_mapping(
                cache, list_ids, prefix
            )

    save_cache(cache)
    return live_lists, live_rules


def get_current_lists(cache: Cache, list_name: str) -> list[dict]:
    """Return lists matching ``list_name``, fetching if the account was not synced yet."""
    if cache.get("__account_synced__"):
        return [lst for lst in cache["lists"] if lst["name"].startswith(list_name)]

    cached = [lst for lst in cache["lists"] if lst["name"].startswith(list_name)]
    if cached:
        return cached

    current_lists = get_lists(list_name)
    existing_ids = {lst["id"] for lst in cache["lists"]}
    for lst in current_lists:
        if lst["id"] not in existing_ids:
            cache["lists"].append(lst)
    save_cache(cache)
    return current_lists


def get_current_rules(cache: Cache, rule_name: str) -> list[dict]:
    """Return rules matching ``rule_name`` prefix, fetching on cold cache."""
    if cache.get("__account_synced__"):
        return [rule for rule in cache["rules"] if rule["name"].startswith(rule_name)]

    cached = [rule for rule in cache["rules"] if rule["name"].startswith(rule_name)]
    if cached:
        return cached

    current_rules = get_rules(rule_name)
    existing_ids = {rule["id"] for rule in cache["rules"]}
    for rule in current_rules:
        if rule["id"] not in existing_ids:
            cache["rules"].append(rule)
    save_cache(cache)
    return current_rules


def get_list_items_cached(cache: Cache, list_id: str) -> list[str]:
    if list_id in cache["mapping"]:
        return cache["mapping"][list_id]
    items = sorted(set(get_list_items(list_id)))
    cache["mapping"][list_id] = items
    save_cache(cache, changed_list=list_id)
    return items


def compute_domain_hash(domains) -> str:
    return hashlib.sha256("\n".join(sorted(domains)).encode("utf-8")).hexdigest()


def is_sync_complete(cache: Cache, prefix: str) -> bool:
    entry = cache.setdefault("domain_hashes", {}).get(prefix)
    return bool(entry) and entry.get("phase", "done") == "done"


def get_cached_domain_state(cache: Cache, prefix: str) -> tuple[str | None, set[str]]:
    entry = cache.setdefault("domain_hashes", {}).get(prefix)
    if entry is None:
        return None, set()
    if entry.get("phase", "done") != "done":
        return entry.get("hash"), _prefix_domains(cache, prefix)
    return entry.get("hash"), set(entry.get("domains", []))


def set_cached_domain_state(cache: Cache, prefix: str, domains) -> None:
    ordered = sorted(domains)
    cache.setdefault("domain_hashes", {})[prefix] = {
        "hash": compute_domain_hash(ordered),
        "domains": ordered,
        "phase": "lists",
    }
    cache.setdefault("__dirty_desired__", set()).add(prefix)


def clear_cached_domain_state(cache: Cache, prefix: str) -> None:
    cache.get("domain_hashes", {}).pop(prefix, None)
    cache.get("reverse_mappings", {}).pop(prefix, None)
    cache.setdefault("__dirty_desired__", set()).add(prefix)


def set_sync_phase(cache: Cache, prefix: str, phase: str) -> None:
    entry = cache.setdefault("domain_hashes", {}).get(prefix)
    if entry is not None:
        entry["phase"] = phase


def get_domain_diff(new_domains, cached_domains: set[str]) -> tuple[set[str], set[str]]:
    new_set = set(new_domains)
    return new_set - cached_domains, cached_domains - new_set


def get_cached_reverse_mapping(cache: Cache, prefix: str) -> dict[str, str]:
    return cache.get("reverse_mappings", {}).get(prefix, {})


def set_cached_reverse_mapping(
    cache: Cache, prefix: str, mapping: dict[str, str]
) -> None:
    cache.setdefault("reverse_mappings", {})[prefix] = mapping


def build_reverse_mapping(
    cache: Cache, list_ids: Iterable[str], prefix: str
) -> dict[str, str]:
    reverse: dict[str, str] = {}
    mapping = cache.get("mapping", {})
    prefix_lists = {
        lst["id"] for lst in cache.get("lists", []) if lst["name"].startswith(prefix)
    }
    for list_id in list_ids:
        if list_id in prefix_lists and list_id in mapping:
            for domain in mapping[list_id]:
                reverse[domain] = list_id
    return reverse


def safe_sort_key(lst: dict) -> tuple[int, str]:
    """Sort numbered Gateway lists stably by suffix index."""
    name = lst.get("name", "")
    tail = name.rsplit("-", 1)[-1].strip()
    if tail.isdigit():
        return (0, f"{int(tail):010d}")
    return (1, name)


def extract_list_ids(rule: dict | None) -> set[str]:
    if not rule or not rule.get("traffic"):
        return set()
    return set(config.IDS_PATTERN.findall(rule["traffic"]))


def is_running_in_github_actions() -> bool:
    return os.getenv("GITHUB_ACTIONS") == "true"


def _workflow_identifier() -> str:
    workflow_ref = os.getenv("GITHUB_WORKFLOW_REF", "")
    path_part = workflow_ref.split("@", 1)[0]
    if "/.github/workflows/" in path_part:
        return path_part.rsplit("/", 1)[-1]
    return "main.yml"


def delete_completed_workflows(completed_run_ids: list[int]) -> None:
    repo = config.GITHUB_REPOSITORY
    if not repo:
        return
    for run_id in completed_run_ids:
        try:
            GithubAPI.delete(f"/repos/{repo}/actions/runs/{run_id}")
        except HTTPException as exc:
            warn(f"Skipping workflow run cleanup ({run_id}): {exc}")


def get_latest_workflow_status() -> tuple[str | None, list[int]]:
    repo = config.GITHUB_REPOSITORY
    if not repo:
        return None, []

    workflow_file = _workflow_identifier()
    runs_url = f"/repos/{repo}/actions/workflows/{workflow_file}/runs?per_page=10"
    try:
        runs = GithubAPI.get(runs_url).get("workflow_runs", [])
    except HTTPException as exc:
        warn(f"Unable to query workflow status ({workflow_file}): {exc}")
        return None, []

    current_run_id = os.getenv("GITHUB_RUN_ID", "")
    completed_runs = [
        run
        for run in runs
        if run.get("status") == "completed" and str(run.get("id", "")) != current_run_id
    ]
    if completed_runs:
        latest_run = completed_runs[0]
        completed_run_ids = [run["id"] for run in completed_runs]
        return latest_run.get("conclusion"), completed_run_ids

    return None, []


def delete_cache() -> None:
    repo = config.GITHUB_REPOSITORY
    if not repo:
        return
    caches_url = f"/repos/{repo}/actions/caches"
    try:
        caches = GithubAPI.get(caches_url).get("actions_caches", [])
    except HTTPException as exc:
        warn(f"Unable to list GitHub Actions caches for cleanup: {exc}")
        return

    for cache_entry in caches:
        key = cache_entry.get("key", "")
        if "cloudflare-cache-" not in key:
            continue
        cache_id = cache_entry.get("id")
        if cache_id is None:
            continue
        try:
            GithubAPI.delete(f"{caches_url}/{cache_id}")
        except HTTPException as exc:
            warn(f"Skipping Actions cache cleanup ({cache_id}): {exc}")
