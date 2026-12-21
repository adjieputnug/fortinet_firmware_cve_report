#!/usr/bin/env python3
"""
Online FortiOS Firmware Lifecycle & Latest Safe Release Checker.
Fetches current End-of-Support (EOS/EOL) status from endoflife.date
and latest patch versions per active branch from docs.fortinet.com.
"""
from __future__ import annotations

import json
import re
import urllib.request
from datetime import date
from pathlib import Path

ENDOFLIFE_URL = "https://endoflife.date/api/v1/products/fortios"
FORTINET_DOCS_BASE = "https://docs.fortinet.com/product/fortigate"
DEFAULT_CACHE_PATH = Path(__file__).resolve().parent / "cache" / "fortios_lifecycle_cache.json"


def _http_get(url: str, timeout: int = 15) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; FortiGateComplianceAudit/1.0)",
            "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _ver_tuple(s: str) -> tuple[int, ...]:
    return tuple(int(x) for x in s.split("."))


def _fetch_latest_patch_for_branch(branch: str) -> str | None:
    url = f"{FORTINET_DOCS_BASE}/{branch}"
    try:
        html = _http_get(url, timeout=15)
    except Exception:
        return None
    pattern = re.compile(rf"\b{re.escape(branch)}\.(\d+)\b")
    patches = [int(m.group(1)) for m in pattern.finditer(html) if int(m.group(1)) < 90]
    if not patches:
        return None
    return f"{branch}.{max(patches)}"


def fetch_online_lifecycle(ref_date: date | None = None) -> dict:
    today = ref_date or date.today()
    today_iso = today.isoformat()

    raw = _http_get(ENDOFLIFE_URL, timeout=15)
    payload = json.loads(raw)
    releases = payload.get("result", {}).get("releases", [])
    if not releases:
        raise RuntimeError("No FortiOS releases returned by endoflife.date API")

    branches: dict[str, dict] = {}
    supported_branches: list[str] = []

    for rel in releases:
        name = str(rel.get("name", "")).strip()
        if not re.match(r"^\d+\.\d+$", name):
            continue
        eol_from = rel.get("eolFrom")
        eoas_from = rel.get("eoasFrom")
        is_eol = bool(rel.get("isEol")) or (bool(eol_from) and str(eol_from) <= today_iso)
        latest_patch = None
        if not is_eol:
            latest_patch = _fetch_latest_patch_for_branch(name)
            supported_branches.append(name)

        branches[name] = {
            "branch": name,
            "release_date": rel.get("releaseDate"),
            "eoas_from": eoas_from,
            "eol_from": eol_from,
            "is_eol": is_eol,
            "latest_patch": latest_patch,
        }

    supported_branches.sort(key=_ver_tuple)
    supported_latest = {
        b: branches[b]["latest_patch"] or f"{b}.x"
        for b in supported_branches
    }

    return {
        "checked_date": today_iso,
        "source_status": "live",
        "sources": [ENDOFLIFE_URL, FORTINET_DOCS_BASE],
        "branches": branches,
        "supported_branches": supported_branches,
        "supported_latest": supported_latest,
    }


def get_fortios_lifecycle(
    cache_path: Path = DEFAULT_CACHE_PATH,
    ref_date: date | None = None,
    prefer_cache_today: bool = False,
) -> dict | None:
    today_iso = (ref_date or date.today()).isoformat()

    if prefer_cache_today and cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if cached.get("checked_date") == today_iso and cached.get("branches"):
                return cached
        except Exception:
            pass

    try:
        data = fetch_online_lifecycle(ref_date=ref_date)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return data
    except Exception:
        if cache_path.exists():
            try:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                cached["source_status"] = "cached_fallback"
                return cached
            except Exception:
                return None
        return None


def format_supported_summary(lifecycle: dict) -> str:
    parts = []
    branches = lifecycle.get("branches", {})
    for b in lifecycle.get("supported_branches", []):
        info = branches.get(b, {})
        lat = info.get("latest_patch") or f"{b}.x"
        eos = info.get("eol_from") or "N/A"
        parts.append(f"v{lat} (EOS {eos})")
    return ", ".join(parts) if parts else "N/A"


def evaluate_firmware(
    ver_tuple: tuple[int, int, int],
    fw_detail: str,
    lifecycle: dict | None,
) -> tuple[str, str]:
    if "fortiswitch" in (fw_detail or "").lower():
        return ("NA", "FortiSwitchOS (bukan FortiOS)")

    if ver_tuple == (0, 0, 0):
        return ("MANUAL", "firmware version not parsed")

    if not lifecycle or not lifecycle.get("branches"):
        return ("MANUAL", "unable to fetch online FortiOS lifecycle data")

    fw_str = ".".join(map(str, ver_tuple))
    branch = f"{ver_tuple[0]}.{ver_tuple[1]}"
    checked_date = lifecycle.get("checked_date", "unknown")
    branches = lifecycle.get("branches", {})
    supported_branches = lifecycle.get("supported_branches", [])
    supported_summary = format_supported_summary(lifecycle)

    info = branches.get(branch)
    if info is None:
        if supported_branches and _ver_tuple(branch) < _ver_tuple(supported_branches[0]):
            return (
                "FAIL",
                f"Obsolete/EOL FortiOS v{fw_str} (branch {branch} unsupported); "
                f"latest safe releases: {supported_summary} [checked {checked_date}]",
            )
        return (
            "MANUAL",
            f"FortiOS v{fw_str} (branch {branch} not listed in online lifecycle; checked {checked_date})",
        )

    if info.get("is_eol"):
        eos = info.get("eol_from") or "EOL"
        return (
            "FAIL",
            f"Obsolete/EOL FortiOS v{fw_str} (branch {branch} EOS: {eos}); "
            f"latest safe releases: {supported_summary} [checked {checked_date}]",
        )

    latest_str = info.get("latest_patch")
    eos = info.get("eol_from") or "active"
    if latest_str:
        latest_t = _ver_tuple(latest_str)
        if ver_tuple < latest_t:
            return (
                "FAIL",
                f"Outdated FortiOS patch v{fw_str} on branch {branch} "
                f"(latest safe release: v{latest_str}, EOS: {eos}; checked {checked_date})",
            )

    return (
        "PASS",
        f"v{fw_str} is up-to-date on supported branch {branch} (EOS: {eos}; checked {checked_date})",
    )


if __name__ == "__main__":
    res = get_fortios_lifecycle()
    print(json.dumps(res, indent=2))
