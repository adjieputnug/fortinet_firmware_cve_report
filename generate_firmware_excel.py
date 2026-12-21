#!/usr/bin/env python3
"""
Automated Excel Firmware & CVE Vulnerability Report Generator (.xlsx).
Covers successfully scanned Fortinet devices (FortiGate, FortiProxy, FortiSwitch, FortiAnalyzer, FortiManager),
evaluates safe/latest firmware dynamically online, queries CISA KEV + NVD API 2.0 for
known High/Critical CVEs on each device's current firmware, and renders Executive Summary charts.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from datetime import date, datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
_PYDEPS = BASE_DIR / ".pydeps"
if _PYDEPS.is_dir() and str(_PYDEPS) not in sys.path:
    sys.path.insert(0, str(_PYDEPS))

from fortios_lifecycle import get_fortios_lifecycle

BULAN_ID = {
    1: "Januari",
    2: "Februari",
    3: "Maret",
    4: "April",
    5: "Mei",
    6: "Juni",
    7: "Juli",
    8: "Agustus",
    9: "September",
    10: "Oktober",
    11: "November",
    12: "Desember",
}

QUARTER_FOLDERS = {
    1: "Q1 - Januari - Maret",
    2: "Q2 - April - Juni",
    3: "Q3 - Juli - September",
    4: "Q4 - Oktober - Desember",
}

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DOCS_BASE = "https://docs.fortinet.com/product"


def _http_get(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; FortinetFirmwareCVEReport/1.0)",
            "Accept": "application/json,text/html;q=0.9,*/*;q=0.8",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _ver_tuple(s: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", s or "")]
    return tuple(nums) if nums else (0, 0, 0)


def find_latest_summary_csv(out_dir: Path) -> Path:
    summaries = sorted(out_dir.glob("summary-*.csv"))
    if not summaries:
        raise FileNotFoundError(f"Tidak ditemukan summary-*.csv di {out_dir}")
    return summaries[-1]


def load_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


DEFAULT_REPORT_CONFIG = {
    "organization_name": "",
    "default_area": "Branch Offices",
    "areas": [
        {
            "name": "Head Office",
            "label": "Head Office",
            "ips": [],
            "ip_prefixes": ["10.10."],
            "hostname_contains": ["HQ-"],
            "hostnames": [],
        },
        {
            "name": "Data Center",
            "label": "Data Center",
            "ips": [],
            "ip_prefixes": ["10.20."],
            "hostname_contains": ["DC-"],
            "hostnames": [],
        },
    ],
}


def load_report_config(config_path: Path) -> dict:
    if config_path.exists():
        try:
            loaded = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return {
                    "organization_name": str(loaded.get("organization_name", "")).strip(),
                    "default_area": str(loaded.get("default_area", "Branch Offices")).strip() or "Branch Offices",
                    "areas": list(loaded.get("areas") or []),
                }
        except Exception:
            pass
    return DEFAULT_REPORT_CONFIG


def classify_device_group(hostname: str, ip: str, report_cfg: dict, explicit_area: str = "") -> str:
    if explicit_area.strip():
        return explicit_area.strip()
    hn = (hostname or "").upper()
    ip_s = (ip or "").strip()
    for rule in report_cfg.get("areas", []):
        ips = {str(x).strip() for x in rule.get("ips", [])}
        hostnames = {str(x).strip().upper() for x in rule.get("hostnames", [])}
        ip_prefixes = tuple(str(x).strip() for x in rule.get("ip_prefixes", []) if str(x).strip())
        hn_contains = tuple(str(x).strip().upper() for x in rule.get("hostname_contains", []) if str(x).strip())
        if (
            ip_s in ips
            or hn in hostnames
            or (ip_prefixes and ip_s.startswith(ip_prefixes))
            or any(tok in hn for tok in hn_contains)
        ):
            return str(rule.get("name") or report_cfg.get("default_area", "Branch Offices"))
    return str(report_cfg.get("default_area", "Branch Offices"))


def resolve_excel_output_path(report_root: Path, period: str, ref_date: date) -> tuple[Path, str, str]:
    year = ref_date.year
    if period == "daily":
        out_dir = report_root / str(year) / "Daily"
        fname = f"Fortinet Firmware Vulnerability Report - Daily {ref_date.strftime('%Y%m%d')}.xlsx"
        period_title = f"DAILY {ref_date.strftime('%d')} {BULAN_ID[ref_date.month].upper()} {year}"
        period_desc = f"Harian ({ref_date.strftime('%d')} {BULAN_ID[ref_date.month]} {year})"
    elif period == "weekly":
        iso_year, iso_week, _ = ref_date.isocalendar()
        out_dir = report_root / str(year) / "Weekly"
        fname = f"Fortinet Firmware Vulnerability Report - Weekly {iso_year}-W{iso_week:02d} ({ref_date.strftime('%Y%m%d')}).xlsx"
        period_title = f"WEEKLY {iso_year}-W{iso_week:02d}"
        period_desc = f"Mingguan (Minggu ke-{iso_week}, {ref_date.strftime('%d')} {BULAN_ID[ref_date.month]} {year})"
    elif period == "monthly":
        bulan = BULAN_ID[ref_date.month]
        out_dir = report_root / str(year) / "Monthly"
        fname = f"Fortinet Firmware Vulnerability Report - Monthly {bulan} {year}.xlsx"
        period_title = f"MONTHLY {bulan.upper()} {year}"
        period_desc = f"Bulanan ({bulan} {year})"
    elif period == "quarterly":
        q = (ref_date.month - 1) // 3 + 1
        q_folder = QUARTER_FOLDERS[q]
        out_dir = report_root / str(year) / "Quarterly" / q_folder
        fname = f"Fortinet Firmware Vulnerability Report - Q{q} {year} (Auto-{ref_date.strftime('%Y%m%d')}).xlsx"
        period_title = f"Q{q} {year}"
        period_desc = f"Triwulan ({q_folder} {year})"
    else:
        raise ValueError(f"Unsupported period: {period}")

    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / fname, period_title, period_desc


def _fetch_docs_latest_patch(product_slug: str, branch: str) -> str | None:
    url = f"{DOCS_BASE}/{product_slug}/{branch}"
    try:
        html = _http_get(url, timeout=15)
    except Exception:
        return None
    pattern = re.compile(rf"\b{re.escape(branch)}\.(\d+)\b")
    patches = [int(m.group(1)) for m in pattern.finditer(html) if int(m.group(1)) < 90]
    return f"{branch}.{max(patches)}" if patches else None


def get_all_product_metadata(cache_dir: Path, ref_date: date) -> dict:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / "fortinet_firmware_meta_cache.json"
    today_iso = ref_date.isoformat()
    if cache_path.exists():
        try:
            cached = json.loads(cache_path.read_text(encoding="utf-8"))
            if (
                cached.get("checked_date") == today_iso
                and cached.get("fortiproxy")
                and cached.get("fortiswitch")
                and cached.get("fortianalyzer")
                and cached.get("fortimanager")
            ):
                return cached
        except Exception:
            pass

    fortios_lc = get_fortios_lifecycle(
        cache_path=cache_dir / "fortios_lifecycle_cache.json",
        ref_date=ref_date,
        prefer_cache_today=True,
    )

    fpx_latest = {}
    for br in ("7.4", "7.6"):
        lat = _fetch_docs_latest_patch("fortiproxy", br)
        if lat:
            fpx_latest[br] = lat

    fsw_latest = {}
    for br in ("7.4", "7.6"):
        lat = _fetch_docs_latest_patch("fortiswitch", br)
        if lat:
            fsw_latest[br] = lat

    faz_latest = {}
    for br in ("7.4", "7.6"):
        lat = _fetch_docs_latest_patch("fortianalyzer", br)
        if lat:
            faz_latest[br] = lat

    fmg_latest = {}
    for br in ("7.4", "7.6"):
        lat = _fetch_docs_latest_patch("fortimanager", br)
        if lat:
            fmg_latest[br] = lat

    meta = {
        "checked_date": today_iso,
        "fortios": fortios_lc or {},
        "fortiproxy": {
            "supported_branches": sorted(fpx_latest.keys(), key=_ver_tuple),
            "supported_latest": fpx_latest,
        },
        "fortiswitch": {
            "supported_branches": sorted(fsw_latest.keys(), key=_ver_tuple),
            "supported_latest": fsw_latest,
        },
        "fortianalyzer": {
            "supported_branches": sorted(faz_latest.keys(), key=_ver_tuple),
            "supported_latest": faz_latest,
        },
        "fortimanager": {
            "supported_branches": sorted(fmg_latest.keys(), key=_ver_tuple),
            "supported_latest": fmg_latest,
        },
    }
    cache_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return meta


def parse_product_and_cpe(fw_detail: str, fw_ver: str) -> tuple[str, str]:
    """Return (display_model, cpe_product_slug)."""
    raw = (fw_detail or "").strip()
    m = re.match(r"^([A-Za-z0-9_-]+)\s+v[\d.]+", raw)
    model = m.group(1) if m else "FortiGate"
    low = (model + " " + raw).lower()
    if "fortiswitch" in low:
        return model, "fortiswitch"
    if "fortiproxy" in low:
        return model, "fortiproxy"
    if "fortianalyzer" in low:
        return model, "fortianalyzer"
    if "fortimanager" in low:
        return model, "fortimanager"
    return model, "fortios"


def evaluate_device_firmware(
    cpe_product: str,
    fw_ver: str,
    meta: dict,
) -> tuple[str, bool, str]:
    """
    Returns (status_label, is_safe, recommendation_text).
    status_label in {'Aman (Up-to-date)', 'Outdated Patch', 'Obsolete / EOL'}.
    """
    ver_t = _ver_tuple(fw_ver)
    parts = fw_ver.split(".")
    branch = f"{parts[0]}.{parts[1]}" if len(parts) >= 2 else ""

    if cpe_product == "fortios":
        fos = meta.get("fortios", {})
        branches = fos.get("branches", {})
        sup_branches = fos.get("supported_branches", [])
        sup_latest = fos.get("supported_latest", {})
        latest_76 = sup_latest.get("7.6") or (
            sup_latest.get(sup_branches[-1]) if sup_branches else "7.6.x"
        )
        info = branches.get(branch)

        if info is None:
            if sup_branches and _ver_tuple(branch) < _ver_tuple(sup_branches[0]):
                return (
                    "Obsolete / EOL",
                    False,
                    f"Upgrade ke FortiOS v{latest_76} (branch {branch} sudah tidak didukung)",
                )
            return ("Aman (Up-to-date)", True, f"Pertahankan v{fw_ver}")

        if info.get("is_eol"):
            eos = info.get("eol_from") or "EOL"
            return (
                "Obsolete / EOL",
                False,
                f"Upgrade ke FortiOS v{latest_76} (atau v{sup_latest.get('7.4', '7.4.x')}); branch {branch} EOS {eos}",
            )

        lat_branch = info.get("latest_patch")
        if lat_branch and ver_t < _ver_tuple(lat_branch):
            return (
                "Outdated Patch",
                False,
                f"Upgrade patch ke FortiOS v{lat_branch} (rilis aman terbaru branch {branch})",
            )
        return ("Aman (Up-to-date)", True, f"Sudah sesuai rilis terbaru (v{fw_ver})")

    if cpe_product == "fortiproxy":
        fpx = meta.get("fortiproxy", {})
        sup_latest = fpx.get("supported_latest", {})
        rec_ver = sup_latest.get("7.6") or sup_latest.get("7.4") or "7.6.x"
        if _ver_tuple(branch) <= (7, 2):
            return (
                "Obsolete / EOL",
                False,
                f"Upgrade ke FortiProxy v{rec_ver} (branch {branch} sudah EOL)",
            )
        lat_branch = sup_latest.get(branch)
        if lat_branch and ver_t < _ver_tuple(lat_branch):
            return (
                "Outdated Patch",
                False,
                f"Upgrade patch ke FortiProxy v{lat_branch}",
            )
        return ("Aman (Up-to-date)", True, f"Sudah sesuai rilis terbaru (v{fw_ver})")

    if cpe_product in ("fortianalyzer", "fortimanager"):
        display_name = "FortiAnalyzer" if cpe_product == "fortianalyzer" else "FortiManager"
        prod_meta = meta.get(cpe_product, {})
        sup_latest = prod_meta.get("supported_latest", {})
        rec_ver = sup_latest.get(branch) or sup_latest.get("7.6") or sup_latest.get("7.4") or "7.6.x"
        if _ver_tuple(branch) < (7, 4):
            return (
                "Obsolete / EOL",
                False,
                f"Upgrade ke {display_name} v{sup_latest.get('7.6', rec_ver)} (branch {branch} sudah EOL)",
            )
        if rec_ver and ver_t < _ver_tuple(rec_ver):
            return (
                "Outdated Patch",
                False,
                f"Upgrade patch ke {display_name} v{rec_ver} (rilis aman terbaru branch {branch})",
            )
        return ("Aman (Up-to-date)", True, f"Sudah sesuai rilis terbaru (v{fw_ver})")

    # fortiswitch
    fsw = meta.get("fortiswitch", {})
    sup_latest = fsw.get("supported_latest", {})
    rec_ver = sup_latest.get(branch) or sup_latest.get("7.6") or "7.6.x"
    if _ver_tuple(branch) < (7, 4):
        return (
            "Obsolete / EOL",
            False,
            f"Upgrade ke FortiSwitchOS v{sup_latest.get('7.6', rec_ver)}",
        )
    if rec_ver and ver_t < _ver_tuple(rec_ver):
        return (
            "Outdated Patch",
            False,
            f"Upgrade patch ke FortiSwitchOS v{rec_ver}",
        )
    return ("Aman (Up-to-date)", True, f"Sudah sesuai rilis terbaru (v{fw_ver})")


def _load_cisa_kev_fortinet() -> set[str]:
    try:
        data = json.loads(_http_get(CISA_KEV_URL, timeout=20))
        return {
            str(v.get("cveID", "")).strip()
            for v in data.get("vulnerabilities", [])
            if "fortinet" in (v.get("vendorProject") or "").lower()
        }
    except Exception:
        return set()


def _query_nvd_cves(cpe_product: str, version: str, kev_ids: set[str]) -> list[dict]:
    cpe_parts = ("a", "o") if cpe_product in ("fortianalyzer", "fortimanager") else ("o",)
    found: dict[str, dict] = {}
    for cpe_part in cpe_parts:
        cpe = f"cpe:2.3:{cpe_part}:fortinet:{cpe_product}:{version}"
        for sev in ("CRITICAL", "HIGH"):
            params = urllib.parse.urlencode({
                "virtualMatchString": cpe,
                "cvssV3Severity": sev,
                "resultsPerPage": "25",
            })
            url = f"{NVD_API_URL}?{params}"
            try:
                raw = _http_get(url, timeout=25)
                data = json.loads(raw)
            except Exception:
                time.sleep(1.0)
                continue

            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cid = str(cve.get("id", "")).strip()
                if not cid:
                    continue
                metrics = cve.get("metrics", {})
                cvss_list = (metrics.get("cvssMetricV31") or []) + (metrics.get("cvssMetricV30") or [])
                score = 0.0
                severity = sev
                if cvss_list:
                    best = max(cvss_list, key=lambda m: float((m.get("cvssData") or {}).get("baseScore") or 0.0))
                    cdata = best.get("cvssData", {})
                    score = float(cdata.get("baseScore") or 0.0)
                    severity = str(cdata.get("baseSeverity") or sev).upper()
                if score < 7.0 and cid not in kev_ids:
                    continue
                descs = cve.get("descriptions", [])
                desc_en = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
                desc_clean = re.sub(r"\s+", " ", desc_en).strip()
                if len(desc_clean) > 220:
                    desc_clean = desc_clean[:217] + "..."
                found[cid] = {
                    "cve_id": cid,
                    "severity": severity,
                    "cvss": score,
                    "kev": cid in kev_ids,
                    "description": desc_clean,
                }
            time.sleep(0.7)

    return sorted(
        found.values(),
        key=lambda x: (not x["kev"], -x["cvss"], x["cve_id"]),
    )


def get_cve_map(
    product_versions: set[tuple[str, str]],
    cache_dir: Path,
    ref_date: date,
) -> dict[str, list[dict]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / "fortinet_cve_cache.json"
    today_iso = ref_date.isoformat()
    cache_data: dict = {}
    if cache_path.exists():
        try:
            cache_data = json.loads(cache_path.read_text(encoding="utf-8"))
        except Exception:
            cache_data = {}

    if cache_data.get("checked_date") == today_iso:
        cached_map = cache_data.get("cves", {})
        if all(f"{p}:{v}" in cached_map for p, v in product_versions):
            return cached_map

    kev_ids = _load_cisa_kev_fortinet()
    cve_map: dict[str, list[dict]] = dict(cache_data.get("cves", {})) if cache_data.get("checked_date") == today_iso else {}
    for prod, ver in sorted(product_versions):
        key = f"{prod}:{ver}"
        if key not in cve_map:
            cve_map[key] = _query_nvd_cves(prod, ver, kev_ids)

    cache_path.write_text(
        json.dumps({"checked_date": today_iso, "cves": cve_map}, indent=2),
        encoding="utf-8",
    )
    return cve_map


def format_cve_cell(cves: list[dict]) -> str:
    if not cves:
        return "Tidak ada CVE High/Critical tercatat di NVD"
    lines = []
    for c in cves[:6]:
        kev_tag = " [CISA KEV]" if c.get("kev") else ""
        lines.append(f"• {c['cve_id']} ({c['severity']} {c['cvss']:.1f}){kev_tag}")
    if len(cves) > 6:
        lines.append(f"... (+{len(cves) - 6} CVE High/Critical lainnya; lihat tab Referensi CVE)")
    return "\n".join(lines)


def build_excel(
    xlsx_path: Path,
    period_title: str,
    period_desc: str,
    ref_date: date,
    summary_csv_path: Path,
    device_records: list[dict],
    meta: dict,
    cve_map: dict[str, list[dict]],
    report_cfg: dict,
) -> None:
    from openpyxl import Workbook
    from openpyxl.chart import BarChart, PieChart, Reference
    from openpyxl.chart.label import DataLabelList
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    ws_dev = wb.create_sheet("Detail Perangkat")
    ws_cve = wb.create_sheet("Referensi CVE & Lifecycle")

    # Styles (corporate blue-gray palette)
    navy_fill = PatternFill("solid", fgColor="44546A")
    sub_navy_fill = PatternFill("solid", fgColor="2F5597")
    light_fill = PatternFill("solid", fgColor="EEF3FA")
    zebra_fill = PatternFill("solid", fgColor="F9FBFE")
    green_fill = PatternFill("solid", fgColor="70AD47")
    amber_fill = PatternFill("solid", fgColor="FFC000")
    red_fill = PatternFill("solid", fgColor="FF0000")

    thin = Side(border_style="thin", color="B4C6E7")
    border_all = Border(left=thin, right=thin, top=thin, bottom=thin)

    f_title = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    f_sub = Font(name="Calibri", size=10, italic=True, color="1F1F1F")
    f_sec = Font(name="Calibri", size=11, bold=True, color="1F3864")
    f_hdr = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    f_bold = Font(name="Calibri", size=10, bold=True, color="1F1F1F")
    f_body = Font(name="Calibri", size=10, color="1F1F1F")
    f_white_bold = Font(name="Calibri", size=10, bold=True, color="FFFFFF")

    # ======================== SHEET 1: EXECUTIVE SUMMARY ========================
    ws_sum.views.sheetView[0].showGridLines = True
    ws_sum.page_setup.orientation = ws_sum.ORIENTATION_LANDSCAPE
    ws_sum.page_setup.fitToWidth = 1
    ws_sum.page_setup.fitToHeight = 0
    ws_sum.sheet_properties.pageSetUpPr.fitToPage = True

    ws_sum.merge_cells("A1:H1")
    org_name = (report_cfg.get("organization_name") or "").strip()
    org_suffix = f" ({org_name})" if org_name else ""
    ws_sum["A1"] = f"FORTINET FIRMWARE VULNERABILITY REPORT – {period_title}{org_suffix}"
    ws_sum["A1"].font = f_title
    ws_sum["A1"].fill = navy_fill
    ws_sum["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_sum.row_dimensions[1].height = 30

    ws_sum.merge_cells("A2:H2")
    ws_sum["A2"] = (
        f"Periode: {period_desc}  |  Sumber Data: {summary_csv_path.name}  |  "
        f"Pengecekan Online Lifecycle & CVE: {meta.get('checked_date')}"
    )
    ws_sum["A2"].font = f_sub
    ws_sum["A2"].fill = light_fill
    ws_sum["A2"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_sum.row_dimensions[2].height = 20

    total_vuln = len(device_records)
    outdated_cnt = sum(1 for d in device_records if d["status_label"] == "Outdated Patch")
    eol_cnt = sum(1 for d in device_records if d["status_label"] == "Obsolete / EOL")

    # Table A: Ringkasan Status Firmware (Outdated Patch vs Obsolete / EOL)
    ws_sum["A4"] = "Ringkasan Status Firmware (Outdated Patch vs Obsolete / EOL)"
    ws_sum["A4"].font = f_sec
    for col_i, h in enumerate(["Status Firmware", "Jumlah Perangkat", "Persentase"], start=1):
        c = ws_sum.cell(row=5, column=col_i, value=h)
        c.font = f_hdr
        c.fill = navy_fill
        c.border = border_all
        c.alignment = Alignment(horizontal="center" if col_i > 1 else "left", vertical="center")

    table_a = [
        ("Outdated Patch", outdated_cnt, outdated_cnt / total_vuln if total_vuln else 0.0, amber_fill, f_bold),
        ("Obsolete / EOL", eol_cnt, eol_cnt / total_vuln if total_vuln else 0.0, red_fill, f_white_bold),
        ("Total Perangkat", total_vuln, 1.0 if total_vuln else 0.0, light_fill, f_bold),
    ]
    for r_off, (lbl, cnt, pct, fill_c, font_c) in enumerate(table_a, start=6):
        c1 = ws_sum.cell(row=r_off, column=1, value=lbl)
        c2 = ws_sum.cell(row=r_off, column=2, value=cnt)
        c3 = ws_sum.cell(row=r_off, column=3, value=pct)
        c3.number_format = "0.0%"
        for idx, cell in enumerate((c1, c2, c3), start=1):
            cell.border = border_all
            cell.font = f_bold if r_off == 8 else f_body
            if r_off == 8:
                cell.fill = light_fill
            elif idx == 1:
                cell.fill = fill_c
                cell.font = font_c
            cell.alignment = Alignment(horizontal="center" if idx > 1 else "left", vertical="center")

    # Table B: Ringkasan per Area (Chart 2 source: A11:C14)
    ws_sum["A10"] = "Ringkasan Status Firmware per Area"
    ws_sum["A10"].font = f_sec
    area_headers = ["Area", "Outdated Patch", "Obsolete / EOL", "Total Perangkat"]
    for col_i, h in enumerate(area_headers, start=1):
        c = ws_sum.cell(row=11, column=col_i, value=h)
        c.font = f_hdr
        c.fill = navy_fill
        c.border = border_all
        c.alignment = Alignment(horizontal="center" if col_i > 1 else "left", vertical="center")

    area_order = [
        (str(rule.get("name")), str(rule.get("label") or rule.get("name")))
        for rule in report_cfg.get("areas", [])
        if rule.get("name")
    ]
    default_area = str(report_cfg.get("default_area") or "Branch Offices")
    if all(k != default_area for k, _ in area_order):
        area_order.append((default_area, default_area))
    seen_area_keys = {k for k, _ in area_order}
    for d in device_records:
        if d["area"] not in seen_area_keys:
            area_order.append((d["area"], d["area"]))
            seen_area_keys.add(d["area"])
    for idx, (area_key, area_display) in enumerate(area_order, start=12):
        sub = [d for d in device_records if d["area"] == area_key]
        a_out = sum(1 for d in sub if d["status_label"] == "Outdated Patch")
        a_eol = sum(1 for d in sub if d["status_label"] == "Obsolete / EOL")
        a_tot = len(sub)
        vals = [area_display, a_out, a_eol, a_tot]
        for col_i, v in enumerate(vals, start=1):
            c = ws_sum.cell(row=idx, column=col_i, value=v)
            c.font = f_body
            c.border = border_all
            c.alignment = Alignment(horizontal="center" if col_i > 1 else "left", vertical="center")

    # Chart 1: PieChart (Outdated Patch vs Obsolete / EOL)
    pie = PieChart()
    pie.title = "Persentase Status Firmware"
    pie.title.overlay = False
    pie.style = 10
    data_ref = Reference(ws_sum, min_col=2, min_row=5, max_row=7)
    cats_ref = Reference(ws_sum, min_col=1, min_row=6, max_row=7)
    pie.add_data(data_ref, titles_from_data=True)
    pie.set_categories(cats_ref)
    pie.legend.position = "b"
    pie.legend.overlay = False
    pie.dataLabels = DataLabelList()
    pie.dataLabels.showPercent = True
    pie.dataLabels.showVal = True
    pie.dataLabels.showCatName = False
    pie.dataLabels.showSerName = False
    if pie.series:
        from openpyxl.chart.marker import DataPoint
        dp0 = DataPoint(idx=0)
        dp0.graphicalProperties.solidFill = "FFC000"
        dp1 = DataPoint(idx=1)
        dp1.graphicalProperties.solidFill = "FF0000"
        pie.series[0].data_points = [dp0, dp1]
    pie.width = 15
    pie.height = 12
    ws_sum.add_chart(pie, "A16")

    # Chart 2: Stacked BarChart ("Distribusi Status Firmware")
    from openpyxl.chart.axis import ChartLines
    from openpyxl.chart.layout import Layout, ManualLayout
    bar = BarChart()
    bar.type = "col"
    bar.grouping = "stacked"
    bar.overlap = 100
    bar.title = "Distribusi Status Firmware"
    bar.title.overlay = False
    bar_data = Reference(ws_sum, min_col=2, max_col=3, min_row=11, max_row=14)
    bar_cats = Reference(ws_sum, min_col=1, min_row=12, max_row=14)
    bar.add_data(bar_data, titles_from_data=True)
    bar.set_categories(bar_cats)
    bar.x_axis.delete = False
    bar.x_axis.tickLblPos = "low"
    bar.x_axis.title = "Area"
    bar.x_axis.title.overlay = False
    bar.y_axis.delete = False
    bar.y_axis.tickLblPos = "nextTo"
    bar.y_axis.title = "Jumlah Perangkat"
    bar.y_axis.title.overlay = False
    bar.y_axis.title.layout = Layout(
        manualLayout=ManualLayout(x=0.025, y=0.38, xMode="edge", yMode="edge")
    )
    bar.layout = Layout(
        manualLayout=ManualLayout(x=0.14, y=0.12, w=0.82, h=0.64, xMode="edge", yMode="edge")
    )
    bar.y_axis.majorUnit = 10
    bar.y_axis.majorGridlines = ChartLines()
    bar.legend.position = "b"
    bar.legend.overlay = False
    bar.dataLabels = DataLabelList()
    bar.dataLabels.showVal = True
    bar.dataLabels.showPercent = False
    bar.dataLabels.showCatName = False
    bar.dataLabels.showSerName = False
    bar_colors = ["FFC000", "FF0000"]
    for s_idx, col_hex in enumerate(bar_colors):
        if s_idx < len(bar.series):
            bar.series[s_idx].graphicalProperties.solidFill = col_hex
    bar.width = 19
    bar.height = 12
    ws_sum.add_chart(bar, "E16")

    # Table C: Distribusi Versi Firmware (placed below charts at Row 40)
    ws_sum["A40"] = "Distribusi Versi Firmware Saat Ini"
    ws_sum["A40"].font = f_sec
    dist_headers = ["Produk", "Current Firmware", "Status", "Rekomendasi Firmware", "Jumlah Perangkat", "Known High/Crit CVE"]
    for col_i, h in enumerate(dist_headers, start=1):
        c = ws_sum.cell(row=41, column=col_i, value=h)
        c.font = f_hdr
        c.fill = sub_navy_fill
        c.border = border_all
        c.alignment = Alignment(horizontal="center" if col_i in (2, 3, 5, 6) else "left", vertical="center")

    fw_groups = Counter((d["cpe_product"], d["firmware"], d["status_label"], d["recommendation"]) for d in device_records)
    for r_i, ((cpe_p, fw, st_lbl, rec), cnt) in enumerate(
        sorted(fw_groups.items(), key=lambda x: (-x[1], x[0][0], x[0][1])), start=42
    ):
        cve_cnt = len(cve_map.get(f"{cpe_p}:{fw}", []))
        row_vals = [cpe_p.upper(), f"v{fw}", st_lbl, rec, cnt, cve_cnt]
        for col_i, v in enumerate(row_vals, start=1):
            c = ws_sum.cell(row=r_i, column=col_i, value=v)
            c.font = f_body
            c.border = border_all
            if col_i == 3:
                if "Outdated" in st_lbl:
                    c.fill = amber_fill
                    c.font = f_bold
                else:
                    c.fill = red_fill
                    c.font = f_white_bold
            c.alignment = Alignment(horizontal="center" if col_i in (2, 3, 5, 6) else "left", vertical="center")

    for col_i, w in enumerate([34, 18, 18, 56, 18, 22, 16, 14], start=1):
        ws_sum.column_dimensions[get_column_letter(col_i)].width = w

    # ======================== SHEET 2: DETAIL PERANGKAT ========================
    ws_dev.freeze_panes = "A2"
    dev_headers = [
        "No",
        "Area",
        "Hostname",
        "IP Address",
        "Product / Model",
        "Current Firmware",
        "Status Firmware",
        "Rekomendasi Firmware",
        "Jumlah CVE (Crit/High)",
        "Known High/Critical CVE",
    ]
    ws_dev.row_dimensions[1].height = 30
    for col_i, h in enumerate(dev_headers, start=1):
        c = ws_dev.cell(row=1, column=col_i, value=h)
        c.font = f_hdr
        c.fill = navy_fill
        c.border = border_all
        c.alignment = Alignment(horizontal="center" if col_i in (1, 4, 6, 7, 9) else "left", vertical="center", wrap_text=True)

    for idx, rec in enumerate(device_records, start=1):
        r_i = idx + 1
        cves = cve_map.get(f"{rec['cpe_product']}:{rec['firmware']}", [])
        cve_text = format_cve_cell(cves)
        vals = [
            idx,
            rec["area"],
            rec["hostname"],
            rec["ip"],
            rec["model"],
            f"v{rec['firmware']}",
            rec["status_label"],
            rec["recommendation"],
            len(cves),
            cve_text,
        ]
        rec_lines = sum(max(1, math.ceil(len(p) / 50)) for p in (rec["recommendation"] or "").splitlines()) or 1
        cve_lines = sum(max(1, math.ceil(len(p) / 50)) for p in cve_text.splitlines()) or 1
        line_cnt = max(rec_lines, cve_lines)
        ws_dev.row_dimensions[r_i].height = max(34, min(140, line_cnt * 17 + 8))
        for col_i, v in enumerate(vals, start=1):
            c = ws_dev.cell(row=r_i, column=col_i, value=v)
            c.font = f_body
            c.border = border_all
            if idx % 2 == 0 and col_i != 7:
                c.fill = zebra_fill
            if col_i == 7:
                if "Outdated" in rec["status_label"]:
                    c.fill = amber_fill
                    c.font = f_bold
                else:
                    c.fill = red_fill
                    c.font = f_white_bold
            c.alignment = Alignment(
                horizontal="center" if col_i in (1, 4, 6, 7, 9) else "left",
                vertical="top" if col_i == 10 else "center",
                wrap_text=True,
            )

    ws_dev.auto_filter.ref = f"A1:J{len(device_records) + 1}"
    for col_i, w in enumerate([6, 30, 28, 17, 20, 22, 22, 58, 20, 58], start=1):
        ws_dev.column_dimensions[get_column_letter(col_i)].width = w

    # ======================== SHEET 3: REFERENSI CVE & LIFECYCLE ========================
    ws_cve.freeze_panes = "A2"
    cve_headers = ["Product", "Current Firmware", "CVE ID", "Severity", "CVSS v3", "CISA KEV", "Deskripsi Singkat"]
    ws_cve.row_dimensions[1].height = 28
    for col_i, h in enumerate(cve_headers, start=1):
        c = ws_cve.cell(row=1, column=col_i, value=h)
        c.font = f_hdr
        c.fill = navy_fill
        c.border = border_all
        c.alignment = Alignment(horizontal="center" if col_i in (2, 3, 4, 5, 6) else "left", vertical="center")

    cve_row = 2
    seen_pv = sorted({(d["cpe_product"], d["firmware"]) for d in device_records})
    for prod, fw in seen_pv:
        cves = cve_map.get(f"{prod}:{fw}", [])
        if not cves:
            vals = [prod.upper(), f"v{fw}", "-", "NONE", "-", "No", "Tidak ada CVE High/Critical tercatat di NVD untuk versi ini."]
            ws_cve.row_dimensions[cve_row].height = 26
            for col_i, v in enumerate(vals, start=1):
                c = ws_cve.cell(row=cve_row, column=col_i, value=v)
                c.font = f_body
                c.border = border_all
                c.alignment = Alignment(horizontal="center" if col_i in (2, 3, 4, 5, 6) else "left", vertical="center")
            cve_row += 1
            continue
        for item in cves:
            vals = [
                prod.upper(),
                f"v{fw}",
                item["cve_id"],
                item["severity"],
                item["cvss"],
                "YES (Exploited)" if item.get("kev") else "No",
                item["description"],
            ]
            est_lines = max(2, math.ceil(len(item["description"]) / 82) + 1)
            ws_cve.row_dimensions[cve_row].height = max(46, est_lines * 17)
            for col_i, v in enumerate(vals, start=1):
                c = ws_cve.cell(row=cve_row, column=col_i, value=v)
                c.font = f_body
                c.border = border_all
                if col_i == 4:
                    if item["severity"] == "CRITICAL":
                        c.fill = red_fill
                        c.font = f_white_bold
                    elif item["severity"] == "HIGH":
                        c.fill = amber_fill
                        c.font = f_bold
                c.alignment = Alignment(
                    horizontal="center" if col_i in (2, 3, 4, 5, 6) else "left",
                    vertical="center",
                    wrap_text=True,
                )
            cve_row += 1

    ws_cve.auto_filter.ref = f"A1:G{max(2, cve_row - 1)}"
    for col_i, w in enumerate([16, 22, 20, 14, 14, 18, 95], start=1):
        ws_cve.column_dimensions[get_column_letter(col_i)].width = w

    wb.save(str(xlsx_path))


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate Excel Firmware & Known CVE Compliance Report (.xlsx)")
    ap.add_argument("--period", choices=["daily", "weekly", "monthly", "quarterly"], required=True)
    ap.add_argument("--summary", help="Path to summary-*.csv (default: latest in out/)")
    ap.add_argument("--out-dir", default=str(BASE_DIR / "out"))
    ap.add_argument("--cache-dir", default=str(BASE_DIR / "cache"))
    ap.add_argument("--report-root", default=str(BASE_DIR / "report"))
    ap.add_argument("--report-config", default=str(BASE_DIR / "report_config.json"))
    ap.add_argument("--date", help="Reference date YYYY-MM-DD (default: today)")
    args = ap.parse_args()

    ref_date = datetime.strptime(args.date, "%Y-%m-%d").date() if args.date else date.today()
    out_dir = Path(args.out_dir)
    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    report_cfg = load_report_config(Path(args.report_config))
    summary_path = Path(args.summary) if args.summary else find_latest_summary_csv(out_dir)
    rows = load_csv(summary_path)

    meta = get_all_product_metadata(cache_dir, ref_date)

    area_rank = {str(rule.get("name")): i for i, rule in enumerate(report_cfg.get("areas", [])) if rule.get("name")}
    default_area_name = str(report_cfg.get("default_area") or "Branch Offices")
    area_rank.setdefault(default_area_name, len(area_rank))
    device_records: list[dict] = []
    product_versions: set[tuple[str, str]] = set()

    for r in rows:
        if (r.get("collection_error") or "").strip():
            continue
        ip = (r.get("ip") or "").strip()
        hn = (r.get("hostname") or ip).strip()
        fw = (r.get("firmware") or "").strip()
        fw_detail = (r.get("firmware_detail") or "").strip()
        if not fw:
            continue
        area = classify_device_group(hn, ip, report_cfg, explicit_area=(r.get("area") or ""))
        model, cpe_product = parse_product_and_cpe(fw_detail, fw)
        status_label, is_safe, rec = evaluate_device_firmware(cpe_product, fw, meta)
        if is_safe:
            continue
        product_versions.add((cpe_product, fw))
        device_records.append({
            "area": area,
            "hostname": hn,
            "ip": ip,
            "model": model,
            "cpe_product": cpe_product,
            "firmware": fw,
            "firmware_detail": fw_detail,
            "status_label": status_label,
            "is_safe": is_safe,
            "recommendation": rec,
        })

    device_records.sort(key=lambda d: (area_rank.get(d["area"], 9), d["hostname"].lower(), d["ip"]))
    cve_map = get_cve_map(product_versions, cache_dir, ref_date)

    xlsx_path, period_title, period_desc = resolve_excel_output_path(Path(args.report_root), args.period, ref_date)
    build_excel(
        xlsx_path=xlsx_path,
        period_title=period_title,
        period_desc=period_desc,
        ref_date=ref_date,
        summary_csv_path=summary_path,
        device_records=device_records,
        meta=meta,
        cve_map=cve_map,
        report_cfg=report_cfg,
    )
    print(f"Report XLSX : {xlsx_path} ({xlsx_path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
