#!/usr/bin/env python3
"""
Lightweight standalone Fortinet firmware inventory scanner for Fortinet Firmware Vulnerability Report.
Collects ONLY `get system status` over SSH (no full configuration dump or compliance checks),
supports 2-slot Fernet-encrypted credentials from /etc/fortinet_firmware_cve,
and writes summary-YYYYMMDD-HHMMSS.csv for generate_firmware_excel.py.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

DEFAULT_CRED_FILE = "/etc/fortinet_firmware_cve/credentials.enc"
DEFAULT_KEY_FILE = "/etc/fortinet_firmware_cve/.vault.key"


@dataclass
class Device:
    ip: str
    hostname: str = ""
    firmware: str = ""
    ssh_port: int = 22


def load_devices(path: str) -> list[Device]:
    out: list[Device] = []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        for r in csv.DictReader(fh):
            ip = (r.get("ip") or r.get("ip_address") or "").strip()
            if not ip or ip.startswith("#"):
                continue
            out.append(
                Device(
                    ip=ip,
                    hostname=(r.get("hostname") or "").strip(),
                    firmware=(r.get("firmware") or r.get("version") or "").strip(),
                    ssh_port=int(r.get("ssh_port") or 22),
                )
            )
    return out


def load_encrypted_credentials(cred_file: str, key_file: str) -> list[tuple[str, str]]:
    from cryptography.fernet import Fernet

    key = Path(key_file).read_bytes().strip()
    token = Path(cred_file).read_bytes().strip()
    data = json.loads(Fernet(key).decrypt(token).decode("utf-8"))
    creds: list[tuple[str, str]] = []
    if isinstance(data, dict) and isinstance(data.get("credentials"), list):
        for item in data["credentials"]:
            u = str(item.get("username", ""))
            p = str(item.get("password", ""))
            if u and p:
                creds.append((u, p))
    elif isinstance(data, dict):
        u = str(data.get("username", ""))
        p = str(data.get("password", ""))
        if u and p:
            creds.append((u, p))
    if not creds:
        raise RuntimeError("Decrypted credential payload contains no valid credentials")
    return creds


def parse_version(s: str) -> str:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return f"{m.group(1)}.{m.group(2)}.{m.group(3)}" if m else ""


def parse_status(text: str) -> tuple[str, str, str, str]:
    """Return (firmware_ver, serial, fw_detail, status_hostname)."""
    line_match = re.search(r"Version\s*:\s*(.+)", text, re.IGNORECASE)
    ver_line = line_match.group(1).strip() if line_match else ""
    plat_match = re.search(r"Platform Full Name\s*:\s*(.+)", text, re.IGNORECASE) or re.search(
        r"Platform Type\s*:\s*(.+)", text, re.IGNORECASE
    )
    platform = plat_match.group(1).strip() if plat_match else ""
    if ver_line and ver_line.lower().startswith("v") and platform:
        fw_detail = f"{platform} {ver_line}"
    else:
        fw_detail = ver_line
    ver_match = re.search(r"Version\s*:\s*.*?v([\d.]+)", text, re.IGNORECASE)
    fw_ver = parse_version(ver_match.group(1) if ver_match else "")
    sn_match = re.search(r"Serial[- ]Number\s*:\s*(\S+)", text, re.IGNORECASE)
    hn_match = re.search(r"^Hostname\s*:\s*(\S+)", text, re.IGNORECASE | re.MULTILINE)
    return (
        fw_ver,
        (sn_match.group(1).strip() if sn_match else ""),
        fw_detail,
        (hn_match.group(1).strip() if hn_match else ""),
    )


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_MORE_TAIL_RE = re.compile(r"--More--\s*$")
_MORE_CLEAN_RE = re.compile(r"--More--(?:[\x08 \t]*\r?)*")


def _clean_paged_output(raw: str, cmd: str, prompt_re: re.Pattern[str]) -> str:
    text = _ANSI_RE.sub("", raw).replace("\r\n", "\n")
    text = _MORE_CLEAN_RE.sub("", text).replace("\r", "")
    lines = text.split("\n")
    if lines and cmd in lines[0]:
        lines = lines[1:]
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and prompt_re.search("\n" + lines[-1]):
        lines.pop()
    return "\n".join(lines).strip() + "\n"


def _read_until_prompt_or_more(chan, prompt_re: re.Pattern[str] | None, timeout: float) -> str:
    buf = ""
    deadline = time.time() + timeout
    last_more_len = -1
    banner_accepted = False
    while time.time() < deadline:
        if chan.recv_ready():
            chunk = chan.recv(65535).decode("utf-8", errors="replace")
            if not chunk:
                break
            buf += chunk
            deadline = time.time() + timeout
            norm_tail = _ANSI_RE.sub("", buf[-256:]).replace("\r\n", "\n")
            if len(buf) > last_more_len and _MORE_TAIL_RE.search(norm_tail):
                last_more_len = len(buf)
                chan.send(" ")
                continue
            cleaned_tail = _MORE_CLEAN_RE.sub("", norm_tail).replace("\r", "")
            if prompt_re is not None:
                if prompt_re.search(cleaned_tail):
                    return buf
            else:
                stripped = cleaned_tail.rstrip()
                if stripped and re.search(r"[#$]\s*$", stripped):
                    return buf
                if not banner_accepted and "(Press 'a' to accept)" in norm_tail:
                    banner_accepted = True
                    chan.send("a")
                    continue
        elif chan.exit_status_ready():
            break
        else:
            time.sleep(0.05)
    raise TimeoutError(f"Timed out waiting for Fortinet SSH prompt; tail={buf[-200:]!r}")


def collect_status_ssh(dev: Device, user: str, pwd: str) -> str:
    import paramiko

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        hostname=dev.ip,
        port=dev.ssh_port,
        username=user,
        password=pwd,
        timeout=30,
        banner_timeout=30,
        auth_timeout=30,
        look_for_keys=False,
        allow_agent=False,
    )
    chan = None
    try:
        chan = client.invoke_shell(width=200, height=100)
        banner = _read_until_prompt_or_more(chan, prompt_re=None, timeout=20.0)
        banner_lines = [ln.strip() for ln in _ANSI_RE.sub("", banner).replace("\r", "\n").splitlines() if ln.strip()]
        prompt_line = banner_lines[-1] if banner_lines else ""
        m = re.match(r"^(.+?)(?:\s*\([^)]+\))?\s*[#$]\s*$", prompt_line)
        prefix = m.group(1).strip() if m else ""
        if prefix:
            prompt_re = re.compile(rf"(?:^|\n){re.escape(prefix)}(?:\s*\([^)]+\))?\s*[#$]\s*$")
        else:
            prompt_re = re.compile(r"(?:^|\n)[^\n]*[#$]\s*$")

        while chan.recv_ready():
            chan.recv(65535)
        cmd = "get system status"
        chan.send(cmd + "\n")
        raw = _read_until_prompt_or_more(chan, prompt_re=prompt_re, timeout=90.0)
        return _clean_paged_output(raw, cmd, prompt_re)
    finally:
        if chan is not None:
            try:
                chan.close()
            except Exception:
                pass
        client.close()


def collect_status_with_fallback(dev: Device, creds: list[tuple[str, str]]) -> str:
    if not creds:
        raise RuntimeError("No SSH credentials provided")
    last_exc = None
    for idx, (user, pwd) in enumerate(creds):
        try:
            return collect_status_ssh(dev, user, pwd)
        except Exception as exc:
            last_exc = exc
            msg = f"{type(exc).__name__}: {exc}".lower()
            is_auth_err = "authentication" in msg or "bad authentication" in msg
            if is_auth_err and idx < len(creds) - 1:
                continue
            raise
    raise last_exc  # type: ignore[misc]


def process_device(
    dev: Device,
    creds: list[tuple[str, str]],
    status_dir: Path,
    offline_dir: str | None = None,
) -> tuple[Device, str, str, str, str | None]:
    try:
        if offline_dir:
            sfile = Path(offline_dir) / f"{dev.ip}.status"
            if not sfile.exists():
                raise FileNotFoundError(sfile)
            status_text = sfile.read_text(encoding="utf-8", errors="replace")
        else:
            status_text = collect_status_with_fallback(dev, creds)
            (status_dir / f"{dev.ip}.status").write_text(status_text, encoding="utf-8")

        fw_ver, serial, fw_detail, status_hn = parse_status(status_text)
        if not fw_ver:
            fw_ver = parse_version(dev.firmware)
        if not fw_detail:
            fw_detail = fw_ver
        if not dev.hostname:
            dev.hostname = status_hn or dev.ip
        return dev, serial, fw_ver, fw_detail, None
    except Exception as exc:
        return dev, "", dev.firmware, dev.firmware, f"{type(exc).__name__}: {exc}"


def main() -> int:
    ap = argparse.ArgumentParser(description="Lightweight Fortinet firmware SSH scanner (get system status)")
    ap.add_argument("-i", "--input", required=True, help="Path to devices.csv")
    ap.add_argument("-o", "--output", default=str(Path(__file__).resolve().parent / "out"), help="Output directory")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--offline-dir", help="Re-parse saved *.status files without SSH")
    ap.add_argument("--cred-file", default=DEFAULT_CRED_FILE, help="Fernet-encrypted credential file")
    ap.add_argument("--key-file", default=DEFAULT_KEY_FILE, help="Fernet key file")
    args = ap.parse_args()

    devices = load_devices(args.input)
    outdir = Path(args.output)
    outdir.mkdir(parents=True, exist_ok=True)
    status_dir = outdir / "status"
    status_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    creds: list[tuple[str, str]] = []
    if not args.offline_dir:
        cred_p = Path(args.cred_file)
        key_p = Path(args.key_file)
        try:
            if cred_p.exists() and key_p.exists():
                creds = load_encrypted_credentials(str(cred_p), str(key_p))
            elif sys.stdin.isatty():
                user = input("FortiGate username: ")
                pwd = getpass.getpass("FortiGate password: ")
                creds = [(user, pwd)]
            else:
                print(
                    f"ERROR: Encrypted credential vault not found ({cred_p}) and no interactive TTY.",
                    file=sys.stderr,
                )
                return 1
        except PermissionError:
            print(
                f"ERROR: Permission denied reading credential vault ({cred_p}). Run as root / via sudo.",
                file=sys.stderr,
            )
            return 1
        except Exception as exc:
            print(f"ERROR: Failed to load encrypted credentials: {type(exc).__name__}", file=sys.stderr)
            return 1

    summary_path = outdir / f"summary-{stamp}.csv"
    ok_count = 0
    err_count = 0
    print(f"Scanning firmware on {len(devices)} device(s)...\n")

    with summary_path.open("w", newline="", encoding="utf-8") as sf:
        sw = csv.writer(sf)
        sw.writerow(["ip", "hostname", "serial", "firmware", "firmware_detail", "collection_error"])

        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = {
                ex.submit(process_device, d, creds, status_dir, args.offline_dir): d
                for d in devices
            }
            for fut in as_completed(futs):
                dev, serial, fw_ver, fw_detail, err = fut.result()
                if err:
                    err_count += 1
                    sw.writerow([dev.ip, dev.hostname, "", fw_ver, fw_detail, err])
                    print(f"[ERR ] {dev.ip:<16} {dev.hostname:<24} {err}")
                else:
                    ok_count += 1
                    sw.writerow([dev.ip, dev.hostname, serial, fw_ver, fw_detail, ""])
                    print(f"[ OK ] {dev.ip:<16} {dev.hostname:<24} {fw_detail}")

    print(f"\nSummary CSV: {summary_path} (OK: {ok_count}, Error: {err_count})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
