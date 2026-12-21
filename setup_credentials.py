#!/usr/bin/env python3
"""
Securely prompt for Fortinet SSH credentials via X11 dialog (zenity)
and store them Fernet-encrypted in /etc/fortinet_firmware_cve (root-only 0700/0600).
Supports Primary (--slot 1) and Secondary/Fallback (--slot 2) credentials.

Run with:
  sudo python3 ./setup_credentials.py --slot 1
  sudo python3 ./setup_credentials.py --slot 2
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from cryptography.fernet import Fernet

VAULT_DIR = Path("/etc/fortinet_firmware_cve")
KEY_FILE = VAULT_DIR / ".vault.key"
CRED_FILE = VAULT_DIR / "credentials.enc"


def _x11_env() -> dict[str, str]:
    env = os.environ.copy()
    env["GSK_RENDERER"] = "cairo"
    env["GDK_BACKEND"] = "x11"
    env["GDK_DISABLE"] = "gl,vulkan"
    env["GTK_A11Y"] = "none"
    env["NO_AT_BRIDGE"] = "1"
    return env


def _zenity(args: list[str]) -> str:
    res = subprocess.run(
        ["zenity", *args],
        env=_x11_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError("Input dibatalkan atau dialog X11 gagal dibuka.")
    return res.stdout.rstrip("\r\n")


def _show_info(msg: str) -> None:
    subprocess.run(
        ["zenity", "--info", "--title=Fortinet Firmware CVE Vault", f"--text={msg}", "--width=440"],
        env=_x11_env(),
        capture_output=True,
        check=False,
    )


def _show_error(msg: str) -> None:
    subprocess.run(
        ["zenity", "--error", "--title=Fortinet Firmware CVE Vault", f"--text={msg}", "--width=440"],
        env=_x11_env(),
        capture_output=True,
        check=False,
    )


def _load_existing_credentials(key: bytes) -> list[dict[str, str]]:
    if not CRED_FILE.exists():
        return []
    token = CRED_FILE.read_bytes().strip()
    data = json.loads(Fernet(key).decrypt(token).decode("utf-8"))
    if isinstance(data, dict) and isinstance(data.get("credentials"), list):
        return [
            {"username": str(c.get("username", "")), "password": str(c.get("password", ""))}
            for c in data["credentials"]
            if c.get("username") and c.get("password")
        ]
    if isinstance(data, dict) and data.get("username") and data.get("password"):
        return [{"username": str(data["username"]), "password": str(data["password"])}]
    return []


def main() -> int:
    ap = argparse.ArgumentParser(description="Setup encrypted Fortinet SSH credential vault for Firmware CVE Report")
    ap.add_argument(
        "--slot",
        type=int,
        choices=[1, 2],
        default=1,
        help="Credential slot to set/update: 1 (Primary) or 2 (Secondary/Fallback)",
    )
    args = ap.parse_args()

    if os.geteuid() != 0:
        print("ERROR: Script ini harus dijalankan sebagai root (gunakan sudo).", file=sys.stderr)
        return 1

    use_gui = bool(os.environ.get("DISPLAY") and shutil.which("zenity"))
    if not use_gui and not sys.stdin.isatty():
        print("ERROR: Tidak ditemukan terminal interaktif (TTY) maupun DISPLAY X11.", file=sys.stderr)
        return 1

    slot_label = f"Credential #{args.slot} ({'Primary' if args.slot == 1 else 'Fallback/Alternatif'})"

    try:
        if use_gui:
            username = _zenity([
                "--entry",
                f"--title=Fortinet Firmware CVE - Setup {slot_label}",
                f"--text=Masukkan Username SSH Perangkat untuk {slot_label}:",
                "--width=440",
            ]).strip()
            if not username:
                _show_error("Username tidak boleh kosong.")
                return 1

            password = _zenity([
                "--password",
                f"--title=Fortinet Firmware CVE - Setup {slot_label}",
                f"--text=Masukkan Password SSH Perangkat untuk {slot_label}:",
            ])
            if not password:
                _show_error("Password tidak boleh kosong.")
                return 1
        else:
            username = input(f"Masukkan Username SSH Perangkat untuk {slot_label}: ").strip()
            if not username:
                print("ERROR: Username tidak boleh kosong.", file=sys.stderr)
                return 1
            password = getpass.getpass(f"Masukkan Password SSH Perangkat untuk {slot_label}: ")
            if not password:
                print("ERROR: Password tidak boleh kosong.", file=sys.stderr)
                return 1
    except (RuntimeError, EOFError, KeyboardInterrupt) as exc:
        print(f"ERROR: {exc or 'Input dibatalkan.'}", file=sys.stderr)
        return 1

    VAULT_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(VAULT_DIR, 0, 0)
    os.chmod(VAULT_DIR, 0o700)

    if KEY_FILE.exists():
        key = KEY_FILE.read_bytes().strip()
        creds_list = _load_existing_credentials(key)
    else:
        key = Fernet.generate_key()
        fd_key = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd_key, key)
        finally:
            os.close(fd_key)
        os.chown(KEY_FILE, 0, 0)
        os.chmod(KEY_FILE, 0o600)
        creds_list = []

    new_entry = {"username": username, "password": password}
    idx = args.slot - 1
    if idx < len(creds_list):
        creds_list[idx] = new_entry
    else:
        creds_list.append(new_entry)

    payload = json.dumps({"credentials": creds_list}).encode("utf-8")
    token = Fernet(key).encrypt(payload)

    fd_cred = os.open(CRED_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd_cred, token)
    finally:
        os.close(fd_cred)
    os.chown(CRED_FILE, 0, 0)
    os.chmod(CRED_FILE, 0o600)

    total_slots = len(creds_list)
    del username, password, new_entry, creds_list, payload, token, key

    if use_gui:
        _show_info(
            f"{slot_label} berhasil dienkripsi dan disimpan di:\n{CRED_FILE}\n"
            f"Total credential tersimpan: {total_slots} slot\n"
            f"(Hanya dapat diakses oleh root; tidak tersimpan dalam plaintext)."
        )
    print(f"OK: Stored {total_slots} encrypted credential slot(s) in {CRED_FILE} (mode 0600, root:root).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
