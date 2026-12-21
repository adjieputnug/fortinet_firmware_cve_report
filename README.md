# Fortinet Firmware CVE Report (`fortinet_firmware_cve_report`)

A **read-only** automation pipeline that collects firmware versions, evaluates lifecycle status (*Outdated Patch* / *Obsolete / EOL*), and correlates known **High/Critical CVEs** across Fortinet devices, generating scheduled Excel (`.xlsx`) vulnerability reports with charts and CVE references.

## Supported Devices
- **FortiGate** (FortiOS)
- **FortiProxy**
- **FortiSwitch**
- **FortiAnalyzer**
- **FortiManager**

## Key Features
- **Read-Only SSH Collector (`fw_scan.py`)**: uses a `paramiko` PTY session that automatically handles `--More--` pagination and executes only `get system status` (never modifies device configuration). Supports both standard FortiOS/FortiProxy/FortiSwitch output and FortiAnalyzer/FortiManager status formats.
- **Encrypted Credential Vault (`setup_credentials.py`)**: supports up to **2 credential slots** (Primary & Fallback), encrypted with **Fernet** and stored in `/etc/fortinet_firmware_cve/` (`0700 root:root`, files `0600 root:root`). Prompts interactively in a standard terminal by default, with optional X11 GUI (`zenity`) when `$DISPLAY` is available.
- **Dynamic Online Firmware Lifecycle Check (`fortios_lifecycle.py` & `generate_firmware_excel.py`)**:
  - **FortiOS**: fetches EOS/EOL status from `endoflife.date` and latest safe patches per active branch from `docs.fortinet.com`.
  - **FortiProxy, FortiSwitch, FortiAnalyzer, FortiManager**: fetches latest patches per branch from `docs.fortinet.com`.
  - Daily results are cached under `cache/`.
- **NVD API 2.0 & CISA KEV Correlation**: queries known **High/Critical** CVEs per product and firmware version from **NVD API 2.0** (checking both CPE `o` and `a` parts for FortiAnalyzer/FortiManager) and flags actively exploited vulnerabilities from **CISA KEV**.
- **Executive-Ready Excel Report (`.xlsx`)**:
  - **Executive Summary**: status summary table (*Outdated Patch* & *Obsolete / EOL*) with a PieChart and BarChart (*Distribusi Status Firmware*).
  - **Detail Perangkat**: area, hostname, IP address, model, current firmware, status, upgrade recommendation, CVE count, and High/Critical CVE list.
  - **Referensi CVE & Lifecycle**: CVE ID, severity, CVSS v3 score, CISA KEV exploitation flag, and short description.
- **Automated Scheduling & Cleanup (`cleanup_reports.py`)**: generates Daily, Weekly, Monthly, and Quarterly reports with automatic retention cleanup that strictly preserves **Quarterly** archives.

## Sample Report Output
> All screenshots and table entries below use **anonymized fictional sample data** to illustrate the generated Excel report layout.

### 1. Executive Summary & Charts
![Sample Executive Summary](docs/images/sample-executive-summary.png)

### 2. Device Details (All Supported Fortinet Products)
![Sample Device Details](docs/images/sample-device-details.png)

| Area | Hostname | IP Address | Product / Model | Current Firmware | Status | Recommended Firmware | CVE Count |
|---|---|---|---|---|---|---|---:|
| Head Office | `HQ-CORE-FW01` | `10.10.1.10` | `FortiGate-900G` | `v7.6.8` | Outdated Patch | Upgrade patch to FortiOS `v7.6.9` | 0 |
| Head Office | `HQ-SSLVPN-01` | `10.10.2.20` | `FortiGate-401E` | `v7.2.12` | Obsolete / EOL | Upgrade to FortiOS `v7.6.9` (or `v7.4.14`) | 1 |
| Data Center | `DC-FAZ-01` | `10.20.2.20` | `FortiAnalyzer-VM64-KVM` | `v7.6.3` | Outdated Patch | Upgrade patch to FortiAnalyzer `v7.6.9` | 4 |
| Data Center | `DC-FMG-01` | `10.20.2.21` | `FortiManager-VM64-KVM` | `v7.6.4` | Outdated Patch | Upgrade patch to FortiManager `v7.6.9` | 5 |
| Data Center | `DC-PROXY-01` | `10.20.3.10` | `FortiProxy-400G` | `v7.2.15` | Obsolete / EOL | Upgrade to FortiProxy `v7.6.x` | 1 |
| Data Center | `DC-SW-MGMT01` | `10.20.4.10` | `FortiSwitch-424E` | `v7.6.1` | Outdated Patch | Upgrade patch to FortiSwitchOS `v7.6.x` | 1 |
| Branch Offices | `BR-WEST-FW01` | `10.30.3.1` | `FortiGate-61F` | `v6.4.6` | Obsolete / EOL | Upgrade to FortiOS `v7.6.9` | 3 |

### 3. CVE Reference & Lifecycle
![Sample CVE Reference](docs/images/sample-cve-reference.png)

## Directory Structure
```text
fortinet_firmware_cve_report/
├── fw_scan.py                  # Lightweight SSH scanner (get system status, --More-- safe)
├── fortios_lifecycle.py        # Online FortiOS lifecycle & latest patch checker
├── generate_firmware_excel.py  # Excel (.xlsx) generator + charts + NVD/CISA KEV lookup
├── setup_credentials.py        # Setup wizard for encrypted credential vault (terminal / optional X11)
├── cleanup_reports.py          # Automated retention cleanup (Daily weekly, Weekly/Monthly quarterly)
├── run_firmware_report.sh      # Wrapper script for cron and manual execution
├── install.sh                  # Portable single-file installer for server migration
├── devices.example.csv         # Sample inventory CSV (devices.csv is gitignored)
├── report_config.example.json  # Sample report title & area rules (report_config.json is gitignored)
├── LICENSE                     # MIT License
├── docs/images/                # Anonymized sample report screenshots
├── cache/                      # Daily lifecycle & NVD CVE cache (gitignored)
├── out/                        # summary-*.csv & status/*.status outputs (gitignored)
├── report/                     # Generated Excel archives (gitignored)
└── logs/                       # Automation & cleanup logs (gitignored)
```

## Installation / Server Migration
1. Clone or copy this repository to any desired directory on your server (e.g., `/opt/fortinet_firmware_cve_report` or `~/fortinet_firmware_cve_report`).
2. `cd` into the project directory and create `devices.csv` based on `devices.example.csv`.
3. *(Optional)* Copy `report_config.example.json` to `report_config.json` to customize your organization display name and area grouping rules (`ips`, `ip_prefixes`, `hostnames`, `hostname_contains`).
4. Run the portable installer from inside the project directory (installs dependencies, sets folder permissions, prepares `/etc/fortinet_firmware_cve/`, and installs `/etc/cron.d/fortinet_firmware_cve_report` pointing to the current path):
   ```bash
   bash ./install.sh --setup-creds
   ```

## Credential Management
Run from inside the project directory (prompts securely in your terminal by default):
```bash
# Slot 1 (Primary)
sudo python3 ./setup_credentials.py --slot 1

# Slot 2 (Fallback / Alternative)
sudo python3 ./setup_credentials.py --slot 2
```
> **Optional (Remote X11 Forwarding):** If you are running over SSH with X11 forwarding enabled and want GUI dialogs (`ssh-askpass` / `zenity`), you can use:
> ```bash
> SUDO_ASKPASS=/usr/bin/ssh-askpass sudo -A -E python3 ./setup_credentials.py --slot 1
> ```

## Manual Usage
Run from inside the project directory:
```bash
# Run live SSH scan + generate Daily Excel report
sudo ./run_firmware_report.sh daily

# Regenerate report from latest CSV without SSH scanning
./run_firmware_report.sh daily-report
./run_firmware_report.sh weekly
./run_firmware_report.sh monthly
./run_firmware_report.sh quarterly

# Cleanup dry-run
python3 ./cleanup_reports.py --target daily --dry-run
python3 ./cleanup_reports.py --target weekly-monthly --dry-run
```

## Cron Schedule (`/etc/cron.d/fortinet_firmware_cve_report`)
| Schedule | Command | Description |
|---|---|---|
| Sunday `01:00` | `cleanup_reports.py --target daily` | Weekly cleanup of Daily `.xlsx` reports |
| Daily `02:45` | `run_firmware_report.sh daily` | SSH firmware scan + Daily `.xlsx` generation |
| Monday `03:15` | `run_firmware_report.sh weekly` | Weekly `.xlsx` generation |
| 1st of month `03:45` | `run_firmware_report.sh monthly` | Monthly `.xlsx` generation |
| Jan/Apr/Jul/Oct 1st `04:15` | `run_firmware_report.sh quarterly` | Quarterly `.xlsx` generation |
| Jan/Apr/Jul/Oct 1st `05:15` | `cleanup_reports.py --target weekly-monthly` | Quarterly cleanup of Weekly & Monthly `.xlsx` (Quarterly preserved) |

## Least-Privilege Recommendation (`readonly_audit_config`)
Since this pipeline is 100% **read-only**, use a dedicated custom read-only profile named **`readonly_audit_config`** and restrict `trusthost1` to your automation server IP address. Run the CLI commands below using a separate admin account (not `<AUDIT_USER>` itself).

### FortiGate — FortiOS 7.6+ (Single-VDOM)
```text
config system accprofile
    edit "readonly_audit_config"
        set comments "Dedicated Read-Only profile for Firmware & CVE Audit"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wifi read
        set admintimeout-override disable
        set cli-diagnose disable
        set cli-get enable
        set cli-show enable
        set cli-exec disable
        set cli-config disable
    next
end
config system admin
    edit "<AUDIT_USER>"
        set accprofile "readonly_audit_config"
        set trusthost1 <AUTOMATION_SERVER_IP> 255.255.255.255
    next
end
```

### FortiGate — FortiOS 7.6+ (Multi-VDOM)
```text
config global
    config system accprofile
        edit "readonly_audit_config"
            set comments "Dedicated Read-Only profile for Firmware & CVE Audit"
            set secfabgrp read
            set ftviewgrp read
            set authgrp read
            set sysgrp read
            set netgrp read
            set loggrp read
            set fwgrp read
            set vpngrp read
            set utmgrp read
            set wifi read
            set admintimeout-override disable
            set cli-diagnose disable
            set cli-get enable
            set cli-show enable
            set cli-exec disable
            set cli-config disable
        next
    end
    config system admin
        edit "<AUDIT_USER>"
            set accprofile "readonly_audit_config"
            set trusthost1 <AUTOMATION_SERVER_IP> 255.255.255.255
        next
    end
end
```

### FortiGate — FortiOS 6.4 / 7.2
```text
config system accprofile
    edit "readonly_audit_config"
        set comments "Dedicated Read-Only profile for Firmware & CVE Audit"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wanoptgrp read
        set wifi read
        set admintimeout-override disable
        set system-diagnostics disable
    next
end
config system admin
    edit "<AUDIT_USER>"
        set accprofile "readonly_audit_config"
        set trusthost1 <AUTOMATION_SERVER_IP> 255.255.255.255
    next
end
```

### FortiProxy — 7.x
```text
config system accprofile
    edit "readonly_audit_config"
        set comments "Dedicated Read-Only profile for Firmware & CVE Audit"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wanoptgrp read
        set admintimeout-override disable
        set system-diagnostics disable
    next
end
config system admin
    edit "<AUDIT_USER>"
        set accprofile "readonly_audit_config"
        set trusthost1 <AUTOMATION_SERVER_IP> 255.255.255.255
    next
end
```

### FortiSwitch — 7.x
```text
config system accprofile
    edit "readonly_audit_config"
        set admingrp read
        set exec-alias-grp read
        set loggrp read
        set mntgrp read
        set netgrp read
        set pktmongrp read
        set routegrp read
        set swcoregrp read
        set swmonguardgrp read
        set sysgrp read
        set utilgrp read
    next
end
config system admin
    edit "<AUDIT_USER>"
        set accprofile "readonly_audit_config"
        set trusthost1 <AUTOMATION_SERVER_IP> 255.255.255.255
    next
end
```

### FortiAnalyzer / FortiManager — 7.x
```text
config system admin profile
    edit "readonly_audit_config"
        set description "Dedicated Read-Only profile for Firmware & CVE Audit"
        set system-setting read
    next
end
config system admin user
    edit "<AUDIT_USER>"
        set profileid "readonly_audit_config"
        set trusthost1 <AUTOMATION_SERVER_IP> 255.255.255.255
    next
end
```

## Third-Party Libraries & Data Sources
This project integrates the following open-source libraries, system tools, and public vulnerability/lifecycle feeds:

- **[Paramiko](https://www.paramiko.org/)** (LGPL-2.1) — SSHv2 PTY client used for read-only `--More--`-safe command collection.
- **[cryptography](https://cryptography.io/)** (Apache-2.0 / BSD-3-Clause) — Fernet symmetric encryption for the local credential vault.
- **[openpyxl](https://openpyxl.readthedocs.io/)** (MIT) — Excel (`.xlsx`) workbook, styling, and chart generation.
- **[endoflife.date API](https://endoflife.date/docs/api)** (MIT) — online FortiOS End-of-Support (EOS/EOL) lifecycle metadata.
- **[Fortinet Documentation Portal](https://docs.fortinet.com/)** — latest patch version references per active release branch.
- **[NIST NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities)** — public CVE metadata and CVSS v3 severity scoring.
- **[CISA Known Exploited Vulnerabilities (KEV) Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)** — active exploitation status flagging.
- **[Zenity](https://gitlab.gnome.org/GNOME/zenity)** & **ssh-askpass** *(optional)* — GUI dialog prompts when using remote X11 forwarding.
- **[Cron](https://man7.org/linux/man-pages/man8/cron.8.html)** — scheduled report generation and retention cleanup.

*Note: This project is an independent automation tool and is not affiliated with, endorsed by, or sponsored by Fortinet, Inc.*

## License
Released under the [MIT License](LICENSE).
