<div align="center">

<img src="assets/icon.svg" width="120" alt="Bitwarden Audit icon">

# 🛡️ bitwarden-audit

**Read-only configuration & security health check for self-hosted Bitwarden (Docker) on Ubuntu, with HTML reporting**

![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/Ubuntu-20.04%20%7C%2022.04%20%7C%2024.04-E95420?style=flat-square&logo=ubuntu&logoColor=white)
![Bitwarden](https://img.shields.io/badge/Bitwarden-self--hosted-175DDC?style=flat-square&logo=bitwarden&logoColor=white)
![Read-only](https://img.shields.io/badge/mode-read--only-blue?style=flat-square)

</div>

---

## 📖 Overview

`bw-audit.sh` is a single-file Bash script that inspects a self-hosted, Docker-based Bitwarden deployment and reports misconfigurations, expiring certificates, unhealthy containers, weak host settings and missing backups, with colour-coded severity output and an optional HTML report.

- 🐳 **Docker-aware**: audits the containers themselves (config, mounts, ports, privileges, health) via the Docker CLI
- 📊 **HTML report**: severity (critical/high/medium/low), description, evidence and copy-paste remediation commands for every finding
- 🔒 **Read-only**: nothing is changed on the server
- 🙈 **Secrets masked**: passwords, keys and tokens are never printed
- ⚡ **Zero dependencies**: only standard Ubuntu tools (`docker`, `openssl`, `curl`, `ss`)
- 📄 **Report friendly**: pipe to a file, or use the exit code in cron/CI/SIEM jobs

## 📊 HTML report

```bash
sudo ./bw-audit.sh --html report.html --title "Acme Vault Audit"
```

A self-contained, single-file report (no external assets, print-friendly, file mode `600`):

<p align="center"><img src="assets/report-preview.png" width="820" alt="Report overview with severity cards and findings table"></p>

Each finding has:

| Section | Content |
|---|---|
| 🏷️ **Severity** | 🟣 Critical · 🔴 High · 🟡 Medium · 🔵 Low |
| 📝 **Description** | Why it matters |
| 🔎 **Evidence** | Where the finding is: the exact setting, value, mount, port or file path observed (secrets masked) |
| 🛠️ **Remediation** | Fix commands with your real container names, paths and domain filled in, plus a copy button |

<p align="center"><img src="assets/finding-preview.png" width="820" alt="Detailed finding cards with evidence and remediation"></p>

The report also has an executive summary with an overall risk rating, a clickable findings table, severity filters, a list of passed checks, and collected configuration details.

| Severity | Meaning | Examples |
|---|---|---|
| 🟣 **Critical** | Direct path to vault/host compromise | Docker socket mounted, DB port exposed, admin panel unauthenticated, empty DB password |
| 🔴 **High** | Serious weakness or outage risk | Non-HTTPS URL, SSH root login, expired cert, no backups, secrets world-readable |
| 🟡 **Medium** | Hardening gap | Open signups, plain-text admin token, no firewall, app port on all interfaces |
| 🔵 **Low** | Best practice / housekeeping | Floating image tag, missing HSTS, no log rotation |

> ⚠️ Review remediation commands before running them. Some restart services and cause brief downtime. Treat the report as sensitive: it describes your infrastructure.

## 🧭 Modes (auto-selected)

| Mode | When | What is audited |
|---|---|---|
| 📦 **official** | `bwdata/config.yml` found (official `bitwarden.sh` installer) | Host config files **plus** every `bitwarden-*` container |
| 🐳 **docker** | No `bwdata` directory: Vaultwarden, `bitwarden/self-host` unified image, or custom compose | Containers only: env vars, mounts, ports, data volume, endpoints |

Force docker mode with `-d`, or target specific containers with `-c NAME`.

## ✨ What it checks

| | Area | Checks |
|---|---|---|
| 🖥️ | **Host / OS** | Pending security updates, reboot required, unattended-upgrades, NTP sync (TOTP/2FA need accurate time), disk & RAM, SSH root login / password auth, UFW, fail2ban |
| 🐳 | **Docker daemon** | Service enabled/active, log rotation (`max-size`), Docker root disk usage |
| 🧱 | **Container hardening** | Health & restarts, floating `:latest` tags, image age, `--privileged`, Docker socket mounts, added capabilities, host networking, restart policy, published ports (DB ports / app ports on `0.0.0.0`) |
| 🗝️ | **Vaultwarden** | `DOMAIN` https, open signups, plain-text vs Argon2 `ADMIN_TOKEN`, SMTP TLS, `config.json` overrides, `/data` permissions & backup age, direct `/alive` probe |
| 📦 | **bitwarden/self-host** | `BW_DOMAIN`, installation ID/key, DB provider/password, registration, direct `/alive` probe |
| ⚙️ | **config.yml** | HTTPS URL, SSL mode, Let's Encrypt, TLS versions, ports, key connector / SCIM / push flags |
| 🔑 | **global.override.env** | Installation ID/key present, SMTP host + TLS, open registration disabled, admin portal users |
| 🗄️ | **mssql.override.env** | `SA_PASSWORD` set and not short |
| 📁 | **Permissions** | Env files holding secrets are not world-readable |
| 📜 | **TLS certificate** | Expiry (30 / 15 day thresholds), self-signed detection, live certificate being served |
| 🌐 | **Network / HTTP** | MSSQL 1433 not exposed, `/alive`, `/api/alive`, identity endpoint, HTTP→HTTPS redirect, HSTS & security headers, `/admin/` exposure |
| 💾 | **Backups** | Cron/timer for backups, age of newest MSSQL backup |
| 📋 | **Logs** | Error-line counts per container over the last 24 hours |

## 🚀 Quick start

```bash
git clone https://github.com/3tternp/bitwarden-audit.git
cd bitwarden-audit
chmod +x bw-audit.sh
sudo ./bw-audit.sh                  # auto-detect official install or containers
sudo ./bw-audit.sh -c vaultwarden   # audit a specific container
```

### ▶️ Usage

```text
sudo ./bw-audit.sh [options] [INSTALL_DIR]

  INSTALL_DIR           Official install dir containing bwdata/
                        (auto-detected: /opt/bitwarden, /home/bitwarden, /srv/bitwarden, ~/bitwarden)
  --html FILE           Write a self-contained HTML report
  --title TEXT          Report title / client label
  -c, --container NAME  Audit this container (repeatable). Implies docker mode
  -d, --docker          Force docker mode (skip bwdata detection)
  -h, --help            Show help
  -v, --version         Show version
```

| Task | Command |
|---|---|
| 🔍 Auto-detect and audit | `sudo ./bw-audit.sh` |
| 📊 HTML report | `sudo ./bw-audit.sh --html report.html` |
| 📂 Custom install path | `sudo ./bw-audit.sh /srv/bitwarden` |
| 🐳 Vaultwarden / custom compose | `sudo ./bw-audit.sh -c vaultwarden` |
| 📝 Save a report | `sudo ./bw-audit.sh \| tee bw-audit-$(hostname)-$(date +%F).txt` |
| ⏰ Weekly cron | `0 6 * * 1 root /opt/tools/bw-audit.sh > /var/log/bw-audit.log 2>&1` |

> 🔥 Docker-published ports bypass UFW rules. Bind app ports to `127.0.0.1` and expose only your TLS reverse proxy.

> 💡 Run as `root` (or with `sudo`): docker, `sshd -T`, certificate and env files need elevated access. Without it the script still runs but some checks will be incomplete.

## 📊 Example output

```text
== Docker ==
  [PASS] bitwarden-api: Up 3 days (healthy)
  [PASS] bitwarden-nginx: Up 3 days (healthy)
  [LOW ] bitwarden-admin restarted 2 time(s)

== env/global.override.env ==
  [PASS] Installation ID set
  [MED ] Open user registration is enabled
  [INFO] globalSettings__mail__smtp__password = ***set***

== TLS certificate ==
  [LOW ] Certificate file expires in 21 days: .../vault.example.com/certificate.crt

Summary: 0 critical, 0 high, 1 medium, 2 low | 24 passed
```

## 🎯 Exit codes

| Code | Meaning |
|---|---|
| `0` | ✅ No critical or high findings (medium/low may exist) |
| `1` | ❌ Docker missing or no Bitwarden/Vaultwarden container found |
| `2` | 🚨 One or more critical or high findings |

## 🧩 Requirements

- Ubuntu server (tested logic for 20.04 / 22.04 / 24.04)
- Docker Engine with the `docker` CLI (run as root or a member of the `docker` group)
- Bitwarden official installer layout (`bwdata/config.yml`), **or** any Bitwarden/Vaultwarden container
- Standard tools: `bash`, `docker`, `openssl`, `curl`, `ss`, `awk`, `sed`, `grep`

> ℹ️ The script runs on the **Docker host**, not inside a container. In docker mode it reads container config with `docker inspect` / `docker exec`, so no changes to the containers are needed.

## 🔐 Security notes

- The script only **reads** files and queries local endpoints (`127.0.0.1`).
- Values whose key contains `password`, `key`, `secret`, `token` or `connectionString` are shown as `***set***`.
- Review reports before sharing them: they still contain hostnames, admin e-mail addresses and certificate subjects.

## 🛠️ Hardening tips from common findings

- 🚫 Set `globalSettings__disableUserRegistration=true` (official) or `SIGNUPS_ALLOWED=false` (Vaultwarden) and invite users instead.
- 🔑 Store Vaultwarden's `ADMIN_TOKEN` as an Argon2 hash, or leave it unset to disable the admin panel.
- 📌 Pin image tags instead of `:latest` and update on a schedule.
- 🔁 Automate certificate renewal and alert at 30 days.
- 🧱 Restrict `/admin` to a VPN or allow-listed IPs at the firewall or nginx.
- 💾 Back up `bwdata/env`, `config.yml`, `identity.pfx`, attachments and the MSSQL data, then **test a restore**.
- ⬆️ Keep current: `./bitwarden.sh updateself && ./bitwarden.sh update`.

## 🤝 Contributing

Issues and pull requests are welcome. Please keep new checks read-only and make sure secrets are masked.

1. 🍴 Fork the repo
2. 🌿 Create a branch: `git checkout -b feature/new-check`
3. ✅ Run `bash -n bw-audit.sh` (and `shellcheck bw-audit.sh` if available)
4. 📬 Open a pull request

## 📜 License

Released under the [MIT License](LICENSE) © 2026 Prem Basnet.

## ⚠️ Disclaimer

This is an independent community tool and is **not affiliated with or endorsed by Bitwarden, Inc.** Use at your own risk and review the script before running it on production systems.
