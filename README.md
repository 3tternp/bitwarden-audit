<div align="center">

<img src="assets/icon.svg" width="120" alt="Bitwarden Audit icon">

# 🛡️ bitwarden-audit

**Read-only configuration & security health check for self-hosted Bitwarden on Ubuntu**

![License](https://img.shields.io/badge/license-MIT-green?style=flat-square)
![Shell](https://img.shields.io/badge/shell-bash-4EAA25?style=flat-square&logo=gnubash&logoColor=white)
![Platform](https://img.shields.io/badge/Ubuntu-20.04%20%7C%2022.04%20%7C%2024.04-E95420?style=flat-square&logo=ubuntu&logoColor=white)
![Bitwarden](https://img.shields.io/badge/Bitwarden-self--hosted-175DDC?style=flat-square&logo=bitwarden&logoColor=white)
![Read-only](https://img.shields.io/badge/mode-read--only-blue?style=flat-square)

</div>

---

## 📖 Overview

`bw-audit.sh` is a single-file Bash script that inspects a self-hosted Bitwarden installation (the official `bitwarden.sh` installer layout) and reports misconfigurations, expiring certificates, unhealthy containers, weak host settings and missing backups, with colour-coded `PASS` / `WARN` / `FAIL` output.

- 🔒 **Read-only**: nothing is changed on the server
- 🙈 **Secrets masked**: passwords, keys and tokens are never printed
- ⚡ **Zero dependencies**: only standard Ubuntu tools (`docker`, `openssl`, `curl`, `ss`)
- 📄 **Report friendly**: pipe to a file, or use the exit code in cron/CI/SIEM jobs

## ✨ What it checks

| | Area | Checks |
|---|---|---|
| 🖥️ | **Host / OS** | Pending security updates, reboot required, unattended-upgrades, NTP sync (TOTP/2FA need accurate time), disk & RAM, SSH root login / password auth, UFW, fail2ban |
| 🐳 | **Docker** | Service enabled/active, health and restart count of every `bitwarden-*` container, image tags, `version.json` |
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
sudo ./bw-audit.sh
```

### ▶️ Usage

```text
sudo ./bw-audit.sh [INSTALL_DIR]

  INSTALL_DIR   Bitwarden install directory containing bwdata/
                (auto-detected: /opt/bitwarden, /home/bitwarden, /srv/bitwarden, ~/bitwarden)

  -h, --help      Show help
  -v, --version   Show version
```

| Task | Command |
|---|---|
| 🔍 Auto-detect and audit | `sudo ./bw-audit.sh` |
| 📂 Custom install path | `sudo ./bw-audit.sh /srv/bitwarden` |
| 📝 Save a report | `sudo ./bw-audit.sh \| tee bw-audit-$(hostname)-$(date +%F).txt` |
| ⏰ Weekly cron | `0 6 * * 1 root /opt/tools/bw-audit.sh > /var/log/bw-audit.log 2>&1` |

> 💡 Run as `root` (or with `sudo`): docker, `sshd -T`, certificate and env files need elevated access. Without it the script still runs but some checks will be incomplete.

## 📊 Example output

```text
== Docker ==
  [PASS] bitwarden-api: Up 3 days (healthy)
  [PASS] bitwarden-nginx: Up 3 days (healthy)
  [WARN] bitwarden-admin: Up 3 days (no healthcheck result)

== env/global.override.env ==
  [PASS] Installation ID set
  [WARN] Open user registration is ENABLED (anyone with the URL can sign up)
  [INFO] globalSettings__mail__smtp__password = ***set***

== TLS certificate ==
  [WARN] /opt/bitwarden/bwdata/ssl/vault.example.com/certificate.crt expires in 21 days

Summary: 24 pass, 3 warn, 0 fail
```

## 🎯 Exit codes

| Code | Meaning |
|---|---|
| `0` | ✅ No failures (warnings may exist) |
| `1` | ❌ Bitwarden installation not found |
| `2` | 🚨 One or more `FAIL` results |

## 🧩 Requirements

- Ubuntu server (tested logic for 20.04 / 22.04 / 24.04)
- Official Bitwarden installer layout (`bwdata/config.yml`)
- Standard tools: `bash`, `docker`, `openssl`, `curl`, `ss`, `awk`, `sed`, `grep`

> ℹ️ **Vaultwarden** uses a different layout and is not covered. The script detects it and exits with a note.

## 🔐 Security notes

- The script only **reads** files and queries local endpoints (`127.0.0.1`).
- Values whose key contains `password`, `key`, `secret`, `token` or `connectionString` are shown as `***set***`.
- Review reports before sharing them: they still contain hostnames, admin e-mail addresses and certificate subjects.

## 🛠️ Hardening tips from common findings

- 🚫 Set `globalSettings__disableUserRegistration=true` and invite users instead.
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
