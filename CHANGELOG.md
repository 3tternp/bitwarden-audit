# Changelog

## 2.0.0
- New `--html FILE` export: executive summary, severity cards, findings table, per-finding description, evidence and remediation commands, passed checks and collected details
- New `--title TEXT` for the report header
- Findings now carry severity (critical/high/medium/low) instead of WARN/FAIL; exit code 2 on critical/high
- Remediation commands use the real container names, compose directories, data paths and domain
- Backup findings include ready-to-run backup commands (Vaultwarden SQLite and official MSSQL)

## 1.1.0
- Docker mode: audits containers directly (Vaultwarden, bitwarden/self-host, custom compose) without a `bwdata` directory
- New options: `-c/--container NAME`, `-d/--docker`
- Container hardening checks: privileged, Docker socket, capabilities, host network, restart policy, tags, image age, published ports
- Vaultwarden and self-host specific checks, direct container health probes, data-volume and backup checks
- Docker daemon log-rotation check
- Fix: a variable collision could corrupt colour output after the network checks

## 1.0.0
- Initial release (official installer layout)
