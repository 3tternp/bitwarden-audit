# Changelog

## 1.1.0
- Docker mode: audits containers directly (Vaultwarden, bitwarden/self-host, custom compose) without a `bwdata` directory
- New options: `-c/--container NAME`, `-d/--docker`
- Container hardening checks: privileged, Docker socket, capabilities, host network, restart policy, tags, image age, published ports
- Vaultwarden and self-host specific checks, direct container health probes, data-volume and backup checks
- Docker daemon log-rotation check
- Fix: a variable collision could corrupt colour output after the network checks

## 1.0.0
- Initial release (official installer layout)
