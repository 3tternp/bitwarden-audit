#!/usr/bin/env bash
# bw-audit.sh - read-only configuration check for a self-hosted Bitwarden
# (official installer layout: <install-dir>/bwdata) on Ubuntu.
#
# Usage:  sudo ./bw-audit.sh [/path/to/bitwarden]     (default: auto-detect, e.g. /opt/bitwarden)
# Save a report:  sudo ./bw-audit.sh | tee bw-audit-$(hostname)-$(date +%F).txt
# Nothing is modified. Secrets are masked in output.

set -u
export LC_ALL=C
VERSION="1.0.0"

case "${1:-}" in
  -h|--help)    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  -v|--version) echo "bw-audit $VERSION"; exit 0 ;;
esac

if [[ -t 1 ]]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; N=$'\e[0m'; else G=; Y=; R=; B=; N=; fi
PASS=0; WARN=0; FAIL=0
ok()   { printf '  %s[PASS]%s %s\n' "$G" "$N" "$*"; PASS=$((PASS+1)); }
warn() { printf '  %s[WARN]%s %s\n' "$Y" "$N" "$*"; WARN=$((WARN+1)); }
bad()  { printf '  %s[FAIL]%s %s\n' "$R" "$N" "$*"; FAIL=$((FAIL+1)); }
info() { printf '  [INFO] %s\n' "$*"; }
hdr()  { printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }
have() { command -v "$1" >/dev/null 2>&1; }

mask() { # mask <key> <value>
  local k="${1,,}" v="$2"
  if [[ $k =~ (password|key|secret|token|connectionstring) ]]; then
    [[ -n $v ]] && echo "***set***" || echo "(empty)"
  else
    echo "${v:-(empty)}"
  fi
}

[[ $EUID -ne 0 ]] && printf '%sNot running as root - docker/ssl/sshd checks may be incomplete. Re-run with sudo.%s\n' "$Y" "$N"

########################################################################
hdr "Locate installation"
BW_HOME="${1:-}"
if [[ -z $BW_HOME ]]; then
  for d in /opt/bitwarden /home/bitwarden /srv/bitwarden "$HOME/bitwarden" /root/bitwarden; do
    [[ -f $d/bwdata/config.yml ]] && { BW_HOME=$d; break; }
  done
fi
if [[ -z $BW_HOME ]]; then
  f=$(find / -xdev -type f -name config.yml -path '*bwdata*' -print -quit 2>/dev/null)
  [[ -n $f ]] && BW_HOME=$(dirname "$(dirname "$f")")
fi
if [[ -z $BW_HOME || ! -f $BW_HOME/bwdata/config.yml ]]; then
  bad "Official Bitwarden install (bwdata/config.yml) not found. Pass the install dir as argument."
  if have docker; then
    v=$(docker ps -a --format '{{.Names}} ({{.Image}})' 2>/dev/null | grep -iE 'vaultwarden|bitwarden_rs' || true)
    [[ -n $v ]] && info "Found Vaultwarden-style container (different layout, not covered by this script): $v"
  fi
  exit 1
fi
BWDATA="$BW_HOME/bwdata"
CFG="$BWDATA/config.yml"
GENV="$BWDATA/env/global.override.env"
SENV="$BWDATA/env/mssql.override.env"
ok "Install dir: $BW_HOME"

cfg()    { grep -E "^$1:" "$CFG" 2>/dev/null | head -1 | sed -E "s/^$1:[[:space:]]*//; s/[[:space:]]+#.*$//"; }
envget() { grep -E "^$1=" "$GENV" 2>/dev/null | head -1 | cut -d= -f2-; }

########################################################################
hdr "Host / OS"
info "$(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), up $(uptime -p 2>/dev/null)"
[[ -f /var/run/reboot-required ]] && warn "Reboot required (pending kernel/library update)" || ok "No reboot pending"
if have apt; then
  n=$(apt list --upgradable 2>/dev/null | grep -c -i security || true)
  [[ $n -gt 0 ]] && warn "$n security update(s) pending (apt list --upgradable)" || ok "No pending security updates (per local apt cache)"
fi
if dpkg -s unattended-upgrades >/dev/null 2>&1; then ok "unattended-upgrades installed"; else warn "unattended-upgrades not installed"; fi
if have timedatectl; then
  [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]] && ok "Clock synchronized (NTP) - needed for TOTP/2FA & TLS" || bad "Clock NOT synchronized"
  info "Timezone: $(timedatectl show -p Timezone --value 2>/dev/null)"
fi
for m in / "$BW_HOME"; do
  use=$(df --output=pcent "$m" 2>/dev/null | tail -1 | tr -dc '0-9')
  [[ -n $use ]] && { [[ $use -ge 85 ]] && warn "Disk $m at ${use}%" || ok "Disk $m at ${use}%"; }
done
free -m | awk '/Mem:/{printf "  [INFO] RAM: %s MB total, %s MB available\n",$2,$7}'
if have sshd; then
  s=$(sshd -T 2>/dev/null)
  if [[ -n $s ]]; then
    grep -qi '^permitrootlogin yes' <<<"$s" && bad "SSH root login enabled" || ok "SSH root login not 'yes'"
    grep -qi '^passwordauthentication yes' <<<"$s" && warn "SSH password auth enabled (prefer keys)" || ok "SSH password auth disabled"
  fi
fi
if have ufw; then
  u=$(ufw status 2>/dev/null | head -1)
  [[ $u == *active* ]] && ok "UFW active" || warn "UFW not active ($u)"
else
  warn "ufw not installed (check iptables/nftables or cloud firewall)"
fi
systemctl is-active --quiet fail2ban 2>/dev/null && ok "fail2ban active" || info "fail2ban not active"

########################################################################
hdr "Docker"
if ! have docker; then bad "docker not installed"; else
  info "$(docker --version 2>/dev/null)"
  systemctl is-enabled --quiet docker 2>/dev/null && ok "docker enabled at boot" || warn "docker not enabled at boot"
  systemctl is-active  --quiet docker 2>/dev/null && ok "docker service active" || bad "docker service not active"
  mapfile -t CT < <(docker ps -a --format '{{.Names}}|{{.Status}}|{{.Image}}' 2>/dev/null | grep -i '^bitwarden')
  if [[ ${#CT[@]} -eq 0 ]]; then bad "No bitwarden-* containers found"; else
    for line in "${CT[@]}"; do
      IFS='|' read -r name status image <<<"$line"
      rc=$(docker inspect -f '{{.RestartCount}}' "$name" 2>/dev/null)
      if   [[ $status == *unhealthy* ]]; then bad  "$name: $status"
      elif [[ $status == Up*healthy*  ]]; then ok   "$name: $status"
      elif [[ $status == Up*          ]]; then warn "$name: $status (no healthcheck result)"
      else                                     bad  "$name: $status"; fi
      [[ ${rc:-0} -gt 0 ]] && warn "$name restarted ${rc}x"
      info "  image: $image"
    done
  fi
fi
if [[ -f $BWDATA/version.json ]]; then
  info "Versions: $(tr -d '\n ' < "$BWDATA/version.json")"
fi

########################################################################
hdr "config.yml"
url=$(cfg url); httpp=$(cfg http_port); httpsp=$(cfg https_port)
info "url: ${url:-?} | http_port: ${httpp:-?} | https_port: ${httpsp:-?}"
[[ $url == https://* ]] && ok "URL uses https" || bad "URL is not https ($url)"
[[ $(cfg ssl) == true ]] && ok "ssl: true (nginx terminates TLS)" || info "ssl: $(cfg ssl) (OK only if a reverse proxy/LB terminates TLS)"
info "ssl_managed_lets_encrypt: $(cfg ssl_managed_lets_encrypt)"
sv=$(cfg ssl_versions); info "ssl_versions: ${sv:-default}"
[[ $sv == *TLSv1.0* || $sv == *TLSv1.1* || $sv == *TLSv1 ]] && warn "Legacy TLS versions enabled"
info "push_notifications: $(cfg push_notifications)"
info "enable_key_connector: $(cfg enable_key_connector) | enable_scim: $(cfg enable_scim)"
info "database_docker_volume: $(cfg database_docker_volume)"
domain=$(sed -E 's#^https?://##; s#[:/].*$##' <<<"$url")

########################################################################
hdr "env/global.override.env"
if [[ ! -f $GENV ]]; then bad "$GENV missing"; else
  for k in globalSettings__baseServiceUri__vault \
           globalSettings__installation__id globalSettings__installation__key \
           globalSettings__disableUserRegistration globalSettings__enableCloudCommunication \
           adminSettings__admins \
           globalSettings__mail__replyToEmail globalSettings__mail__smtp__host globalSettings__mail__smtp__port \
           globalSettings__mail__smtp__ssl globalSettings__mail__smtp__startTls \
           globalSettings__mail__smtp__username globalSettings__mail__smtp__password; do
    v=$(envget "$k"); info "$k = $(mask "$k" "$v")"
  done
  [[ -n $(envget globalSettings__installation__id)  ]] && ok "Installation ID set"  || bad "Installation ID missing"
  [[ -n $(envget globalSettings__installation__key) ]] && ok "Installation key set" || bad "Installation key missing"
  if [[ -n $(envget globalSettings__mail__smtp__host) && $(envget globalSettings__mail__smtp__host) != REPLACE* ]]; then
    ok "SMTP host configured (needed for invites, 2FA email, password hints)"
    p=$(envget globalSettings__mail__smtp__port); s=$(envget globalSettings__mail__smtp__ssl); st=$(envget globalSettings__mail__smtp__startTls)
    [[ $s == true || $st == true || $p == 465 || $p == 587 ]] && ok "SMTP uses TLS/STARTTLS" || warn "SMTP encryption unclear (port=$p ssl=$s startTls=$st)"
  else
    warn "SMTP not configured (host empty/placeholder)"
  fi
  dr=$(envget globalSettings__disableUserRegistration)
  [[ $dr == true ]] && ok "Open user registration disabled" || warn "Open user registration is ENABLED (anyone with the URL can sign up)"
  adm=$(envget adminSettings__admins)
  [[ -n $adm && $adm != REPLACE* ]] && info "System admin portal enabled for: $adm" || info "No system admins configured (/admin portal inaccessible)"
fi

hdr "env/mssql.override.env"
if [[ -f $SENV ]]; then
  pw=$(grep -E '^SA_PASSWORD=' "$SENV" | cut -d= -f2-)
  [[ -z $pw ]] && bad "SA_PASSWORD empty" || { [[ ${#pw} -ge 12 ]] && ok "SA_PASSWORD set (length ${#pw})" || warn "SA_PASSWORD short (${#pw} chars)"; }
else warn "$SENV not found"; fi

########################################################################
hdr "File permissions"
for f in "$BWDATA" "$BWDATA/env" "$GENV" "$SENV" "$CFG" "$BW_HOME/bitwarden.sh" "$BW_HOME/run.sh"; do
  [[ -e $f ]] || continue
  read -r perm own <<<"$(stat -c '%a %U:%G' "$f")"
  if [[ $f == *.env ]]; then
    [[ ${perm: -1} == 0 ]] && ok "$f $perm $own" || warn "$f $perm $own (world-accessible secrets)"
  else info "$f $perm $own"; fi
done

########################################################################
hdr "TLS certificate"
now=$(date +%s)
mapfile -t CERTS < <(find "$BWDATA/ssl" -type f \( -name 'certificate.crt' -o -name 'fullchain.pem' -o -name '*.crt' \) 2>/dev/null)
if [[ ${#CERTS[@]} -eq 0 ]]; then info "No certs under $BWDATA/ssl (reverse proxy may terminate TLS)"; fi
for c in "${CERTS[@]}"; do
  end=$(openssl x509 -in "$c" -noout -enddate 2>/dev/null | cut -d= -f2) || continue
  [[ -z $end ]] && continue
  days=$(( ( $(date -d "$end" +%s) - now ) / 86400 ))
  subj=$(openssl x509 -in "$c" -noout -subject 2>/dev/null | sed 's/^subject= *//')
  iss=$(openssl x509 -in "$c" -noout -issuer  2>/dev/null | sed 's/^issuer= *//')
  if   [[ $days -lt 0  ]]; then bad  "$c EXPIRED ($end)"
  elif [[ $days -lt 15 ]]; then bad  "$c expires in $days days"
  elif [[ $days -lt 30 ]]; then warn "$c expires in $days days"
  else ok "$c valid, $days days left"; fi
  [[ $subj == "$iss" ]] && warn "Self-signed certificate"
  info "  subject: $subj | issuer: $iss"
done
if [[ -n $domain ]] && have openssl; then
  live=$(echo | timeout 8 openssl s_client -connect 127.0.0.1:${httpsp:-443} -servername "$domain" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  [[ -n $live ]] && info "Live cert served on :${httpsp:-443} expires $live" || warn "Could not read live cert on :${httpsp:-443}"
fi

########################################################################
hdr "Network exposure / HTTP checks"
if have ss; then
  ss -tlnH 2>/dev/null | awk '{print $4}' | grep -E ":(80|443|${httpp:-80}|${httpsp:-443})$" | sort -u | sed 's/^/  [INFO] listening: /'
  if ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' | grep -qE ':1433$'; then
    bad "MSSQL port 1433 listening on a non-loopback address"
  else ok "MSSQL 1433 not exposed externally"; fi
fi
if have curl && [[ -n $domain ]]; then
  R="--resolve $domain:${httpsp:-443}:127.0.0.1"
  for p in /alive /api/alive /identity/.well-known/openid-configuration; do
    code=$(curl -ks $R -m 8 -o /dev/null -w '%{http_code}' "https://$domain:${httpsp:-443}$p" 2>/dev/null)
    [[ $code == 200 ]] && ok "GET $p -> $code" || bad "GET $p -> ${code:-no response}"
  done
  code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' -H "Host: $domain" "http://127.0.0.1:${httpp:-80}/" 2>/dev/null)
  [[ $code =~ ^30[1278]$ ]] && ok "HTTP :${httpp:-80} redirects to HTTPS ($code)" || warn "HTTP :${httpp:-80} returned ${code:-none} (expected redirect)"
  hdrs=$(curl -ksI $R -m 8 "https://$domain:${httpsp:-443}/" 2>/dev/null)
  grep -qi '^strict-transport-security' <<<"$hdrs" && ok "HSTS header present" || warn "HSTS header missing"
  grep -qi '^x-content-type-options' <<<"$hdrs"   && ok "X-Content-Type-Options present" || warn "X-Content-Type-Options missing"
  code=$(curl -ks $R -m 8 -o /dev/null -w '%{http_code}' "https://$domain:${httpsp:-443}/admin/" 2>/dev/null)
  info "/admin/ portal responds $code - restrict by IP/VPN at nginx or firewall if not needed publicly"
fi

########################################################################
hdr "Backups"
bk=$(grep -rIlsiE 'bitwarden|bwdata' /etc/cron* /var/spool/cron 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -iE 'bitwarden|bwdata|backup')
[[ -n $bk ]] && ok "Backup-related cron/timer found:" || warn "No cron/systemd timer referencing bitwarden/bwdata found"
[[ -n $bk ]] && sed 's/^/         /' <<<"$bk"
if [[ -d $BWDATA/mssql/backups ]]; then
  last=$(find "$BWDATA/mssql/backups" -type f -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1)
  if [[ -n $last ]]; then
    age=$(( (now - ${last%%.*}) / 86400 ))
    [[ $age -gt 2 ]] && warn "Newest DB backup is ${age} day(s) old: ${last#* }" || ok "Newest DB backup ${age} day(s) old"
  else warn "No files in $BWDATA/mssql/backups"; fi
fi
info "Remember: also back up $BWDATA/env, config.yml, identity.pfx and attachments, and test a restore."

########################################################################
hdr "Logs (last 24h error-ish lines per container)"
if have docker; then
  for c in $(docker ps --format '{{.Names}}' 2>/dev/null | grep -i '^bitwarden'); do
    n=$(docker logs --since 24h "$c" 2>&1 | grep -ciE 'error|exception|fail' || true)
    [[ ${n:-0} -gt 100 ]] && warn "$c: $n lines" || info "$c: ${n:-0} lines"
  done
fi
[[ -d $BWDATA/logs ]] && info "bwdata/logs size: $(du -sh "$BWDATA/logs" 2>/dev/null | cut -f1)"

########################################################################
printf '\n%sSummary:%s %s%d pass%s, %s%d warn%s, %s%d fail%s\n' "$B" "$N" "$G" "$PASS" "$N" "$Y" "$WARN" "$N" "$R" "$FAIL" "$N"
printf 'Update when ready: cd %s && ./bitwarden.sh updateself && ./bitwarden.sh update\n' "$BW_HOME"
[[ $FAIL -gt 0 ]] && exit 2 || exit 0
