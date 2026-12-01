#!/usr/bin/env bash
# bw-audit.sh - read-only configuration & security check for self-hosted
# Bitwarden running in Docker on Ubuntu.
#
# Modes (auto-selected):
#   official  Official installer layout (<dir>/bwdata) - host files + containers
#   docker    No bwdata dir: audits the containers themselves via the docker CLI
#             (Vaultwarden, bitwarden/self-host unified image, custom compose)
#
# Nothing is modified. Secrets are masked in output. Run with sudo.

VERSION="1.1.0"
set -u
export LC_ALL=C

usage() {
  cat <<'EOF'
Usage: sudo ./bw-audit.sh [options] [INSTALL_DIR]

  INSTALL_DIR           Official install dir containing bwdata/ (auto-detected if omitted)
  -c, --container NAME  Audit this container (repeatable). Implies docker mode.
  -d, --docker          Force docker mode (skip bwdata detection)
  -h, --help            Show this help
  -v, --version         Show version

Examples:
  sudo ./bw-audit.sh                       # auto-detect
  sudo ./bw-audit.sh /opt/bitwarden        # official install in custom path
  sudo ./bw-audit.sh -c vaultwarden        # one Vaultwarden container
  sudo ./bw-audit.sh | tee report.txt      # save report
EOF
}

TARGETS=(); FORCE_DOCKER=0; BW_HOME=""
while [[ $# -gt 0 ]]; do
  case $1 in
    -h|--help)    usage; exit 0 ;;
    -v|--version) echo "bw-audit $VERSION"; exit 0 ;;
    -d|--docker)  FORCE_DOCKER=1 ;;
    -c|--container) [[ -n ${2:-} ]] || { echo "-c needs a container name" >&2; exit 64; }
                    TARGETS+=("$2"); FORCE_DOCKER=1; shift ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 64 ;;
    *)  BW_HOME=$1 ;;
  esac
  shift
done

if [[ -t 1 ]]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; B=$'\e[1m'; N=$'\e[0m'; else G=; Y=; R=; B=; N=; fi
PASS=0; WARN=0; FAIL=0
ok()   { printf '  %s[PASS]%s %s\n' "$G" "$N" "$*"; PASS=$((PASS+1)); }
warn() { printf '  %s[WARN]%s %s\n' "$Y" "$N" "$*"; WARN=$((WARN+1)); }
bad()  { printf '  %s[FAIL]%s %s\n' "$R" "$N" "$*"; FAIL=$((FAIL+1)); }
info() { printf '  [INFO] %s\n' "$*"; }
hdr()  { printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }
have() { command -v "$1" >/dev/null 2>&1; }
now=$(date +%s)

mask() { # mask <key> <value>
  local k="${1,,}" v="$2"
  if [[ $k =~ (password|key|secret|token|connectionstring|database_url) ]]; then
    [[ -n $v ]] && echo "***set***" || echo "(empty)"
  else echo "${v:-(empty)}"; fi
}

summary() {
  printf '\n%sSummary:%s %s%d pass%s, %s%d warn%s, %s%d fail%s\n' "$B" "$N" "$G" "$PASS" "$N" "$Y" "$WARN" "$N" "$R" "$FAIL" "$N"
}

[[ $EUID -ne 0 ]] && printf '%sNot running as root - docker/ssl/sshd checks may be incomplete. Re-run with sudo.%s\n' "$Y" "$N"

########################################################################
# Docker helpers
########################################################################
insp() { docker inspect -f "$1" "$2" 2>/dev/null; }

detect_containers() {
  docker ps -a --format '{{.Names}}|{{.Image}}' 2>/dev/null | grep -iE 'bitwarden|vaultwarden' | cut -d'|' -f1
}

kind_of() { # official | vaultwarden | selfhost
  local img; img=$(insp '{{.Config.Image}}' "$1"); img=${img,,}
  case $img in
    *vaultwarden*|*bitwarden_rs*) echo vaultwarden ;;
    *bitwarden/self-host*)        echo selfhost ;;
    *)                            echo official ;;
  esac
}

container_status() {
  local c=$1 status rc
  status=$(docker ps -a --filter "name=^/${c}\$" --format '{{.Status}}' 2>/dev/null)
  rc=$(insp '{{.RestartCount}}' "$c")
  if   [[ $status == *unhealthy* ]]; then bad  "$c: $status"
  elif [[ $status == Up*healthy*  ]]; then ok   "$c: $status"
  elif [[ $status == Up*          ]]; then
    if [[ -z $(insp '{{if .State.Health}}x{{end}}' "$c") ]]; then ok "$c: $status (no healthcheck defined)"
    else warn "$c: $status (health not yet reported)"; fi
  else bad "$c: ${status:-not found}"; fi
  [[ ${rc:-0} -gt 0 ]] && warn "$c restarted ${rc}x"
  return 0
}

container_hardening() {
  local c=$1 kind=$2 img imgid tag priv user ro net rp caps mem created days
  img=$(insp '{{.Config.Image}}' "$c")
  imgid=$(insp '{{.Image}}' "$c")
  info "image: $img"
  tag=${img##*:}
  if [[ $img != *:* || $tag == latest ]]; then warn "$c: floating image tag ($img) - pin a version for reproducible updates"; fi
  created=$(docker image inspect -f '{{.Created}}' "$imgid" 2>/dev/null)
  if [[ -n $created ]]; then
    days=$(( (now - $(date -d "$created" +%s 2>/dev/null || echo "$now")) / 86400 ))
    [[ $days -gt 120 ]] && warn "$c: image built $days days ago - check for updates" || info "image built $days days ago"
  fi
  priv=$(insp '{{.HostConfig.Privileged}}' "$c")
  [[ $priv == true ]] && bad "$c runs --privileged" || ok "$c not privileged"
  user=$(insp '{{.Config.User}}' "$c")
  info "user: ${user:-image default (often root, drops privileges internally)}"
  ro=$(insp '{{.HostConfig.ReadonlyRootfs}}' "$c")
  [[ $ro == true ]] && ok "read-only root filesystem" || info "root filesystem writable"
  net=$(insp '{{.HostConfig.NetworkMode}}' "$c")
  [[ $net == host ]] && warn "$c uses host networking" || info "network mode: $net"
  rp=$(insp '{{.HostConfig.RestartPolicy.Name}}' "$c")
  [[ -z $rp || $rp == no ]] && warn "$c has no restart policy (won't come back after reboot)" || ok "restart policy: $rp"
  caps=$(insp '{{range .HostConfig.CapAdd}}{{.}} {{end}}' "$c")
  [[ -n ${caps// /} ]] && warn "$c adds capabilities: $caps"
  mem=$(insp '{{.HostConfig.Memory}}' "$c")
  [[ ${mem:-0} -eq 0 ]] && info "no memory limit set" || info "memory limit: $((mem/1024/1024)) MB"
  # mounts
  local m typ src dst rw
  while IFS='|' read -r typ src dst rw; do
    [[ -z $typ ]] && continue
    info "mount: $src -> $dst ($typ, rw=$rw)"
    [[ $src == */docker.sock ]] && bad "$c mounts the Docker socket (container escape risk)"
    [[ $src == / || $src == /etc || $src == /root ]] && warn "$c mounts sensitive host path $src"
  done < <(insp '{{range .Mounts}}{{.Type}}|{{.Source}}|{{.Destination}}|{{.RW}}{{"\n"}}{{end}}' "$c")
  # published ports
  local line cport bind
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    info "port: $line"
    cport=${line%%/*}; bind=${line##*-> }
    if [[ $cport =~ ^(1433|3306|5432)$ && $bind != 127.0.0.1:* && $bind != \[::1\]:* ]]; then
      bad "$c publishes database port $cport on $bind"
    elif [[ $kind != official && $bind != 127.0.0.1:* && $bind != \[::1\]:* ]]; then
      warn "$c: app port $cport published on all interfaces ($bind) - bind to 127.0.0.1 and put a TLS proxy in front"
    fi
  done < <(docker port "$c" 2>/dev/null)
}

probe() { # probe <container> <inner-port> <path...>
  local c=$1 ip=$2; shift 2
  local hp base="" addr code p
  hp=$(docker port "$c" "$ip/tcp" 2>/dev/null | head -1 | sed -E 's/.*:([0-9]+)$/\1/')
  if [[ -n $hp ]]; then base="http://127.0.0.1:$hp"
  else
    addr=$(insp '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$c" | awk '{print $1}')
    [[ -n $addr ]] && base="http://$addr:$ip"
  fi
  [[ -z $base ]] && { warn "$c: no reachable address for port $ip"; return; }
  for p in "$@"; do
    code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' "$base$p" 2>/dev/null)
    [[ $code == 200 ]] && ok "GET $p -> 200 (direct to container: $base)" || bad "GET $p -> ${code:-no response} ($base)"
  done
}

# Public side: cert, headers, redirect, endpoints.  web_checks <host> <https-port> <http-port> <fail|warn> <paths...>
web_checks() {
  local host=$1 hp=$2 xp=$3 lvl=$4; shift 4
  local end days code hdrs p
  [[ -z $host ]] && return
  end=$(echo | timeout 8 openssl s_client -connect "127.0.0.1:$hp" -servername "$host" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  [[ -z $end ]] && end=$(echo | timeout 8 openssl s_client -connect "$host:$hp" -servername "$host" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  if [[ -n $end ]]; then
    days=$(( ( $(date -d "$end" +%s) - now ) / 86400 ))
    if   [[ $days -lt 0  ]]; then bad  "Live certificate for $host EXPIRED ($end)"
    elif [[ $days -lt 15 ]]; then bad  "Live certificate for $host expires in $days days"
    elif [[ $days -lt 30 ]]; then warn "Live certificate for $host expires in $days days"
    else ok "Live certificate for $host valid, $days days left"; fi
  else warn "Could not read live TLS cert for $host:$hp (proxy on another host?)"; fi
  have curl || return
  for p in "$@"; do
    code=$(curl -ks --resolve "$host:$hp:127.0.0.1" -m 8 -o /dev/null -w '%{http_code}' "https://$host:$hp$p" 2>/dev/null)
    [[ $code == 000 || -z $code ]] && code=$(curl -ks -m 8 -o /dev/null -w '%{http_code}' "https://$host:$hp$p" 2>/dev/null)
    [[ $code == 200 ]] && ok "https://$host$p -> 200" || { [[ $lvl == fail ]] && bad "https://$host$p -> ${code:-no response}" || warn "https://$host$p -> ${code:-no response}"; }
  done
  code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' -H "Host: $host" "http://127.0.0.1:$xp/" 2>/dev/null)
  if [[ $code =~ ^30[1278]$ ]]; then ok "HTTP :$xp redirects to HTTPS ($code)"
  elif [[ $code == 000 || -z $code ]]; then info "Nothing answering on HTTP :$xp locally"
  else warn "HTTP :$xp returned $code (expected redirect to HTTPS)"; fi
  hdrs=$(curl -ksI --resolve "$host:$hp:127.0.0.1" -m 8 "https://$host:$hp/" 2>/dev/null)
  [[ -z $hdrs ]] && hdrs=$(curl -ksI -m 8 "https://$host:$hp/" 2>/dev/null)
  if [[ -n $hdrs ]]; then
    grep -qi '^strict-transport-security' <<<"$hdrs" && ok "HSTS header present" || warn "HSTS header missing"
    grep -qi '^x-content-type-options'   <<<"$hdrs" && ok "X-Content-Type-Options present" || warn "X-Content-Type-Options missing"
  fi
}

# ---------------- Vaultwarden ----------------
vw_checks() {
  local c=$1 env domain host v at sm st port cfg src perm last age
  env=$(insp '{{range .Config.Env}}{{println .}}{{end}}' "$c")
  ve() { grep -E "^$1=" <<<"$env" | head -1 | cut -d= -f2-; }
  info "Vaultwarden settings (container env; /data/config.json can override, see below)"
  domain=$(ve DOMAIN)
  if   [[ -z $domain ]]; then warn "DOMAIN not set (links, WebAuthn and mobile clients need it)"
  elif [[ $domain == https://* ]]; then ok "DOMAIN uses https ($domain)"
  else bad "DOMAIN is not https ($domain)"; fi
  v=$(ve SIGNUPS_ALLOWED)
  [[ ${v,,} == false ]] && ok "SIGNUPS_ALLOWED=false" || warn "Open signups enabled (SIGNUPS_ALLOWED=${v:-unset, defaults to true})"
  at=$(ve ADMIN_TOKEN)
  if   [[ -z $at && -z $(ve ADMIN_TOKEN_FILE) ]]; then ok "Admin panel disabled (no ADMIN_TOKEN)"
  elif [[ $at == \$argon2* ]]; then ok "ADMIN_TOKEN is an Argon2 hash"
  else warn "ADMIN_TOKEN is plain text - store an Argon2 PHC hash (vaultwarden hash)"; fi
  [[ $(ve DISABLE_ADMIN_TOKEN) == true ]] && bad "DISABLE_ADMIN_TOKEN=true (admin panel unauthenticated)"
  [[ $(ve SHOW_PASSWORD_HINT) == true ]] && warn "SHOW_PASSWORD_HINT=true"
  [[ -n $(ve DATABASE_URL) ]] && info "Database: external ($(mask DATABASE_URL x))" || info "Database: SQLite in /data"
  info "INVITATIONS_ALLOWED=$(ve INVITATIONS_ALLOWED) ORG_CREATION_USERS=$(ve ORG_CREATION_USERS) WEBSOCKET_ENABLED=$(ve WEBSOCKET_ENABLED) TZ=$(ve TZ)"
  info "LOG_LEVEL=$(ve LOG_LEVEL) LOG_FILE=$(ve LOG_FILE) EXTENDED_LOGGING=$(ve EXTENDED_LOGGING) IP_HEADER=$(ve IP_HEADER)"
  sm=$(ve SMTP_HOST)
  if [[ -n $sm ]]; then
    ok "SMTP host configured ($sm)"
    st=$(ve SMTP_SECURITY)
    case ${st,,} in
      starttls|force_tls) ok "SMTP security: $st" ;;
      off) warn "SMTP security is off (plain text)" ;;
      *)   info "SMTP_SECURITY=${st:-default} SMTP_PORT=$(ve SMTP_PORT)" ;;
    esac
    info "SMTP_PASSWORD = $(mask SMTP_PASSWORD "$(ve SMTP_PASSWORD)")"
  else warn "SMTP not configured (invites / email 2FA / verification unavailable)"; fi

  # config.json overrides (written by admin panel)
  cfg=$(docker exec "$c" sh -c 'cat /data/config.json 2>/dev/null' 2>/dev/null)
  if [[ -n $cfg ]]; then
    info "/data/config.json present - overrides env vars. Keys set: $(grep -oE '"[a-z0-9_]+":' <<<"$cfg" | tr -d '":' | tr '\n' ' ')"
    grep -qE '"signups_allowed": *true' <<<"$cfg" && warn "config.json enables open signups"
    grep -qE '"disable_admin_token": *true' <<<"$cfg" && bad "config.json disables the admin token"
    grep -qE '"admin_token": *"[^$]' <<<"$cfg" && warn "config.json admin_token is not an Argon2 hash"
  fi

  # data volume
  src=$(insp '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$c")
  if [[ -n $src && -d $src ]]; then
    read -r perm own <<<"$(stat -c '%a %U:%G' "$src")"
    info "data dir: $src ($perm $own, $(du -sh "$src" 2>/dev/null | cut -f1))"
    [[ ${perm: -1} != 0 ]] && warn "Data dir is world-accessible ($perm)"
    if find "$src" -maxdepth 1 -name 'rsa_key*' -perm /004 2>/dev/null | grep -q .; then warn "RSA key files are world-readable"; fi
    last=$(find "$src" -maxdepth 3 -type f \( -iname '*backup*' -o -iname '*.sql' -o -iname '*.sql.gz' -o -iname 'db_*.sqlite3' \) -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1)
    if [[ -n $last ]]; then
      age=$(( (now - ${last%%.*}) / 86400 ))
      [[ $age -gt 2 ]] && warn "Newest backup file is ${age} day(s) old: ${last#* }" || ok "Newest backup file ${age} day(s) old"
    else warn "No backup files found under $src (back up db.sqlite3 with 'sqlite3 .backup', plus rsa_key*, attachments, sends, config.json)"; fi
  else warn "Could not locate /data mount on host (named volume needs root, or data is not persisted!)"; fi

  # endpoints
  port=$(ve ROCKET_PORT); probe "$c" "${port:-80}" /alive /api/config
  host=${domain#*://}; host=${host%%[:/]*}
  web_checks "$host" 443 80 warn /alive
}

# ---------------- bitwarden/self-host (unified) ----------------
selfhost_checks() {
  local c=$1 env v domain host
  env=$(insp '{{range .Config.Env}}{{println .}}{{end}}' "$c")
  ve() { grep -E "^$1=" <<<"$env" | head -1 | cut -d= -f2-; }
  domain=$(ve BW_DOMAIN)
  [[ -n $domain ]] && ok "BW_DOMAIN set ($domain)" || warn "BW_DOMAIN not set"
  for v in BW_INSTALLATION_ID BW_INSTALLATION_KEY; do
    [[ -n $(ve "$v") ]] && ok "$v set" || bad "$v missing"
  done
  info "BW_DB_PROVIDER=$(ve BW_DB_PROVIDER) BW_ENABLE_ADMIN=$(ve BW_ENABLE_ADMIN) BW_ENABLE_SCIM=$(ve BW_ENABLE_SCIM) BW_ENABLE_SSL=$(ve BW_ENABLE_SSL)"
  [[ $(ve BW_DB_PASSWORD) ]] && info "BW_DB_PASSWORD = ***set***" || warn "BW_DB_PASSWORD empty"
  [[ -n $(ve globalSettings__disableUserRegistration) && $(ve globalSettings__disableUserRegistration) == true ]] && ok "User registration disabled" || warn "Open registration not disabled (globalSettings__disableUserRegistration)"
  probe "$c" 8080 /alive /api/alive
  host=${domain#*://}; host=${host%%[:/]*}
  web_checks "$host" 443 80 warn /alive
}

########################################################################
hdr "Locate installation"
[[ ${#TARGETS[@]} -gt 0 ]] && FORCE_DOCKER=1
MODE=docker
if [[ $FORCE_DOCKER -eq 0 ]]; then
  if [[ -z $BW_HOME ]]; then
    for d in /opt/bitwarden /home/bitwarden /srv/bitwarden "$HOME/bitwarden" /root/bitwarden; do
      [[ -f $d/bwdata/config.yml ]] && { BW_HOME=$d; break; }
    done
  fi
  if [[ -z $BW_HOME ]]; then
    f=$(find / -xdev -type f -name config.yml -path '*bwdata*' -print -quit 2>/dev/null)
    [[ -n $f ]] && BW_HOME=$(dirname "$(dirname "$f")")
  fi
  [[ -n $BW_HOME && -f $BW_HOME/bwdata/config.yml ]] && MODE=official
fi

have docker || { bad "docker CLI not found"; summary; exit 1; }
if [[ ${#TARGETS[@]} -gt 0 ]]; then CT=("${TARGETS[@]}"); else mapfile -t CT < <(detect_containers); fi

if [[ $MODE == official ]]; then
  BWDATA="$BW_HOME/bwdata"; CFG="$BWDATA/config.yml"
  GENV="$BWDATA/env/global.override.env"; SENV="$BWDATA/env/mssql.override.env"
  ok "Mode: official installer ($BW_HOME)"
  cfg()    { grep -E "^$1:" "$CFG" 2>/dev/null | head -1 | sed -E "s/^$1:[[:space:]]*//; s/[[:space:]]+#.*$//"; }
  envget() { grep -E "^$1=" "$GENV" 2>/dev/null | head -1 | cut -d= -f2-; }
else
  if [[ ${#CT[@]} -eq 0 ]]; then
    bad "No Bitwarden/Vaultwarden containers found. Use: sudo ./bw-audit.sh -c <container-name>"
    info "Running containers:"; docker ps --format '    {{.Names}}  ({{.Image}})' 2>/dev/null
    summary; exit 1
  fi
  ok "Mode: docker (containers: ${CT[*]})"
fi

########################################################################
hdr "Host / OS"
info "$(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), $(uptime -p 2>/dev/null)"
[[ -f /var/run/reboot-required ]] && warn "Reboot required (pending kernel/library update)" || ok "No reboot pending"
if have apt; then
  n=$(apt list --upgradable 2>/dev/null | grep -c -i security || true)
  [[ $n -gt 0 ]] && warn "$n security update(s) pending (apt list --upgradable)" || ok "No pending security updates (per local apt cache)"
fi
dpkg -s unattended-upgrades >/dev/null 2>&1 && ok "unattended-upgrades installed" || warn "unattended-upgrades not installed"
if have timedatectl; then
  [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]] && ok "Clock synchronized (NTP) - needed for TOTP/2FA & TLS" || bad "Clock NOT synchronized"
fi
droot=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null)
for m in / "${BW_HOME:-}" "${droot:-}"; do
  [[ -z $m || ! -d $m ]] && continue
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
  [[ $u == *active* ]] && info "Note: Docker-published ports bypass UFW rules unless DOCKER-USER chain is configured"
else warn "ufw not installed (check iptables/nftables or cloud firewall)"; fi
systemctl is-active --quiet fail2ban 2>/dev/null && ok "fail2ban active" || info "fail2ban not active"

########################################################################
hdr "Docker daemon"
info "$(docker --version 2>/dev/null)"
systemctl is-enabled --quiet docker 2>/dev/null && ok "docker enabled at boot" || warn "docker not enabled at boot"
systemctl is-active  --quiet docker 2>/dev/null && ok "docker service active" || bad "docker service not active"
ld=$(docker info -f '{{.LoggingDriver}}' 2>/dev/null)
if [[ $ld == json-file ]]; then
  grep -q 'max-size' /etc/docker/daemon.json 2>/dev/null && ok "json-file log rotation configured (max-size)" || warn "json-file logging without max-size in /etc/docker/daemon.json - logs can fill the disk"
else info "logging driver: $ld"; fi

########################################################################
for c in "${CT[@]}"; do
  kind=$(kind_of "$c")
  hdr "Container: $c ($kind)"
  if ! docker inspect "$c" >/dev/null 2>&1; then bad "Container '$c' not found"; continue; fi
  container_status "$c"
  container_hardening "$c" "$kind"
  if [[ $MODE == docker ]]; then
    case $kind in
      vaultwarden) vw_checks "$c" ;;
      selfhost)    selfhost_checks "$c" ;;
      official)    info "Official-installer container without bwdata dir: only generic container checks are possible" ;;
    esac
  fi
done

########################################################################
if [[ $MODE == official ]]; then
  [[ -f $BWDATA/version.json ]] && { hdr "Versions"; info "$(tr -d '\n ' < "$BWDATA/version.json")"; }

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
    sh=$(envget globalSettings__mail__smtp__host)
    if [[ -n $sh && $sh != REPLACE* ]]; then
      ok "SMTP host configured (needed for invites, 2FA email, password hints)"
      p=$(envget globalSettings__mail__smtp__port); s=$(envget globalSettings__mail__smtp__ssl); st=$(envget globalSettings__mail__smtp__startTls)
      [[ $s == true || $st == true || $p == 465 || $p == 587 ]] && ok "SMTP uses TLS/STARTTLS" || warn "SMTP encryption unclear (port=$p ssl=$s startTls=$st)"
    else warn "SMTP not configured (host empty/placeholder)"; fi
    [[ $(envget globalSettings__disableUserRegistration) == true ]] && ok "Open user registration disabled" || warn "Open user registration is ENABLED (anyone with the URL can sign up)"
    adm=$(envget adminSettings__admins)
    [[ -n $adm && $adm != REPLACE* ]] && info "System admin portal enabled for: $adm" || info "No system admins configured (/admin portal inaccessible)"
  fi

  hdr "env/mssql.override.env"
  if [[ -f $SENV ]]; then
    pw=$(grep -E '^SA_PASSWORD=' "$SENV" | cut -d= -f2-)
    [[ -z $pw ]] && bad "SA_PASSWORD empty" || { [[ ${#pw} -ge 12 ]] && ok "SA_PASSWORD set (length ${#pw})" || warn "SA_PASSWORD short (${#pw} chars)"; }
  else warn "$SENV not found"; fi

  hdr "File permissions"
  for f in "$BWDATA" "$BWDATA/env" "$GENV" "$SENV" "$CFG" "$BW_HOME/bitwarden.sh" "$BW_HOME/run.sh"; do
    [[ -e $f ]] || continue
    read -r perm own <<<"$(stat -c '%a %U:%G' "$f")"
    if [[ $f == *.env ]]; then
      [[ ${perm: -1} == 0 ]] && ok "$f $perm $own" || warn "$f $perm $own (world-accessible secrets)"
    else info "$f $perm $own"; fi
  done

  hdr "TLS certificate files"
  mapfile -t CERTS < <(find "$BWDATA/ssl" -type f \( -name 'certificate.crt' -o -name 'fullchain.pem' -o -name '*.crt' \) 2>/dev/null)
  [[ ${#CERTS[@]} -eq 0 ]] && info "No certs under $BWDATA/ssl (reverse proxy may terminate TLS)"
  for cf in "${CERTS[@]}"; do
    end=$(openssl x509 -in "$cf" -noout -enddate 2>/dev/null | cut -d= -f2)
    [[ -z $end ]] && continue
    days=$(( ( $(date -d "$end" +%s) - now ) / 86400 ))
    subj=$(openssl x509 -in "$cf" -noout -subject 2>/dev/null | sed 's/^subject= *//')
    iss=$(openssl x509 -in "$cf" -noout -issuer  2>/dev/null | sed 's/^issuer= *//')
    if   [[ $days -lt 0  ]]; then bad  "$cf EXPIRED ($end)"
    elif [[ $days -lt 15 ]]; then bad  "$cf expires in $days days"
    elif [[ $days -lt 30 ]]; then warn "$cf expires in $days days"
    else ok "$cf valid, $days days left"; fi
    [[ $subj == "$iss" ]] && warn "Self-signed certificate"
    info "  subject: $subj | issuer: $iss"
  done

  hdr "Network exposure / HTTP checks"
  web_checks "$domain" "${httpsp:-443}" "${httpp:-80}" fail /alive /api/alive /identity/.well-known/openid-configuration
  if have curl && [[ -n $domain ]]; then
    code=$(curl -ks --resolve "$domain:${httpsp:-443}:127.0.0.1" -m 8 -o /dev/null -w '%{http_code}' "https://$domain:${httpsp:-443}/admin/" 2>/dev/null)
    info "/admin/ portal responds $code - restrict by IP/VPN at nginx or firewall if not needed publicly"
  fi

  hdr "Backups"
  bk=$(grep -rIlsiE 'bitwarden|bwdata' /etc/cron* /var/spool/cron 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -iE 'bitwarden|bwdata|backup')
  if [[ -n $bk ]]; then ok "Backup-related cron/timer found:"; sed 's/^/         /' <<<"$bk"
  else warn "No cron/systemd timer referencing bitwarden/bwdata found"; fi
  if [[ -d $BWDATA/mssql/backups ]]; then
    last=$(find "$BWDATA/mssql/backups" -type f -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1)
    if [[ -n $last ]]; then
      age=$(( (now - ${last%%.*}) / 86400 ))
      [[ $age -gt 2 ]] && warn "Newest DB backup is ${age} day(s) old: ${last#* }" || ok "Newest DB backup ${age} day(s) old"
    else warn "No files in $BWDATA/mssql/backups"; fi
  fi
  info "Remember: also back up $BWDATA/env, config.yml, identity.pfx and attachments, and test a restore."
fi

########################################################################
hdr "Host listeners / reverse proxy"
if have ss; then
  ss -tlnH 2>/dev/null | awk '{print $4}' | grep -E ':(80|443|8080|8443|3012)$' | sort -u | sed 's/^/  [INFO] listening: /'
  if ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' | grep -qE ':(1433|3306|5432)$'; then
    bad "A database port (1433/3306/5432) is listening on a non-loopback address"
  else ok "No database port exposed on external interfaces"; fi
fi
px=$(docker ps --format '{{.Names}} ({{.Image}})' 2>/dev/null | grep -iE 'nginx|caddy|traefik|haproxy|proxy' | grep -viE 'bitwarden-nginx' || true)
[[ -n $px ]] && info "Reverse-proxy containers: $(tr '\n' ';' <<<"$px")" || info "No reverse-proxy container detected (host-level proxy or none)"

if [[ $MODE == docker ]]; then
  hdr "Backups (host schedule)"
  bk=$(grep -rIlsiE 'vaultwarden|bitwarden|vw-data|sqlite3' /etc/cron* /var/spool/cron 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -iE 'vaultwarden|bitwarden|backup')
  if [[ -n $bk ]]; then ok "Backup-related cron/timer found:"; sed 's/^/         /' <<<"$bk"
  else warn "No cron/systemd timer referencing vaultwarden/bitwarden/sqlite3 found"; fi
fi

hdr "Logs (last 24h error-ish lines per container)"
for c in "${CT[@]}"; do
  docker inspect "$c" >/dev/null 2>&1 || continue
  n=$(docker logs --since 24h "$c" 2>&1 | grep -ciE 'error|exception|fail' || true)
  [[ ${n:-0} -gt 100 ]] && warn "$c: $n lines" || info "$c: ${n:-0} lines"
done
[[ $MODE == official && -d $BWDATA/logs ]] && info "bwdata/logs size: $(du -sh "$BWDATA/logs" 2>/dev/null | cut -f1)"

summary
if [[ $MODE == official ]]; then
  printf 'Update when ready: cd %s && ./bitwarden.sh updateself && ./bitwarden.sh update\n' "$BW_HOME"
else
  printf 'Update when ready: docker compose pull && docker compose up -d   (back up /data first)\n'
fi
[[ $FAIL -gt 0 ]] && exit 2 || exit 0
