#!/usr/bin/env bash
# bw-audit.sh - read-only configuration & security audit for self-hosted
# Bitwarden / Vaultwarden running in Docker on Ubuntu.
#
# Every finding has a severity (critical/high/medium/low), description,
# evidence and remediation commands. Use --html FILE for a full report.
#
# Modes (auto-selected):
#   official  Official installer layout (<dir>/bwdata) - host files + containers
#   docker    No bwdata dir: audits containers via the docker CLI
#             (Vaultwarden, bitwarden/self-host unified image, custom compose)
#
# Nothing is modified. Secrets are never printed. Run with sudo.

VERSION="2.0.0"
set -u
export LC_ALL=C

usage() {
  cat <<'EOF'
Usage: sudo ./bw-audit.sh [options] [INSTALL_DIR]

  INSTALL_DIR           Official install dir containing bwdata/ (auto-detected if omitted)
  --html FILE           Write a self-contained HTML report (severity, evidence, remediation)
  --title TEXT          Report title / client label shown in the HTML header
  -c, --container NAME  Audit this container (repeatable). Implies docker mode
  -d, --docker          Force docker mode (skip bwdata detection)
  -h, --help            Show this help
  -v, --version         Show version

Examples:
  sudo ./bw-audit.sh                                   # console output, auto-detect
  sudo ./bw-audit.sh --html report.html                # + HTML report
  sudo ./bw-audit.sh -c vaultwarden --html vw.html     # specific container

Exit codes: 0 = no critical/high findings, 1 = nothing to audit, 2 = critical/high findings
EOF
}

TARGETS=(); FORCE_DOCKER=0; BW_HOME=""; HTML_OUT=""; REPORT_TITLE="Bitwarden Security Configuration Audit"
while [[ $# -gt 0 ]]; do
  case $1 in
    -h|--help)    usage; exit 0 ;;
    -v|--version) echo "bw-audit $VERSION"; exit 0 ;;
    -d|--docker)  FORCE_DOCKER=1 ;;
    --html|-o)    [[ -n ${2:-} ]] || { echo "--html needs a file name" >&2; exit 64; }; HTML_OUT=$2; shift ;;
    --title)      [[ -n ${2:-} ]] || { echo "--title needs text" >&2; exit 64; }; REPORT_TITLE=$2; shift ;;
    -c|--container) [[ -n ${2:-} ]] || { echo "-c needs a container name" >&2; exit 64; }
                    TARGETS+=("$2"); FORCE_DOCKER=1; shift ;;
    -*) echo "Unknown option: $1" >&2; usage >&2; exit 64 ;;
    *)  BW_HOME=$1 ;;
  esac
  shift
done

if [[ -t 1 ]]; then G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; M=$'\e[35m'; B=$'\e[1m'; N=$'\e[0m'; else G=; Y=; R=; M=; B=; N=; fi
have() { command -v "$1" >/dev/null 2>&1; }
now=$(date +%s)

########################################################################
# Finding registry
########################################################################
declare -A CNT=([critical]=0 [high]=0 [medium]=0 [low]=0)
PASS=0; SECTION="General"
F_SEV=(); F_ID=(); F_TITLE=(); F_EVID=(); F_REM=(); F_SEC=()
P_SEC=(); P_TXT=(); I_SEC=(); I_TXT=()

declare -A DESC=(
["SYS-REBOOT"]="Updates (often kernel or libc) are installed but not active until the host is rebooted, so the running system may still be vulnerable."
["SYS-UPDATES"]="Security updates are available but not installed. Unpatched OS packages are a common route to host compromise, which exposes every secret the vault server holds."
["SYS-AUTOUPD"]="Automatic security updates are not configured, so patching depends on manual action and can be missed."
["SYS-NTP"]="The system clock is not synchronised. Time drift breaks TOTP two-factor codes, causes TLS validation errors and makes log correlation unreliable."
["SYS-DISK"]="A filesystem used by the host or Docker is nearly full. A full disk can crash the database, stop containers and corrupt vault data."
["SYS-SSH-ROOT"]="Direct SSH login as root is permitted, which removes accountability and gives attackers a known, privileged username to brute-force."
["SYS-SSH-PASS"]="SSH accepts password authentication, which is exposed to brute-force and credential-stuffing attacks."
["SYS-UFW"]="No host firewall is active. Only the required ports (SSH, 80, 443) should be reachable. Note that Docker-published ports bypass UFW unless handled separately."
["DKR-SVC"]="The Docker service is not running, so the password vault is unavailable."
["DKR-ENABLED"]="Docker is not enabled at boot, so the vault will not come back automatically after a reboot."
["DKR-LOGROT"]="Docker's json-file log driver has no size limit configured. Container logs grow without bound and can fill the disk."
["CT-HEALTH"]="A Bitwarden/Vaultwarden container is stopped, unhealthy or missing. Parts of the service (login, sync, web vault, attachments) may be unavailable."
["CT-RESTARTS"]="The container has restarted repeatedly since it was created, which usually indicates crashes, out-of-memory kills or failing dependencies."
["CT-TAG"]="The image uses a floating tag (latest or no tag). Updates then happen unpredictably on pull, and you cannot reproduce or roll back to a known version."
["CT-AGE"]="The image was built a long time ago, so it probably lacks recent security fixes."
["CT-PRIV"]="The container runs in privileged mode, giving it nearly all host capabilities. A compromise of the application can become a compromise of the host."
["CT-SOCK"]="The Docker socket is mounted into the container. Anyone who compromises the container can control Docker and therefore take over the host."
["CT-HOSTMNT"]="A sensitive host directory is mounted into the container, widening the impact of a container compromise."
["CT-HOSTNET"]="The container shares the host network namespace, bypassing Docker network isolation and port mapping controls."
["CT-RESTART"]="No restart policy is set. The container will not recover after a crash or host reboot."
["CT-CAPS"]="Extra Linux capabilities were added to the container, increasing the privileges available to an attacker who compromises it."
["CT-DBPORT"]="A database port is published to the network. Databases must only be reachable from the application containers."
["CT-APPPORT"]="The application's plain-HTTP port is published on all interfaces. Clients could reach it without TLS and bypass the reverse proxy and its protections."
["CFG-HTTPS"]="The configured public URL is not HTTPS. Bitwarden clients, WebAuthn and secure cookies require HTTPS, and credentials could be exposed in transit."
["CFG-TLS-LEGACY"]="Legacy TLS versions (1.0/1.1) are enabled. They have known weaknesses and are deprecated."
["ENV-INSTID"]="The installation ID or key is missing. These are required to run the server (licensing, push relay, and some features)."
["ENV-SMTP-NONE"]="SMTP is not configured, so invitations, email verification, email-based two-factor and emergency access notifications cannot work."
["ENV-SMTP-PLAIN"]="Mail is sent without encryption, so invitation links and notification content can be intercepted."
["ENV-REG"]="Open user registration is enabled. Anyone who can reach the URL can create an account on your server."
["ENV-SA-EMPTY"]="The database administrator password is empty, giving unauthenticated database access to anything that can reach it."
["ENV-SA-SHORT"]="The database administrator password is short and easier to guess or brute-force."
["PERM-ENV"]="Files containing secrets (database password, installation key, SMTP password) are readable by all local users."
["CERT-EXP"]="The TLS certificate has expired or is close to expiring. Clients will refuse to connect once it expires, causing an outage."
["CERT-SELF"]="A self-signed certificate is in use. Clients cannot verify the server's identity, and users are trained to click through warnings."
["CERT-LIVE"]="The certificate actually served on port 443 could not be read, so TLS validity could not be verified from this host."
["WEB-ENDPOINT"]="A Bitwarden health endpoint did not return HTTP 200, indicating the service or proxy is failing."
["WEB-REDIRECT"]="Plain HTTP is not redirected to HTTPS, so users may reach the vault over an unencrypted connection."
["WEB-HSTS"]="HSTS is not sent, so browsers will not enforce HTTPS and are exposed to downgrade and SSL-stripping attacks."
["WEB-XCTO"]="X-Content-Type-Options: nosniff is not sent, which allows browsers to MIME-sniff responses."
["BAK-NONE"]="No backup job or backup files were found. Loss of the server or database would mean permanent loss of every stored credential."
["BAK-OLD"]="The newest backup is older than the recommended recovery point, so restoring would lose recent vault changes."
["LOG-ERRORS"]="A container logged an unusually high number of error-like lines in the last 24 hours, which may indicate attacks, misconfiguration or failing components."
["NET-DBLISTEN"]="A database port is listening on a non-loopback interface of the host."
["VW-DOMAIN"]="The Vaultwarden DOMAIN setting is missing or not HTTPS. It is used for links, attachments, WebAuthn and client behaviour."
["VW-SIGNUPS"]="Vaultwarden accepts public signups, so anyone who can reach it can register an account."
["VW-ADMIN-PLAIN"]="The admin panel token is stored in plain text in the environment or config. Anyone able to read it (inspect output, backups, compose files) gets admin access."
["VW-ADMIN-OPEN"]="The Vaultwarden admin panel is configured without authentication, allowing anyone who can reach /admin to change server settings and manage users."
["VW-HINT"]="Password hints are shown on the login page, which can help attackers guess master passwords."
["VW-CFGJSON"]="Settings in /data/config.json (written by the admin panel) override environment variables, and one of those overrides weakens security."
["VW-DATAPERM"]="The Vaultwarden data directory is accessible to all local users, exposing the database and keys."
["VW-RSAPERM"]="Vaultwarden's RSA signing keys are world-readable. With the keys, an attacker can forge login tokens."
["VW-NODATA"]="No host path was found for /data. Either this is a named volume that needs root to inspect, or data is not persisted and will be lost with the container."
["SH-DOMAIN"]="BW_DOMAIN is not set on the unified self-host container."
["SH-DBPASS"]="The database password for the self-host container is empty."
["SH-REG"]="Open registration is not disabled on the self-host server."
)

# fnd SEVERITY ID TITLE EVIDENCE REMEDIATION
fnd() {
  local sev=$1 id=$2 title=$3 evid=${4:-} rem=${5:-} tag col
  case $sev in
    critical) tag="CRIT"; col=$M ;;
    high)     tag="HIGH"; col=$R ;;
    medium)   tag="MED "; col=$Y ;;
    *)        tag="LOW "; col=$Y; sev=low ;;
  esac
  CNT[$sev]=$(( CNT[$sev] + 1 ))
  printf '  %s[%s]%s %s\n' "$col" "$tag" "$N" "$title"
  F_SEV+=("$sev"); F_ID+=("$id"); F_TITLE+=("$title"); F_EVID+=("$evid"); F_REM+=("$rem"); F_SEC+=("$SECTION")
}
ok()   { printf '  %s[PASS]%s %s\n' "$G" "$N" "$*"; PASS=$((PASS+1)); P_SEC+=("$SECTION"); P_TXT+=("$*"); }
info() { printf '  [INFO] %s\n' "$*"; I_SEC+=("$SECTION"); I_TXT+=("$*"); }
hdr()  { SECTION="$*"; printf '\n%s== %s ==%s\n' "$B" "$*" "$N"; }

mask() { # mask <key> <value>
  local k="${1,,}" v="$2"
  if [[ $k =~ (password|key|secret|token|connectionstring|database_url) ]]; then
    [[ -n $v ]] && echo "***set***" || echo "(empty)"
  else echo "${v:-(empty)}"; fi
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

cdir() { # compose working dir of a container (for remediation text)
  local d; d=$(insp '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$1")
  [[ -n $d && $d != "<no value>" ]] && echo "$d" || echo "<compose-project-dir>"
}

update_cmd() { # update_cmd <kind> <container>
  if [[ $1 == official && -n ${BW_HOME:-} ]]; then echo "cd $BW_HOME && ./bitwarden.sh updateself && ./bitwarden.sh update"
  else echo "cd $(cdir "$2") && docker compose pull && docker compose up -d"; fi
}

container_status() {
  local c=$1 status rc
  status=$(docker ps -a --filter "name=^/${c}\$" --format '{{.Status}}' 2>/dev/null)
  rc=$(insp '{{.RestartCount}}' "$c")
  if [[ $status == *unhealthy* || $status != Up* ]]; then
    fnd high CT-HEALTH "Container $c is not healthy/running" "docker ps status: ${status:-container not found}" \
"docker logs --tail 200 $c
docker restart $c
docker ps --filter name=$c        # confirm status becomes (healthy)"
  elif [[ $status == Up*healthy* ]]; then ok "$c: $status"
  elif [[ -z $(insp '{{if .State.Health}}x{{end}}' "$c") ]]; then ok "$c: $status (no healthcheck defined)"
  else info "$c: $status (health not yet reported)"; fi
  if [[ ${rc:-0} -gt 0 ]]; then
    fnd low CT-RESTARTS "Container $c restarted ${rc} time(s)" "RestartCount=$rc" \
"docker logs --tail 200 $c
docker inspect -f '{{.State.OOMKilled}} {{.State.ExitCode}}' $c    # OOM kill / exit code"
  fi
  return 0
}

container_hardening() {
  local c=$1 kind=$2 img imgid tag priv user ro net rp caps mem created days dir
  dir=$(cdir "$c")
  img=$(insp '{{.Config.Image}}' "$c")
  imgid=$(insp '{{.Image}}' "$c")
  info "image: $img"
  tag=${img##*:}
  if [[ $kind != official && ( $img != *:* || $tag == latest ) ]]; then
    fnd low CT-TAG "$c uses a floating image tag" "image: $img" \
"# Pin an explicit version in docker-compose.yml, e.g.
#   image: ${img%%:*}:<version>
cd $dir
docker compose pull && docker compose up -d"
  fi
  created=$(docker image inspect -f '{{.Created}}' "$imgid" 2>/dev/null)
  if [[ -n $created ]]; then
    days=$(( (now - $(date -d "$created" +%s 2>/dev/null || echo "$now")) / 86400 ))
    if [[ $days -gt 120 ]]; then
      fnd low CT-AGE "$c image is $days days old" "image $img built $created" "$(update_cmd "$kind" "$c")"
    else info "image built $days days ago"; fi
  fi
  priv=$(insp '{{.HostConfig.Privileged}}' "$c")
  if [[ $priv == true ]]; then
    fnd high CT-PRIV "$c runs in privileged mode" "HostConfig.Privileged=true" \
"# Remove 'privileged: true' from the service definition in $dir/docker-compose.yml
cd $dir && docker compose up -d --force-recreate $c"
  else ok "$c not privileged"; fi
  user=$(insp '{{.Config.User}}' "$c")
  info "user: ${user:-image default}"
  ro=$(insp '{{.HostConfig.ReadonlyRootfs}}' "$c")
  [[ $ro == true ]] && ok "$c read-only root filesystem" || info "$c root filesystem writable"
  net=$(insp '{{.HostConfig.NetworkMode}}' "$c")
  if [[ $net == host ]]; then
    fnd medium CT-HOSTNET "$c uses host networking" "NetworkMode=host" \
"# Remove 'network_mode: host' and publish only needed ports, bound to loopback:
#   ports: [\"127.0.0.1:8080:80\"]
cd $dir && docker compose up -d --force-recreate $c"
  else info "$c network mode: $net"; fi
  rp=$(insp '{{.HostConfig.RestartPolicy.Name}}' "$c")
  if [[ -z $rp || $rp == no ]]; then
    fnd low CT-RESTART "$c has no restart policy" "RestartPolicy=${rp:-none}" \
"docker update --restart unless-stopped $c
# and set 'restart: unless-stopped' in docker-compose.yml"
  else ok "$c restart policy: $rp"; fi
  caps=$(insp '{{range .HostConfig.CapAdd}}{{.}} {{end}}' "$c")
  if [[ -n ${caps// /} ]]; then
    fnd medium CT-CAPS "$c adds Linux capabilities" "CapAdd: $caps" \
"# Remove 'cap_add' from the service in $dir/docker-compose.yml unless strictly required, then:
cd $dir && docker compose up -d --force-recreate $c"
  fi
  mem=$(insp '{{.HostConfig.Memory}}' "$c")
  [[ ${mem:-0} -eq 0 ]] && info "$c no memory limit set" || info "$c memory limit: $((mem/1024/1024)) MB"
  local m typ src dst rw
  while IFS='|' read -r typ src dst rw; do
    [[ -z $typ ]] && continue
    info "mount: $src -> $dst ($typ, rw=$rw)"
    if [[ $src == */docker.sock ]]; then
      fnd critical CT-SOCK "$c mounts the Docker socket" "mount: $src -> $dst (rw=$rw)" \
"# Remove the '$src:$dst' volume from $dir/docker-compose.yml
cd $dir && docker compose up -d --force-recreate $c"
    elif [[ $src == / || $src == /etc || $src == /root || $src == /var/run ]]; then
      fnd high CT-HOSTMNT "$c mounts sensitive host path $src" "mount: $src -> $dst (rw=$rw)" \
"# Replace the broad host mount with a dedicated data directory or named volume, then:
cd $dir && docker compose up -d --force-recreate $c"
    fi
  done < <(insp '{{range .Mounts}}{{.Type}}|{{.Source}}|{{.Destination}}|{{.RW}}{{"\n"}}{{end}}' "$c")
  local line cport bind
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    info "port: $line"
    cport=${line%%/*}; bind=${line##*-> }
    if [[ $cport =~ ^(1433|3306|5432)$ && $bind != 127.0.0.1:* && $bind != \[::1\]:* ]]; then
      fnd critical CT-DBPORT "$c publishes database port $cport to the network" "docker port: $line" \
"# Remove the 'ports:' mapping for the database service (apps reach it over the Docker network)
cd $dir && docker compose up -d --force-recreate $c
ss -tlnp | grep ':$cport'        # should return nothing"
    elif [[ $kind != official && $bind != 127.0.0.1:* && $bind != \[::1\]:* ]]; then
      fnd medium CT-APPPORT "$c app port $cport is published on all interfaces" "docker port: $line" \
"# Bind to loopback and let the TLS reverse proxy connect to it, in docker-compose.yml:
#   ports:
#     - \"127.0.0.1:${bind##*:}:$cport\"
cd $dir && docker compose up -d --force-recreate $c"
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
  if [[ -z $base ]]; then info "$c: no reachable address for port $ip (skipping direct probe)"; return; fi
  for p in "$@"; do
    code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' "$base$p" 2>/dev/null)
    if [[ $code == 200 ]]; then ok "GET $p -> 200 (direct to container: $base)"
    else
      fnd high WEB-ENDPOINT "Direct health probe $p on $c failed" "GET $base$p -> ${code:-no response}" \
"docker logs --tail 100 $c
curl -v $base$p
docker restart $c"
    fi
  done
}

# web_checks <host> <https-port> <http-port> <endpoint-severity> <paths...>
web_checks() {
  local host=$1 hp=$2 xp=$3 esev=$4; shift 4
  local end days code hdrs p
  [[ -z $host ]] && return
  end=$(echo | timeout 8 openssl s_client -connect "127.0.0.1:$hp" -servername "$host" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  [[ -z $end ]] && end=$(echo | timeout 8 openssl s_client -connect "$host:$hp" -servername "$host" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  if [[ -n $end ]]; then
    days=$(( ( $(date -d "$end" +%s) - now ) / 86400 ))
    local rem="# Let's Encrypt via the official Bitwarden installer:
cd ${BW_HOME:-/opt/bitwarden} && ./bitwarden.sh renewcert && ./bitwarden.sh restart
# certbot-managed certificate:
sudo certbot renew --force-renewal && sudo systemctl reload nginx
# verify:
echo | openssl s_client -connect $host:$hp -servername $host 2>/dev/null | openssl x509 -noout -dates"
    if   [[ $days -lt 0  ]]; then fnd high   CERT-EXP "Live TLS certificate for $host has EXPIRED" "notAfter=$end" "$rem"
    elif [[ $days -lt 15 ]]; then fnd medium CERT-EXP "Live TLS certificate for $host expires in $days days" "notAfter=$end" "$rem"
    elif [[ $days -lt 30 ]]; then fnd low    CERT-EXP "Live TLS certificate for $host expires in $days days" "notAfter=$end" "$rem"
    else ok "Live certificate for $host valid, $days days left"; fi
  else
    fnd low CERT-LIVE "Could not read live TLS certificate for $host:$hp" "openssl s_client to 127.0.0.1:$hp and $host:$hp returned no certificate (proxy may be on another host)" \
"echo | openssl s_client -connect $host:$hp -servername $host 2>/dev/null | openssl x509 -noout -subject -issuer -dates"
  fi
  have curl || return
  for p in "$@"; do
    code=$(curl -ks --resolve "$host:$hp:127.0.0.1" -m 8 -o /dev/null -w '%{http_code}' "https://$host:$hp$p" 2>/dev/null)
    [[ $code == 000 || -z $code ]] && code=$(curl -ks -m 8 -o /dev/null -w '%{http_code}' "https://$host:$hp$p" 2>/dev/null)
    if [[ $code == 200 ]]; then ok "https://$host$p -> 200"
    else
      fnd "$esev" WEB-ENDPOINT "Endpoint https://$host$p did not return 200" "HTTP status: ${code:-no response}" \
"curl -vk https://$host$p
docker ps --format 'table {{.Names}}\t{{.Status}}'
docker logs --tail 100 <container>        # check nginx / api / identity"
    fi
  done
  code=$(curl -s -m 8 -o /dev/null -w '%{http_code}' -H "Host: $host" "http://127.0.0.1:$xp/" 2>/dev/null)
  if [[ $code =~ ^30[1278]$ ]]; then ok "HTTP :$xp redirects to HTTPS ($code)"
  elif [[ $code == 000 || -z $code ]]; then info "Nothing answering on HTTP :$xp locally"
  else
    fnd medium WEB-REDIRECT "HTTP on port $xp is not redirected to HTTPS" "GET http://$host:$xp/ -> HTTP $code" \
"# nginx example:
#   server { listen 80; server_name $host; return 301 https://\$host\$request_uri; }
sudo nginx -t && sudo systemctl reload nginx"
  fi
  hdrs=$(curl -ksI --resolve "$host:$hp:127.0.0.1" -m 8 "https://$host:$hp/" 2>/dev/null)
  [[ -z $hdrs ]] && hdrs=$(curl -ksI -m 8 "https://$host:$hp/" 2>/dev/null)
  if [[ -n $hdrs ]]; then
    if grep -qi '^strict-transport-security' <<<"$hdrs"; then ok "HSTS header present"; else
      fnd low WEB-HSTS "HSTS header missing" "Response headers from https://$host/ contain no Strict-Transport-Security" \
"# In the nginx server block that serves $host:
#   add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;
sudo nginx -t && sudo systemctl reload nginx
# Official installer: put the directive in bwdata/nginx/default.conf and re-apply after updates"
    fi
    if grep -qi '^x-content-type-options' <<<"$hdrs"; then ok "X-Content-Type-Options present"; else
      fnd low WEB-XCTO "X-Content-Type-Options header missing" "Response headers from https://$host/ contain no X-Content-Type-Options" \
"# In the nginx server block:
#   add_header X-Content-Type-Options \"nosniff\" always;
sudo nginx -t && sudo systemctl reload nginx"
    fi
  fi
}

backup_finding() { # backup_finding <none|old> <evidence> <remediation>
  if [[ $1 == none ]]; then fnd high BAK-NONE "No backups detected" "$2" "$3"
  else fnd medium BAK-OLD "Latest backup is stale" "$2" "$3"; fi
}

# ---------------- Vaultwarden ----------------
vw_checks() {
  local c=$1 env domain host v at sm st port cfg src perm own last age dir
  dir=$(cdir "$c")
  env=$(insp '{{range .Config.Env}}{{println .}}{{end}}' "$c")
  ve() { grep -E "^$1=" <<<"$env" | head -1 | cut -d= -f2-; }
  domain=$(ve DOMAIN)
  if   [[ -z $domain ]]; then
    fnd low VW-DOMAIN "DOMAIN is not set on $c" "DOMAIN environment variable absent" \
"# docker-compose.yml -> environment:
#   DOMAIN: \"https://vault.example.com\"
cd $dir && docker compose up -d"
  elif [[ $domain == https://* ]]; then ok "DOMAIN uses https ($domain)"
  else
    fnd high VW-DOMAIN "DOMAIN is not HTTPS" "DOMAIN=$domain" \
"# docker-compose.yml -> environment:
#   DOMAIN: \"https://${domain#*://}\"
cd $dir && docker compose up -d"
  fi
  v=$(ve SIGNUPS_ALLOWED)
  if [[ ${v,,} == false ]]; then ok "SIGNUPS_ALLOWED=false"; else
    fnd medium VW-SIGNUPS "Open signups are enabled" "SIGNUPS_ALLOWED=${v:-<unset> (defaults to true)}" \
"# docker-compose.yml -> environment:
#   SIGNUPS_ALLOWED: \"false\"
#   INVITATIONS_ALLOWED: \"true\"      # invite users from the admin panel instead
cd $dir && docker compose up -d"
  fi
  at=$(ve ADMIN_TOKEN)
  if [[ $(ve DISABLE_ADMIN_TOKEN) == true ]]; then
    fnd critical VW-ADMIN-OPEN "Admin panel has authentication disabled" "DISABLE_ADMIN_TOKEN=true" \
"# Remove DISABLE_ADMIN_TOKEN and set a hashed ADMIN_TOKEN (or leave ADMIN_TOKEN unset to disable the panel)
docker exec -it $c /vaultwarden hash        # generates an Argon2 PHC string
cd $dir && docker compose up -d"
  elif [[ -z $at && -z $(ve ADMIN_TOKEN_FILE) ]]; then ok "Admin panel disabled (no ADMIN_TOKEN)"
  elif [[ $at == \$argon2* || $at == \$\$argon2* ]]; then ok "ADMIN_TOKEN is an Argon2 hash"
  else
    fnd medium VW-ADMIN-PLAIN "ADMIN_TOKEN is stored in plain text" "ADMIN_TOKEN is set and is not an Argon2 hash (value hidden)" \
"docker exec -it $c /vaultwarden hash         # enter a strong passphrase, copy the \$argon2id\$... output
# docker-compose.yml -> environment (escape every \$ as \$\$):
#   ADMIN_TOKEN: '\$\$argon2id\$\$v=19\$\$m=65540,t=3,p=4\$\$...'
cd $dir && docker compose up -d"
  fi
  if [[ $(ve SHOW_PASSWORD_HINT) == true ]]; then
    fnd low VW-HINT "Password hints are shown on the login page" "SHOW_PASSWORD_HINT=true" \
"# docker-compose.yml -> environment: remove SHOW_PASSWORD_HINT or set \"false\"
cd $dir && docker compose up -d"
  fi
  [[ -n $(ve DATABASE_URL) ]] && info "Database: external ($(mask DATABASE_URL x))" || info "Database: SQLite in /data"
  info "INVITATIONS_ALLOWED=$(ve INVITATIONS_ALLOWED) WEBSOCKET_ENABLED=$(ve WEBSOCKET_ENABLED) LOG_LEVEL=$(ve LOG_LEVEL) EXTENDED_LOGGING=$(ve EXTENDED_LOGGING) IP_HEADER=$(ve IP_HEADER) TZ=$(ve TZ)"
  sm=$(ve SMTP_HOST)
  if [[ -n $sm ]]; then
    st=$(ve SMTP_SECURITY)
    case ${st,,} in
      starttls|force_tls) ok "SMTP host $sm, security: $st" ;;
      off) fnd medium ENV-SMTP-PLAIN "SMTP traffic is not encrypted" "SMTP_HOST=$sm SMTP_SECURITY=off SMTP_PORT=$(ve SMTP_PORT)" \
"# docker-compose.yml -> environment:
#   SMTP_SECURITY: \"starttls\"     # with SMTP_PORT 587  (or force_tls with 465)
cd $dir && docker compose up -d" ;;
      *) info "SMTP_HOST=$sm SMTP_SECURITY=${st:-default} SMTP_PORT=$(ve SMTP_PORT)" ;;
    esac
  else
    fnd low ENV-SMTP-NONE "SMTP is not configured" "SMTP_HOST not set" \
"# docker-compose.yml -> environment:
#   SMTP_HOST: smtp.example.com
#   SMTP_FROM: vault@example.com
#   SMTP_PORT: 587
#   SMTP_SECURITY: starttls
#   SMTP_USERNAME / SMTP_PASSWORD: <credentials>
cd $dir && docker compose up -d"
  fi

  cfg=$(docker exec "$c" sh -c 'cat /data/config.json 2>/dev/null' 2>/dev/null)
  if [[ -n $cfg ]]; then
    info "/data/config.json present (overrides env vars). Keys: $(grep -oE '"[a-z0-9_]+":' <<<"$cfg" | tr -d '":' | tr '\n' ' ')"
    local bad_keys=""
    grep -qE '"signups_allowed": *true' <<<"$cfg" && bad_keys+="signups_allowed=true "
    grep -qE '"disable_admin_token": *true' <<<"$cfg" && bad_keys+="disable_admin_token=true "
    grep -qE '"admin_token": *"[^$]' <<<"$cfg" && bad_keys+="admin_token=<plain text> "
    if [[ -n $bad_keys ]]; then
      fnd medium VW-CFGJSON "config.json overrides weaken security" "/data/config.json in $c contains: $bad_keys" \
"# Change the values in the admin panel (Settings), or edit the file with the container stopped:
docker stop $c
sudo \${EDITOR:-nano} <data-dir>/config.json
docker start $c"
    fi
  fi

  src=$(insp '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$c")
  if [[ -n $src && -d $src ]]; then
    read -r perm own <<<"$(stat -c '%a %U:%G' "$src")"
    info "data dir: $src ($perm $own, $(du -sh "$src" 2>/dev/null | cut -f1))"
    if [[ ${perm: -1} != 0 ]]; then
      fnd medium VW-DATAPERM "Data directory is world-accessible" "$src mode $perm owner $own" \
"sudo chmod o-rwx $src
sudo chmod 600 $src/db.sqlite3* $src/rsa_key* 2>/dev/null"
    else ok "Data dir permissions $perm"; fi
    if find "$src" -maxdepth 1 -name 'rsa_key*' -perm /004 2>/dev/null | grep -q .; then
      fnd high VW-RSAPERM "RSA key files are world-readable" "$(find "$src" -maxdepth 1 -name 'rsa_key*' -printf '%m %p\n' 2>/dev/null | head -3)" \
"sudo chmod 600 $src/rsa_key*"
    fi
    last=$(find "$src" -maxdepth 3 -type f \( -iname '*backup*' -o -iname '*.sql' -o -iname '*.sql.gz' -o -iname 'db_*.sqlite3' \) -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1)
    local bkrem="sudo apt install -y sqlite3
sudo mkdir -p /var/backups/vaultwarden
sudo sqlite3 $src/db.sqlite3 \".backup '/var/backups/vaultwarden/db-\$(date +%F).sqlite3'\"
sudo tar czf /var/backups/vaultwarden/files-\$(date +%F).tgz -C $src rsa_key* attachments sends config.json 2>/dev/null
# daily cron (02:00) + keep 14 days:
echo '0 2 * * * root sqlite3 $src/db.sqlite3 \".backup /var/backups/vaultwarden/db-\$(date +\\%F).sqlite3\" && find /var/backups/vaultwarden -mtime +14 -delete' | sudo tee /etc/cron.d/vaultwarden-backup
# copy backups off-host and test a restore"
    if [[ -n $last ]]; then
      age=$(( (now - ${last%%.*}) / 86400 ))
      if [[ $age -gt 2 ]]; then backup_finding old "Newest backup file is $age day(s) old: ${last#* }" "$bkrem"; else ok "Newest backup file $age day(s) old"; fi
    else
      backup_finding none "No backup files found under $src" "$bkrem"
    fi
  else
    fnd medium VW-NODATA "Could not locate the /data mount on the host" "No bind/volume source found for /data on $c (or not readable without root)" \
"docker inspect -f '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}}{{println}}{{end}}' $c
# Persist data with a volume in docker-compose.yml:   volumes: [\"./vw-data:/data\"]"
  fi

  port=$(ve ROCKET_PORT); probe "$c" "${port:-80}" /alive /api/config
  host=${domain#*://}; host=${host%%[:/]*}
  web_checks "$host" 443 80 medium /alive
}

# ---------------- bitwarden/self-host (unified) ----------------
selfhost_checks() {
  local c=$1 env v domain host dir
  dir=$(cdir "$c")
  env=$(insp '{{range .Config.Env}}{{println .}}{{end}}' "$c")
  ve() { grep -E "^$1=" <<<"$env" | head -1 | cut -d= -f2-; }
  domain=$(ve BW_DOMAIN)
  if [[ -n $domain ]]; then ok "BW_DOMAIN set ($domain)"; else
    fnd low SH-DOMAIN "BW_DOMAIN is not set" "BW_DOMAIN absent from container environment" \
"# settings.env / compose environment:  BW_DOMAIN=vault.example.com
cd $dir && docker compose up -d"
  fi
  for v in BW_INSTALLATION_ID BW_INSTALLATION_KEY; do
    if [[ -n $(ve "$v") ]]; then ok "$v set"; else
      fnd medium ENV-INSTID "$v is missing" "$v absent from container environment" \
"# Get an installation id/key at https://bitwarden.com/host and set BW_INSTALLATION_ID / BW_INSTALLATION_KEY
cd $dir && docker compose up -d"
    fi
  done
  info "BW_DB_PROVIDER=$(ve BW_DB_PROVIDER) BW_ENABLE_ADMIN=$(ve BW_ENABLE_ADMIN) BW_ENABLE_SCIM=$(ve BW_ENABLE_SCIM) BW_ENABLE_SSL=$(ve BW_ENABLE_SSL)"
  if [[ -z $(ve BW_DB_PASSWORD) ]]; then
    fnd high SH-DBPASS "Database password is empty" "BW_DB_PASSWORD not set" \
"# Set a strong random password (e.g. openssl rand -base64 32) in the env file, then:
cd $dir && docker compose up -d"
  else ok "BW_DB_PASSWORD set"; fi
  if [[ $(ve globalSettings__disableUserRegistration) == true ]]; then ok "User registration disabled"; else
    fnd medium SH-REG "Open registration is not disabled" "globalSettings__disableUserRegistration=$(ve globalSettings__disableUserRegistration)" \
"# settings.env:  globalSettings__disableUserRegistration=true
cd $dir && docker compose up -d"
  fi
  probe "$c" 8080 /alive /api/alive
  host=${domain#*://}; host=${host%%[:/]*}
  web_checks "$host" 443 80 medium /alive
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
else BW_HOME=""; fi

finish_early() { printf '\n%s\n' "$1"; exit 1; }
have docker || finish_early "docker CLI not found - nothing to audit."
if [[ ${#TARGETS[@]} -gt 0 ]]; then CT=("${TARGETS[@]}"); else mapfile -t CT < <(detect_containers); fi

if [[ $MODE == official ]]; then
  BWDATA="$BW_HOME/bwdata"; CFG="$BWDATA/config.yml"
  GENV="$BWDATA/env/global.override.env"; SENV="$BWDATA/env/mssql.override.env"
  ok "Mode: official installer ($BW_HOME)"
  cfg()    { grep -E "^$1:" "$CFG" 2>/dev/null | head -1 | sed -E "s/^$1:[[:space:]]*//; s/[[:space:]]+#.*$//"; }
  envget() { grep -E "^$1=" "$GENV" 2>/dev/null | head -1 | cut -d= -f2-; }
else
  if [[ ${#CT[@]} -eq 0 ]]; then
    echo "No Bitwarden/Vaultwarden containers found. Use: sudo ./bw-audit.sh -c <container-name>"
    echo "Running containers:"; docker ps --format '    {{.Names}}  ({{.Image}})' 2>/dev/null
    exit 1
  fi
  ok "Mode: docker (containers: ${CT[*]})"
fi

########################################################################
hdr "Host / OS"
OSNAME=$(. /etc/os-release && echo "$PRETTY_NAME")
info "$OSNAME, kernel $(uname -r), $(uptime -p 2>/dev/null)"
if [[ -f /var/run/reboot-required ]]; then
  fnd low SYS-REBOOT "Reboot required to apply updates" "/var/run/reboot-required present; packages: $(sort -u /var/run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')" \
"sudo reboot        # schedule in a maintenance window; containers start again if a restart policy is set"
else ok "No reboot pending"; fi
if have apt; then
  n=$(apt list --upgradable 2>/dev/null | grep -ci security || true)
  if [[ ${n:-0} -gt 0 ]]; then
    fnd medium SYS-UPDATES "$n security update(s) pending" "apt list --upgradable shows $n security package(s): $(apt list --upgradable 2>/dev/null | grep -i security | cut -d/ -f1 | head -8 | tr '\n' ' ')" \
"sudo apt update && sudo apt upgrade -y
sudo needrestart -r a 2>/dev/null || true"
  else ok "No pending security updates (per local apt cache)"; fi
fi
if dpkg -s unattended-upgrades >/dev/null 2>&1; then ok "unattended-upgrades installed"; else
  fnd low SYS-AUTOUPD "Automatic security updates not configured" "package unattended-upgrades is not installed" \
"sudo apt install -y unattended-upgrades
sudo dpkg-reconfigure -plow unattended-upgrades"
fi
if have timedatectl; then
  if [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == yes ]]; then ok "Clock synchronized (NTP)"; else
    fnd medium SYS-NTP "System clock is not synchronised" "timedatectl: NTPSynchronized=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" \
"sudo timedatectl set-ntp true
sudo systemctl restart systemd-timesyncd
timedatectl status"
  fi
fi
droot=$(docker info -f '{{.DockerRootDir}}' 2>/dev/null)
for m in / "${BW_HOME:-}" "${droot:-}"; do
  [[ -z $m || ! -d $m ]] && continue
  use=$(df --output=pcent "$m" 2>/dev/null | tail -1 | tr -dc '0-9')
  if [[ -n $use ]]; then
    if [[ $use -ge 85 ]]; then
      fnd medium SYS-DISK "Filesystem for $m is ${use}% full" "$(df -h "$m" | tail -1)" \
"docker system df
docker image prune -f            # remove dangling images
sudo journalctl --vacuum-time=14d
sudo apt autoremove -y && sudo apt clean"
    else ok "Disk $m at ${use}%"; fi
  fi
done
free -m | awk '/Mem:/{printf "RAM: %s MB total, %s MB available\n",$2,$7}' | while read -r l; do info "$l"; done
if have sshd; then
  s=$(sshd -T 2>/dev/null)
  if [[ -n $s ]]; then
    if grep -qi '^permitrootlogin yes' <<<"$s"; then
      fnd high SYS-SSH-ROOT "SSH root login is enabled" "sshd -T: $(grep -i '^permitrootlogin' <<<"$s")" \
"sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh"
    else ok "SSH root login not 'yes'"; fi
    if grep -qi '^passwordauthentication yes' <<<"$s"; then
      fnd medium SYS-SSH-PASS "SSH password authentication is enabled" "sshd -T: $(grep -i '^passwordauthentication' <<<"$s")" \
"# Make sure your SSH key works first, then:
sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh"
    else ok "SSH password auth disabled"; fi
  fi
fi
if have ufw; then
  u=$(ufw status 2>/dev/null | head -1)
  if [[ $u == *active* ]]; then
    ok "UFW active"
    info "Docker-published ports bypass UFW; restrict with the DOCKER-USER chain or bind ports to 127.0.0.1"
  else
    fnd medium SYS-UFW "Host firewall (UFW) is not active" "ufw status: ${u:-unknown}" \
"sudo ufw default deny incoming && sudo ufw default allow outgoing
sudo ufw allow OpenSSH
sudo ufw allow 80,443/tcp
sudo ufw enable"
  fi
else
  fnd medium SYS-UFW "No host firewall tooling found (ufw not installed)" "ufw binary not present; verify iptables/nftables or a cloud firewall" \
"sudo apt install -y ufw
sudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw allow 80,443/tcp
sudo ufw enable"
fi
systemctl is-active --quiet fail2ban 2>/dev/null && ok "fail2ban active" || info "fail2ban not active"

########################################################################
hdr "Docker daemon"
info "$(docker --version 2>/dev/null)"
if systemctl is-enabled --quiet docker 2>/dev/null; then ok "docker enabled at boot"; else
  fnd medium DKR-ENABLED "Docker is not enabled at boot" "systemctl is-enabled docker: $(systemctl is-enabled docker 2>&1)" "sudo systemctl enable docker"
fi
if systemctl is-active --quiet docker 2>/dev/null; then ok "docker service active"; else
  fnd high DKR-SVC "Docker service is not active" "systemctl is-active docker: $(systemctl is-active docker 2>&1)" \
"sudo systemctl start docker
sudo journalctl -u docker --no-pager -n 50"
fi
ld=$(docker info -f '{{.LoggingDriver}}' 2>/dev/null)
if [[ $ld == json-file ]]; then
  if grep -q 'max-size' /etc/docker/daemon.json 2>/dev/null; then ok "json-file log rotation configured"; else
    fnd low DKR-LOGROT "Docker log rotation is not configured" "logging driver json-file; /etc/docker/daemon.json has no max-size" \
"sudo tee /etc/docker/daemon.json <<'JSON'
{ \"log-driver\": \"json-file\", \"log-opts\": { \"max-size\": \"10m\", \"max-file\": \"5\" } }
JSON
sudo systemctl restart docker        # applies to newly created containers: recreate them afterwards"
  fi
else info "logging driver: $ld"; fi

########################################################################
for c in "${CT[@]}"; do
  kind=$(kind_of "$c")
  hdr "Container: $c ($kind)"
  if ! docker inspect "$c" >/dev/null 2>&1; then
    fnd high CT-HEALTH "Container $c not found" "docker inspect $c failed" "docker ps -a --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'"
    continue
  fi
  container_status "$c"
  container_hardening "$c" "$kind"
  if [[ $MODE == docker ]]; then
    case $kind in
      vaultwarden) vw_checks "$c" ;;
      selfhost)    selfhost_checks "$c" ;;
      official)    info "Official-installer container without a bwdata dir: only generic container checks are possible" ;;
    esac
  fi
done

########################################################################
if [[ $MODE == official ]]; then
  [[ -f $BWDATA/version.json ]] && { hdr "Versions"; info "$(tr -d '\n ' < "$BWDATA/version.json")"; }

  hdr "config.yml"
  url=$(cfg url); httpp=$(cfg http_port); httpsp=$(cfg https_port)
  info "url: ${url:-?} | http_port: ${httpp:-?} | https_port: ${httpsp:-?}"
  if [[ $url == https://* ]]; then ok "URL uses https"; else
    fnd high CFG-HTTPS "Public URL is not HTTPS" "config.yml url: ${url:-<empty>}" \
"cd $BW_HOME
sed -i 's#^url:.*#url: https://vault.example.com#' bwdata/config.yml    # use your real domain
./bitwarden.sh rebuild && ./bitwarden.sh restart"
  fi
  [[ $(cfg ssl) == true ]] && ok "ssl: true (nginx terminates TLS)" || info "ssl: $(cfg ssl) (OK only if a reverse proxy/LB terminates TLS)"
  info "ssl_managed_lets_encrypt: $(cfg ssl_managed_lets_encrypt)"
  sv=$(cfg ssl_versions); info "ssl_versions: ${sv:-default}"
  if [[ $sv == *TLSv1.0* || $sv == *TLSv1.1* || $sv == *TLSv1 ]]; then
    fnd medium CFG-TLS-LEGACY "Legacy TLS versions are enabled" "config.yml ssl_versions: $sv" \
"cd $BW_HOME
sed -i 's#^ssl_versions:.*#ssl_versions: TLSv1.2 TLSv1.3#' bwdata/config.yml
./bitwarden.sh rebuild && ./bitwarden.sh restart"
  fi
  info "push_notifications: $(cfg push_notifications) | enable_key_connector: $(cfg enable_key_connector) | enable_scim: $(cfg enable_scim)"
  domain=$(sed -E 's#^https?://##; s#[:/].*$##' <<<"$url")

  hdr "env/global.override.env"
  if [[ ! -f $GENV ]]; then info "$GENV missing"; else
    for k in globalSettings__baseServiceUri__vault globalSettings__installation__id globalSettings__installation__key \
             globalSettings__disableUserRegistration adminSettings__admins \
             globalSettings__mail__replyToEmail globalSettings__mail__smtp__host globalSettings__mail__smtp__port \
             globalSettings__mail__smtp__ssl globalSettings__mail__smtp__startTls \
             globalSettings__mail__smtp__username globalSettings__mail__smtp__password; do
      v=$(envget "$k"); info "$k = $(mask "$k" "$v")"
    done
    if [[ -n $(envget globalSettings__installation__id) && -n $(envget globalSettings__installation__key) ]]; then ok "Installation ID and key set"; else
      fnd medium ENV-INSTID "Installation ID/key missing" "globalSettings__installation__id/key empty in $GENV" \
"# Request a key at https://bitwarden.com/host, then:
cd $BW_HOME && ./bitwarden.sh install     # or edit $GENV and run ./bitwarden.sh restart"
    fi
    sh=$(envget globalSettings__mail__smtp__host)
    if [[ -n $sh && $sh != REPLACE* ]]; then
      p=$(envget globalSettings__mail__smtp__port); s=$(envget globalSettings__mail__smtp__ssl); st=$(envget globalSettings__mail__smtp__startTls)
      if [[ $s == true || $st == true || $p == 465 || $p == 587 ]]; then ok "SMTP $sh uses TLS/STARTTLS"; else
        fnd medium ENV-SMTP-PLAIN "SMTP traffic may be unencrypted" "smtp host=$sh port=${p:-?} ssl=${s:-?} startTls=${st:-?}" \
"# $GENV
#   globalSettings__mail__smtp__port=587
#   globalSettings__mail__smtp__startTls=true
cd $BW_HOME && ./bitwarden.sh restart"
      fi
    else
      fnd low ENV-SMTP-NONE "SMTP is not configured" "globalSettings__mail__smtp__host is empty/placeholder" \
"# $GENV
#   globalSettings__mail__smtp__host=smtp.example.com
#   globalSettings__mail__smtp__port=587
#   globalSettings__mail__smtp__startTls=true
#   globalSettings__mail__smtp__username=<user>
#   globalSettings__mail__smtp__password=<password>
#   globalSettings__mail__replyToEmail=no-reply@example.com
cd $BW_HOME && ./bitwarden.sh restart"
    fi
    if [[ $(envget globalSettings__disableUserRegistration) == true ]]; then ok "Open user registration disabled"; else
      fnd medium ENV-REG "Open user registration is enabled" "globalSettings__disableUserRegistration=$(envget globalSettings__disableUserRegistration)" \
"cd $BW_HOME
grep -q '^globalSettings__disableUserRegistration' $GENV \\
  && sudo sed -i 's/^globalSettings__disableUserRegistration=.*/globalSettings__disableUserRegistration=true/' $GENV \\
  || echo 'globalSettings__disableUserRegistration=true' | sudo tee -a $GENV
./bitwarden.sh restart        # invite users from the web vault / admin portal instead"
    fi
    adm=$(envget adminSettings__admins)
    [[ -n $adm && $adm != REPLACE* ]] && info "System admin portal enabled for: $adm" || info "No system admins configured (/admin portal inaccessible)"
  fi

  hdr "env/mssql.override.env"
  if [[ -f $SENV ]]; then
    pw=$(grep -E '^SA_PASSWORD=' "$SENV" | cut -d= -f2-)
    if [[ -z $pw ]]; then
      fnd critical ENV-SA-EMPTY "Database SA password is empty" "SA_PASSWORD empty in $SENV" \
"# Generate a strong password and set SA_PASSWORD in $SENV AND the matching value in $GENV (connection string)
openssl rand -base64 24
cd $BW_HOME && ./bitwarden.sh restart"
    elif [[ ${#pw} -lt 12 ]]; then
      fnd medium ENV-SA-SHORT "Database SA password is short" "SA_PASSWORD length is ${#pw} characters (value hidden)" \
"# Use >= 20 random chars; update SA_PASSWORD in $SENV and the matching connection string in $GENV
openssl rand -base64 24
cd $BW_HOME && ./bitwarden.sh restart"
    else ok "SA_PASSWORD set (length ${#pw})"; fi
  else info "$SENV not found"; fi

  hdr "File permissions"
  for f in "$BWDATA" "$BWDATA/env" "$GENV" "$SENV" "$CFG" "$BW_HOME/bitwarden.sh" "$BW_HOME/run.sh"; do
    [[ -e $f ]] || continue
    read -r perm own <<<"$(stat -c '%a %U:%G' "$f")"
    if [[ $f == *.env ]]; then
      if [[ ${perm: -1} == 0 ]]; then ok "$f $perm $own"; else
        fnd high PERM-ENV "Secret env file is world-accessible: $f" "$f mode $perm owner $own" \
"sudo chmod o-rwx $f
ls -l $f"
      fi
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
    rem="cd $BW_HOME && ./bitwarden.sh renewcert && ./bitwarden.sh restart
openssl x509 -in $cf -noout -dates"
    if   [[ $days -lt 0  ]]; then fnd high   CERT-EXP "Certificate file EXPIRED: $cf" "notAfter=$end | subject: $subj" "$rem"
    elif [[ $days -lt 15 ]]; then fnd medium CERT-EXP "Certificate file expires in $days days: $cf" "notAfter=$end | subject: $subj" "$rem"
    elif [[ $days -lt 30 ]]; then fnd low    CERT-EXP "Certificate file expires in $days days: $cf" "notAfter=$end | subject: $subj" "$rem"
    else ok "$cf valid, $days days left"; fi
    if [[ $subj == "$iss" ]]; then
      fnd medium CERT-SELF "Self-signed certificate in use" "$cf subject == issuer: $subj" \
"# Switch to a trusted CA certificate (Let's Encrypt) via the installer:
cd $BW_HOME && ./bitwarden.sh rebuild     # re-run installer config choosing 'Use Let's Encrypt' (./bitwarden.sh install on new host)
# or place CA-issued fullchain/privkey in $BWDATA/ssl/<domain>/ and set ssl_certificate_path in config.yml"
    fi
    info "subject: $subj | issuer: $iss"
  done

  hdr "Network exposure / HTTP checks"
  web_checks "$domain" "${httpsp:-443}" "${httpp:-80}" high /alive /api/alive /identity/.well-known/openid-configuration
  if have curl && [[ -n $domain ]]; then
    code=$(curl -ks --resolve "$domain:${httpsp:-443}:127.0.0.1" -m 8 -o /dev/null -w '%{http_code}' "https://$domain:${httpsp:-443}/admin/" 2>/dev/null)
    info "/admin/ portal responds HTTP $code - restrict by IP/VPN at nginx or firewall if not needed publicly"
  fi

  hdr "Backups"
  bk=$(grep -rIlsiE 'bitwarden|bwdata' /etc/cron* /var/spool/cron 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -iE 'bitwarden|bwdata|backup')
  bkrem="# nightly MSSQL backup into $BWDATA/mssql/backups (cron, 02:00):
echo '0 2 * * * root docker exec bitwarden-mssql /backup-db.sh' | sudo tee /etc/cron.d/bitwarden-backup
# one-off now:
docker exec bitwarden-mssql /backup-db.sh
# also copy off-host: $BWDATA/env, $BWDATA/identity, $BWDATA/core/attachments, $BW_HOME/bwdata/config.yml
sudo tar czf /var/backups/bwdata-config-\$(date +%F).tgz -C $BW_HOME bwdata/env bwdata/identity bwdata/core bwdata/config.yml"
  if [[ -n $bk ]]; then ok "Backup-related cron/timer found: $(tr '\n' ' ' <<<"$bk")"; else
    backup_finding none "No cron/systemd timer referencing bitwarden/bwdata/backup found in /etc/cron*, /var/spool/cron or systemd timers" "$bkrem"
  fi
  if [[ -d $BWDATA/mssql/backups ]]; then
    last=$(find "$BWDATA/mssql/backups" -type f -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1)
    if [[ -n $last ]]; then
      age=$(( (now - ${last%%.*}) / 86400 ))
      if [[ $age -gt 2 ]]; then backup_finding old "Newest DB backup is $age day(s) old: ${last#* }" "$bkrem"; else ok "Newest DB backup $age day(s) old"; fi
    else backup_finding none "No files in $BWDATA/mssql/backups" "$bkrem"; fi
  fi
fi

########################################################################
hdr "Host listeners / reverse proxy"
if have ss; then
  ss -tlnH 2>/dev/null | awk '{print $4}' | grep -E ':(80|443|8080|8443|3012)$' | sort -u | while read -r l; do info "listening: $l"; done
  dbl=$(ss -tlnH 2>/dev/null | awk '{print $4}' | grep -vE '^(127\.|\[::1\])' | grep -E ':(1433|3306|5432)$' | sort -u | tr '\n' ' ')
  if [[ -n $dbl ]]; then
    fnd critical NET-DBLISTEN "Database port listening on a non-loopback address" "ss -tln: $dbl" \
"ss -tlnp | grep -E ':(1433|3306|5432)\\b'
# find the owning container and remove its 'ports:' mapping in docker-compose.yml, then recreate it
sudo ufw deny 1433/tcp; sudo ufw deny 3306/tcp; sudo ufw deny 5432/tcp"
  else ok "No database port exposed on external interfaces"; fi
fi
px=$(docker ps --format '{{.Names}} ({{.Image}})' 2>/dev/null | grep -iE 'nginx|caddy|traefik|haproxy|proxy' | grep -viE 'bitwarden-nginx' || true)
[[ -n $px ]] && info "Reverse-proxy containers: $(tr '\n' ';' <<<"$px")" || info "No reverse-proxy container detected (host-level proxy or none)"

if [[ $MODE == docker ]]; then
  hdr "Backups (host schedule)"
  bk=$(grep -rIlsiE 'vaultwarden|bitwarden|vw-data|sqlite3' /etc/cron* /var/spool/cron 2>/dev/null; systemctl list-timers --all 2>/dev/null | grep -iE 'vaultwarden|bitwarden|backup')
  if [[ -n $bk ]]; then ok "Backup-related cron/timer found: $(tr '\n' ' ' <<<"$bk")"
  elif [[ " ${F_ID[*]} " == *" BAK-NONE "* ]]; then info "No backup cron/timer found (see backup finding above)"
  else
    backup_finding none "No cron/systemd timer referencing vaultwarden/bitwarden/sqlite3 found" \
"# See the backup commands in the data-volume finding, or schedule your own job:
echo '0 2 * * * root /usr/local/bin/vaultwarden-backup.sh' | sudo tee /etc/cron.d/vaultwarden-backup"
  fi
fi

hdr "Logs (last 24h error-ish lines per container)"
for c in "${CT[@]}"; do
  docker inspect "$c" >/dev/null 2>&1 || continue
  n=$(docker logs --since 24h "$c" 2>&1 | grep -ciE 'error|exception|fail' || true)
  if [[ ${n:-0} -gt 100 ]]; then
    fnd low LOG-ERRORS "$c logged $n error-like lines in 24h" "docker logs --since 24h $c | grep -ciE 'error|exception|fail' = $n" \
"docker logs --since 24h $c 2>&1 | grep -iE 'error|exception|fail' | sort | uniq -c | sort -rn | head -20"
  else info "$c: ${n:-0} error-like lines"; fi
done
[[ $MODE == official && -d $BWDATA/logs ]] && info "bwdata/logs size: $(du -sh "$BWDATA/logs" 2>/dev/null | cut -f1)"

########################################################################
# HTML report
########################################################################
esc() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'; }

write_html() {
  local out=$1 host i sev rid=0 id overall total scope
  host=$(hostname)
  total=$(( CNT[critical] + CNT[high] + CNT[medium] + CNT[low] ))
  if   [[ ${CNT[critical]} -gt 0 ]]; then overall=critical
  elif [[ ${CNT[high]}     -gt 0 ]]; then overall=high
  elif [[ ${CNT[medium]}   -gt 0 ]]; then overall=medium
  elif [[ ${CNT[low]}      -gt 0 ]]; then overall=low
  else overall=none; fi
  scope="${CT[*]:-n/a}"
  {
cat <<'CSS'
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
CSS
printf '<title>%s - %s</title>\n' "$(esc "$REPORT_TITLE")" "$(esc "$host")"
cat <<'CSS'
<style>
:root{--crit:#8b1a1a;--high:#d84315;--med:#f9a825;--low:#1976d2;--ok:#2e7d32;--ink:#1d2733;--mute:#5b6773;--line:#dde3ea;--bg:#f5f7fa}
*{box-sizing:border-box}
body{font-family:"Source Sans Pro","Source Sans 3",-apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:var(--ink);background:var(--bg);margin:0;line-height:1.5}
header{background:linear-gradient(135deg,#175DDC,#0B2F7A);color:#fff;padding:28px 40px}
header h1{margin:0 0 4px;font-size:28px}
header .sub{opacity:.85;font-size:14px}
main{max-width:1100px;margin:0 auto;padding:24px 20px 60px}
h2{font-size:21px;margin:34px 0 12px;border-bottom:2px solid var(--line);padding-bottom:6px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-top:16px}
.meta div{background:#ffffff1f;border-radius:8px;padding:8px 12px;font-size:13px}
.meta b{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.06em;opacity:.8}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.card{background:#fff;border:1px solid var(--line);border-top:5px solid var(--line);border-radius:10px;padding:14px 16px;cursor:pointer}
.card .n{font-size:34px;font-weight:700;line-height:1}
.card .l{color:var(--mute);font-size:13px;text-transform:uppercase;letter-spacing:.05em}
.card.critical{border-top-color:var(--crit)}.card.critical .n{color:var(--crit)}
.card.high{border-top-color:var(--high)}.card.high .n{color:var(--high)}
.card.medium{border-top-color:var(--med)}.card.medium .n{color:#b27d00}
.card.low{border-top-color:var(--low)}.card.low .n{color:var(--low)}
.card.pass{border-top-color:var(--ok)}.card.pass .n{color:var(--ok)}
.badge{display:inline-block;color:#fff;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase;padding:2px 9px;border-radius:12px}
.badge.critical{background:var(--crit)}.badge.high{background:var(--high)}.badge.medium{background:var(--med);color:#2b2100}.badge.low{background:var(--low)}.badge.none{background:var(--ok)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:14px}
th,td{padding:8px 12px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#eef2f7;font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--mute)}
a{color:#175DDC;text-decoration:none}a:hover{text-decoration:underline}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.filters button{border:1px solid var(--line);background:#fff;border-radius:18px;padding:5px 14px;cursor:pointer;font:inherit;font-size:13px}
.filters button.on{background:#175DDC;color:#fff;border-color:#175DDC}
.finding{background:#fff;border:1px solid var(--line);border-left:6px solid var(--line);border-radius:8px;margin:12px 0}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}
.finding summary{cursor:pointer;padding:12px 16px;display:flex;gap:12px;align-items:center;list-style:none}
.finding summary::-webkit-details-marker{display:none}
.finding summary .t{font-weight:600;flex:1}
.finding summary .id{color:var(--mute);font-size:13px;font-family:ui-monospace,Menlo,Consolas,monospace}
.body{padding:2px 18px 16px;border-top:1px solid var(--line)}
.body h4{margin:14px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute)}
pre{background:#0f1b2d;color:#e6edf6;padding:12px 14px;border-radius:6px;overflow:auto;font-size:13px;line-height:1.45;margin:4px 0;white-space:pre-wrap;word-break:break-word}
pre.evid{background:#fff6e5;color:#4a3500;border:1px solid #f0d9a4}
.rem{position:relative}
.copy{position:absolute;top:8px;right:8px;background:#ffffff26;color:#fff;border:1px solid #ffffff55;border-radius:5px;font-size:12px;padding:2px 9px;cursor:pointer}
.small{color:var(--mute);font-size:13px}
details.plain{background:#fff;border:1px solid var(--line);border-radius:8px;padding:10px 16px;margin:10px 0}
details.plain summary{cursor:pointer;font-weight:600}
ul.checks{margin:8px 0;padding-left:20px}ul.checks li{margin:2px 0;font-size:14px}
.sec{color:var(--mute);font-size:12px}
footer{color:var(--mute);font-size:12px;margin-top:40px;border-top:1px solid var(--line);padding-top:12px}
@media print{header{-webkit-print-color-adjust:exact;print-color-adjust:exact}.filters,.copy{display:none}.finding{break-inside:avoid}body{background:#fff}}
</style></head><body>
CSS
printf '<header><h1>%s</h1><div class="sub">Self-hosted Bitwarden / Vaultwarden (Docker) - read-only configuration review</div>\n' "$(esc "$REPORT_TITLE")"
printf '<div class="meta"><div><b>Host</b>%s</div><div><b>Report date</b>%s</div><div><b>Audit mode</b>%s</div><div><b>Scope</b>%s</div><div><b>OS</b>%s</div><div><b>Tool</b>bw-audit %s</div></div></header>\n' \
  "$(esc "$host")" "$(date '+%Y-%m-%d %H:%M %Z')" "$MODE" "$(esc "$scope")" "$(esc "$OSNAME")" "$VERSION"
printf '<main>\n<h2>Executive summary</h2>\n'
printf '<p>Overall risk rating: <span class="badge %s">%s</span> &nbsp; <span class="small">%d finding(s), %d check(s) passed.</span></p>\n' "$overall" "$overall" "$total" "$PASS"
printf '<div class="cards">'
for sev in critical high medium low; do
  printf '<div class="card %s" onclick="filt(\x27%s\x27)"><div class="n">%d</div><div class="l">%s</div></div>' "$sev" "$sev" "${CNT[$sev]}" "$sev"
done
printf '<div class="card pass"><div class="n">%d</div><div class="l">Passed</div></div></div>\n' "$PASS"
cat <<'TXT'
<p class="small"><b>Severity guide.</b> <b>Critical</b>: direct path to compromise of the vault or host; fix immediately. <b>High</b>: serious weakness or outage risk; fix within days. <b>Medium</b>: hardening gap that raises exposure; plan a fix. <b>Low</b>: best-practice or housekeeping item.</p>
TXT
printf '<h2>Findings overview</h2>\n'
if [[ $total -eq 0 ]]; then printf '<p>No findings were identified by the automated checks.</p>\n'; else
  printf '<table><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Area</th></tr>\n'
  rid=0
  for sev in critical high medium low; do
    for i in "${!F_SEV[@]}"; do
      [[ ${F_SEV[i]} == "$sev" ]] || continue
      rid=$((rid+1)); id=$(printf 'F-%02d' "$rid")
      printf '<tr><td><a href="#%s">%s</a></td><td><span class="badge %s">%s</span></td><td>%s</td><td class="sec">%s</td></tr>\n' "$id" "$id" "$sev" "$sev" "$(esc "${F_TITLE[i]}")" "$(esc "${F_SEC[i]}")"
    done
  done
  printf '</table>\n'
  printf '<h2>Detailed findings</h2>\n<div class="filters"><button class="on" onclick="filt(\x27all\x27)">All</button><button onclick="filt(\x27critical\x27)">Critical</button><button onclick="filt(\x27high\x27)">High</button><button onclick="filt(\x27medium\x27)">Medium</button><button onclick="filt(\x27low\x27)">Low</button></div>\n'
  rid=0
  for sev in critical high medium low; do
    for i in "${!F_SEV[@]}"; do
      [[ ${F_SEV[i]} == "$sev" ]] || continue
      rid=$((rid+1)); id=$(printf 'F-%02d' "$rid")
      local open=""; [[ $sev == critical || $sev == high ]] && open=" open"
      printf '<details class="finding %s" id="%s" data-sev="%s"%s><summary><span class="badge %s">%s</span><span class="t">%s</span><span class="id">%s &middot; %s</span></summary><div class="body">\n' \
        "$sev" "$id" "$sev" "$open" "$sev" "$sev" "$(esc "${F_TITLE[i]}")" "$id" "$(esc "${F_ID[i]}")"
      printf '<h4>Description</h4><p>%s</p>\n' "$(esc "${DESC[${F_ID[i]}]:-No description available.}")"
      printf '<h4>Evidence</h4><pre class="evid">%s</pre><div class="small">Area: %s</div>\n' "$(esc "${F_EVID[i]:-n/a}")" "$(esc "${F_SEC[i]}")"
      printf '<h4>Remediation</h4><div class="rem"><button class="copy" onclick="cp(this)">Copy</button><pre>%s</pre></div>\n' "$(esc "${F_REM[i]:-Review the configuration and apply vendor guidance.}")"
      printf '<p class="small">Review commands before running them and test on a non-production copy where possible. Commands that restart services may cause brief downtime.</p></div></details>\n'
    done
  done
fi
printf '<h2>Passed checks</h2><details class="plain"><summary>%d check(s) passed (click to expand)</summary><ul class="checks">\n' "$PASS"
for i in "${!P_TXT[@]}"; do printf '<li>%s <span class="sec">[%s]</span></li>\n' "$(esc "${P_TXT[i]}")" "$(esc "${P_SEC[i]}")"; done
printf '</ul></details>\n'
printf '<h2>Informational details</h2><details class="plain"><summary>Collected configuration details (secrets masked)</summary><table><tr><th>Area</th><th>Detail</th></tr>\n'
for i in "${!I_TXT[@]}"; do printf '<tr><td class="sec">%s</td><td>%s</td></tr>\n' "$(esc "${I_SEC[i]}")" "$(esc "${I_TXT[i]}")"; done
printf '</table></details>\n'
cat <<'TXT'
<h2>Scope &amp; limitations</h2>
<p class="small">This report comes from a read-only script run on the Docker host. It reviews host hardening, container configuration, published ports, TLS and selected application settings. It does not test the application for vulnerabilities, review user accounts or vault contents, or verify backup restorability. Severity ratings are generic and should be adjusted to your risk context. Secrets are masked, but this report still contains infrastructure details: store and share it accordingly.</p>
TXT
printf '<footer>Generated by bw-audit %s on %s</footer></main>\n' "$VERSION" "$(date '+%Y-%m-%d %H:%M:%S %Z')"
cat <<'JS'
<script>
function filt(s){document.querySelectorAll('.finding').forEach(function(e){e.style.display=(s==='all'||e.dataset.sev===s)?'':'none'});
document.querySelectorAll('.filters button').forEach(function(b){b.classList.toggle('on',b.textContent.toLowerCase()===s)});
var f=document.querySelector('.filters');if(f&&s!=='all')f.scrollIntoView({behavior:'smooth'})}
function cp(b){var t=b.nextElementSibling.innerText;if(navigator.clipboard){navigator.clipboard.writeText(t)}b.textContent='Copied';setTimeout(function(){b.textContent='Copy'},1500)}
window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true})});
</script></body></html>
JS
  } > "$out"
  chmod 600 "$out" 2>/dev/null
}

########################################################################
total=$(( CNT[critical] + CNT[high] + CNT[medium] + CNT[low] ))
printf '\n%sSummary:%s %s%d critical%s, %s%d high%s, %s%d medium%s, %d low | %s%d passed%s\n' "$B" "$N" \
  "$M" "${CNT[critical]}" "$N" "$R" "${CNT[high]}" "$N" "$Y" "${CNT[medium]}" "$N" "${CNT[low]}" "$G" "$PASS" "$N"
if [[ -n $HTML_OUT ]]; then
  write_html "$HTML_OUT" && printf 'HTML report written to: %s\n' "$HTML_OUT"
elif [[ $total -gt 0 ]]; then
  printf 'Tip: re-run with --html report.html for descriptions, evidence and remediation commands.\n'
fi
[[ $(( CNT[critical] + CNT[high] )) -gt 0 ]] && exit 2 || exit 0
