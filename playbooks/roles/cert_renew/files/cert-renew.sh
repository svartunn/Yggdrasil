# Renews a host's certificates with the ACME client it already has. The
# renew-certificates playbook streams it in, run as root:
#
#   sh -s -- check|renew due|all < cert-renew.sh
#
# certbot: `certbot renew` renews what's due (certbot decides), and with all
# `--force-renewal` renews every certificate. check is `certbot renew
# --dry-run`: a test renewal against Let's Encrypt's staging server that saves
# nothing (certbot still runs its pre and post hooks, as a renewal would).
# acme.sh (root's, in ~/.acme.sh): `--cron` renews what's due, `--renew-all
# --force` every one; acme.sh has no dry run, so check only lists them.
# Caddy, Traefik, nginx-proxy-manager and Plex Media Server (programs or
# containers) renew their own certificates, and so does Cockpit while it uses
# the self-signed one it made: they're named, never touched. After a renewal,
# nginx, Apache and HAProxy are reloaded where they're running (certbot's own
# deploy hooks run too).
#
# It prints one report; it starts "Renewed" when something was. Exit codes:
# 0 done, or nothing to do; 3 a renewal (or the dry run) failed: the report
# says which, and its last line is on standard error too.
#
# Tests point it elsewhere: CERTBOT and ACMESH (the programs; empty for none),
# CERT_PROCS (a command printing running programs' names), CERT_CONTAINERS (a
# command printing running containers), SYSTEMCTL (the program) and
# COCKPIT_CERTS (Cockpit's certificate folder).

mode=${1:-check}
which=${2:-due}
tab=$(printf '\t')
systemctl=${SYSTEMCTL:-systemctl}

# "4 Feb 2027" from certbot's or openssl's date, else as it was.
day() { date -d "$1" '+%-d %b %Y' 2>/dev/null || printf '%s' "$1"; }

# "a", "a and b", "a, b and c".
and_list() {
  printf '%s\n' "$@" | awk 'NF { item[++n] = $0 } END {
    for (i = 1; i <= n; i++) printf "%s%s", item[i], (i == n ? "" : (i == n - 1 ? " and " : ", ")) }'
}

if [ -n "${CERTBOT+set}" ]; then
  certbot=$CERTBOT
else
  certbot=$(command -v certbot 2>/dev/null)
  [ -z "$certbot" ] && [ -x /snap/bin/certbot ] && certbot=/snap/bin/certbot
fi
if [ -n "${ACMESH+set}" ]; then
  acme=$ACMESH
else
  acme=$(command -v acme.sh 2>/dev/null)
  [ -z "$acme" ] && [ -x "$HOME/.acme.sh/acme.sh" ] && acme=$HOME/.acme.sh/acme.sh
fi

# What each client manages: name<TAB>expiry, one a line.
certbot_list() {
  "$certbot" certificates 2>/dev/null | awk '/Certificate Name:/ { n = $3 } /Expiry Date:/ { print n "\t" $3 " " $4 }'
}
acme_list() {
  for d in "$(dirname "$acme")"/*/; do
    d=${d%/}
    n=$(basename "$d")
    n=${n%_ecc}
    [ -f "$d/$n.cer" ] || continue
    when=$(openssl x509 -noout -enddate -in "$d/$n.cer" 2>/dev/null | sed 's/^notAfter=//')
    [ -n "$when" ] && printf '%s\t%s\n' "$n" "$when"
  done
}

renewed=""  # "name (now expires 15 Mar 2027)", one a line
kept=""     # "name (expires 4 Feb 2027)"
failed=""   # "certbot couldn't renew: why"

# Compares a client's list before and after: which were renewed.
compare() {
  while IFS=$tab read -r name when; do
    [ -n "$name" ] || continue
    was=$(printf '%s\n' "$1" | awk -F "$tab" -v n="$name" '$1 == n { print $2; exit }')
    if [ "$was" != "$when" ]; then
      renewed="$renewed
$name (now expires $(day "$when"), $3)"
    else
      kept="$kept
$name (expires $(day "$when"), $3)"
    fi
  done <<EOF
$2
EOF
}

# Lists them as they are: "name (expires 4 Feb 2027)".
listed() {
  while IFS=$tab read -r name when; do
    [ -n "$name" ] && printf '%s (expires %s)\n' "$name" "$(day "$when")"
  done <<EOF
$1
EOF
}

said=""
say() { said="$said $*"; }

if [ -z "$certbot" ] && [ -z "$acme" ]; then
  say "No certbot or acme.sh here, so there's nothing to renew."
fi

if [ -n "$certbot" ]; then
  before=$(certbot_list)
  if [ -z "$before" ]; then
    say "certbot is here but has no certificates."
  elif [ "$mode" = check ]; then
    if out=$("$certbot" renew --dry-run --non-interactive 2>&1); then
      say "Dry run: certbot's test renewal worked for $(and_list "$(listed "$before")")."
    else
      failed="$failed
certbot's test renewal failed: $(printf '%s\n' "$out" | grep -v '^ *$' | tail -n 1)"
    fi
  else
    if [ "$which" = all ]; then
      out=$("$certbot" renew --force-renewal --non-interactive 2>&1)
    else
      out=$("$certbot" renew --non-interactive 2>&1)
    fi
    rc=$?
    compare "$before" "$(certbot_list)" certbot
    [ "$rc" -eq 0 ] || failed="$failed
certbot couldn't renew: $(printf '%s\n' "$out" | grep -v '^ *$' | tail -n 1)"
  fi
fi

if [ -n "$acme" ]; then
  before=$(acme_list)
  home=$(dirname "$acme")
  if [ -z "$before" ]; then
    say "acme.sh is here but has no certificates."
  elif [ "$mode" = check ]; then
    if [ "$which" = all ]; then whose="all of these"; else whose="whichever of these are due"; fi
    say "acme.sh has no dry run; a real run renews $whose: $(and_list "$(listed "$before")")."
  else
    if [ "$which" = all ]; then
      out=$("$acme" --renew-all --force --home "$home" 2>&1)
    else
      out=$("$acme" --cron --home "$home" 2>&1)
    fi
    rc=$?
    compare "$before" "$(acme_list)" acme.sh
    [ "$rc" -eq 0 ] || failed="$failed
acme.sh couldn't renew: $(printf '%s\n' "$out" | grep -v '^ *$' | tail -n 1)"
  fi
fi

# Reload what serves them, once something was renewed.
reloaded=""
if [ -n "$renewed" ]; then
  for unit in nginx apache2 httpd haproxy; do
    "$systemctl" is-active --quiet "$unit" 2>/dev/null || continue
    case $unit in apache2 | httpd) shown=Apache ;; haproxy) shown=HAProxy ;; *) shown=$unit ;; esac
    if "$systemctl" reload "$unit" >/dev/null 2>&1; then
      reloaded="$reloaded
$shown"
    else
      failed="$failed
$shown didn't reload: run systemctl reload $unit on the host."
    fi
  done
fi

# The ones that renew their own.
procs=$(sh -c "${CERT_PROCS:-ps -eo comm=}" 2>/dev/null)
containers=$(sh -c "${CERT_CONTAINERS:-docker ps 2>/dev/null; podman ps 2>/dev/null}" 2>/dev/null)
own=""
printf '%s\n' "$procs" | grep -qx caddy || printf '%s\n' "$containers" | grep -qi caddy && own="$own
Caddy"
printf '%s\n' "$procs" | grep -qx traefik || printf '%s\n' "$containers" | grep -qi traefik && own="$own
Traefik"
printf '%s\n' "$containers" | grep -qi nginx-proxy-manager && own="$own
nginx-proxy-manager"
# Its *.plex.direct certificate; ps cuts its name to 15 characters.
printf '%s\n' "$procs" | grep -q '^Plex Media Serv' ||
  printf '%s\n' "$containers" | grep -qiE '(/|[[:space:]])(pms-docker|plex)(:|[[:space:]]|$)' && own="$own
Plex Media Server"
# Cockpit starts when someone connects (cockpit.socket). It makes and renews
# 0-self-signed.cert; a certificate put beside it is used as it is.
if "$systemctl" is-active --quiet cockpit.socket 2>/dev/null || printf '%s\n' "$procs" | grep -qx cockpit-ws; then
  others=$(ls "${COCKPIT_CERTS:-/etc/cockpit/ws-certs.d}" 2>/dev/null | grep -E '\.(cert|crt)$' | grep -vx 0-self-signed.cert)
  [ -z "$others" ] && own="$own
Cockpit"
fi

report=""
if [ -n "$renewed" ]; then
  n=$(printf '%s\n' "$renewed" | grep -c .)
  report="Renewed $n: $(and_list "$renewed")."
fi
if [ -n "$kept" ]; then
  if [ "$which" = all ]; then report="$report Not renewed: $(and_list "$kept")."; else report="$report Not due yet: $(and_list "$kept")."; fi
fi
report="$report$said"
[ -n "$reloaded" ] && report="$report Reloaded $(and_list "$reloaded")."
if [ -n "$own" ]; then
  if [ "$(printf '%s\n' "$own" | grep -c .)" -eq 1 ]; then
    report="$report $(and_list "$own") renews its own certificates."
  else
    report="$report $(and_list "$own") renew their own certificates."
  fi
fi
[ -n "$failed" ] && report="$report $(printf '%s\n' "$failed" | grep . | tr '\n' ' ')"
printf '%s\n' "$report" | sed 's/^ *//; s/ *$//'

if [ -n "$failed" ]; then
  printf '%s\n' "$failed" | grep . | tail -n 1 >&2
  exit 3
fi
exit 0
