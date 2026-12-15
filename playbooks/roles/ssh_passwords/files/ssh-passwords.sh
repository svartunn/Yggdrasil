# Turns SSH password logins off, so only keys sign in: PasswordAuthentication
# no, and keyboard-interactive too (with PAM, it asks for the password). The
# turn-off-ssh-password-logins playbook streams it in, run as root:
#
#   sh -s -- check|off [stop|anyway] < ssh-passwords.sh
#
# check only reads, and says what off would do. Whether password logins are on
# is sshd's own answer (sshd -T: its settings as it uses them), never a line in
# a file: a commented-out line sets nothing, and OpenSSH's default is yes. It
# says which line set it, or that none does.
#
# off changes nothing, and says why, when that would lock someone out: an
# account that signs in with a password and has no SSH key (unless "anyway"),
# or logins that need a password as well as a key (AuthenticationMethods).
# The change is Yggdrasil's own file in sshd_config.d (or, when sshd_config
# doesn't include that folder, the top of sshd_config, the file as it was kept
# beside it). sshd -t checks it and sshd -T reads it back before sshd reloads;
# if either says no, it's undone. Match blocks are left as they are.
#
# Exit codes: 0 done, or nothing to do; 2 sshd's settings can't be read;
# 3 sshd rejected the change; 4 another setting keeps passwords on; 5 it would
# lock accounts out; 6 logins need a password as well as a key.
#
# Tests point it elsewhere: SSHD (the program), SSHD_CONFIG, SSHD_DROPINS,
# SSHD_HOSTKEY (sshd -h, so sshd runs without root), SSHD_RELOAD (a command),
# PASSWD_FILE and SHADOW_FILE.

mode=${1:-check}
keyless=${2:-stop}
conf=${SSHD_CONFIG:-/etc/ssh/sshd_config}
dir=${SSHD_DROPINS:-/etc/ssh/sshd_config.d}
dropin=$dir/00-yggdrasil-passwords.conf
backup=$conf.yggdrasil-passwords-before
sshd=${SSHD:-$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)}
passwd=${PASSWD_FILE:-/etc/passwd}
shadow=${SHADOW_FILE:-/etc/shadow}
mark='# Added by Yggdrasil: SSH logins with a key only, never a password.'

# sshd's settings as it uses them; and its check of the files.
sshd_run() {
  if [ -n "${SSHD_HOSTKEY:-}" ]; then "$sshd" "$1" -f "$conf" -h "$SSHD_HOSTKEY"; else "$sshd" "$1" -f "$conf"; fi
}
read_settings() {
  if ! all=$(sshd_run -T 2>&1); then
    echo "sshd's settings can't be read: $(printf '%s\n' "$all" | tail -n 1)" >&2
    exit 2
  fi
  # Keywords in any case: newer OpenSSH (10.6) prints them capitalised.
  value() { printf '%s\n' "$all" | awk -v k="$1" 'tolower($1) == k { $1 = ""; sub(/^ +/, ""); print; exit }'; }
  password=$(value passwordauthentication)
  # Never "off" from a value it didn't find.
  if [ -z "$password" ]; then
    echo "sshd's settings don't say PasswordAuthentication, so whether password logins are on can't be told." >&2
    exit 2
  fi
  kbd_name=KbdInteractiveAuthentication
  kbd=$(value kbdinteractiveauthentication)
  if [ -z "$kbd" ]; then
    # Older OpenSSH's name for it.
    kbd_name=ChallengeResponseAuthentication
    kbd=$(value challengeresponseauthentication)
  fi
  pam=$(value usepam)
}

# Whether password logins are on: PasswordAuthentication, or keyboard-
# interactive with PAM (which asks for the password).
on() {
  [ "$password" = yes ] || { [ "$kbd" = yes ] && [ "$pam" != no ]; }
}

# The first line that sets a setting as sshd reads its files (the drop-ins
# first, as an Include at the top of sshd_config reads them), outside Match
# blocks: "file:number:line". A commented-out line sets nothing.
first_line() {
  for f in "$dir"/*.conf "$conf"; do
    [ -r "$f" ] || continue
    awk -v k="$1" -v f="$f" '
      { lower = tolower($0) }
      lower ~ /^[ \t]*match([ \t]|$)/ { inmatch = 1 }
      !inmatch && lower ~ ("^[ \t]*" k "([ \t]|=)") { print f ":" FNR ":" $0; found = 1; exit }
      END { exit !found }' "$f" && return 0
  done
  return 1
}

# Why a setting is yes: the line that says so, or OpenSSH's default (which a
# commented-out line doesn't change).
why_yes() {
  if where=$(first_line "$1"); then
    rest=${where#*:}
    case "$(printf '%s' "${rest#*:}" | tr 'A-Z' 'a-z')" in
      *yes*) echo "$2 yes in ${where%%:*}, line ${rest%%:*}" ;;
      *) echo "$2 yes" ;;
    esac
  elif cat "$dir"/*.conf "$conf" 2>/dev/null | grep -Eqi "^[[:space:]]*#[[:space:]]*$2([[:space:]]|=)"; then
    echo "$2 left at OpenSSH's default, yes, as a commented-out line sets nothing"
  else
    echo "$2 left at OpenSSH's default, yes"
  fi
}
explain() {
  why=""
  [ "$password" = yes ] && why=$(why_yes passwordauthentication PasswordAuthentication)
  if [ "$kbd" = yes ] && [ "$pam" != no ]; then
    k="$(why_yes "$(printf '%s' "$kbd_name" | tr 'A-Z' 'a-z')" "$kbd_name"), with PAM asking for the password"
    why=${why:+$why; }$k
  fi
  echo "$why"
}

# Accounts that sign in with a password and have no SSH key: off would leave
# them without SSH access. Keys from an AuthorizedKeysCommand can't be seen
# (keys_unseen), so then it lists none.
keyless_accounts() {
  [ "$keys_unseen" = yes ] && return 0
  files=$(value authorizedkeysfile)
  root_login=$(value permitrootlogin)
  awk -F: '$2 != "" && $2 !~ /^[!*]/ { print $1 }' "$shadow" 2>/dev/null | while read -r name; do
    home=$(awk -F: -v n="$name" '$1 == n { print $6; exit }' "$passwd")
    shell=$(awk -F: -v n="$name" '$1 == n { print $7; exit }' "$passwd")
    case "$shell" in ''|*/nologin|*/false|*/sync|*/shutdown|*/halt) continue ;; esac
    # Root already signs in with a key only unless PermitRootLogin is yes.
    [ "$name" = root ] && [ "$root_login" != yes ] && continue
    has=no
    for f in $files; do
      f=$(printf '%s' "$f" | sed -e "s|%h|$home|g" -e "s|%u|$name|g" -e 's|%%|%|g')
      case "$f" in /*) ;; *) f=$home/$f ;; esac
      if [ -f "$f" ] && grep -qv '^[[:space:]]*\(#.*\)\{0,1\}$' "$f"; then has=yes; break; fi
    done
    [ "$has" = yes ] || printf '%s\n' "$name"
  done
}

# Whether every way in needs a password (AuthenticationMethods): then off
# would lock everyone out.
password_needed() {
  methods=$(value authenticationmethods)
  case "$methods" in any|'') return 1 ;; esac
  for alt in $methods; do
    case ",$alt," in *,password,*|*,keyboard-interactive*) ;; *) return 1 ;; esac
  done
  return 0
}

apply() {
  if [ -d "$dir" ] && grep -Eqi '^[[:space:]]*Include[[:space:]].*sshd_config\.d/' "$conf"; then
    printf '%s\n' "$mark" '# Delete this file and reload sshd to undo.' 'PasswordAuthentication no' "$kbd_name no" > "$dropin" || return 1
    chmod 600 "$dropin"
    where=$dropin
  else
    cp -p "$conf" "$backup" || return 1
    { printf '%s\n' "$mark" "# The file as it was is $backup." 'PasswordAuthentication no' "$kbd_name no"; cat "$backup"; } > "$conf.yggdrasil-new" || return 1
    chmod 600 "$conf.yggdrasil-new"
    mv -f "$conf.yggdrasil-new" "$conf" || return 1
    where=$conf
  fi
  if command -v restorecon >/dev/null 2>&1; then restorecon "$where" >/dev/null 2>&1 || true; fi
}
undo() {
  rm -f "$dropin"
  if [ -f "$backup" ] && head -n 1 "$conf" | grep -qF "$mark"; then mv -f "$backup" "$conf"; fi
}
reload() {
  if [ -n "${SSHD_RELOAD:-}" ]; then sh -c "$SSHD_RELOAD"; return; fi
  systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || { [ -f /run/sshd.pid ] && kill -HUP "$(cat /run/sshd.pid)"; } || true
}
listed() {
  printf '%s\n' "$1" | paste -sd, - | sed 's/,/, /g'
}

read_settings
if ! on; then
  echo "Password logins are off already (PasswordAuthentication $password): only keys sign in."
  exit 0
fi
why=$(explain)
keys_unseen=no
case "$(value authorizedkeyscommand)" in ''|none) ;; *) keys_unseen=yes ;; esac
locked=$(keyless_accounts)

if [ "$mode" = check ]; then
  if password_needed; then
    echo "Password logins are on ($why), and every login needs a password too (AuthenticationMethods $methods): turning them off would lock everyone out, so it won't."
  elif [ "$keys_unseen" = yes ]; then
    echo "Password logins are on ($why). SSH keys come from AuthorizedKeysCommand, so whether everyone who signs in with a password has one can't be checked: turning them off needs you to choose to go ahead anyway."
  elif [ -n "$locked" ]; then
    echo "Password logins are on ($why). Turning them off would leave these accounts without SSH access, as they have no key: $(listed "$locked")."
  else
    echo "Password logins are on ($why). Turning them off locks nobody out: every account that signs in with a password has an SSH key."
  fi
  exit 0
fi

if password_needed; then
  echo "Not turned off: every login needs a password as well as a key (AuthenticationMethods $methods), so nobody could sign in." >&2
  exit 6
fi
if [ "$keys_unseen" = yes ] && [ "$keyless" != anyway ]; then
  echo "Not turned off: SSH keys come from AuthorizedKeysCommand, so whether everyone who signs in with a password has one can't be checked. Choose to turn passwords off anyway to go ahead." >&2
  exit 5
fi
if [ -n "$locked" ] && [ "$keyless" != anyway ]; then
  echo "Not turned off: these accounts sign in with a password and have no SSH key, so they'd lose SSH access: $(listed "$locked"). Give them a key first, or choose to turn passwords off anyway." >&2
  exit 5
fi
if [ -f "$dropin" ] || head -n 1 "$conf" | grep -qF "$mark"; then
  echo "Not turned off: Yggdrasil's setting is there already, but another keeps them on ($why)." >&2
  exit 4
fi
apply || { undo; echo "Couldn't write sshd's settings, so nothing was changed." >&2; exit 3; }
if ! err=$(sshd_run -t 2>&1); then
  undo
  echo "sshd rejected the change ($(printf '%s\n' "$err" | tail -n 1)), so it was undone." >&2
  exit 3
fi
was=$why
read_settings
if on; then
  still=$(explain)
  undo
  echo "Another setting keeps password logins on ($still), so the change was undone." >&2
  exit 4
fi
reload
if [ -n "$locked" ]; then
  echo "Turned password logins off in $where, and reloaded sshd; they were on ($was). These accounts have no SSH key, so they can't sign in over SSH now: $(listed "$locked")."
else
  echo "Turned password logins off in $where, and reloaded sshd; they were on ($was)."
fi
