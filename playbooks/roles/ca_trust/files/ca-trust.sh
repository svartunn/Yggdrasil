# Adds Yggdrasil's CA to the host's trusted certificates, where its system
# looks. The trust-yggdrasil-ca playbook streams it in, run as root:
#
#   sh -s -- check|add "<the CA's certificate, PEM>" < ca-trust.sh
#
# Fedora, RHEL and their kin: /etc/pki/ca-trust/source/anchors, then
# update-ca-trust extract. Debian, Ubuntu, Alpine:
# /usr/local/share/ca-certificates, then update-ca-certificates. The file is
# yggdrasil-ca.crt either way; nothing else is touched. Afterwards openssl must
# verify the CA from the system's store, or it says so and fails. check says
# what add would do.
#
# It prints one report; it starts "Trusted" or "Added" when it changed
# something. Exit codes: 0 done, or nothing to do; 3 it didn't take.
#
# Tests point it elsewhere: CA_TRUST_DIR (the folder), CA_TRUST_UPDATE (the
# command that rebuilds the store) and CA_TRUST_VERIFY (a command checking the
# file is trusted; the file is its argument).

mode=${1:-check}
pem=$2

case $pem in
  "-----BEGIN CERTIFICATE-----"*"-----END CERTIFICATE-----"*) ;;
  *) echo "That isn't a certificate: has the CA been made (yggdrasil ca)?" >&2; exit 3 ;;
esac

if [ -n "${CA_TRUST_DIR:-}" ]; then
  dir=$CA_TRUST_DIR
  update=${CA_TRUST_UPDATE:-true}
elif command -v update-ca-trust >/dev/null 2>&1; then
  dir=/etc/pki/ca-trust/source/anchors
  update="update-ca-trust extract"
elif command -v update-ca-certificates >/dev/null 2>&1; then
  dir=/usr/local/share/ca-certificates
  update=update-ca-certificates
else
  echo "Neither update-ca-trust nor update-ca-certificates is here, so the CA wasn't added: add it to this system's trust by hand."
  exit 0
fi
file=$dir/yggdrasil-ca.crt

if [ -f "$file" ] && [ "$(cat "$file")" = "$(printf '%s\n' "$pem")" ]; then
  echo "Trusted already: $file."
  exit 0
fi
if [ "$mode" = check ]; then
  echo "Dry run: would add the CA to $file and run $update."
  exit 0
fi

# The last thing a command said, or that it said nothing.
last() { printf '%s\n' "$1" | grep . | tail -n 1 | grep . || echo "it gave no reason"; }

mkdir -p "$dir" || exit 3
umask 022
printf '%s\n' "$pem" > "$file.new" && mv "$file.new" "$file" || { echo "Couldn't write $file." >&2; exit 3; }
if ! out=$(sh -c "$update" 2>&1); then
  echo "Added the CA to $file, but $update failed: $(last "$out")" >&2
  exit 3
fi
if ! out=$(sh -c "${CA_TRUST_VERIFY:-openssl verify}"' "$1"' sh "$file" 2>&1); then
  echo "Added the CA to $file and ran $update, but openssl doesn't trust it yet: $(last "$out")" >&2
  exit 3
fi
echo "Trusted: added the CA to $file and ran $update; openssl verifies it now."
