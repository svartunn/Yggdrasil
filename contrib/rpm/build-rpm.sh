#!/usr/bin/env bash
# Builds Yggdrasil's RPMs into target/rpm/ (docs/remote-access.md):
#   yggdrasil         the command line, for devices and the server
#   yggdrasil-server  the service, for a server of its own
#   yggdrasil-gui     the window, with its menu entry, for devices
#
# Run it on Fedora, from anywhere in the repository. It builds the programs with
# cargo here, then packages them with rpmbuild: this machine's if it has one,
# otherwise in a container (podman) of this machine's Fedora release, so the
# packages ask for the system they were built on.
#
#   contrib/rpm/build-rpm.sh
set -euo pipefail

root=$(cd "$(dirname "$(readlink -f "$0")")/../.." && pwd)
here=$root/contrib/rpm
out=$root/target/rpm
cd "$root"

# shellcheck disable=SC1091
fedora=$(. /etc/os-release && [ "${ID-}" = fedora ] && echo "${VERSION_ID-}") ||
    { echo "build-rpm.sh: run it on Fedora (the packages are for the system they're built on)" >&2; exit 1; }

echo "== Programs (cargo build --release)"
cargo build --release --locked -q -p ygg-service -p yggdrasil -p ygg-ui
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
build=$(target/release/yggdrasild --version | sed -n 's/.*(build \([0-9a-f]*\)).*/\1/p')
[ -n "$version" ] && [ -n "$build" ] || { echo "build-rpm.sh: couldn't read the version or the build" >&2; exit 1; }
# Each build sorts after the last; its build ID is the one the Status page shows.
release=1.$(date -u +%Y%m%d%H%M).$build

echo "== Sources for $version-$release"
top=$out/rpmbuild
rm -rf "$top" && mkdir -p "$top/SOURCES" "$top/SPECS"
rm -f "$out"/*.rpm
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/yggdrasil-$version/bin"
for p in yggdrasil yggdrasild yggdrasil-inventory yggdrasil-gui; do
    install -m 0755 "target/release/$p" "$stage/yggdrasil-$version/bin/$p"
done
# Yggdrasil's own playbooks, without hidden files (editor and check leftovers).
tar -C "$root" --exclude='.*' -cf - playbooks | tar -C "$stage/yggdrasil-$version" -xf -
tar -C "$stage" -czf "$top/SOURCES/yggdrasil-$version.tar.gz" "yggdrasil-$version"
cp "$here"/{yggdrasild.service,server.env,yggdrasil.sysusers,yggdrasil.tmpfiles,45-yggdrasil.conf,yggdrasil.cil,yggdrasil-admin} "$top/SOURCES/"
# The window's menu entry and icon, checked here if this machine can.
if command -v desktop-file-validate >/dev/null; then desktop-file-validate "$root/contrib/desktop/yggdrasil.desktop"; fi
cp "$root/contrib/desktop/yggdrasil.desktop" "$root/crates/ygg-ui/assets/yggdrasil.svg" "$top/SOURCES/"
cp "$here/yggdrasil.spec" "$top/SPECS/"

defines=(--define "ygg_version $version" --define "ygg_release $release")
if command -v rpmbuild >/dev/null; then
    echo "== rpmbuild"
    rpmbuild -bb --quiet --define "_topdir $top" "${defines[@]}" "$top/SPECS/yggdrasil.spec"
else
    image=localhost/yggdrasil-rpmbuild:$fedora
    if ! podman image exists "$image"; then
        echo "== A Fedora $fedora image with rpmbuild ($image, made once)"
        mkdir "$stage/image"
        printf 'FROM registry.fedoraproject.org/fedora:%s\nRUN dnf -y -q install rpm-build systemd-rpm-macros && dnf clean all\n' "$fedora" \
            >"$stage/image/Containerfile"
        podman build -q -t "$image" "$stage/image" >"$stage/image.log" 2>&1 || { cat "$stage/image.log" >&2; exit 1; }
    fi
    echo "== rpmbuild (in $image, no network)"
    podman run --rm --network=none -v "$top:/rpmbuild:Z" "$image" \
        rpmbuild -bb --quiet --define "_topdir /rpmbuild" "${defines[@]}" /rpmbuild/SPECS/yggdrasil.spec
fi

find "$top/RPMS" -name '*.rpm' -exec mv -t "$out" {} +
rm -rf "$top"
# A container labels what it's given for itself alone; give the packages back
# the label files here usually have.
if command -v restorecon >/dev/null; then restorecon -F "$out"/*.rpm 2>/dev/null || :; fi
echo "== Built"
(cd "$out" && sha256sum ./*.rpm)
echo
echo "On the server, as root:   dnf install ./yggdrasil-[0-9]*.rpm ./yggdrasil-server-*.rpm   (dnf upgrade to update)"
echo "On a desktop, as root:    dnf install ./yggdrasil-[0-9]*.rpm ./yggdrasil-gui-*.rpm"
