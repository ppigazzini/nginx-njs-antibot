#!/usr/bin/env bash
#
# Unpack nginx and its njs module from nginx.org's packages for this Ubuntu
# release, without installing them, so the nginx lane runs under the njs
# nginx.org ships.
#
# Usage:
#   ./test/nginx/nginx-org.sh CHANNEL NGINX_VERSION NJS_VERSION PREFIX
#   ./test/nginx/nginx-org.sh mainline 1.31.11 1.0.2 /tmp/nginx-org
#
# CHANNEL is mainline or stable. The lane then runs with
#   PATH=PREFIX/root/usr/sbin:$PATH \
#   NGINX_MODULES=PREFIX/root/usr/lib/nginx/modules ./test/nginx/check.sh
#
# The keyring holds only the signing keys
# https://nginx.org/en/linux_packages.html lists. The release index is
# checked against them, the package list against the index, and each package
# against the list; any mismatch stops the script. Needs curl, gpg, gzip,
# dpkg and dpkg-deb.
set -euo pipefail

readonly CHANNEL=${1:?channel: mainline or stable}
readonly NGINX_VERSION=${2:?nginx version, such as 1.31.11}
readonly NJS_VERSION=${3:?njs version, such as 1.0.2}
readonly PREFIX=${4:?prefix to unpack into}

readonly KEYS="8540A6F18833A80E9C1653A42FD21310B49F6B46
573BFD6B3D8FBC641079A6ABABF5BD827BD9BF62
9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3"

case "$CHANNEL" in
    mainline) base=https://nginx.org/packages/mainline/ubuntu ;;
    stable) base=https://nginx.org/packages/ubuntu ;;
    *)
        echo "channel '$CHANNEL' is not mainline or stable" >&2
        exit 2
        ;;
esac
codename=$(sed -n 's/^VERSION_CODENAME=//p' /etc/os-release)
arch=$(dpkg --print-architecture)
readonly codename arch

die() {
    echo "nginx-org.sh: $*" >&2
    exit 1
}

mkdir -p "$PREFIX/dl" "$PREFIX/gnupg" "$PREFIX/root"
chmod 700 "$PREFIX/gnupg"
gpg() { command gpg --homedir "$PREFIX/gnupg" --batch --quiet "$@"; }
cd "$PREFIX/dl"

curl -fsSL -o nginx_signing.key https://nginx.org/keys/nginx_signing.key
gpg --import nginx_signing.key
fingerprints=$(gpg --with-colons --fingerprint | awk -F: '$1 == "fpr" { print $10 }')
[ -n "$fingerprints" ] || die "nginx_signing.key holds no key"
while read -r fpr; do
    grep -qxF -- "$fpr" <<<"$KEYS" || die "nginx_signing.key holds an unlisted key $fpr"
done <<<"$fingerprints"

# Decrypting a clearsigned file writes the text the signature covers, so
# nothing outside the signature is read below.
curl -fsSL -o InRelease "$base/dists/$codename/InRelease"
gpg --yes --status-fd 3 --output Release --decrypt InRelease 3>status 2>/dev/null \
    || die "InRelease for $codename does not verify"
grep -q '^\[GNUPG:\] VALIDSIG ' status || die "InRelease carries no valid signature"

# gpg writes the signed text with CRLF line ends.
list=nginx/binary-$arch/Packages.gz
want=$(tr -d '\r' <Release | awk -v path="$list" '
    /^SHA256:/ { inside = 1; next }
    /^[^ ]/    { inside = 0 }
    inside && $3 == path { print $1 }')
[ -n "$want" ] || die "Release names no SHA-256 for $list"
curl -fsSL -o Packages.gz "$base/dists/$codename/$list"
echo "$want  Packages.gz" | sha256sum -c --quiet - || die "Packages.gz does not match Release"
gzip -dc Packages.gz > Packages

# Prints "Filename SHA256" for one package at one version.
entry() {
    awk -v pkg="$1" -v ver="$2" '
        /^Package: / { p = $2 }
        /^Version: / { v = $2 }
        /^Filename: / { f = $2 }
        /^SHA256: /   { s = $2 }
        /^$/ { if (p == pkg && v == ver) print f, s; p = v = f = s = "" }
        END  { if (p == pkg && v == ver) print f, s }' Packages
}

newest() {
    awk -v pkg="$1" '/^Package: / { p = $2 } /^Version: / && p == pkg { print $2 }' Packages \
        | sort -V | tail -1
}

for pkg in nginx nginx-module-njs; do
    if [ "$pkg" = nginx ]; then
        version=$NGINX_VERSION-1~$codename
    else
        version=$NGINX_VERSION+$NJS_VERSION-1~$codename
    fi
    read -r file sum <<<"$(entry "$pkg" "$version")" || true
    [ -n "${file:-}" ] || die "$CHANNEL has no $pkg $version for $codename"
    curl -fsSL -o "$pkg.deb" "$base/$file"
    echo "$sum  $pkg.deb" | sha256sum -c --quiet - || die "$pkg.deb does not match Packages"
    dpkg-deb -x "$pkg.deb" "$PREFIX/root"
    echo "  $pkg $version"
    latest=$(newest "$pkg")
    if [ "$latest" != "$version" ]; then
        echo "  the newest $pkg in $CHANNEL for $codename is $latest"
        if [ "${GITHUB_ACTIONS:-}" = true ]; then
            echo "::warning::nginx.org $CHANNEL has $pkg $latest; the lane runs $version"
        fi
    fi
done
"$PREFIX/root/usr/sbin/nginx" -v
