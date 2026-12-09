#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
output="build/output/zoraxy-multi.tar"
alpine="build/.cache/alpine-minirootfs-3.24.4-x86_64.tar.gz"
alpine_url="https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-minirootfs-3.24.4-x86_64.tar.gz"
alpine_sha="cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
go_bin="${ZORAXY_GO:-/usr/local/zoraxy-go-1.26.10/bin/go}"
cc_bin="${ZORAXY_CC:-musl-gcc}"

echo "[1/5] Kontroluji nastroje..."
for tool in "$go_bin" "$cc_bin" python3 curl tar sha256sum chroot mknod; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "CHYBA: chybi $tool. Pozadavky jsou v build/README.md." >&2
        exit 1
    fi
done
"$go_bin" version
mkdir -p build/.cache build/output
if [[ ! -f "$alpine" ]]; then
    echo "Stahuji oficialni Alpine 3.24..."
    curl -fL --retry 2 -o "$alpine.part" "$alpine_url"
    mv "$alpine.part" "$alpine"
fi
echo "$alpine_sha  $alpine" | sha256sum -c

tmp="$(mktemp -d /tmp/zoraxy-build.XXXXXXXX)"
trap 'rm -rf -- "$tmp"' EXIT
root="$tmp/rootfs"
mkdir -p "$root"
tar -xzf "$alpine" -C "$root"
cp /etc/resolv.conf "$root/etc/resolv.conf"
mknod -m 666 "$root/dev/null" c 1 3
mknod -m 666 "$root/dev/urandom" c 1 9

echo "[2/5] Instaluji Alpine balicky podle Dockerfile..."
if ! chroot "$root" /sbin/apk add --update --no-cache tzdata sudo netcat-openbsd libressl-dev openssh ca-certificates >"$tmp/apk.log" 2>&1; then
    cat "$tmp/apk.log"
    # WSL 1 strips sudo's setuid bit; the archive writer restores it.
    if [[ "$(grep -c '^WARNING: sudo-.*failed to preserve usr/bin/sudo: permission$' "$tmp/apk.log" || true)" != 1 ]] ||
       ! grep -q '^1 error;' "$tmp/apk.log" ||
       grep '^WARNING:' "$tmp/apk.log" | grep -qv '^WARNING: sudo-.*failed to preserve usr/bin/sudo: permission$' ||
       grep -q '^ERROR:' "$tmp/apk.log"; then
        echo "CHYBA: instalace Alpine balicku selhala." >&2
        exit 1
    fi
    chroot "$root" /sbin/apk info --installed tzdata sudo netcat-openbsd libressl-dev openssh ca-certificates
    chroot "$root" /sbin/apk audit --system
    echo "WSL 1: setuid bit sudo bude obnoven v image."
else
    cat "$tmp/apk.log"
fi

export GOOS=linux GOARCH=amd64 CGO_ENABLED=1 CC="$cc_bin" GOTOOLCHAIN=local
echo "[3/5] Kompiluji Zoraxy..."
(
    cd src
    "$go_bin" build -buildvcs=false -o "$root/usr/local/bin/zoraxy" .
)
echo "[4/5] Kompiluji entrypoint..."
"$go_bin" build -o "$root/usr/local/bin/zoraxy-entrypoint" docker/entrypoint.go
chmod 755 "$root/usr/local/bin/zoraxy" "$root/usr/local/bin/zoraxy-entrypoint"
mkdir -p "$root/opt/zoraxy/config" "$root/opt/zoraxy/plugin"
rm -f -- "$root/etc/resolv.conf" "$root/dev/null" "$root/dev/urandom" "$root/sbin/apk"

echo "[5/5] Vytvarim archiv kompatibilni s docker load..."
python3 build/image-archive.py "$root" "$output"
echo "Vysledek: $output"
