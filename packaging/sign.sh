#!/bin/sh
# Выполняется на машине сборки после ./build.sh.
set -eu
if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
    echo "Использование: $0 <файл закрытого ключа Ed25519>" >&2
    exit 1
fi
root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
sums="$root/dist/SHA256SUMS"
tmp=$(mktemp "$root/dist/.signature.XXXXXX")
trap 'rm -f "$tmp"' EXIT
openssl pkeyutl -sign -rawin -inkey "$1" -in "$sums" -out "$tmp"
[ "$(wc -c < "$tmp")" -eq 64 ]
openssl pkeyutl -verify -rawin -pubin -inkey "$root/release.pub" -in "$sums" -sigfile "$tmp"
mv "$tmp" "$sums.sig"
