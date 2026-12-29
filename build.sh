#!/bin/sh
set -eu
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v8.0
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOFLAGS=''

# web/* в go:embed захватывает также случайные файлы, например копии настроек.
assets=$(go list -f '{{range .EmbedFiles}}{{println .}}{{end}}' .)
if [ "$assets" != 'web/alps.svg
web/app.js
web/index.html
web/mark.svg
web/style.css' ]; then
    echo 'Неожиданный набор встроенных файлов. Проверьте web/ и build.sh.' >&2
    exit 1
fi

mkdir -p dist
tmp=$(mktemp -d dist/.build.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$tmp/blanc-xkeen" .
python3 packaging/ipk.py "$tmp/blanc-xkeen"
