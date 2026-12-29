#!/bin/sh
set -eu
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOOS=linux GOARM64=v8.0 GOMIPS=softfloat
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off GOFLAGS=''

mkdir -p dist
tmp=$(mktemp -d dist/.build.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

for GOARCH in arm64 mips mipsle; do
    export GOARCH
    # web/* в go:embed захватывает также случайные файлы, например копии настроек.
    assets=$(go list -f '{{range .EmbedFiles}}{{println .}}{{end}}' .)
    if [ "$assets" != 'VERSION
release.pub
web/alps.svg
web/app.js
web/index.html
web/mark.svg
web/style.css' ]; then
        echo 'Неожиданный набор встроенных файлов. Проверьте VERSION, release.pub, web/ и build.sh.' >&2
        exit 1
    fi
    go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$tmp/$GOARCH" .
done
python3 packaging/ipk.py "$tmp"
