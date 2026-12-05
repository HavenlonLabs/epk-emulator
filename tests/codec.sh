#!/bin/sh
set -eu

hdc=$1
shift
scratch=$(mktemp -d "${TMPDIR:-/tmp}/epk-codec.XXXXXXXX")
trap 'cd /; rm -rf "$scratch"' EXIT
codec=internal/adapter/epk/protocol
mkdir -p "$scratch/$codec"
for source in "$hdc/$codec/"*.go; do
    case "$source" in
        *_test.go) ;;
        *) cp "$source" "$scratch/$codec/" ;;
    esac
done
cp include/*.h src/device/device.h tests/codec.go "$@" "$scratch/"
{
    printf 'module epk-codec-check\n\n'
    awk '/^go / { print; exit }' "$hdc/go.mod"
} > "$scratch/go.mod"

printf 'OFFLINE — full EPK device with HDC codec at %s\n' \
    "$(GIT_OPTIONAL_LOCKS=0 git -C "$hdc" rev-parse HEAD)"
cd "$scratch"
GOWORK=off CGO_ENABLED=1 go run -mod=readonly .
