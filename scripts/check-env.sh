#!/bin/sh
set -eu

[ "$(uname -s)" = Linux ] || { printf '%s\n' "USB Gadget deployment requires Linux" >&2; exit 1; }
status=0
for cmd in cc make pkg-config modprobe flock mountpoint stat; do
    if ! command -v "$cmd" >/dev/null; then printf 'Missing %s\n' "$cmd" >&2; status=1; fi
done
if pkg-config --atleast-version=3.0 libcrypto; then
    printf 'OpenSSL libcrypto %s\n' "$(pkg-config --modversion libcrypto)"
else
    printf '%s\n' "OpenSSL 3.x development package is required" >&2
    status=1
fi
if [ -r /proc/device-tree/model ]; then
    printf 'Board: '
    tr -d '\000' < /proc/device-tree/model
    printf '\n'
fi
set -- /sys/class/udc/*
if [ ! -e "$1" ]; then
    printf '%s\n' "No UDC. Check the dwc2 peripheral overlay, boot mode and cable routing." >&2
    status=1
else
    for path do
        printf 'UDC %s: %s\n' "${path##*/}" "$(cat "$path/state")"
    done
fi
if mountpoint -q /sys/kernel/config; then
    printf '%s\n' "ConfigFS is mounted"
else
    printf '%s\n' "ConfigFS is unmounted. The registration script mounts it."
fi
if [ -c /dev/hidg0 ]; then
    printf '%s\n' "/dev/hidg0 already exists. Registration verifies function ownership."
fi
exit "$status"
