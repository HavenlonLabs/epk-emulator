#!/bin/sh
set -eu

runtime=/run/havenlon-epk-emulator-s02
configfs=/sys/kernel/config
gadget=$configfs/usb_gadget/havenlon_epk_s02
config=$gadget/configs/c.1
function=$gadget/functions/hid.epk
state=${EPK_STATE_DIR:-/var/lib/havenlon-epk-emulator-s02}
child=

fail() { printf '%s\n' "$*" >&2; exit 1; }

process_start() {
    # Fields after the final ')' start with field 3 (state).
    awk '{ sub(/^.*\) /, ""); print $20 }' "/proc/$1/stat" 2>/dev/null
}

active_pid() {
    [ -f "$runtime/owner" ] || return 1
    read -r pid started < "$runtime/owner" || return 1
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    [ "$pid" -gt 1 ] || return 1
    current=$(process_start "$pid") || return 1
    [ -n "$current" ] && [ "$current" = "$started" ] || return 1
    printf '%s\n' "$pid"
}

remove_dir() {
    [ ! -d "$1" ] || rmdir -- "$1"
}

detach() {
    [ -d "$gadget" ] || return 0
    if [ -f "$gadget/UDC" ]; then
        bound=$(cat "$gadget/UDC") || return 1
        if [ -n "$bound" ]; then
            printf '\n' > "$gadget/UDC" || return 1
        fi
    fi
    if [ -L "$config/hid.epk" ]; then
        rm -- "$config/hid.epk" || return 1
    fi
    remove_dir "$function" &&
        remove_dir "$config/strings/0x409" &&
        remove_dir "$config" &&
        remove_dir "$gadget/strings/0x409" &&
        remove_dir "$gadget"
}

cleanup() {
    result=$?
    trap - EXIT
    trap '' INT TERM HUP
    if [ -n "$child" ]; then
        if kill -0 "$child" 2>/dev/null; then
            kill -TERM "$child" 2>/dev/null || true
        fi
        wait "$child" 2>/dev/null || true
    fi
    if ! detach; then
        printf 'USB Gadget cleanup failed at %s\n' "$gadget" >&2
        result=1
    fi
    if ! rm -f -- "$runtime/owner" "$runtime/owner.new"; then result=1; fi
    exit "$result"
}

pick_udc() {
    # Do not guess when there is more than one UDC.
    if [ -n "${EPK_UDC:-}" ]; then
        udc=$EPK_UDC
    else
        set -- /sys/class/udc/*
        [ "$#" -eq 1 ] && [ -e "$1" ] || fail "Expected one UDC. Check dwc2 or select EPK_UDC."
        udc=${1##*/}
    fi
    case "$udc" in ''|*[!A-Za-z0-9_.:-]*|.|..) fail "Invalid UDC name" ;; esac
    [ -r "/sys/class/udc/$udc/state" ] || fail "UDC is unavailable: $udc"
}

write_property() {
    "$bin" --usb "$2" > "$1/$2"
}

register() {
    modprobe dwc2
    modprobe libcomposite
    if ! mountpoint -q "$configfs"; then mount -t configfs configfs "$configfs"; fi
    [ -d "$configfs/usb_gadget" ] || fail "USB Gadget ConfigFS unavailable"
    pick_udc
    detach || fail "Could not remove stale gadget"
    if [ ! -e "$state" ]; then mkdir -m 700 -- "$state"; fi
    usb_serial=$("$bin" --serial "$state")

    mkdir -- "$gadget"
    for attr in idVendor idProduct bcdDevice bcdUSB bMaxPacketSize0 bDeviceClass bDeviceSubClass bDeviceProtocol max_speed; do
        write_property "$gadget" "$attr"
    done
    mkdir -- "$gadget/strings/0x409"
    write_property "$gadget/strings/0x409" manufacturer
    write_property "$gadget/strings/0x409" product
    printf '%s\n' "$usb_serial" > "$gadget/strings/0x409/serialnumber"

    mkdir -- "$config"
    write_property "$config" bmAttributes
    write_property "$config" MaxPower
    mkdir -- "$function"
    for attr in subclass protocol report_length report_desc; do write_property "$function" "$attr"; done
    if [ -f "$function/interval" ]; then write_property "$function" interval; fi
    if [ -f "$function/no_out_endpoint" ]; then
        printf '%s\n' "$no_out" > "$function/no_out_endpoint"
    elif [ "$no_out" -eq 1 ]; then
        fail "Kernel HID function lacks no_out_endpoint"
    fi
    ln -s -- "$function" "$config/hid.epk"
    printf '%s\n' "$udc" > "$gadget/UDC"
    [ "$(cat "$gadget/UDC")" = "$udc" ] || fail "UDC did not bind"

    dev=/dev/hidg0
    i=0
    while [ ! -c "$dev" ] && [ "$i" -lt 50 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    [ -c "$dev" ] && [ ! -L "$dev" ] || fail "Expected character device $dev"
    IFS=: read -r major minor < "$function/dev" || fail "Cannot determine the gadget device number"
    expected=$(printf '%x:%x' "$major" "$minor")
    actual=$(stat -c '%t:%T' -- "$dev")
    [ "$actual" = "$expected" ] || fail "$dev belongs to another HID function (expected $expected, found $actual)"
    printf 'Bound %s to %s, HID=%s, OUT=%s, USB serial=%s\n' "$gadget" "$udc" "$dev" "$mode" "$usb_serial"
}

[ "$(uname -s)" = Linux ] || fail "USB Gadget requires Linux"
[ "$(id -u)" -eq 0 ] || fail "USB Gadget registration requires root"
case "${1:-}" in run|stop) action=$1 ;; *) fail "Usage: $0 run BINARY | stop" ;; esac
command -v flock >/dev/null || fail "flock is required (util-linux)"
umask 077
if [ ! -d "$runtime" ]; then
    mkdir -m 700 -- "$runtime" 2>/dev/null || [ -d "$runtime" ] || fail "Cannot create $runtime"
fi
[ ! -L "$runtime" ] && [ "$(stat -c '%u:%a' -- "$runtime")" = "0:700" ] || fail "Unsafe runtime directory $runtime"
exec 8>"$runtime/control.lock"
flock -x 8
exec 9>"$runtime/run.lock"

if [ "$action" = stop ]; then
    if ! flock -n 9; then
        pid=$(active_pid) || fail "USB Gadget owner is not identifiable"
        if ! kill -TERM "$pid" 2>/dev/null && kill -0 "$pid" 2>/dev/null; then
            fail "Cannot signal USB Gadget owner $pid"
        fi
        flock -w 15 9 || fail "USB Gadget shutdown timed out"
    fi
    detach || fail "Cannot unregister USB Gadget"
    rm -f -- "$runtime/owner" "$runtime/owner.new"
    printf '%s\n' "EPK USB Gadget stopped"
    exit 0
fi

bin=${2:-}
[ -x "$bin" ] || fail "Run make as a normal user before sudo make run"
case "$state" in /*) ;; *) fail "EPK_STATE_DIR must be an absolute path" ;; esac
mode=${EPK_USB_OUT:-interrupt}
case "$mode" in interrupt) no_out=0 ;; control) no_out=1 ;; *) fail "EPK_USB_OUT must be interrupt or control" ;; esac
if ! flock -n 9; then
    active_pid >/dev/null || fail "USB Gadget is locked by an unidentified process"
    printf '%s\n' "EPK USB Gadget already running"
    exit 0
fi
trap cleanup EXIT
trap 'exit 0' INT TERM HUP
started=$(process_start "$$")
[ -n "$started" ] || fail "Cannot read supervisor identity"
printf '%s %s\n' "$$" "$started" > "$runtime/owner.new"
mv -f -- "$runtime/owner.new" "$runtime/owner"
flock -u 8
exec 8>&-

register
"$bin" --serve "$state" "$dev" "/sys/class/udc/$udc/state" "$$" 9>&- &
child=$!
result=0
wait "$child" || result=$?
child=
exit "$result"
