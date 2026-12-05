#!/bin/sh
set -eu

bin=$1
for check in idVendor:1155 idProduct:22352 bcdUSB:512 bcdDevice:512 bMaxPacketSize0:64 \
    bDeviceClass:0 bDeviceSubClass:0 bDeviceProtocol:0 bmAttributes:192 MaxPower:100 \
    report_length:64 subclass:0 protocol:0 interval:1 max_speed:full-speed; do
    attr=${check%%:*}
    expected=${check#*:}
    actual=$("$bin" --usb "$attr")
    [ "$actual" = "$expected" ] || { printf 'Mismatched %s: %s\n' "$attr" "$actual" >&2; exit 1; }
done
[ "$("$bin" --usb manufacturer)" = "STMicroelectronics" ]
[ "$("$bin" --usb product)" = "STM32 Custom Human interface" ]
descriptor="$("$bin" --usb report_desc | od -An -v -tx1 | tr -d '[:space:]')"
[ "$descriptor" = 0600ff0901a1010902150026ff007508954081020903150026ff00750895409102c0 ]
printf '%s\n' "PASS USB Gadget attributes exported by the native executable"
