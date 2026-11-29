#!/bin/sh
# wolfOTA-Core on FRDM-MCXN947 (board on MCU-Link, Ethernet on this Mac's
# LAN): enrollment with attestation evidence on hardware.
#
#  1. factory-fresh device, DeviceID not registered yet: refused; the
#     console shows the DeviceID certificate
#  2. the manufacturer registers it (from the console): the device enrolls
#  3. the next power-on derives the same device key Dev_F1 and finds its
#     certificate (kept by the secure side across the reset)
#  4. a correctly signed but unregistered build (no reference value) on the
#     same device is refused
# Updates (design 10.7), after the operator registered v2:
#  5. factory v1 again: enrolls
#  6. v2 downloaded (loaded into the update partition): pre-issuance over
#     mutual TLS with the v1 certificate, the installation scheduled
#  7. reset: wolfBoot installs v2, its new Dev_F1 has the pre-issued
#     certificate, no EST request, the update is confirmed
#  8. v3 (never registered) downloaded: pre-issuance refused, not scheduled
#
# Build first: scripts/build.sh (the EST server), device/hw/frdm-mcxn947/build.sh.
# Uses the running EST server's PKI and factory records (no "down -v": the
# board's trust anchor is that server's CA).
set -u
cd "$(dirname "$0")/.."
# the console may carry stray bytes (reset, probe): byte-wise text tools
export LC_ALL=C
HW=device/hw/frdm-mcxn947
B=build/mcxn
DEV=MCXN947:FRDM-MCXN947
NAME=frdm-mcxn947
PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  PASS: $*"; }
ng()   { FAIL=$((FAIL + 1)); echo "  FAIL: $*"; }
expect() { # expect <log> <pattern> <description>
    if grep -q -E "$2" "$1"; then ok "$3"; else ng "$3"; sed 's/^/    | /' "$1" | tail -25; fi
}
expect_not() { # expect_not <log> <pattern> <description>
    if grep -q -E "$2" "$1"; then ng "$3"; grep -E "$2" "$1" | sed 's/^/    | /'; else ok "$3"; fi
}
keyfp() { # the Dev_F1 fingerprint a power-on reported
    grep -o -E 'for Dev_F1 [0-9a-f]{16}' "$1" | tail -1 | cut -d' ' -f3
}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
COMPOSE="docker compose -f docker-compose.yml -f $HW/compose.yml"
# factory records in the shared volume (the device image has a shell)
factory() { docker run --rm -i -v wolfota-core_factory:/factory --entrypoint sh \
                wolfota-core-device:dev -c "$1"; }

# boot <log> <flash args...>: program, reset, capture the console until the
# application is done
boot() {
    log=$1; shift
    python3 $HW/uart.py --until '\[board\] o4d finished' 120 > "$log" &
    up=$!
    sleep 1
    LinkServer flash $DEV load "$@" > "$log.flash" 2>&1 || { cat "$log.flash"; }
    wait $up
    tr -cd '\11\12\40-\176' < "$log" > "$log.txt" && mv "$log.txt" "$log"
    sed 's/^/    /' "$log" | grep -E '^ +\[(board|net|o4d)\]'
}
est_log() { $COMPOSE logs --since "$1" est > "$2" 2>&1; }

[ -f $B/factory.bin ] || { echo "build first: $HW/build.sh" >&2; exit 1; }
$COMPOSE up -d est >/dev/null 2>&1
sleep 2
docker run --rm -v wolfota-core_trust:/t --entrypoint cat wolfota-core-device:dev /t/ca.crt \
    | cmp -s - $B/ca.crt || { echo "the EST server's CA changed: rebuild ($HW/build.sh)" >&2; exit 1; }
# the board's reference values (wolfBoot + o4d v1), not the device yet,
# not v2 yet
factory "mkdir -p /factory/devices && rm -f /factory/devices/$NAME.der /factory/refvals-$NAME-v2.json && cat > /factory/refvals-$NAME.json" \
    < $B/refvals-$NAME.json

echo "== 1. factory-fresh device, not registered: refused"
t=$(date -u +%Y-%m-%dT%H:%M:%SZ)
boot "$T/1.log" -e $B/factory.bin:0x0
expect "$T/1.log" 'EST /simpleenroll rejected' "device rejected"
est_log "$t" "$T/est1.log"
expect "$T/est1.log" 'DeviceID is not registered' "reason: DeviceID not registered"
sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$T/1.log" | tr -d '\r' > "$T/devid.pem"
if [ -s "$T/devid.pem" ]; then ok "DeviceID certificate on the console"
else ng "DeviceID certificate on the console"; fi

echo "== 2. registered by the manufacturer: enrolls"
python3 -c 'import base64,sys; b="".join(l for l in open(sys.argv[1]) if "-----" not in l); sys.stdout.buffer.write(base64.b64decode(b))' \
    "$T/devid.pem" | factory "cat > /factory/devices/$NAME.der"
t=$(date -u +%Y-%m-%dT%H:%M:%SZ)
boot "$T/2.log" $B/o4d_v1_signed.bin:0x60000
expect "$T/2.log" 'EST /simpleenroll: device certificate issued' "device certificate issued"
est_log "$t" "$T/est2.log"
expect "$T/est2.log" 'evidence OK' "EST server verified the evidence"
sed 's/^/    /' "$T/est2.log" | grep -E 'evidence OK|issued' | cut -c1-200

echo "== 3. next power-on: the same Dev_F1, enrolled"
boot "$T/3.log" $B/o4d_v1_signed.bin:0x60000
expect "$T/3.log" '\[o4d\] enrolled: device certificate' "certificate in PSA Protected Storage matches Dev_F1 derived again"

echo "== 4. correctly signed, unregistered firmware on the same device: refused"
t=$(date -u +%Y-%m-%dT%H:%M:%SZ)
boot "$T/4.log" -e $B/factory-unregistered.bin:0x0
expect "$T/4.log" 'Verifying signature\.\.\.done|Booting version: 0x2' "wolfBoot accepts the image (valid signature)"
expect "$T/4.log" 'EST /simpleenroll rejected' "device rejected"
est_log "$t" "$T/est4.log"
expect "$T/est4.log" 'image measurement [0-9a-f]+\.\.\. \(v2\) is not a reference value' \
    "reason: image measurement is not a reference value"

echo "== 5. the operator registers v2; factory v1 again: enrolls"
[ -f $B/update-v2.bin ] || { echo "rebuild: $HW/build.sh" >&2; exit 1; }
factory "cat > /factory/refvals-$NAME-v2.json" < $B/refvals-$NAME-v2.json
boot "$T/5.log" -e $B/factory.bin:0x0
expect "$T/5.log" 'EST /simpleenroll: device certificate issued' "v1 enrolled"
FP1=$(keyfp "$T/5.log")

echo "== 6. v2 downloaded: pre-issuance, then installation scheduled"
t=$(date -u +%Y-%m-%dT%H:%M:%SZ)
boot "$T/6.log" $B/update-v2.bin:0x120000
expect "$T/6.log" 'EST /simplereenroll \(mutual TLS with the current certificate\): certificate for Dev_F1. pre-issued' \
    "certificate for the v2 key pre-issued over mutual TLS"
expect "$T/6.log" 'update to v2 scheduled' "installation scheduled"
est_log "$t" "$T/est6.log"
expect "$T/est6.log" 'pre-issuance evidence OK .* running image v1 .* staged image v2' \
    "EST server verified v1's evidence and the staged v2"

echo "== 7. reset: wolfBoot installs v2, pre-issued certificate, confirmed"
boot "$T/7.log" $B/reset.bin:0x1E0000
expect "$T/7.log" 'image v2 \(first boot after an update' "wolfBoot installed v2 (trial)"
expect "$T/7.log" 'pre-issued device certificate .* \(no EST request\)' "pre-issued certificate fits the new key"
expect_not "$T/7.log" 'getnonce|simpleenroll' "no EST request on the first boot"
expect "$T/7.log" 'update to v2 confirmed' "update confirmed"
FP2=$(keyfp "$T/7.log")
if [ -n "$FP1" ] && [ -n "$FP2" ] && [ "$FP1" != "$FP2" ]; then
    ok "Dev_F1 changed with the image ($FP1 -> $FP2)"
else
    ng "Dev_F1 changed with the image ($FP1 -> $FP2)"
fi

echo "== 8. v3 (not registered) downloaded: pre-issuance refused"
t=$(date -u +%Y-%m-%dT%H:%M:%SZ)
boot "$T/8.log" $B/update-v3.bin:0x120000
expect "$T/8.log" 'image v2$' "v2 runs, confirmed"
expect "$T/8.log" "enrolled: device certificate .* for Dev_F1 $FP2" "certificate of the v2 key"
expect "$T/8.log" 'EST /simplereenroll rejected' "pre-issuance refused"
expect "$T/8.log" 'update to v3 not scheduled' "installation not scheduled"
est_log "$t" "$T/est8.log"
expect "$T/est8.log" 'staged image measurement [0-9a-f]+\.\.\. \(v3\) is not a reference value' \
    "reason: staged image is not a reference value"
factory "rm -f /factory/refvals-$NAME-v2.json"

echo "== result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
