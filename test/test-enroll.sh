#!/bin/sh
# wolfOTA-Core sim: enrollment with attestation evidence, end to end.
#
#  1. a registered device enrolls: getnonce -> PSA token -> CSR with the
#     AttestationBundle -> EST /simpleenroll -> certificate stored
#  2. the next power-on derives the same device key Dev_F1 and finds its
#     certificate
#  3. an unregistered device (DeviceID not in the factory records) is refused
#  4. a registered device running a correctly signed but unregistered build
#     (no reference value) is refused
# Updates (design 10.7), device 1, after the operator registered v2:
#  5. v2 downloaded: pre-issuance - Dev_F1' of v2 derived in the secure side,
#     /simplereenroll with the v1 certificate, then the installation scheduled
#  6. first boot of v2: the pre-issued certificate fits the new key, no EST
#     request; the update is confirmed
#  7. the next power-on: v2 confirmed, the same certificate
#  8. v3 (never registered) downloaded: pre-issuance refused, not scheduled
#  9. v3 installed without a pre-issued certificate: re-enrollment refused,
#     the update is not confirmed
# 10. the next power-on: wolfBoot rolled back to v2, whose key and
#     certificate work again
#
# Starts from scratch (docker compose down -v). Build first: scripts/build.sh
set -u
cd "$(dirname "$0")/.."
PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  PASS: $*"; }
ng()   { FAIL=$((FAIL + 1)); echo "  FAIL: $*"; }
expect() { # expect <log> <pattern> <description>
    if grep -q -E "$2" "$1"; then ok "$3"; else ng "$3"; sed 's/^/    | /' "$1" | tail -20; fi
}
expect_not() { # expect_not <log> <pattern> <description>
    if grep -q -E "$2" "$1"; then ng "$3"; grep -E "$2" "$1" | sed 's/^/    | /'; else ok "$3"; fi
}
keyfp() { # the Dev_F1 fingerprint a power-on reported
    grep -o -E 'for Dev_F1 [0-9a-f]{16}' "$1" | tail -1 | cut -d' ' -f3
}
show() { sed 's/^/    /' "$1" | grep -E '^\s+\[(device|dice|secure|o4d)\]'; }
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

docker compose --profile device down -v >/dev/null 2>&1
docker volume rm wolfota-core_device2 wolfota-core_device3 >/dev/null 2>&1
docker compose up -d est >/dev/null 2>&1
i=0
until docker compose logs est 2>/dev/null | grep -q "EST server on" || [ $i -ge 50 ]; do
    sleep 0.2; i=$((i + 1))
done

echo "== 1. registered device enrolls"
docker compose run --rm device > "$T/1.log" 2>&1
show "$T/1.log"
expect "$T/1.log" 'EST /simpleenroll: device certificate issued' "device certificate issued"
docker compose logs est > "$T/est1.log" 2>&1
expect "$T/est1.log" 'evidence OK' "EST server verified the evidence"

echo "== 2. next power-on: the same Dev_F1, enrolled"
docker compose run --rm device > "$T/2.log" 2>&1
expect "$T/2.log" '\[o4d\] enrolled: device certificate' "certificate in PSA Protected Storage matches Dev_F1 derived again"
FP1=$(keyfp "$T/2.log")

echo "== 3. unregistered device is refused"
docker compose run --rm -e O4D_SKIP_REGISTRATION=1 -v wolfota-core_device2:/device \
    device > "$T/3.log" 2>&1
expect "$T/3.log" 'EST /simpleenroll rejected' "device rejected"
docker compose logs est > "$T/est3.log" 2>&1
expect "$T/est3.log" 'DeviceID is not registered' "reason: DeviceID not registered"
docker volume rm wolfota-core_device2 >/dev/null 2>&1

echo "== 4. correctly signed, unregistered firmware is refused"
docker compose run --rm -e O4D_FLASH=internal_flash-unregistered.dd \
    -e O4D_DEVICE_NAME=sim-device-3 -v wolfota-core_device3:/device device > "$T/4.log" 2>&1
expect "$T/4.log" 'Verifying signature\.\.\.done' "wolfBoot accepts the image (valid signature)"
expect "$T/4.log" 'EST /simpleenroll rejected' "device rejected"
docker compose logs est > "$T/est4.log" 2>&1
expect "$T/est4.log" 'image measurement [0-9a-f]+\.\.\. \(v2\) is not a reference value' \
    "reason: image measurement is not a reference value"
docker volume rm wolfota-core_device3 >/dev/null 2>&1

echo "== 5. v2 downloaded: pre-issuance, then installation scheduled"
docker compose run --rm --entrypoint cp device /opt/factory/refvals-v2.json /factory/ >/dev/null 2>&1
docker compose run --rm -e O4D_STAGE=o4d-v2.bin device > "$T/5.log" 2>&1
show "$T/5.log"
expect "$T/5.log" 'next device key Dev_F1. certified by DeviceID' "secure side derived and certified Dev_F1' of v2"
expect "$T/5.log" 'EST /simplereenroll \(mutual TLS with the current certificate\): certificate for Dev_F1. pre-issued' \
    "certificate for the v2 key pre-issued over mutual TLS"
expect "$T/5.log" 'update to v2 scheduled' "installation scheduled after the pre-issuance"
docker compose logs est > "$T/est5.log" 2>&1
expect "$T/est5.log" 'pre-issuance evidence OK .* running image v1 .* staged image v2' \
    "EST server verified v1's evidence and the staged v2"

echo "== 6. first boot of v2: pre-issued certificate, update confirmed"
docker compose run --rm device > "$T/6.log" 2>&1
show "$T/6.log"
expect "$T/6.log" 'image v2 \(first boot after an update' "wolfBoot installed v2 (trial)"
expect "$T/6.log" 'pre-issued device certificate .* \(no EST request\)' "pre-issued certificate fits the new key"
expect_not "$T/6.log" 'getnonce|simpleenroll' "no EST request on the first boot"
expect "$T/6.log" 'update to v2 confirmed' "update confirmed"
FP2=$(keyfp "$T/6.log")
if [ -n "$FP1" ] && [ -n "$FP2" ] && [ "$FP1" != "$FP2" ]; then
    ok "Dev_F1 changed with the image ($FP1 -> $FP2)"
else
    ng "Dev_F1 changed with the image ($FP1 -> $FP2)"
fi

echo "== 7. next power-on: v2 confirmed, the same certificate"
docker compose run --rm device > "$T/7.log" 2>&1
expect "$T/7.log" 'image v2$' "v2 runs, confirmed"
expect "$T/7.log" "enrolled: device certificate .* for Dev_F1 $FP2" "certificate of the v2 key"

echo "== 8. v3 (not registered) downloaded: pre-issuance refused"
docker compose run --rm -e O4D_STAGE=o4d-v3.bin device > "$T/8.log" 2>&1
expect "$T/8.log" 'EST /simplereenroll rejected' "pre-issuance refused"
expect "$T/8.log" 'update to v3 not scheduled' "installation not scheduled"
docker compose logs est > "$T/est8.log" 2>&1
expect "$T/est8.log" 'staged image measurement [0-9a-f]+\.\.\. \(v3\) is not a reference value' \
    "reason: staged image is not a reference value"

echo "== 9. v3 installed without a pre-issued certificate: not confirmed"
docker compose run --rm -e O4D_STAGE=o4d-v3.bin -e O4D_INSTALL_STAGED=1 device > "$T/9.log" 2>&1
show "$T/9.log"
expect "$T/9.log" 'image v3 \(first boot after an update' "wolfBoot installed v3 (trial)"
expect "$T/9.log" 're-enrollment after the update \(fallback\)' "fallback re-enrollment"
expect "$T/9.log" 'EST /simpleenroll rejected' "re-enrollment refused"
expect "$T/9.log" 'update to v3 NOT confirmed' "update not confirmed"

echo "== 10. next power-on: rolled back to v2, its certificate works again"
docker compose run --rm device > "$T/10.log" 2>&1
show "$T/10.log"
expect "$T/10.log" 'image v2$' "wolfBoot rolled back to v2"
expect "$T/10.log" "enrolled: device certificate .* for Dev_F1 $FP2" "v2's key and certificate are back"

echo "== result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
