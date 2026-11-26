#!/bin/sh
# wolfOTA-Core sim: enrollment with attestation evidence, end to end.
#
#  1. a registered device enrolls: getnonce -> PSA token -> CSR with the
#     AttestationBundle -> EST /simpleenroll -> certificate stored
#  2. the next power-on finds the certificate for its PSA key (persistent)
#  3. an unregistered device (DeviceID not in the factory records) is refused
#  4. a registered device running a correctly signed but unregistered build
#     (no reference value) is refused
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
sed 's/^/    /' "$T/1.log" | grep -E '^\s+\[(device|dice|secure|o4d)\]'
expect "$T/1.log" 'EST /simpleenroll: device certificate issued' "device certificate issued"
docker compose logs est > "$T/est1.log" 2>&1
expect "$T/est1.log" 'evidence OK' "EST server verified the evidence"

echo "== 2. next power-on: enrolled, key persists in PSA Crypto"
docker compose run --rm device > "$T/2.log" 2>&1
expect "$T/2.log" '\[o4d\] enrolled: ' "certificate matches the persistent PSA key"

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

echo "== result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
