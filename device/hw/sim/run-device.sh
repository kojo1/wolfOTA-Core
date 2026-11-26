#!/bin/sh
# Simulated device, one power-on per run. /device persists across runs.
#
# Factory (first run): flash image (wolfBoot + o4d v1), device-unique secret
# (UDS), and the manufacturer's record in /factory: the DeviceID certificate
# (the device's registration) and the firmware reference values.
# O4D_SKIP_REGISTRATION=1 leaves the device unregistered, and
# O4D_FLASH=internal_flash-unregistered.dd ships a correctly signed but
# unregistered build (negative tests).
#
# Boot: the secure world (o4d-secure: wolfBoot's PSA services and the DICE
# layer 0) comes up first, then wolfBoot verifies and starts the non-secure
# application (o4d), which reaches the secure world only through psa_call().
set -u
D=/device
F=/opt/factory
mkdir -p $D/rot $D/data
cd $D

if [ ! -f internal_flash.dd ]; then
    echo "[device] factory: flash image ${O4D_FLASH:-internal_flash.dd}"
    cp $F/${O4D_FLASH:-internal_flash.dd} internal_flash.dd
    echo "[device] factory: device-unique secret (UDS)"
    head -c 32 /dev/urandom > rot/uds.bin
    chmod 400 rot/uds.bin
    if [ -d /factory ] && [ -z "${O4D_SKIP_REGISTRATION:-}" ]; then
        mkdir -p /factory/devices
        $F/o4d-secure $D --export-deviceid /factory/devices/${O4D_DEVICE_NAME:-$(hostname)}.der || exit 1
        cp $F/refvals.json /factory/refvals.json
        echo "[device] factory: DeviceID registered, reference values recorded"
    fi
fi
[ -f wolfboot.elf ] || cp $F/wolfboot.elf .

echo "[device] ---- power on ----"
rm -f secure.sock
$F/o4d-secure $D &
SEC=$!
i=0
while [ ! -S secure.sock ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if [ ! -S secure.sock ]; then
    echo "[device] secure world did not come up"
    exit 1
fi
# wolfBoot's exit status is the application's (fexecve)
{ ./wolfboot.elf 2>&1; echo $? > /tmp/o4d.rc; } | grep --line-buffered -v -E \
    "^Simulator (assigned|do_boot)|header magic 0x00000000 invalid|^hal_flash_erase|^Copy sector"
rc=$(cat /tmp/o4d.rc)
kill $SEC 2>/dev/null
wait $SEC 2>/dev/null
echo "[device] ---- power off ----"
exit $rc
