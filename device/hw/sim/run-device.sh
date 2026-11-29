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
# Update (the OTA download is not part of the sim): O4D_STAGE=o4d-v2.bin
# writes that signed image into the erased update partition before the
# power-on, as a completed download; O4D_INSTALL_STAGED=1 also schedules its
# installation outside the application (an update without a pre-issued
# certificate: the fallback test).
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

if [ -n "${O4D_STAGE:-}" ]; then
    # update partition 0x200000, 1.5 MB (device/hw/sim/wolfboot/sim.config)
    head -c $((0x180000)) /dev/zero | tr '\000' '\377' | \
        dd of=internal_flash.dd bs=4096 seek=$((0x200000 / 4096)) conv=notrunc 2>/dev/null
    dd if=$F/$O4D_STAGE of=internal_flash.dd bs=4096 seek=$((0x200000 / 4096)) \
        conv=notrunc 2>/dev/null
    echo "[device] update downloaded: $O4D_STAGE in the update partition"
fi
if [ -n "${O4D_INSTALL_STAGED:-}" ]; then
    $F/o4d-secure $D --install-staged || exit 1
fi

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
