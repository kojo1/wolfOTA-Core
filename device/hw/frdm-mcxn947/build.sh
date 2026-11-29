#!/bin/sh
# Build wolfOTA-Core for NXP FRDM-MCXN947 on the host (arm-none-eabi-gcc,
# MCUXpresso SDK, autotools for the device SDK).
#
#   device/hw/frdm-mcxn947/build.sh
#
#   MCUXSDK_DIR  MCUXpresso SDK (mcuxsdk) with the frdmmcxn947 board
#   EST_IP       the EST server's address on the board's LAN
#                (default: this Mac's address on its default route; the
#                EST container's port is published there)
#   EST_PORT     its port there (default 9443, compose.yml)
#
# Needs the sim's EST server image and its PKI (scripts/build.sh, then the
# server started once): the board's trust anchor is the CA of that server.
#
# Output in build/mcxn:
#   wolfboot.bin            secure image: wolfBoot + PSA + DICE layer 0
#   o4d_v1_signed.bin       the application, version 1 (and v2, v3)
#   factory.bin             wolfBoot + o4d v1, key vault erased
#   factory-unregistered.bin  the same with v2: correctly signed, no
#                           reference value (negative test)
#   refvals-frdm-mcxn947.json  reference values of this build (v1)
#   refvals-frdm-mcxn947-v2.json  v2, registered by the update test
#   update-v2.bin, update-v3.bin  the UPDATE partition with v2 / v3 staged
#                           (a completed download, for the update test)
#   reset.bin               an erased SWAP sector: loading it resets the
#                           board without touching the partitions
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
WB=$ROOT/deps/wolfboot-mcxn
OUT=$ROOT/build/mcxn
WOLFBOOT_REF=${WOLFBOOT_REF:-v2.10.0}
export MCUXSDK_DIR=${MCUXSDK_DIR:-$HOME/wolfWorks/wolfBoot_OTA/nxp/frdm_mcxn947/mcuxsdk}
if [ -z "${EST_IP:-}" ]; then   # this Mac's address on its default route
    IF=$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')
    EST_IP=$(ipconfig getifaddr "${IF:-en0}" 2>/dev/null || true)
fi
EST_PORT=${EST_PORT:-9443}
[ -n "$EST_IP" ] || { echo "set EST_IP (the EST server's address on the board's LAN)" >&2; exit 1; }
[ -d "$MCUXSDK_DIR/devices/MCX/MCXN/MCXN947" ] || {
    echo "MCUXpresso SDK not found: MCUXSDK_DIR=$MCUXSDK_DIR" >&2; exit 1; }
mkdir -p "$OUT"

# ---- wolfBoot tree of the board (the sim's deps/wolfboot is built for sim)
if [ ! -d "$WB" ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$WOLFBOOT_REF" \
        https://github.com/wolfSSL/wolfBoot.git "$WB"
    git -C "$WB" submodule update -q --init --depth 1 lib/wolfssl lib/wolfPSA lib/wolfCOSE
fi
for p in "$ROOT"/device/common/wolfboot/*.patch "$HERE"/wolfboot/*.patch; do
    if git -C "$WB" apply --check "$p" 2>/dev/null; then
        git -C "$WB" apply "$p" && echo "[mcxn] applied $(basename "$p")"
    elif ! git -C "$WB" apply --reverse --check "$p" 2>/dev/null; then
        echo "[mcxn] $p does not apply" >&2; exit 1
    fi
done

# ---- secure image. wolfBoot's make does not rebuild on configuration or
# flag changes: start clean when the inputs differ from the last build
STAMP=$(cat "$HERE/wolfboot/mcxn.config" "$HERE/wolfboot/o4d-secure.mk" \
        "$ROOT"/device/common/wolfboot/*.patch "$HERE"/wolfboot/*.patch | shasum | cut -c1-16)
cd "$WB"
if [ "$(cat "$OUT/.wolfboot-stamp" 2>/dev/null)" != "$STAMP" ]; then
    cp "$HERE/wolfboot/mcxn.config" .config
    make -s clean >/dev/null 2>&1 || true
    rm -rf "$OUT/secure-obj"
fi
make -s keytools >/dev/null
make -s -C tools/bin-assemble >/dev/null
make -s -f Makefile -f "$HERE/wolfboot/o4d-secure.mk" O4D_C="$ROOT/device/common" \
    O4D_OBJDIR="$OUT/secure-obj" wolfboot.bin
echo "$STAMP" > "$OUT/.wolfboot-stamp"
cp wolfboot.bin wolfboot.elf "$OUT/"
arm-none-eabi-size "$OUT/wolfboot.elf"
echo "[mcxn] secure image: build/mcxn/wolfboot.bin"

# ---- device SDK (wolfSSL, wolfCert, wolfIP)
"$HERE/sdk.sh"

# ---- trust anchor: the CA of the EST server (docker volume of the sim)
docker run --rm --entrypoint cat -v wolfota-core_trust:/t wolfota-core-device:dev \
    /t/ca.crt > "$OUT/ca.crt.new" 2>/dev/null || {
    echo "no EST CA yet: start the EST server once (docker compose up -d est)" >&2
    rm -f "$OUT/ca.crt.new"; exit 1; }
if cmp -s "$OUT/ca.crt.new" "$OUT/ca.crt"; then rm "$OUT/ca.crt.new"
else mv "$OUT/ca.crt.new" "$OUT/ca.crt"; echo "[mcxn] trust anchor: EST CA updated"; fi

# ---- application, versions 1 to 3
for v in 1 2 3; do
    make -s -C "$HERE/ns" WOLFBOOT="$WB" TRUST="$OUT/ca.crt" EST_IP="$EST_IP" \
        EST_PORT="$EST_PORT" OUT="$OUT" VERSION=$v
done
echo "[mcxn] application: build/mcxn/o4d_v1_signed.bin (EST server $EST_IP:$EST_PORT)"

# ---- factory images: the gaps (key vault included) are 0xFF, i.e. erased
cd "$OUT"
"$WB/tools/bin-assemble/bin-assemble" factory.bin 0x0 wolfboot.bin \
    0x60000 o4d_v1_signed.bin >/dev/null
"$WB/tools/bin-assemble/bin-assemble" factory-unregistered.bin 0x0 wolfboot.bin \
    0x60000 o4d_v2_signed.bin >/dev/null
python3 "$HERE/refvals.py" wolfboot.bin o4d_v1_signed.bin > refvals-frdm-mcxn947.json
python3 "$HERE/refvals.py" --image o4d_v2_signed.bin 2 > refvals-frdm-mcxn947-v2.json
# update partition 0x120000, 768 KB (mcxn.config); SWAP sector 0x1E0000, 8 KB
python3 - <<'PY'
for v in (2, 3):
    img = open("o4d_v%d_signed.bin" % v, "rb").read()
    open("update-v%d.bin" % v, "wb").write(img.ljust(0xC0000, b"\xff"))
open("reset.bin", "wb").write(b"\xff" * 0x2000)
PY
echo "[mcxn] factory.bin, factory-unregistered.bin, refvals-frdm-mcxn947.json, update-v2/v3.bin"
cat refvals-frdm-mcxn947.json
