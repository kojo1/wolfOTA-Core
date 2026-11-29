#!/bin/sh
# Factory image of the sim device and its reference values.
#
#   make-factory.sh <wolfBoot tree> <build dir>
#
# In <build dir>: signs o4d.elf with the wolfBoot key as versions 1-3,
# assembles internal_flash.dd (wolfBoot + o4d v1 in the BOOT partition) and
# writes the reference values in the form wolfBoot's PSA attestation token
# reports them:
#   bootloader  SHA-384 of the bootloader region of flash [0, BOOT partition)
#   images      the signed image hash (HDR_SHA384 in the wolfBoot header)
# refvals.json has v1 (the factory build); refvals-v2.json is what the
# operator registers before rolling v2 out (the update tests). v3 is never
# registered.
set -eu
WB=$1
OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$OUT"
cp "$WB/wolfboot.elf" "$WB/wolfboot.bin" .
dd if=/dev/zero bs=4096 count=1 of=swap.bin 2>/dev/null
for v in 1 2 3; do
    rm -f o4d_v${v}_signed.bin
    "$WB/tools/keytools/sign" --ecc384 --sha384 o4d.elf "$WB/wolfboot_signing_private_key.der" $v >/dev/null
    mv o4d_v${v}_signed.bin o4d-v$v.bin
done
"$WB/tools/bin-assemble/bin-assemble" internal_flash.dd 0 wolfboot.bin \
    0x80000 o4d-v1.bin 0x200000 swap.bin 0x380000 swap.bin >/dev/null
# negative test: a build signed with the right key but never registered
# (no reference value) - the "correctly signed malicious firmware" case
"$WB/tools/bin-assemble/bin-assemble" internal_flash-unregistered.dd 0 wolfboot.bin \
    0x80000 o4d-v2.bin 0x200000 swap.bin 0x380000 swap.bin >/dev/null
rm -f swap.bin
wb_hash=$(head -c $((0x80000)) internal_flash.dd | sha384sum | cut -d' ' -f1)
v1_hash=$(python3 "$HERE/wolfboot-hdr-hash.py" o4d-v1.bin)
v2_hash=$(python3 "$HERE/wolfboot-hdr-hash.py" o4d-v2.bin)
cat > refvals.json <<JSON
{"bootloader": {"$wb_hash": "wolfBoot (sim)"},
 "images": {"$v1_hash": {"version": 1, "tag": "o4d v1"}}}
JSON
cat > refvals-v2.json <<JSON
{"images": {"$v2_hash": {"version": 2, "tag": "o4d v2"}}}
JSON
echo "[factory] internal_flash.dd: wolfBoot + o4d v1 (ECC384/SHA384 signed)"
cat refvals.json
