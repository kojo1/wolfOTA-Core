#!/bin/sh
# Fetch the device-side sources into deps/ (not committed):
#   deps/wolfboot   wolfBoot (secure side: DICE, PSA services, sim HAL) with
#                   the submodules the secure side is built from:
#                   lib/wolfssl, lib/wolfPSA, lib/wolfCOSE
set -eu
WOLFBOOT_REF=${WOLFBOOT_REF:-v2.10.0}
cd "$(dirname "$0")/.."
mkdir -p deps
if [ ! -d deps/wolfboot ]; then
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$WOLFBOOT_REF" https://github.com/wolfSSL/wolfBoot.git deps/wolfboot
    git -C deps/wolfboot submodule update -q --init --depth 1 lib/wolfssl lib/wolfPSA lib/wolfCOSE
fi
# wolfOTA-Core's patches to wolfBoot (device/common/wolfboot/*.patch)
for p in device/common/wolfboot/*.patch; do
    if git -C deps/wolfboot apply --check "$PWD/$p" 2>/dev/null; then
        git -C deps/wolfboot apply "$PWD/$p" && echo "[deps] applied $p"
    elif ! git -C deps/wolfboot apply --reverse --check "$PWD/$p" 2>/dev/null; then
        echo "[deps] $p does not apply" >&2; exit 1
    fi
done
git -C deps/wolfboot describe --tags
git -C deps/wolfboot submodule status lib/wolfssl lib/wolfPSA lib/wolfCOSE
