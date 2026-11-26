#!/bin/sh
# Build the sim: base image, wolfBoot (sim), secure world, application,
# factory image, then the device and EST server images.
#
# The compilation runs in the base image with the repository bind-mounted,
# so sources and objects stay on the host (build/, deps/) and the images
# only carry the results.
set -eu
cd "$(dirname "$0")/.."
ROOT=$PWD

./scripts/fetch-deps.sh
docker image inspect wolfota-core-base:dev >/dev/null 2>&1 || \
    docker build -t wolfota-core-base:dev -f docker/base/Dockerfile .

mkdir -p build/sim
docker run --rm -v "$ROOT":/work wolfota-core-base:dev sh -ec '
    cd /work/deps/wolfboot
    if [ ! -f .config ] || ! cmp -s .config /work/device/hw/sim/wolfboot/sim.config; then
        cp /work/device/hw/sim/wolfboot/sim.config .config
        make -s clean >/dev/null 2>&1 || true
    fi
    make -s keytools >/dev/null
    make -s >/dev/null
    echo "[build] wolfBoot (sim) $(git describe --tags)"
    make -s -C /work/device/hw/sim/secure WOLFBOOT=/work/deps/wolfboot \
        OBJDIR=/work/build/sim/secure-obj OUT=/work/build/sim/o4d-secure -j"$(nproc)"
    echo "[build] secure world: build/sim/o4d-secure"
    make -s -C /work/device/hw/sim/ns WOLFBOOT=/work/deps/wolfboot \
        OBJDIR=/work/build/sim/ns-obj OUT=/work/build/sim/o4d.elf -j"$(nproc)"
    echo "[build] application: build/sim/o4d.elf"
    /work/device/hw/sim/factory/make-factory.sh /work/deps/wolfboot /work/build/sim
'
docker compose --profile device build
