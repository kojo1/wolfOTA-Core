# wolfOTA-Core sim device: what the factory puts on it (built by
# scripts/build.sh into build/sim): wolfBoot, the flash image with o4d v1,
# the secure world (o4d-secure) and the firmware reference values.
FROM debian:trixie-slim
COPY build/sim/wolfboot.elf build/sim/internal_flash.dd \
     build/sim/internal_flash-unregistered.dd build/sim/o4d-secure \
     build/sim/refvals.json build/sim/refvals-v2.json \
     build/sim/o4d-v2.bin build/sim/o4d-v3.bin /opt/factory/
COPY device/hw/sim/run-device.sh /usr/local/bin/run-device.sh
ENTRYPOINT ["/usr/local/bin/run-device.sh"]
