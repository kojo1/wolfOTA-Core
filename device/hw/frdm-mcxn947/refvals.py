#!/usr/bin/env python3
"""Reference values of the FRDM-MCXN947 build, in the form wolfBoot's PSA
attestation token reports them (factory/refvals-frdm-mcxn947.json).

  refvals.py <wolfboot.bin> <o4d_v1_signed.bin>
  refvals.py --image <o4d_vN_signed.bin> N    (what the operator registers
                                              before rolling vN out)

- bootloader: SHA-384 of flash [0, BOOT partition) as src/dice/dice.c
  computes it, the factory image's content (wolfBoot, the NSC veneers, the
  rest erased). The region starts at address 0 here, so wolfCrypt rejects the
  first block (NULL pointer, the return value is ignored) and the first
  WOLFBOOT_SHA_BLOCK_SIZE (256) bytes are not measured - a wolfBoot v2.10.0
  issue, reproduced (device/common/secure/sec_rot.c does the same).
- image: the HDR_SHA384 field of the signed image header.
"""
import hashlib
import json
import sys

BOOT = 0x60000
SHA_BLOCK = 256
HEADER_SIZE = 1024
HDR_SHA384 = 0x0014


def boot_measurement(wolfboot_bin):
    region = open(wolfboot_bin, "rb").read()[:BOOT].ljust(BOOT, b"\xff")
    return hashlib.sha384(region[SHA_BLOCK:]).hexdigest()


def image_measurement(signed):
    img = open(signed, "rb").read()
    if img[:4] != b"WOLF":
        raise SystemExit("not a wolfBoot image: " + signed)
    i = 8
    while i + 4 <= HEADER_SIZE:
        if img[i] == 0xFF:
            i += 1
            continue
        t, n = img[i] | img[i + 1] << 8, img[i + 2] | img[i + 3] << 8
        if t == 0:
            break
        if t == HDR_SHA384 and n == 48:
            return img[i + 4:i + 52].hex()
        i += 4 + n
    raise SystemExit("no HDR_SHA384 in " + signed)


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--image":
        v = int(sys.argv[3])
        tag = "o4d v%d (FRDM-MCXN947)" % v
        print(json.dumps({"images": {image_measurement(sys.argv[2]):
                                     {"version": v, "tag": tag}}}, indent=1))
        return
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    refs = {
        "bootloader": {boot_measurement(sys.argv[1]): "wolfBoot v2.10.0 (FRDM-MCXN947)"},
        "images": {image_measurement(sys.argv[2]): {"version": 1, "tag": "o4d v1 (FRDM-MCXN947)"}},
    }
    print(json.dumps(refs, indent=1))


if __name__ == "__main__":
    main()
