#!/usr/bin/env python3
"""Print the image hash (HDR_SHA384 TLV) from a wolfBoot signed image header.

This is the boot-image measurement wolfBoot puts in its PSA attestation token.
Header: magic "WOLF" (4) | firmware size (4) | TLVs: type u16le, len u16le,
value; 0xFF bytes are padding, type 0x0000 ends the header.
"""
import sys

HDR_SHA384 = 0x0014

def hdr_hash(blob, want=HDR_SHA384, hdr_size=512):
    if blob[:4] != b"WOLF":
        raise SystemExit("not a wolfBoot image")
    i = 8
    while i + 4 <= hdr_size:
        if blob[i] == 0xFF:
            i += 1
            continue
        t = blob[i] | blob[i + 1] << 8
        n = blob[i + 2] | blob[i + 3] << 8
        if t == 0:
            break
        if t == want:
            return blob[i + 4:i + 4 + n].hex()
        i += 4 + n
    raise SystemExit("no HDR_SHA384 in header")

print(hdr_hash(open(sys.argv[1], "rb").read()))
