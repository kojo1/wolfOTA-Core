#!/usr/bin/env python3
"""Capture the FRDM-MCXN947 console (MCU-Link VCOM, 115200 8N1).

  uart.py [--until REGEX] [--port DEV] SECONDS

Prints what arrives until SECONDS have passed or a line matches REGEX. The
VCOM disappears while the probe programs the flash: the port is reopened
until the time is up. Exit status 0 when REGEX matched (or none was given),
1 on timeout.
"""
import argparse
import glob
import re
import sys
import time

import serial


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("seconds", type=float)
    ap.add_argument("--until")
    ap.add_argument("--port")
    a = ap.parse_args()
    end = time.time() + a.seconds
    pat = re.compile(a.until) if a.until else None
    line = b""
    s = None
    while time.time() < end:
        if s is None:
            ports = [a.port] if a.port else sorted(glob.glob("/dev/cu.usbmodem*"))
            try:
                s = serial.Serial(ports[0], 115200, timeout=0.2)
            except (IndexError, serial.SerialException, OSError):
                time.sleep(0.2)
                continue
        try:
            d = s.read(4096)
        except (serial.SerialException, OSError):
            s.close()
            s = None
            continue
        for b in d:
            line += bytes([b])
            if b == 0x0A:
                text = line.decode(errors="replace").rstrip("\r\n")
                print(text, flush=True)
                line = b""
                if pat and pat.search(text):
                    return 0
    if line:
        print(line.decode(errors="replace"), flush=True)
    return 1 if pat else 0


if __name__ == "__main__":
    sys.exit(main())
