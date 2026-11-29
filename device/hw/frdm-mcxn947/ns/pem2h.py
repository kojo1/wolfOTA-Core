#!/usr/bin/env python3
"""PEM file -> C header with O4D_TRUST_PEM (the built-in trust anchor)."""
import sys

pem = open(sys.argv[1]).read().strip().splitlines()
print("/* generated from %s: the EST server's CA (trust anchor) */" % sys.argv[1])
print("#define O4D_TRUST_PEM \\")
for line in pem:
    print('    "%s\\n" \\' % line)
print('    ""')
