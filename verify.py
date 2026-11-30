#!/usr/bin/env python3
"""Check that a file is a structurally valid PNG (signature + every chunk CRC).

Usage: python3 verify.py flag.png
"""
import struct
import sys
import zlib

SIGNATURE = bytes.fromhex("89504E470D0A1A0A")


def png_ok(data, verbose=False):
    if data[:8] != SIGNATURE:
        return False
    i = 8
    while i + 12 <= len(data):
        length = struct.unpack(">I", data[i:i + 4])[0]
        ctype = data[i + 4:i + 8]
        if i + 12 + length > len(data):
            return False
        stored = struct.unpack(">I", data[i + 8 + length:i + 12 + length])[0]
        calc = zlib.crc32(data[i + 4:i + 8 + length])
        if verbose:
            print(f"  {ctype.decode('latin1'):4}  len={length:5}  crc={stored:08x}  "
                  f"{'OK' if stored == calc else 'BAD'}")
        if stored != calc:
            return False
        i += 12 + length
        if ctype == b"IEND":
            return True
    return False


if __name__ == "__main__":
    data = open(sys.argv[1], "rb").read()
    print(f"[*] {sys.argv[1]}: {len(data)} bytes")
    ok = png_ok(data, verbose=True)
    if ok:
        w, h = struct.unpack(">II", data[16:24])
        print(f"[+] valid PNG, {w} x {h} pixels, all chunk CRCs match")
    else:
        print("[-] not a valid PNG")
