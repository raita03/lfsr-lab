#!/usr/bin/env python3
"""Recover the LFSR key from flag.enc and decrypt it (CSS-style attack).

Usage: python3 crack.py flag.enc [output.png]

1. Known keystream = first 16 bytes of flag.enc XOR the fixed PNG header.
2. Guess register 1 (4,095 non-zero 12-bit states).
3. Subtract its output from the keystream to get register 2's output.
4. Register 2's first 19 output bits are its starting state.
5. Keep the guesses that reproduce all 16 known keystream bytes.
6. Decrypt the whole file and check every PNG chunk CRC.
The diagram leaves tap numbering, bit order and the modulus open, so every
combination is tried; only the correct reading produces a key.
"""
import itertools
import sys
import time

from lfsr import LFSR, PNG_HEADER, bits_from_bytes, bitstr, keystream, taps_for, to_bits
from verify import png_ok


def attack(ks, mode, msb_first, mod):
    t1, t2 = taps_for(mode)
    if min(t1 + t2) < 0 or max(t1) > 11 or max(t2) > 18:
        return []
    hits = []
    for s1 in range(1, 1 << 12):                      # every non-zero state of register 1
        bits1 = to_bits(s1, 12)
        r1 = LFSR(bits1, t1)
        b1 = [r1.byte(msb_first) for _ in range(3)]   # 24 bits >= 19 bits of register 2
        opts = []
        for k, a in zip(ks[:3], b1):
            d = (k - a) % mod
            # with mod 255, a difference of 0 could be a byte of 0 or 255
            opts.append([d, 255] if (mod == 255 and d == 0) else [d])
        for b2 in itertools.product(*opts):
            bits2 = bits_from_bytes(b2, 19, msb_first)
            if keystream(bits1, bits2, t1, t2, len(ks), msb_first, mod) == ks:
                hits.append((bits1, bits2, t1, t2))
    return hits


def main():
    enc = open(sys.argv[1], "rb").read()
    out_path = sys.argv[2] if len(sys.argv) > 2 else "flag.png"
    ks = [c ^ p for c, p in zip(enc, PNG_HEADER)]
    print(f"[*] {sys.argv[1]}: {len(enc)} bytes")
    print(f"[*] known keystream (16 bytes): {bytes(ks).hex(' ')}")

    t0 = time.time()
    found = None
    for mode in ("L0", "L1", "R0", "R1"):
        for msb_first in (True, False):
            for mod in (255, 256):
                hits = attack(ks, mode, msb_first, mod)
                tag = f"taps={mode} msb_first={str(msb_first):5} mod={mod}"
                if not hits:
                    print(f"[-] {tag}: no key")
                    continue
                print(f"[+] {tag}: {len(hits)} keys match the PNG header")
                plains = set()
                for bits1, bits2, t1, t2 in hits:
                    full = keystream(bits1, bits2, t1, t2, len(enc), msb_first, mod)
                    pt = bytes(c ^ k for c, k in zip(enc, full))
                    if png_ok(pt):
                        plains.add(pt)
                        print(f"    reg1={bitstr(bits1)} reg2={bitstr(bits2)} -> valid PNG")
                print(f"[+] {len(plains)} distinct plaintext(s)")
                if plains:
                    found = plains.pop()
    print(f"[*] search time: {time.time() - t0:.2f} s")
    if found:
        open(out_path, "wb").write(found)
        print(f"[+] wrote {out_path}")


if __name__ == "__main__":
    main()
