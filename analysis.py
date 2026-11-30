#!/usr/bin/env python3
"""Numbers behind the report's figures.

Usage: python3 analysis.py flag.enc
Writes results/first_mismatch.csv and results/equivalent_keys.csv.
"""
import collections
import math
import csv
import os
import sys

from lfsr import LFSR, PNG_HEADER, bits_from_bytes, bitstr, taps_for, to_bits

MODE, MSB_FIRST, MOD = "L1", False, 255          # the reading that decrypts the file


def main():
    enc = open(sys.argv[1], "rb").read()
    ks = [c ^ p for c, p in zip(enc, PNG_HEADER)]
    t1, t2 = taps_for(MODE)
    os.makedirs("results", exist_ok=True)

    # 1. For each register-1 guess: how many known keystream bytes does it match?
    fails = collections.Counter()
    equiv = []
    for s1 in range(1, 1 << 12):
        bits1 = to_bits(s1, 12)
        r1 = LFSR(bits1, t1)
        b1 = [r1.byte(MSB_FIRST) for _ in range(3)]
        b2 = [(k - a) % MOD for k, a in zip(ks[:3], b1)]   # the 0/255 case never occurs here
        bits2 = bits_from_bytes(b2, 19, MSB_FIRST)
        r1, r2 = LFSR(bits1, t1), LFSR(bits2, t2)
        matched = 0
        for k in ks:
            x1, x2 = r1.byte(MSB_FIRST), r2.byte(MSB_FIRST)
            if (x1 + x2) % MOD != k:
                break
            matched += 1
        fails[matched] += 1
        if matched == len(ks):
            r1, r2 = LFSR(bits1, t1), LFSR(bits2, t2)
            x1, x2 = r1.byte(MSB_FIRST), r2.byte(MSB_FIRST)
            equiv.append((bitstr(bits1), bitstr(bits2), s1 & 0b11111, x1, x2, (x1 + x2) % MOD))

    with open("results/first_mismatch.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bytes_matched", "register1_guesses"])
        for m in sorted(fails):
            w.writerow([m, fails[m]])
    with open("results/equivalent_keys.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["reg1", "reg2", "reg1_low5", "reg1_first_byte", "reg2_first_byte", "keystream_byte0"])
        w.writerows(equiv)

    print("[*] bytes matched by each register-1 guess:")
    for m in sorted(fails):
        print(f"    {m:2} bytes: {fails[m]:5} guesses")
    print(f"[+] {len(equiv)} equivalent keys, first keystream byte always {equiv[0][5]}")
    for row in equiv[:4] + equiv[-2:]:
        print(f"    reg1={row[0]} reg2={row[1]}  b1={row[3]:3} + b2={row[4]:3} = {row[5]}")

    bits1 = [int(c) for c in equiv[0][0]]
    bits2 = [int(c) for c in equiv[0][1]]

    # 2. Tail and cycle of each register. Neither register taps its last bit,
    #    so the update is not reversible: states run down a short tail into a cycle.
    def tail_and_cycle(bits, taps):
        r, seen, n = LFSR(bits, taps), {}, 0
        while tuple(r.bits) not in seen:
            seen[tuple(r.bits)] = n
            r.clock()
            n += 1
        start = seen[tuple(r.bits)]
        return start, n - start

    tail1, cyc1 = tail_and_cycle(bits1, t1)
    tail2, cyc2 = tail_and_cycle(bits2, t2)
    byte_period = math.lcm(cyc1 // math.gcd(cyc1, 8), cyc2 // math.gcd(cyc2, 8))
    with open("results/periods.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["register", "bits", "max_period", "tail_bits", "cycle_bits"])
        w.writerow(["reg1", 12, 2**12 - 1, tail1, cyc1])
        w.writerow(["reg2", 19, 2**19 - 1, tail2, cyc2])
    print(f"[+] reg1: tail {tail1} bits, then repeats every {cyc1} bits (max possible {2**12 - 1})")
    print(f"[+] reg2: tail {tail2} bits, then repeats every {cyc2} bits (max possible {2**19 - 1})")
    print(f"[+] keystream repeats every {byte_period:,} bytes")
    cycles1 = collections.Counter(tail_and_cycle(to_bits(s, 12), t1)[1] for s in range(1, 1 << 12))
    print(f"[+] reg1 cycle lengths over all 4,095 starting states: {dict(sorted(cycles1.items()))}")

    # 3. Keystream byte frequencies over one full period (mod 255 bias).
    r1, r2 = LFSR(bits1, t1), LFSR(bits2, t2)
    for _ in range(64):                        # step past the tails first
        r1.byte(MSB_FIRST), r2.byte(MSB_FIRST)
    hist = collections.Counter((r1.byte(MSB_FIRST) + r2.byte(MSB_FIRST)) % MOD
                               for _ in range(byte_period))
    with open("results/keystream_histogram.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["byte_value", "count"])
        for v in range(256):
            w.writerow([v, hist[v]])
    others = sum(hist[v] for v in range(1, 255)) / 254
    print(f"[+] over {byte_period:,} keystream bytes: 0x00 appears {hist[0]} times, "
          f"0xFF {hist[255]} times, other values {others:.0f} on average")

    # 4. How many known plaintext bytes does the attack need?
    with open("results/known_bytes_needed.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["known_bytes", "surviving_keys"])
        print("[*] keys left after n known bytes:")
        for nb in range(1, 9):
            count = 0
            for s1 in range(1, 1 << 12):
                b1 = to_bits(s1, 12)
                r = LFSR(b1, t1)
                out1 = [r.byte(MSB_FIRST) for _ in range(max(nb, 3))]
                if nb < 3:
                    # register 2 has 19 - 8*nb bits the known bytes say nothing about
                    count += 2 ** (19 - 8 * nb)
                    continue
                b2 = [(k - a) % MOD for k, a in zip(ks[:3], out1)]
                bits_2 = bits_from_bytes(b2, 19, MSB_FIRST)
                ra, rb = LFSR(b1, t1), LFSR(bits_2, t2)
                if all((ra.byte(MSB_FIRST) + rb.byte(MSB_FIRST)) % MOD == k for k in ks[:nb]):
                    count += 1
            w.writerow([nb, count])
            print(f"    {nb} bytes: {count:,} keys")


if __name__ == "__main__":
    main()
