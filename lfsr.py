"""LFSR model for Lab 18 (Breaking LFSR PRNG).

Register 1: 12 bits, taps at bits 2 and 7.
Register 2: 19 bits, taps at bits 5 and 11.
Each clock a register outputs its rightmost bit, shifts right, and feeds
the XOR of its two tap bits in on the left. Eight clocks make one byte.
Keystream byte = (byte from register 1 + byte from register 2) mod 255.
"""

PNG_HEADER = bytes.fromhex("89504E470D0A1A0A0000000D49484452")  # 16 fixed bytes


class LFSR:
    def __init__(self, bits, taps):
        self.bits = list(bits)      # index 0 = leftmost bit
        self.taps = taps            # list indices of the two taps

    def clock(self):
        out = self.bits[-1]
        fb = self.bits[self.taps[0]] ^ self.bits[self.taps[1]]
        self.bits = [fb] + self.bits[:-1]
        return out

    def byte(self, msb_first=False):
        v = 0
        for i in range(8):
            b = self.clock()
            v = (v << 1 | b) if msb_first else (v | b << i)
        return v


def tap_idx(t, n, mode):
    """Turn a tap number from the diagram into a list index.
    L0/L1 = 0- or 1-based counted from the left, R0/R1 = from the right."""
    return {"L0": t, "L1": t - 1, "R0": n - 1 - t, "R1": n - t}[mode]


def taps_for(mode):
    return ((tap_idx(2, 12, mode), tap_idx(7, 12, mode)),
            (tap_idx(5, 19, mode), tap_idx(11, 19, mode)))


def bits_from_bytes(bytes_, n, msb_first):
    """Recover a register's starting state from its first output bytes.
    The register shifts right and outputs its rightmost bit, so its first
    n output bits ARE its starting state, read right to left."""
    out = []
    for v in bytes_:
        for i in range(8):
            out.append((v >> (7 - i)) & 1 if msb_first else (v >> i) & 1)
    out = out[:n]
    return out[::-1]


def keystream(bits1, bits2, t1, t2, length, msb_first=False, mod=255):
    r1, r2 = LFSR(bits1, t1), LFSR(bits2, t2)
    return [(r1.byte(msb_first) + r2.byte(msb_first)) % mod for _ in range(length)]


def to_bits(value, n):
    return [(value >> (n - 1 - i)) & 1 for i in range(n)]


def bitstr(bits):
    return "".join(map(str, bits))
