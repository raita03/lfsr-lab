# Breaking an LFSR stream cipher (Lab 18)

TU Dublin, MSc in Computing (Applied Cybersecurity), Secure Communication and Cryptography.

Group members: [add names]

We recover the key of a two-LFSR stream cipher and decrypt `flag.enc`, an encrypted PNG.
The flag is `flag{LFSRs for the win - 312}`.

## The cipher

| Part | Detail |
|---|---|
| Register 1 | 12 bits, taps at bits 2 and 7 |
| Register 2 | 19 bits, taps at bits 5 and 11 |
| Clocking | Output the rightmost bit, shift right, feed XOR of the taps in on the left |
| Combiner | (register 1 byte + register 2 byte) mod 255 |
| Encryption | Keystream XOR the PNG file |

## The attack

The same divide-and-conquer attack that broke DVD CSS:

1. Every PNG starts with the same 16 bytes, so XORing them with `flag.enc` gives 16 bytes of keystream.
2. Guess register 1 (4,095 non-zero states).
3. Subtract its output from the keystream to get register 2's output.
4. Register 2's first 19 output bits are its starting state, so no search is needed for it.
5. Keep guesses that reproduce all 16 known bytes, then check the full decryption's PNG chunk CRCs.

This takes 4,095 guesses instead of 2^31.

## Running it

Python 3 only, no packages needed.

```bash
python3 crack.py flag.enc results/flag.png   # find the key and decrypt
python3 verify.py results/flag.png           # check the PNG chunk CRCs
python3 analysis.py flag.enc                 # numbers behind the report's figures
```

## Results

| Item | Value |
|---|---|
| Diagram reading that works | taps counted 1-based from the left, LSB-first bytes, mod 255 |
| Keys that decrypt the file | 32 equivalent keys, e.g. reg1 = 110010100000, reg2 = 0100101100001001001 |
| Effective key size | 26 bits, not 31 |
| Guesses rejected at keystream byte 3 | 4,031 of 4,095 |
| Run time | 11.95 s for all 16 diagram readings (Python 3.15, Windows laptop) |
| Known bytes the attack needs | 4 (8,386,560 candidates after 1 byte, 32 after 4) |
| Register cycles | 93 and 595 bits, against 4,095 and 524,287 for full-length LFSRs |
| Keystream bias | byte 0xFF never appears (mod 255 combiner) |

Why 32 keys: register 1's rightmost 5 bits and register 2's rightmost 8 bits sit past the last tap, so they are never fed back. They only affect the first keystream byte, and only through their sum. Every one of the 32 keys gives b1 + b2 = 233 for that byte.

![crack.py run](figures/fig3_crack_run.png)

## Files

| File | Purpose |
|---|---|
| `lfsr.py` | LFSR model, keystream generator, register-2 state recovery |
| `crack.py` | The attack over all 16 readings of the lab diagram |
| `verify.py` | PNG signature and chunk CRC-32 check |
| `analysis.py` | Measurements behind the report's Section 8: failure points, equivalent keys, known bytes needed, register cycles, keystream byte counts (CSV files in `results/`) |
| `flag.enc` | Ciphertext from Brightspace |
| `results/` | Decrypted `flag.png`, CSV data, saved terminal output |
| `figures/` | Screenshots used in the report |
