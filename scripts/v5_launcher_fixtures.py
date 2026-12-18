"""Synthetic address encodings for launcher tests only. No wallet or key generation."""

ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
GOLDILOCKS = (1 << 64) - (1 << 32) + 1


def payload():
    # Exercise the highest permitted values and a nonzero diversifier.
    limbs = b"".join(x.to_bytes(8, "little") for x in [GOLDILOCKS - 1, *range(1, 11)])
    pair = (3328 + (3328 << 12)).to_bytes(3, "little")
    return b"\x05\x07\x00\xff\xff\xff\xff" + limbs + pair * 512 + b"\xff" * 32


def encode(raw, *, pad=0, variant=0x2BC830A3):
    # Independent bit-string encoder. Pin the HRP expansion for 'shca'.
    bits = "".join(f"{byte:08b}" for byte in raw)
    bits += "0" * (-len(bits) % 5)
    digits = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    digits[-1] |= pad
    remainder = 1
    for digit in [3, 3, 3, 3, 0, 19, 8, 3, 1] + digits + [0] * 6:
        top = remainder >> 25
        remainder = ((remainder << 5) & 0x3FFFFFFF) ^ digit
        for gen in (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3):
            if top & 1:
                remainder ^= gen
            top >>= 1
    digits.extend(((remainder ^ variant) >> shift) & 31 for shift in range(25, -1, -5))
    return "shca1" + "".join(ALPHABET[digit] for digit in digits)


V5 = encode(payload())
# Checksummed wrong length with no key material.
SHORT = encode(bytes(1639))
