"""Inert public SCALE framing examples. None is a native proof or signed action."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import v012_authorization as gate
import v012_blake3
import v012_reward as reward

reward.BLAKE3 = v012_blake3.digest
ROOT = Path(__file__).resolve().parents[1] / "config/mainnet/0.12"
ADDRESS = json.loads((ROOT / "smzl.json").read_bytes())["funding_address"]
# 152 five-bit digits encode the v5/Eta header and all 11 public words.
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
HEADER = int("".join(f"{ALPHABET.index(c):05b}" for c in ADDRESS[5:157]), 2).to_bytes(95, "big")


def compact(n):
    if n < 64:
        return bytes([4 * n])
    if n < 16384:
        return struct.pack("<H", 4 * n + 1)
    return struct.pack("<I", 4 * n + 2)


def framed(actions):
    return gate.body_actions(compact(len(actions)) + b"".join(compact(len(a)) + a for a in actions))


def make_header(height, parent_hash, actions, nonce=0):
    """Synthetic PowHeaderV2 in field order. No work search or consensus claim."""
    pins = json.loads((ROOT / "smzl.pins.json").read_bytes())
    config = json.loads((ROOT / "smzl.json").read_bytes())
    version = struct.pack("<I44s", 0x20000000, b"hegemon.bitcoin80.mining-version-v1")
    ids = b"".join(a[:48] for a in actions)
    root = v012_blake3.digest(b"hegemon-native-extrinsics-v1" + struct.pack("<I", len(actions)) + ids)
    raw = (bytes.fromhex(pins["chain_id"]) + bytes.fromhex(config["rules_hash"][2:])
           + struct.pack("<QQ", height, config["genesis_timestamp_ms"] + 60000 * height)
           + bytes.fromhex(parent_hash[2:]) + bytes(5 * 48) + root + bytes(48) + version
           + bytes(48 + 16) + struct.pack("<I", len(actions)) + bytes(48 + 4 + 32)
           + struct.pack("<QI", height, config["pow_bits"]) + nonce.to_bytes(32, "little")
           + height.to_bytes(48, "big"))
    return reward._block_hash(raw), raw.hex()


def identified(body):
    return reward._digest(b"hegemon.native.action-id.v3", body) + body


def pending(args, hashes, fee=0, spend=False):
    route = (12, 7, 1, 15) if spend else (9, 7, 1, 12)
    size = 2608 if spend else 2147
    count = compact(len(hashes))
    return identified(struct.pack("<4H", *route) + bytes(50) + count + b"".join(hashes)
                      + count + struct.pack("<I", size) * len(hashes)
                      + compact(len(args)) + args + struct.pack("<QB", fee, 0))


def spend(fee):
    # Opaque proof-sized padding for a fee projection. No cryptographic material.
    hashes = [reward._ciphertext_hash(bytes(2608))] * 2
    args = bytearray(177065)
    args[:24] = b"HGPSLC02" + bytes.fromhex("01000c00070001000f000800020c0100")
    struct.pack_into("<Q", args, 200, fee)
    args[432:528] = b"".join(hashes)
    args[5784:5788] = b"SMZL"
    return pending(bytes(args), hashes, fee, True)


def note(amount=6_000_000_000, recipient=HEADER[7:], token=1):
    opening = (struct.pack("<QQ", amount, 0) + recipient[:64] + bytes(32)
               + recipient[64:] + struct.pack("<Q", token))
    return (opening + struct.pack("<7Q", *range(token, token + 7))
            + b"\x05\x07\x00" + bytes(576) + compact(1568) + bytes(1568))


def mint(*notes):
    hashes = [reward._ciphertext_hash(n[200:779] + n[781:]) for n in notes]
    return pending(notes[0] + bytes([len(notes) - 1]) + b"".join(notes[1:]), hashes)


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]


class PublicRewards(unittest.TestCase):
    def test_native_bitcoin80_vector(self):
        # consensus-light-client/src/bitcoin_pow.rs::header_layout_and_nonce_splits_are_exact
        result = reward._bitcoin80_hash(bytes([0x12]) * 32, bytes(range(32)), 1700000000,
                                        bytes.fromhex("ffff001d"), bytes(range(32, 64)),
                                        bytes.fromhex("00000020"))
        self.assertEqual(result.hex(), "c24f807ba8341c6adad9b7411546d6dcf475b54aa489e51555202f45435b3b90")

    def test_header_binding(self):
        parent = "0x" + bytes(range(32)).hex()
        for actions in ([], [spend(3), mint(note())]):
            block, header = make_header(60, parent, actions, nonce=1 << 85)
            self.assertIsNone(reward.check_header(60, parent, block, actions, header))
            for invalid in (header[:-2], header + "00", header.upper(), "0x" + header,
                            None, " " * len(header)):
                with self.assertRaises(ValueError):
                    reward.check_header(60, parent, block, actions, invalid)
            for i in (0, 32, 64, 72, 80, 112, 256, 352, 384, 432, 436, 480, 544, 632, 640, 644, 675, 723):
                with self.subTest(offset=i), self.assertRaises(ValueError):
                    reward.check_header(60, parent, block, actions, flip(bytes.fromhex(header), i).hex())
            for args in ((61, parent, block, actions), (60, block, block, actions),
                         (60, parent, parent, actions), (60, parent, block, [mint(note(token=4))])):
                with self.assertRaises(ValueError):
                    reward.check_header(*args, header)
        for changed in (actions[::-1], [actions[0], flip(actions[1], 200)], actions + actions):
            with self.assertRaises(ValueError):
                reward.check_header(60, parent, block, changed, header)
        wrong = flip(bytes.fromhex(header), 352)
        with self.assertRaisesRegex(ValueError, "action root"):
            reward.check_header(60, parent, reward._block_hash(wrong), actions, wrong.hex())

    def test_rolled_header(self):
        parent = "0x" + json.loads((ROOT / "smzl.pins.json").read_bytes())["genesis_hash"]
        first, header = make_header(1, parent, [])
        raw = bytearray.fromhex(header)
        self.assertEqual(int.from_bytes(raw[-48:], "big"), 1)
        raw[72:80] = bytes(8)
        raw[432:480] = bytes(48)
        del raw[644:676]
        preimage = b"hegemon.pow.header-v2" + bytes(raw)
        self.assertEqual(len(preimage), 713)
        # Updating time, version and nonce leaves the normalized prehash unchanged.
        raw = bytearray.fromhex(header)
        seconds = 1797606061
        raw[72:80] = struct.pack("<Q", seconds * 1000)
        raw[432:436] = struct.pack("<I", 0x20000020)
        raw[644:676] = bytes(range(32))
        result = reward._bitcoin80_hash(v012_blake3.digest(preimage), bytes.fromhex(parent[2:]),
                                        seconds, raw[640:644], raw[644:676], raw[432:436])
        block = "0x" + result.hex()
        self.assertNotEqual(first, block)
        reward.check_header(1, parent, block, [], raw.hex())

    def test_zero_rho_and_nonzero_keys(self):
        raw = note()
        self.assertEqual(raw[80:112], bytes(32))
        self.assertEqual(reward.check_body(60, [mint(raw)])["slot"], 0)
        for pos in (16, 48):
            zero = raw[:pos] + bytes(32) + raw[pos + 32:]
            with self.assertRaisesRegex(ValueError, "invalid reward note"):
                reward.check_body(60, [mint(zero)])

    def test_pinned_public_fields(self):
        self.assertTrue(ADDRESS.startswith("shca1"))
        self.assertEqual(HEADER[:7], b"\x05\x07" + bytes(5))
        self.assertEqual(hashlib.sha256(ADDRESS.encode()).hexdigest(), reward.FUNDING_SHA256)
        self.assertEqual(json.loads((ROOT / "smzl.pins.json").read_bytes())["funding_sha256"],
                         reward.FUNDING_SHA256)
        self.assertEqual(HEADER[7:], reward._FUNDING)

    def test_schedule_and_slots(self):
        for height in range(1, 181):
            if height % 60:
                self.assertIsNone(reward.check_body(height, []))
                continue
            treasury = note(token=height)
            for slot, raw in enumerate((mint(treasury), mint(note(400_000_000, bytes([1]) * 88), treasury))):
                self.assertEqual(reward.check_body(height, framed([raw])),
                                 dict(slot=slot, commitment=treasury[144:200].hex(),
                                      action_sha256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(reward.check_body(3600, [mint(note())])["slot"], 0)

    def test_fees_and_miner(self):
        actions = [spend(3), spend(9)]
        miner = note(400_000_012, bytes([1]) * 88, 42)
        self.assertIsNone(reward.check_body(59, framed(actions + [mint(miner)])))
        self.assertEqual(reward.check_body(60, framed(actions + [mint(miner, note())]))["slot"], 1)
        self.assertEqual(reward.check_body(60, actions + [mint(note())])["slot"], 0)
        for bad in ([mint(miner)], [mint(miner, note())], [mint(note(), miner)],
                    [actions[0], actions[0], mint(note())],
                    [identified(flip(actions[0], 216 + 200)[48:]), mint(note())],
                    [identified(flip(actions[0], 216 + 432)[48:]), mint(note())]):
            with self.assertRaises(ValueError):
                reward.check_body(60, bad)

    def test_missing_duplicate_misplaced(self):
        sole = mint(note())
        for h in (True, 0, -1, 3601, 60.0):
            with self.assertRaises(ValueError):
                reward.check_body(h, [])
        for h in (60, 120, 180, 240):
            for actions in ([], [spend(1)], [sole, sole], [sole, spend(1)],
                            [mint(note(400_000_000), note())]):
                with self.assertRaises(ValueError):
                    reward.check_body(h, actions)
        for h in (1, 59, 61, 119, 121, 179, 181):
            for raw in (sole, mint(note(400_000_000, token=2), note())):
                with self.assertRaises(ValueError):
                    reward.check_body(h, [raw])

    def test_opening_and_commitment(self):
        for i in list(range(16, 80, 8)) + [112, 120, 128]:
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "treasury allocation"):
                reward.check_body(60, [mint(flip(note(), i))])
        for invalid in (note(5_999_999_999), flip(note(), 8), note()[:144] + bytes(56) + note()[200:],
                        note()[:144] + bytes([255]) * 8 + note()[152:], flip(note(), 200),
                        flip(note(), 209), flip(note(), 213), flip(note(), 778), flip(note(), 779)):
            with self.assertRaises(ValueError):
                reward.check_body(60, [mint(invalid)])

    def test_outer_integrity_and_framing(self):
        raw = mint(note())
        self.assertEqual(len(raw), 2521)
        # Rebind after mutations to exercise the parser beyond its ID check.
        invalid = [flip(raw, 0), flip(raw, 162 + 144), raw[:-1], raw + b"\0", b"", None]
        for i in (48, 50, 52, 54, 56, 104, 105, 106, 107, 155, 156, 160,
                  162 + 781, 162 + 2349, len(raw) - 9, len(raw) - 1):
            invalid.append(identified(flip(raw, i)[48:]))
        # Nonminimal SCALE zero nullifiers, count of one, and public-args length.
        for start, end, replacement in ((104, 105, b"\x01\0"), (106, 107, b"\x05\0"),
                                        (160, 162, struct.pack("<I", 2350 * 4 + 2)),
                                        (105, 106, b"\x04" + bytes(48))):
            invalid.append(identified(raw[48:start] + replacement + raw[end:]))
        for i, action in enumerate(invalid):
            with self.subTest(i=i), self.assertRaises(ValueError):
                reward.check_body(60, [action])


if __name__ == "__main__":
    unittest.main()
