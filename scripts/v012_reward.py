"""Read public allocations in retained v0.12 SMZL bodies.

The caller checks chain linkage, completeness, cross-block uniqueness and the
manifest pin. Independent native validation must recompute the note commitments,
verify proofs and establish canonicality, maturity and replay.
"""
import hashlib
import struct


MAX_HEIGHT = 3600  # Within the first subsidy epoch. No historical schedules.
FUNDING_SHA256 = "9976d32422c470f04b19ec66bf1ccc7ece0a640314ac48fd66c349d5dbcb0ce0"
# Bytes 7..95 of the pinned v5/Eta address (wallet/src/address.rs).
# Four recipient words, four authorization words, three extension words.
_FUNDING = bytes.fromhex(
    "df48451e27819b262cc64789208ff040a6e23216a11ecfc1cd95870f9d26aa02"
    "938febb97672705d964f5d5b62352d08ed444ae4602dfc6e2d8c3b2b5e9e6da0"
    "aeb6b8eaa524a7c8048bd6f26891273525d93e6573adc50a")
_REWARD = struct.pack("<4H", 9, 7, 1, 12)
_SPEND = struct.pack("<4H", 12, 7, 1, 15)
_FIELD = 0xffffffff00000001
_NOTE_BYTES = 2349  # 18 opening + 7 commitment words, 579 bytes, compact(1568), 1568 bytes
BLAKE3 = None  # Bound by the release checker to the locked implementation.
_CHAIN = bytes.fromhex("6ff3d5d269d67175f7572bda1ee0e12bd3c3e2859f6a57a8f6688e52f9a8f11c")
_RULES = bytes.fromhex("d28876b34486e4a521ff93492ba3ad76660d572231bf091e96267543029212e5")
_VERSION_TAG = b"hegemon.bitcoin80.mining-version-v1".ljust(44, b"\0")


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _digest(domain, data):
    # Single-part framing from crypto/hash384/src/lib.rs.
    return hashlib.blake2b(b"hegemon.blake2b-384.frame-v1" + struct.pack("<Q", len(domain))
                           + domain + struct.pack("<Q", len(data)) + data, digest_size=48).digest()


def _action_root(actions):
    # node/src/native/block_flow.rs::actions_extrinsics_root, in wire order.
    _require(callable(BLAKE3), "missing BLAKE3 binding")
    _require(type(actions) is list and len(actions) <= 10000, "invalid header action list")
    ids = []
    for raw in actions:
        _envelope(raw)  # Includes verification of the embedded 48-byte ID.
        ids.append(raw[:48])
    _require(len(set(ids)) == len(ids), "duplicate header action")
    return BLAKE3(b"hegemon-native-extrinsics-v1" + struct.pack("<I", len(ids)) + b"".join(ids))


def _sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _bitcoin80_hash(pre_hash, parent, seconds, bits, nonce, version):
    # consensus-light-client/src/bitcoin_pow.rs::bitcoin80_header_with_version
    payload = b"hegemon.bitcoin-asic.pow-v1\0" + pre_hash + nonce[4:]
    coinbase = (struct.pack("<IB32sI", 1, 1, bytes(32), 0xffffffff)
                + bytes([len(payload) + 2, 0x4c, len(payload)]) + payload
                + struct.pack("<IBQBBI", 0xffffffff, 1, 0, 1, 0x6a, 0))
    work = (version + parent[::-1] + _sha256d(coinbase)
            + struct.pack("<I", seconds) + bits + nonce[:4])
    return _sha256d(work)[::-1]


def _block_hash(raw):
    # PowHeaderV2::pre_hash normalizes time and mining version on this profile.
    # canonical_bytes includes the V2 domain and omits the SCALE nonce field.
    timestamp = int.from_bytes(raw[72:80], "little")
    _require(timestamp % 1000 == 0 and timestamp // 1000 < 1 << 32, "invalid header time")
    version = raw[432:436]
    _require(raw[436:480] == _VERSION_TAG and
             int.from_bytes(version, "little") & ~0x1fffffe0 == 0x20000000, "invalid mining version")
    bits = raw[640:644]
    exponent, mantissa = bits[3], int.from_bytes(bits[:3], "little")
    _require(1 <= exponent <= 32 and 0x8000 <= mantissa <= 0x7fffff
             and not any(bits[:max(0, 3 - exponent)]), "noncanonical header target")
    normalized = (b"hegemon.pow.header-v2" + raw[:72] + bytes(8) + raw[80:432]
                  + bytes(48) + raw[480:644] + raw[676:])
    result = _bitcoin80_hash(BLAKE3(normalized), raw[80:112], timestamp // 1000,
                             bits, raw[644:676], version)
    return "0x" + result.hex()


def check_header(height, parent_hash, block_hash, actions, header):
    """Bind a SCALE PowHeaderV2 to its body and identity, without judging work or fork choice."""
    _require(type(height) is int and 1 <= height <= MAX_HEIGHT
             and type(header) is str and len(header) == 724 * 2, "invalid header framing")
    raw = bytes.fromhex(header)
    _require(raw.hex() == header and raw[:32] == _CHAIN and raw[32:64] == _RULES,
             "wrong header encoding or network")
    _require(raw[64:72] == raw[632:640] == struct.pack("<Q", height)
             and parent_hash == "0x" + raw[80:112].hex(), "header height or parent differs")
    # native/pow.rs::pow_header_from_meta fixes these three fields to zero.
    _require(raw[256:304] == raw[384:432] == raw[480:528] == bytes(48),
             "unexpected native header commitments")
    _require(raw[352:384] == _action_root(actions) and raw[544:548] == struct.pack("<I", len(actions)),
             "header action root or count differs")
    _require(block_hash == _block_hash(raw), "header block hash differs")


def _ciphertext_hash(data):
    # transaction_core::hashing_pq::ciphertext_hash_bytes uses six big-endian limbs.
    digest = _digest(b"hegemon.transaction.ciphertext-hash.v2", data)
    return struct.pack(">6Q", *(w % _FIELD for w in struct.unpack(">6Q", digest)))


def _envelope(raw):
    """Require the canonical PendingAction layout for the two launch routes."""
    _require(type(raw) is bytes and len(raw) >= 107, "truncated pending action")
    route = raw[48:56]
    _require(route in (_REWARD, _SPEND), "unexpected action route")
    # Both require a zero anchor, empty nullifiers and empty outer commitments.
    # The 7-word reward commitment exists only inside the public note.
    _require(raw[56:106] == bytes(50) and raw[-1] == 0, "action scope or artifact differs")
    _require(raw[106] in (4, 8), "invalid SCALE ciphertext count")
    count = raw[106] >> 2
    end = 107 + count * 48
    hashes = raw[107:end]
    args = raw[end + 1 + 4 * count:-9]
    fee = int.from_bytes(raw[-9:-1], "little")
    if route == _REWARD:
        size, length = 2147, count * _NOTE_BYTES + 1
        prefix = struct.pack("<H", (length << 2) | 1)
        _require(not fee, "nonzero reward fee")
    else:
        size, length = 2608, 177065
        prefix = struct.pack("<I", (length << 2) | 2)
        _require(count == 2, "SMZL ciphertext count differs")
    _require(raw[end:end + 1 + 4 * count] == bytes([count << 2]) + struct.pack("<I", size) * count,
             "ciphertext metadata sizes differ")
    _require(args.startswith(prefix) and len(args) == len(prefix) + length,
             "noncanonical SCALE public args")
    _require(raw[:48] == _digest(b"hegemon.native.action-id.v3", raw[48:]), "action ID differs")
    return route, hashes, args[len(prefix):], fee


def _note(note, expected_hash):
    # protocol/shielded-pool/src/poseidon2_v8_coinbase.rs, in SCALE order.
    words = struct.unpack_from("<25Q", note)
    _require(all(w < _FIELD for w in words) and 0 < words[0] < 1 << 61 and words[1] == 0
             and any(words[2:6]) and any(words[6:10]) and any(words[18:]), "invalid reward note")
    container = note[200:779]
    _require(container[:3] == b"\x05\x07\0" and note[779:781] == struct.pack("<H", (1568 << 2) | 1),
             "reward ciphertext framing differs")
    end = 11 + int.from_bytes(container[7:11], "little")
    _require(end + 4 <= len(container), "invalid note payload length")
    end += 4 + int.from_bytes(container[end:end + 4], "little")
    _require(end <= len(container) and not any(container[end:]), "invalid memo length or padding")
    _require(_ciphertext_hash(container + note[781:]) == expected_hash, "reward ciphertext hash differs")
    # The extension is randomness[0..3], after the four rho words.
    return words[0], note[16:80] + note[112:136], note[144:200]


def _check_spend(hashes, args, fee):
    # Read only the public transport fields needed to bind transfer fees.
    _require(args[:24] == b"HGPSLC02" + bytes.fromhex("01000c00070001000f000800020c0100")
             and args[5784:5788] == b"SMZL" and fee < 1 << 56
             and fee == int.from_bytes(args[200:208], "little"), "SMZL fee or carrier differs")
    _require(hashes == args[432:528] == _ciphertext_hash(args[568:3176]) + _ciphertext_hash(args[3176:5784]),
             "SMZL ciphertext commitments differ")


def check_body(height, actions):
    """Return a scheduled allocation with zero-based physical slot, or None."""
    _require(type(height) is int and 1 <= height <= MAX_HEIGHT and type(actions) is list,
             "unsupported reward height or body")
    due = height % 60 == 0
    fees, seen = 0, set()
    for index, raw in enumerate(actions):
        route, hashes, args, fee = _envelope(raw)
        if route == _SPEND:
            _require(raw[:48] not in seen, "duplicate transfer in reward body")
            seen.add(raw[:48])
            _check_spend(hashes, args, fee)
            fees += fee
            _require(fees + 400_000_000 < 1 << 64, "miner allocation overflow")
            continue
        _require(index == len(actions) - 1, "reward must be unique and final")
        paired = len(hashes) == 96
        _require(args[_NOTE_BYTES] == int(paired) and (due or not paired),
                 "misplaced reward or invalid funding option")
        first = _note(args[:_NOTE_BYTES], hashes[:48])
        if paired or not due:
            _require(first[0] == 400_000_000 + fees, "miner allocation differs")
        if not due:
            return None
        # block_flow::batched_reward_roles assigns a sole primary to treasury.
        treasury = first
        if paired:
            treasury = _note(args[_NOTE_BYTES + 1:], hashes[48:])
            _require(first[2] != treasury[2], "duplicate reward commitment")
        value, recipient, commitment = treasury
        _require(value == 6_000_000_000 and recipient == _FUNDING, "treasury allocation differs")
        return dict(slot=int(paired), commitment=commitment.hex(),
                    action_sha256=hashlib.sha256(raw).hexdigest())
    _require(not due, "scheduled treasury allocation missing")
    return None
