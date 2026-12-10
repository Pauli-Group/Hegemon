// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Blake3} from "./Blake3.sol";

library NativeHeader {
    uint64 internal constant GENESIS_TIME = 1_782_840_600_000;
    uint32 internal constant ANCHOR_BITS = 0x203fffff;
    uint256 internal constant LIMIT = uint256(0x7fffff) << 232;
    uint256 internal constant SIZE = 724;

    struct Header {
        bytes32 id;
        bytes32 parent;
        bytes32 root;
        uint64 height;
        uint64 time;
        uint64 work;
        uint32 bits;
        uint256 credit;
    }

    function reverse(bytes32 word) internal pure returns (bytes32) {
        uint256 x = uint256(word);
        uint256 mask = 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff;
        x = ((x & mask) << 8) | ((x >> 8) & mask);
        mask = 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff;
        x = ((x & mask) << 16) | ((x >> 16) & mask);
        mask = 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff;
        x = ((x & mask) << 32) | ((x >> 32) & mask);
        mask = 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff;
        x = ((x & mask) << 64) | ((x >> 64) & mask);
        return bytes32((x << 128) | (x >> 128));
    }

    function le64(uint64 n) internal pure returns (bytes8) {
        return bytes8(reverse(bytes32(uint256(n))));
    }

    function le32(uint32 n) internal pure returns (bytes4) {
        return bytes4(reverse(bytes32(uint256(n))));
    }

    function uintLE(bytes calldata raw, uint256 at, uint256 size) private pure returns (uint256) {
        return uint256(reverse(bytes32(raw[at:at + 32]))) & ((uint256(1) << (8 * size)) - 1);
    }

    function compact(uint256 t) internal pure returns (uint32) {
        require(t > 0);
        uint256 size;
        for (uint256 x = t; x != 0; x >>= 8) ++size;
        uint256 mantissa = size > 3 ? t >> (8 * (size - 3)) : t << (8 * (3 - size));
        if ((mantissa & 0x800000) != 0) {
            mantissa >>= 8;
            ++size;
        }
        return uint32((size << 24) | mantissa);
    }

    function target(uint32 bits) internal pure returns (uint256 t) {
        uint256 exp = bits >> 24;
        require(exp <= 32 && (bits & 0x800000) == 0, "compact sign/size");
        uint256 m = bits & 0x7fffff;
        t = exp <= 3 ? m >> (8 * (3 - exp)) : m << (8 * (exp - 3));
        require(t > 0 && t <= LIMIT && compact(t) == bits, "noncanonical target");
    }

    function expectedBits(uint64 parentHeight, uint64 parentTime) internal pure returns (uint32) {
        if (parentHeight == 0) return ANCHOR_BITS;
        int256 drift = int256(uint256(parentTime)) -
            int256(uint256(GENESIS_TIME)) -
            int256(uint256(parentHeight) * 60_000);
        int256 exponent = (drift * 65_536) / 3_600_000;
        int256 shifts = exponent >> 16;
        uint256 f = uint256(exponent - (shifts << 16));
        uint256 factor = 65_536 +
            ((195_766_423_245_049 * f + 971_821_376 * f * f + 5_127 * f * f * f + (uint256(1) << 47)) >>
                48);
        // The fixed anchor is 0x3fffff * 2^232. Multiply the mantissa
        // before shifting to preserve all product bits and the release rounding.
        uint256 product = 0x3fffff * factor;
        int256 shift = shifts + 216;
        uint256 t;
        if (shift >= 0) {
            if (shift >= 256 || product > (LIMIT >> uint256(shift))) return 0x207fffff;
            t = product << uint256(shift);
        } else {
            t = product >> uint256(-shift);
            if (t == 0) t = 1;
        }
        return compact(t);
    }

    function sha256d(bytes memory data) private pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(data)));
    }

    function check(
        bytes calldata raw,
        bytes32 chain,
        bytes32 rules,
        uint64 epoch
    ) internal pure returns (Header memory h) {
        require(
            raw.length == SIZE && bytes32(raw[:32]) == chain && bytes32(raw[32:64]) == rules,
            "profile"
        );
        h.height = uint64(uintLE(raw, 64, 8));
        h.time = uint64(uintLE(raw, 72, 8));
        require(
            h.height > 0 &&
                h.height <= 4095 &&
                h.time > GENESIS_TIME &&
                uint256(h.time) <= uint256(epoch) + 90_000 &&
                h.time / 1000 <= type(uint32).max &&
                uintLE(raw, 632, 8) == h.height,
            "height/time"
        );
        require(
            bytes32(raw[256:288]) == 0 &&
                bytes16(raw[288:304]) == 0 &&
                bytes32(raw[384:416]) == 0 &&
                bytes32(raw[416:448]) == 0 &&
                bytes32(raw[448:480]) == 0 &&
                bytes32(raw[480:512]) == 0 &&
                bytes16(raw[512:528]) == 0,
            "projection"
        );
        require(bytes32(raw[676:708]) == 0 && bytes8(raw[708:716]) == 0, "work width");
        h.work = uint64(bytes8(raw[716:724]));
        h.bits = uint32(uintLE(raw, 640, 4));
        uint256 t = target(h.bits);
        // floor(2^256 / (target+1)), including exact divisors of 2^256.
        h.credit = (type(uint256).max - t) / (t + 1) + 1;
        h.parent = bytes32(raw[80:112]);
        h.root = bytes32(raw[600:632]);
        bytes32 prehash = Blake3.hash(abi.encodePacked("hegemon.pow.header-v2", raw[:644], raw[676:]));
        bytes32 merkle = sha256d(
            abi.encodePacked(
                hex"0100000001",
                bytes32(0),
                hex"ffffffff5a4c58",
                "hegemon.bitcoin-asic.pow-v1",
                bytes1(0),
                prehash,
                raw[648:676],
                hex"ffffffff010000000000000000016a00000000"
            )
        );
        h.id = reverse(
            sha256d(
                abi.encodePacked(
                    hex"00000020",
                    reverse(h.parent),
                    merkle,
                    le32(uint32(h.time / 1000)),
                    raw[640:644],
                    raw[644:648]
                )
            )
        );
        require(uint256(h.id) <= t, "insufficient PoW");
    }
}
