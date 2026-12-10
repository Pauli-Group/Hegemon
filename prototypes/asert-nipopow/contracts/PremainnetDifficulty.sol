// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {NativeHeader as Native} from "./NativeHeader.sol";

library PremainnetDifficulty {
    uint32 internal constant GENESIS_BITS = 0x1e10c6f7;
    uint64 internal constant ASERT_HEIGHT = 18_660;
    uint32 private constant LIMIT_BITS = 0x207fffff;
    uint256 private constant LIMIT = uint256(0x7fffff) << 232;

    function legacy(uint64 height, uint32 parentBits, uint64 elapsed) internal pure returns (uint32) {
        if (height <= 10 || height % 10 != 0) return parentBits;
        if (elapsed < 150_000) elapsed = 150_000;
        if (elapsed > 2_400_000) elapsed = 2_400_000;
        uint256 previous = Native.target(parentBits);
        uint256 whole = previous / 600_000;
        // Divide the target into quotient and remainder to preserve the
        // integer result even when previous * elapsed would overflow.
        if (whole > LIMIT / elapsed) return LIMIT_BITS;
        uint256 next = whole * elapsed + (previous % 600_000) * elapsed / 600_000;
        if (next >= LIMIT) return LIMIT_BITS;
        return Native.compact(next == 0 ? 1 : next);
    }

    function asert(uint64 height, uint64 parentTime, uint64 anchorTime, uint32 anchorBits)
        internal pure returns (uint32)
    {
        int256 drift = int256(uint256(parentTime)) - int256(uint256(anchorTime))
            - int256(uint256(height - ASERT_HEIGHT + 1) * 60_000);
        int256 exponent = (drift * 65_536) / 3_600_000;
        int256 shifts = exponent >> 16;
        uint256 f = uint256(exponent - (shifts << 16));
        uint256 factor = 65_536
            + ((195_766_423_245_049 * f + 971_821_376 * f * f + 5_127 * f * f * f + (uint256(1) << 47)) >> 48);

        uint32 size = anchorBits >> 24;
        uint256 mantissa = anchorBits & 0x7fffff;
        if (size <= 3) mantissa >>= 8 * (3 - size);
        if (size > 3) shifts += int256(uint256(8 * (size - 3)));
        uint256 product = mantissa * factor;
        shifts -= 16;
        uint256 next;
        if (shifts >= 0) {
            if (shifts >= 256 || product > LIMIT >> uint256(shifts)) return LIMIT_BITS;
            next = product << uint256(shifts);
        } else {
            next = product >> uint256(-shifts);
        }
        return Native.compact(next == 0 ? 1 : next);
    }
}
