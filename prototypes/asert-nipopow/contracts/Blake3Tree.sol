// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Blake3} from "./Blake3.sol";

/// Open a chunk of an unkeyed BLAKE3 transcript using its existing tree.
library Blake3Tree {
    uint256 internal constant CHUNK_SIZE = 1024;
    bytes32 private constant IV = 0x67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b;

    struct Opening {
        bytes data;
        bytes32[] siblings;
    }

    /// Siblings appear from leaf to root. The transcript length fixes the
    /// unbalanced tree shape and the exact size of the last chunk.
    function verify(
        bytes32 root,
        uint256 length,
        uint256 chunkIndex,
        Opening calldata opening
    ) internal pure returns (bool) {
        uint256 count = (length + CHUNK_SIZE - 1) / CHUNK_SIZE;
        if (chunkIndex >= count) return false;
        uint256 chunkLength = chunkIndex + 1 == count ? length - chunkIndex * CHUNK_SIZE : CHUNK_SIZE;
        if (opening.data.length != chunkLength) return false;
        if (count == 1) return opening.siblings.length == 0 && Blake3.hash(opening.data) == root;

        uint256 index = chunkIndex;
        uint256 depth;
        uint256 rightTurns;
        while (count > 1) {
            // A BLAKE3 parent puts the largest possible complete tree on the left.
            uint256 left = 1;
            while ((left << 1) < count) left <<= 1;
            if (index < left) {
                count = left;
            } else {
                index -= left;
                count -= left;
                rightTurns |= 1 << depth;
            }
            ++depth;
        }
        if (opening.siblings.length != depth) return false;
        bytes32 node = chunkValue(opening.data, 0, chunkLength, chunkIndex);
        for (uint256 i = 0; i < depth; ++i) {
            bytes32 sibling = opening.siblings[i];
            bool right = ((rightTurns >> (depth - i - 1)) & 1) != 0;
            node = right
                ? parent(sibling, node, i + 1 == depth)
                : parent(node, sibling, i + 1 == depth);
        }
        return node == root;
    }

    // The public-chain MMR can have enough peaks that its root preimage spans
    // several chunks, even though the native header itself fits in one.
    function hash(bytes memory input) internal pure returns (bytes32) {
        if (input.length <= CHUNK_SIZE) return Blake3.hash(input);
        uint256 count = (input.length + CHUNK_SIZE - 1) / CHUNK_SIZE;
        return subtree(input, 0, count, true);
    }

    function subtree(bytes memory input, uint256 first, uint256 count, bool root) private pure returns (bytes32) {
        if (count == 1) {
            uint256 start = first * CHUNK_SIZE;
            uint256 size = input.length - start;
            return chunkValue(input, start, size < CHUNK_SIZE ? size : CHUNK_SIZE, first);
        }
        uint256 left = 1;
        while ((left << 1) < count) left <<= 1;
        return parent(
            subtree(input, first, left, false),
            subtree(input, first + left, count - left, false),
            root
        );
    }

    function parent(bytes32 left, bytes32 right, bool root) private pure returns (bytes32) {
        // Only the final parent uses ROOT and produces the hash digest.
        return compress(IV, abi.encodePacked(left, right), 0, 64, 0, root ? 12 : 4);
    }

    function chunkValue(
        bytes memory input, uint256 start, uint256 length, uint256 index
    ) private pure returns (bytes32 node) {
        node = IV;
        for (uint256 pos = 0; pos < length; pos += 64) {
            uint256 size = length - pos;
            if (size > 64) size = 64;
            uint256 flags = pos == 0 ? 1 : 0;
            if (pos + size == length) flags |= 2;
            node = compress(node, input, start + pos, size, index, flags);
        }
    }

    // First eight output words of the BLAKE3 compression function, in their
    // canonical little-endian byte order. The header verifier's deployed
    // single-chunk hash uses the same permutation with a fixed zero counter.
    function compress(
        bytes32 state,
        bytes memory input,
        uint256 pos,
        uint256 size,
        uint256 counter,
        uint256 flags
    ) private pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            function swap32(x) -> y {
                y := or(or(shl(24, and(x, 255)), shl(8, and(x, 0xff00))),
                        or(and(shr(8, x), 0xff00), and(shr(24, x), 255)))
            }
            function rotate(x, n) -> y {
                y := or(shr(n, x), and(shl(sub(32, n), x), 0xffffffff))
            }
            function mix(a, b, c, d, x, y) {
                let av := and(add(add(mload(a), mload(b)), x), 0xffffffff)
                let dv := rotate(xor(mload(d), av), 16)
                let cv := and(add(mload(c), dv), 0xffffffff)
                let bv := rotate(xor(mload(b), cv), 12)
                av := and(add(add(av, bv), y), 0xffffffff)
                dv := rotate(xor(dv, av), 8)
                cv := and(add(cv, dv), 0xffffffff)
                bv := rotate(xor(bv, cv), 7)
                mstore(a, av) mstore(b, bv) mstore(c, cv) mstore(d, dv)
            }
            function word(m, order, i) -> x {
                x := mload(add(m, shl(5, and(15, shr(shl(2, sub(15, i)), order)))))
            }
            let v := mload(0x40)
            let m := add(v, 512)
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                let w := and(shr(shl(5, sub(7, i)), state), 0xffffffff)
                mstore(add(v, shl(5, i)), swap32(w))
            }
            mstore(add(v,256), 0x6a09e667) mstore(add(v,288), 0xbb67ae85)
            mstore(add(v,320), 0x3c6ef372) mstore(add(v,352), 0xa54ff53a)
            mstore(add(v,384), and(counter, 0xffffffff)) mstore(add(v,416), shr(32, counter))
            mstore(add(v,448), size) mstore(add(v,480), flags)
            for { let i := 0 } lt(i, 64) { i := add(i, 4) } {
                let x := 0
                if lt(i, size) {
                    x := shr(224, mload(add(add(add(input, 32), pos), i)))
                    if lt(sub(size, i), 4) { x := and(x, shl(mul(sub(4, sub(size, i)), 8), 0xffffffff)) }
                }
                mstore(add(m, mul(i, 8)), swap32(x))
            }
            for { let r := 0 } lt(r, 7) { r := add(r, 1) } {
                let order
                switch r
                case 0 { order := 0x0123456789abcdef }
                case 1 { order := 0x263a704d1bc59ef8 }
                case 2 { order := 0x34acd27e6590bf81 }
                case 3 { order := 0xa7c9e3df40b25816 }
                case 4 { order := 0xcd9bfae872530164 }
                case 5 { order := 0x9eb58cf1d30a2647 }
                case 6 { order := 0xbf501986ea2c347d }
                mix(v,add(v,128),add(v,256),add(v,384),word(m,order,0),word(m,order,1))
                mix(add(v,32),add(v,160),add(v,288),add(v,416),word(m,order,2),word(m,order,3))
                mix(add(v,64),add(v,192),add(v,320),add(v,448),word(m,order,4),word(m,order,5))
                mix(add(v,96),add(v,224),add(v,352),add(v,480),word(m,order,6),word(m,order,7))
                mix(v,add(v,160),add(v,320),add(v,480),word(m,order,8),word(m,order,9))
                mix(add(v,32),add(v,192),add(v,352),add(v,384),word(m,order,10),word(m,order,11))
                mix(add(v,64),add(v,224),add(v,256),add(v,416),word(m,order,12),word(m,order,13))
                mix(add(v,96),add(v,128),add(v,288),add(v,448),word(m,order,14),word(m,order,15))
            }
            for { let i := 0 } lt(i, 256) { i := add(i, 32) } {
                let x := xor(mload(add(v, i)), mload(add(add(v, 256), i)))
                digest := or(shl(32, digest), swap32(x))
            }
        }
    }
}
