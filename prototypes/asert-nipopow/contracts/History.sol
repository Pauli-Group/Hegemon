// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Blake3} from "./Blake3.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";

/// A prefix is the set of complete subtree roots at the set bits of its length.
library History {
    function restore(
        uint64 count,
        bytes32[] calldata peaks
    ) internal pure returns (bytes32[13] memory levels) {
        uint256 j;
        for (uint256 k = 13; k > 0; ) {
            --k;
            if (((count >> k) & 1) != 0) levels[k] = peaks[j++];
        }
        require(j == peaks.length, "peak count");
    }

    function root(uint64 count, bytes32[13] memory levels) internal pure returns (bytes32) {
        uint256 length;
        for (uint256 n = count; n != 0; n &= n - 1) ++length;
        bytes32[] memory peaks = new bytes32[](length);
        for (uint256 k = 0; (uint256(count) >> k) != 0; ++k) {
            if (((count >> k) & 1) != 0) peaks[--length] = levels[k];
        }
        return
            Blake3.hash(
                abi.encodePacked(
                    "hegemon.header-mmr.root-v2",
                    Native.le64(count),
                    Native.le32(uint32(peaks.length)),
                    peaks
                )
            );
    }

    function parent(uint256 level, bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return
            Blake3.hash(
                abi.encodePacked("hegemon.header-mmr.node-v2", Native.le32(uint32(level)), left, right)
            );
    }

    function append(uint64 count, bytes32[13] memory levels, bytes32 id) internal pure {
        uint256 k;
        while (((count >> k) & 1) != 0) {
            id = parent(k + 1, levels[k], id);
            ++k;
        }
        levels[k] = id;
    }

    /// Verify terminal membership and recover the root of the leaf's own preceding history.
    function open(
        uint64 count,
        bytes32[13] memory peaks,
        uint64 index,
        bytes32 id,
        bytes32[] calldata siblings
    ) internal pure returns (bytes32) {
        require(index < count, "leaf index");
        bytes32[13] memory prefix;
        uint64 start;
        for (uint256 depth = 13; depth > 0; ) {
            --depth;
            uint64 size = uint64(1) << uint64(depth);
            if ((count & size) == 0) continue;
            if (index >= start + size) {
                prefix[depth] = peaks[depth];
                start += size;
                continue;
            }
            require(siblings.length == depth, "path depth");
            for (uint256 k = 0; k < depth; ++k) {
                if ((((index - start) >> k) & 1) != 0) {
                    prefix[k] = siblings[k];
                    id = parent(k + 1, siblings[k], id);
                } else {
                    id = parent(k + 1, id, siblings[k]);
                }
            }
            require(id == peaks[depth], "terminal MMR opening");
            return root(index, prefix);
        }
        revert("peak position");
    }
}
