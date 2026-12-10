// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Blake3Tree} from "./Blake3Tree.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";

/// Opens the canonical ordered action commitment of an authenticated V2 header.
library ActionInclusion {
    uint256 private constant ID_BYTES = 48;
    uint256 private constant PREFIX_BYTES = 32;
    uint256 private constant MAX_NATIVE_BLOCK_ACTIONS = 10_000;

    struct Proof {
        uint32 index;
        Blake3Tree.Opening first;
        Blake3Tree.Opening second;
    }

    function verify(
        bytes calldata header,
        bytes calldata transactionId,
        Proof calldata proof
    ) internal pure returns (bool) {
        if (header.length != Native.SIZE || transactionId.length != ID_BYTES) return false;
        bytes4 countBytes = bytes4(header[544:548]);
        uint256 count = uint32(uint256(Native.reverse(bytes32(countBytes))));
        if (proof.index >= count || count > MAX_NATIVE_BLOCK_ACTIONS) return false;

        bytes32 root = bytes32(header[352:384]);
        uint256 length = PREFIX_BYTES + count * ID_BYTES;
        uint256 start = PREFIX_BYTES + uint256(proof.index) * ID_BYTES;
        uint256 index = start / Blake3Tree.CHUNK_SIZE;
        uint256 offset = start % Blake3Tree.CHUNK_SIZE;
        if (!Blake3Tree.verify(root, length, index, proof.first)) return false;
        if (
            index == 0 &&
            (bytes28(proof.first.data[:28]) != "hegemon-native-extrinsics-v1" ||
                bytes4(proof.first.data[28:32]) != countBytes)
        ) return false;

        uint256 firstBytes = Blake3Tree.CHUNK_SIZE - offset;
        if (firstBytes >= ID_BYTES) {
            return proof.second.data.length == 0 && proof.second.siblings.length == 0 &&
                keccak256(proof.first.data[offset:offset + ID_BYTES]) == keccak256(transactionId);
        }
        if (!Blake3Tree.verify(root, length, index + 1, proof.second)) return false;
        return keccak256(abi.encodePacked(
            proof.first.data[offset:], proof.second.data[:ID_BYTES - firstBytes]
        )) == keccak256(transactionId);
    }
}
