// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {AsertFollower} from "./AsertFollower.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";
import {History} from "./History.sol";

/// Block IDs at particular heights under the winner of an existing follower.
contract AsertBlockMembership {
    AsertFollower public immutable follower;

    struct Proof {
        bytes tipHeader;
        bytes32[] peaks;
        bytes32[] siblings;
    }

    constructor(AsertFollower source) {
        require(address(source).code.length != 0, "missing follower");
        follower = source;
    }

    /// Boolean interface for callers that want invalid witnesses to yield false.
    function verifyBlock(
        uint64 height,
        bytes32 blockId,
        Proof calldata proof
    ) external view returns (bool) {
        try this.requireBlock(height, blockId, proof) {
            return true;
        } catch {
            return false;
        }
    }

    /// Strict interface for callers that want the native verifier's revert reason.
    function requireBlock(uint64 height, bytes32 blockId, Proof calldata proof) external view {
        (bytes32 tip, uint64 tipHeight, uint64 work) = follower.best();
        require(height <= tipHeight, "past accepted tip");
        if (height == tipHeight) {
            // A header commits to its predecessors. The follower authenticates the tip itself.
            require(blockId == tip, "wrong tip ID");
            require(
                proof.tipHeader.length == 0 && proof.peaks.length == 0 && proof.siblings.length == 0,
                "tip framing"
            );
            return;
        }
        Native.Header memory h = Native.check(
            proof.tipHeader,
            follower.chain(),
            follower.rules(),
            follower.epoch()
        );
        require(h.id == tip && h.height == tipHeight && h.work == work, "wrong accepted tip");
        bytes32[13] memory peaks = History.restore(tipHeight, proof.peaks);
        require(History.root(tipHeight, peaks) == h.root, "wrong history root");
        History.open(tipHeight, peaks, height, blockId, proof.siblings);
    }
}
