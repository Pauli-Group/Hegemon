// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {AsertBlockMembership} from "./AsertBlockMembership.sol";
import {AsertFollower} from "./AsertFollower.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";
import {ActionInclusion} from "./ActionInclusion.sol";

/// Verify blocks and transaction IDs under the current winner of the follower.
contract AsertChainMembership is AsertBlockMembership {
    constructor(AsertFollower source) AsertBlockMembership(source) {}

    function verifyTransaction(
        bytes calldata transactionId,
        bytes calldata blockHeader,
        Proof calldata blockProof,
        ActionInclusion.Proof calldata actionProof
    ) external view returns (bool) {
        try this.requireTransaction(transactionId, blockHeader, blockProof, actionProof) {
            return true;
        } catch {
            return false;
        }
    }

    function requireTransaction(
        bytes calldata transactionId,
        bytes calldata blockHeader,
        Proof calldata blockProof,
        ActionInclusion.Proof calldata actionProof
    ) external view {
        Native.Header memory header = Native.check(
            blockHeader, follower.chain(), follower.rules(), follower.epoch()
        );
        this.requireBlock(header.height, header.id, blockProof);
        require(ActionInclusion.verify(blockHeader, transactionId, actionProof), "transaction opening");
    }
}
