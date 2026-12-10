// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ActionInclusion} from "./ActionInclusion.sol";
import {Blake3Tree} from "./Blake3Tree.sol";
import {History} from "./History.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";
import {PremainnetHeader} from "./PremainnetHeader.sol";

interface IPremainnetFollower {
    function genesis() external view returns (bytes32);

    /// Work may follow the ID and height in the returned tuple.
    function best() external view returns (bytes32 id, uint64 height);
}

/// Read-only membership under a pre-mainnet follower's current winner.
contract PremainnetChainMembership {
    IPremainnetFollower public immutable follower;

    struct Proof {
        bytes tipHeader;
        bytes32[] peaks;
        bytes32[] siblings;
    }

    constructor(IPremainnetFollower source) {
        require(source.genesis() == PremainnetHeader.GENESIS, "wrong follower genesis");
        follower = source;
    }

    function verifyBlock(uint64 height, bytes32 id, Proof calldata proof) external view returns (bool) {
        try this.requireBlock(height, id, proof) {
            return true;
        } catch {
            return false;
        }
    }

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
        PremainnetHeader.Header memory header = PremainnetHeader.check(blockHeader);
        requireBlock(header.height, header.id, blockProof);
        require(ActionInclusion.verify(blockHeader, transactionId, actionProof), "transaction opening");
    }

    function requireBlock(uint64 height, bytes32 id, Proof calldata proof) public view {
        (bytes32 tip, uint64 tipHeight) = follower.best();
        require(height <= tipHeight, "past accepted tip");
        if (height == tipHeight) {
            require(id == tip, "wrong tip ID");
            require(
                proof.tipHeader.length == 0 && proof.peaks.length == 0 && proof.siblings.length == 0,
                "tip framing"
            );
            return;
        }
        PremainnetHeader.Header memory header = PremainnetHeader.check(proof.tipHeader);
        require(header.id == tip && header.height == tipHeight, "wrong accepted tip");
        uint32 peakCount;
        for (uint64 n = tipHeight; n != 0; n &= n - 1) ++peakCount;
        require(proof.peaks.length == peakCount, "peak count");
        require(
            Blake3Tree.hash(abi.encodePacked(
                "hegemon.header-mmr.root-v2", Native.le64(tipHeight), Native.le32(peakCount), proof.peaks
            )) == header.historyRoot,
            "wrong history root"
        );
        uint256 peak;
        uint256 index = height;
        for (uint256 depth = 64; depth != 0; ) {
            --depth;
            uint256 size = 1 << depth;
            if ((uint256(tipHeight) & size) == 0) continue;
            if (index < size) {
                require(proof.siblings.length == depth, "path depth");
                for (uint256 i = 0; i < depth; ++i) {
                    bytes32 sibling = proof.siblings[i];
                    id = ((index >> i) & 1) == 0
                        ? History.parent(i + 1, id, sibling)
                        : History.parent(i + 1, sibling, id);
                }
                require(id == proof.peaks[peak], "terminal MMR opening");
                return;
            }
            index -= size;
            ++peak;
        }
        revert("peak position");
    }
}
