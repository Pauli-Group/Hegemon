// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ActionInclusion} from "./ActionInclusion.sol";
import {Blake3Tree} from "./Blake3Tree.sol";
import {History} from "./History.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";
import {PremainnetFollower} from "./PremainnetFollower.sol";
import {PremainnetHeader} from "./PremainnetHeader.sol";

/// Follow Hegemon and verify membership under the same winning tip.
contract PremainnetChain is PremainnetFollower {
    // Runtime of the original exact pre-mainnet follower. It only records
    // checkpoints reached through valid header transitions from genesis.
    bytes32 private constant PREVIOUS_FOLLOWER_CODE_HASH =
        0xbd0e3e5669a743471f0979d17227f55d3ec74b6a355d7077b6abddd92894f8f4;

    PremainnetFollower public immutable previousFollower;

    struct Proof {
        bytes tipHeader;
        bytes32[] peaks;
        bytes32[] siblings;
    }

    constructor(PremainnetFollower source) {
        previousFollower = source;
        if (address(source) == address(0)) return;

        require(address(source).codehash == PREVIOUS_FOLLOWER_CODE_HASH, "wrong previous follower");
        (bytes32 id, uint64 height, uint128 high, uint256 low) = source.best();
        if (height != 0) copyCheckpoint(source, id);
        best = Score(id, height, high, low);
        emit VerifiedTip(id, height, high, low, true);
    }

    /// Reuse an earlier verified endpoint when submitting a competing branch.
    /// Importing a checkpoint does not change the winning tip.
    function importCheckpoint(bytes32 id) external {
        if (checkpoints[id].retargetTime == 0) copyCheckpoint(previousFollower, id);
    }

    function copyCheckpoint(PremainnetFollower source, bytes32 id) private {
        require(address(source) != address(0), "no previous follower");
        (uint64 retargetTime, uint64 asertTime, uint32 asertBits) = source.checkpoints(id);
        require(retargetTime != 0, "unverified previous checkpoint");
        checkpoints[id] = DifficultyState(retargetTime, asertTime, asertBits);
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
        uint64 tipHeight = best.height;
        require(height <= tipHeight, "past accepted tip");
        if (height == tipHeight) {
            require(id == best.id, "wrong tip ID");
            require(proof.tipHeader.length == 0 && proof.peaks.length == 0 && proof.siblings.length == 0,
                "tip framing");
            return;
        }

        PremainnetHeader.Header memory header = PremainnetHeader.check(proof.tipHeader);
        require(header.id == best.id && header.height == tipHeight, "wrong accepted tip");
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
