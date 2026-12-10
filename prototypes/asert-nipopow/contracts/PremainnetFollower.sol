// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Blake3Tree} from "./Blake3Tree.sol";
import {History} from "./History.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";
import {PremainnetDifficulty as Difficulty} from "./PremainnetDifficulty.sol";
import {PremainnetHeader as PublicHeader} from "./PremainnetHeader.sol";

/// Exact verification of public Hegemon pre-mainnet headers from genesis.
/// An already verified prefix can be reused on any submitted branch.
contract PremainnetFollower {
    bytes32 public constant genesis = PublicHeader.GENESIS;
    uint64 private constant GENESIS_TIME = 1_792_713_600_000;
    uint64 private constant FUTURE_SKEW = 90_000;

    struct Score {
        bytes32 id;
        uint64 height;
        uint128 workHigh;
        uint256 workLow;
    }

    struct Cursor {
        Score score;
        uint64 time;
        uint32 bits;
    }

    struct DifficultyState {
        uint64 retargetTime;
        uint64 asertTime;
        uint32 asertBits;
    }

    Score public best = Score(genesis, 0, 0, 0);
    // Only accepted batch endpoints occupy a slot. A nonzero retarget
    // timestamp identifies a checkpoint originating from verified history.
    mapping(bytes32 => DifficultyState) public checkpoints;
    event VerifiedTip(bytes32 indexed id, uint64 height, uint128 workHigh, uint256 workLow, bool becameBest);

    /// The starting header is empty for genesis. Otherwise the supplied
    /// peaks open all the starting header's predecessors, largest first.
    function submit(bytes calldata startHeader, bytes32[] calldata peaks, bytes calldata headers) external {
        require(headers.length > 0 && headers.length % Native.SIZE == 0, "header framing");
        bytes32[64] memory frontier;
        (Cursor memory parent, DifficultyState memory state) = start(startHeader, peaks, frontier);
        for (uint256 offset = 0; offset < headers.length; offset += Native.SIZE) {
            bytes calldata raw = headers[offset:offset + Native.SIZE];
            PublicHeader.Header memory parsed = PublicHeader.check(raw);
            Cursor memory child = decode(raw, parsed);
            checkTransition(parent, child, state, bytes32(raw[80:112]));
            require(parsed.historyRoot == root(parsed.height, frontier), "history root");
            append(parsed.height, frontier, parsed.id);
            if (parsed.height == Difficulty.ASERT_HEIGHT - 1) {
                state.asertTime = parent.time;
                state.asertBits = child.bits;
            }
            if (parsed.height < Difficulty.ASERT_HEIGHT && parsed.height % 10 == 0) {
                state.retargetTime = child.time;
            }
            parent = child;
        }
        Score memory candidate = parent.score;
        checkpoints[candidate.id] = state;
        bool wins = prefers(candidate, best);
        if (wins) best = candidate;
        emit VerifiedTip(candidate.id, candidate.height, candidate.workHigh, candidate.workLow, wins);
    }

    function start(bytes calldata raw, bytes32[] calldata peaks, bytes32[64] memory frontier)
        private view returns (Cursor memory parent, DifficultyState memory state)
    {
        if (raw.length == 0) {
            require(peaks.length == 0, "genesis framing");
            frontier[0] = genesis;
            parent = Cursor(Score(genesis, 0, 0, 0), GENESIS_TIME, Difficulty.GENESIS_BITS);
            state.retargetTime = GENESIS_TIME;
            return (parent, state);
        }
        PublicHeader.Header memory parsed = PublicHeader.check(raw);
        state = checkpoints[parsed.id];
        require(state.retargetTime != 0, "unverified prefix");
        uint256 count = parsed.height;
        uint256 next;
        for (uint256 level = 64; level != 0; ) {
            --level;
            if (((count >> level) & 1) != 0) {
                require(next < peaks.length, "peak count");
                frontier[level] = peaks[next++];
            }
        }
        require(next == peaks.length && parsed.historyRoot == root(parsed.height, frontier), "prefix root");
        append(parsed.height, frontier, parsed.id);
        parent = decode(raw, parsed);
    }

    function decode(bytes calldata raw, PublicHeader.Header memory parsed) private pure returns (Cursor memory) {
        return Cursor(
            Score(parsed.id, parsed.height, uint128(bytes16(raw[676:692])), uint256(bytes32(raw[692:724]))),
            uint64(uint256(Native.reverse(bytes32(bytes8(raw[72:80]))))),
            uint32(uint256(Native.reverse(bytes32(bytes4(raw[640:644])))))
        );
    }

    function checkTransition(Cursor memory parent, Cursor memory child, DifficultyState memory state, bytes32 link)
        private view
    {
        uint64 height = child.score.height;
        require(height == parent.score.height + 1 && link == parent.score.id, "parent link");
        require(child.time > parent.time && child.time <= block.timestamp * 1000 + FUTURE_SKEW, "header time");
        uint32 bits = height < Difficulty.ASERT_HEIGHT
            ? Difficulty.legacy(height, parent.bits, parent.time - state.retargetTime)
            : Difficulty.asert(height, parent.time, state.asertTime, state.asertBits);
        require(child.bits == bits, "target transition");
        uint256 target = Native.target(bits);
        uint256 credit = (type(uint256).max - target) / (target + 1) + 1;
        uint256 expectedLow;
        unchecked {
            expectedLow = parent.score.workLow + credit;
        }
        uint128 expectedHigh = parent.score.workHigh + (expectedLow < parent.score.workLow ? 1 : 0);
        require(child.score.workHigh == expectedHigh && child.score.workLow == expectedLow, "work transition");
    }

    function root(uint64 count, bytes32[64] memory frontier) private pure returns (bytes32) {
        uint256 length;
        for (uint64 n = count; n != 0; n &= n - 1) ++length;
        bytes32[] memory peaks = new bytes32[](length);
        for (uint256 level = 0; (uint256(count) >> level) != 0; ++level) {
            if (((uint256(count) >> level) & 1) != 0) peaks[--length] = frontier[level];
        }
        return Blake3Tree.hash(abi.encodePacked(
            "hegemon.header-mmr.root-v2", Native.le64(count), Native.le32(uint32(peaks.length)), peaks
        ));
    }

    function append(uint64 count, bytes32[64] memory frontier, bytes32 id) private pure {
        uint256 level;
        while (((uint256(count) >> level) & 1) != 0) {
            id = History.parent(level + 1, frontier[level], id);
            ++level;
        }
        // The final possible header can win. No successor can encode its height.
        if (level < 64) frontier[level] = id;
    }

    function prefers(Score memory a, Score memory b) private pure returns (bool) {
        if (a.workHigh != b.workHigh) return a.workHigh > b.workHigh;
        if (a.workLow != b.workLow) return a.workLow > b.workLow;
        if (a.height != b.height) return a.height > b.height;
        return a.id < b.id;
    }
}
