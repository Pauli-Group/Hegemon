// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {NativeHeader as Native} from "./NativeHeader.sol";
import {History} from "./History.sol";

/// Three-quarters relative work windows from a fixed local genesis. A session
/// can span transactions. Only a completely verified tip can change fork choice.
contract AsertFollower {
    bytes32 public constant genesis = 0xdf664b4fff6c1e4e0e9e7c0bb79bdf60bb57e744562825a184c6afb62d8a8c89;
    bytes32 public constant chain = 0x2cc17da7f0b59971e831458130bf816769f6a1c706e19c578aef7133f1700522;
    bytes32 public constant rules = 0xa08fc9ec383eec2bff554c64085bed809160241b89cee84cf2c8f27170a7e41f;
    uint64 public immutable epoch;
    uint64 public constant CAP = 6;
    uint16 public constant LAMBDA = 8;
    uint16 public constant GRINDING_BITS = 16;
    uint32 public constant DRAWS = 275;

    struct Score {
        bytes32 id;
        uint64 height;
        uint64 work;
    }
    Score public best;
    event VerifiedTip(bytes32 indexed id, uint64 height, uint64 work, bool becameBest);

    struct Session {
        Score tip;
        Score cursor;
        uint64 time;
        bool sparse;
        bytes32[13] frontier;
        bytes32[13] terminal;
        uint64[] outstanding;
    }
    mapping(address => Session) private sessions;

    constructor(uint64 evaluationEpoch) {
        require(evaluationEpoch >= Native.GENESIS_TIME);
        epoch = evaluationEpoch;
        best = Score(genesis, 0, 0);
    }

    function threshold(uint64 total) public pure returns (uint64) {
        uint64 bits;
        for (uint64 x = total / 2 + 1; x != 0; x >>= 1) ++bits;
        return 24 * CAP * (LAMBDA + 1 + 2 * bits);
    }

    function work48(uint64 w) private pure returns (bytes memory) {
        return abi.encodePacked(bytes32(0), bytes8(0), bytes8(w));
    }

    function recordQueries(Session storage s, uint64 baseWork, uint64 width) private {
        uint64 total = s.tip.work;
        bytes memory seed = abi.encodePacked(
            "hegemon.native.relative.windows.v1",
            genesis,
            genesis,
            s.tip.id,
            Native.le64(epoch),
            bytes8(0),
            Native.le64(s.tip.height),
            work48(0),
            work48(total),
            work48(CAP),
            bytes2(Native.le32(LAMBDA)),
            bytes2(Native.le32(GRINDING_BITS))
        );
        while (true) {
            bytes memory window = abi.encodePacked(seed, work48(width));
            uint256 radix = addmod(type(uint256).max, 1, width);
            for (uint32 i = 0; i < DRAWS; ++i) {
                bytes memory input = abi.encodePacked(window, Native.le32(i));
                uint256 hi = uint256(sha256(abi.encodePacked(input, bytes1(0))));
                uint256 lo = uint256(sha256(abi.encodePacked(input, bytes1(0x01))));
                uint64 point = total - width + uint64(addmod(mulmod(hi, radix, width), lo, width));
                if (point < baseWork) s.outstanding.push(point);
            }
            if (width == total) break;
            width = width >= total - width ? total : width * 2;
        }
    }

    /// Starting again replaces only the submitter's own partial session.
    function begin(
        bytes32 advertised,
        bytes calldata tipRow,
        bytes calldata boundary,
        bytes32[] calldata boundaryPeaks,
        bytes32[] calldata tipPeaks,
        bytes32[] calldata genesisPath
    ) external {
        Native.Header memory t = Native.check(tipRow, chain, rules, epoch);
        require(t.id == advertised, "advertised tip");
        delete sessions[msg.sender];
        Session storage s = sessions[msg.sender];
        s.tip = Score(t.id, t.height, t.work);
        if (boundary.length == 0) {
            require(
                boundaryPeaks.length == 0 && tipPeaks.length == 0 && genesisPath.length == 0,
                "full framing"
            );
            s.cursor = Score(genesis, 0, 0);
            s.time = Native.GENESIS_TIME;
            s.frontier[0] = genesis;
            return;
        }
        Native.Header memory b = Native.check(boundary, chain, rules, epoch);
        uint64 width = threshold(t.work);
        require(t.work > width && b.height < t.height && b.work <= t.work - width, "suffix work");
        bytes32[13] memory levels = History.restore(b.height, boundaryPeaks);
        require(History.root(b.height, levels) == b.root, "boundary MMR");
        History.append(b.height, levels, b.id);
        s.frontier = levels;
        bytes32[13] memory peaks = History.restore(t.height, tipPeaks);
        require(History.root(t.height, peaks) == t.root, "tip MMR");
        History.open(t.height, peaks, 0, genesis, genesisPath);
        s.terminal = peaks;
        s.cursor = Score(b.id, b.height, b.work);
        s.time = b.time;
        s.sparse = true;
        recordQueries(s, b.work, width);
    }

    function sample(bytes calldata row, bytes32[] calldata siblings) external {
        Session storage s = sessions[msg.sender];
        require(s.sparse, "no sparse session");
        Native.Header memory h = Native.check(row, chain, rules, epoch);
        require(h.credit <= CAP && h.work >= h.credit, "sample work");
        require(
            History.open(s.tip.height, s.terminal, h.height, h.id, siblings) == h.root,
            "sample prefix"
        );
        uint64[] storage todo = s.outstanding;
        uint256 before = todo.length;
        uint256 i;
        while (i < todo.length) {
            uint64 point = todo[i];
            if (point < h.work - h.credit || point >= h.work) {
                ++i;
                continue;
            }
            todo[i] = todo[todo.length - 1];
            todo.pop();
        }
        require(todo.length < before, "unrequested sample");
    }

    function advance(bytes calldata rows) external {
        Session storage s = sessions[msg.sender];
        require(s.tip.id != 0 && rows.length > 0 && rows.length % Native.SIZE == 0, "suffix framing");
        bytes32[13] memory levels = s.frontier;
        Score memory c = s.cursor;
        uint64 time = s.time;
        bool sparse = s.sparse;
        uint64 n = s.tip.height;
        require(rows.length / Native.SIZE <= n - c.height, "past tip");
        for (uint256 off = 0; off < rows.length; off += Native.SIZE) {
            Native.Header memory h = Native.check(rows[off:off + Native.SIZE], chain, rules, epoch);
            require(h.height == c.height + 1 && h.parent == c.id && h.time > time, "suffix linkage");
            require(h.bits == Native.expectedBits(c.height, time), "ASERT");
            require((!sparse || h.credit <= CAP) && h.work == uint256(c.work) + h.credit, "suffix credit");
            require(h.root == History.root(h.height, levels), "suffix MMR");
            History.append(h.height, levels, h.id);
            c = Score(h.id, h.height, h.work);
            time = h.time;
        }
        s.cursor = c;
        s.time = time;
        s.frontier = levels;
    }

    function progress(address prover) external view returns (uint64 height, uint256 samplesRemaining) {
        Session storage s = sessions[prover];
        return (s.cursor.height, s.outstanding.length);
    }

    function finish() external {
        Session storage s = sessions[msg.sender];
        Score memory x = s.cursor;
        require(
            s.tip.id != 0 &&
                x.id == s.tip.id &&
                x.height == s.tip.height &&
                x.work == s.tip.work &&
                s.outstanding.length == 0,
            "incomplete proof"
        );
        Score memory y = best;
        bool wins = x.work > y.work ||
            (x.work == y.work && (x.height > y.height || (x.height == y.height && x.id < y.id)));
        if (wins) best = x;
        emit VerifiedTip(x.id, x.height, x.work, wins);
        delete sessions[msg.sender];
    }
}
