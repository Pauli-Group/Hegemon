// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Blake3} from "./Blake3.sol";
import {NativeHeader as Native} from "./NativeHeader.sol";

/// Recompute the ID of an exact v0.11.6 public pre-mainnet V2 header.
/// The follower supplies chain acceptance. This library authenticates bytes.
library PremainnetHeader {
    bytes32 internal constant CHAIN = 0x7b7b0899d5444ffd92c38b38188e9ce4f891913ca7cca854fdcae0aa22ca1b49;
    bytes32 internal constant GENESIS = 0xd9a8cfc158790b0251c7493d7261da771f7d57be63bce750ba8c1af5d92a9ad3;
    uint64 private constant GENESIS_TIME = 1_792_713_600_000;
    uint64 private constant ASERT_HEIGHT = 18_660;
    uint64 private constant TIME_ROLLING_HEIGHT = 28_860;
    bytes32 private constant LEGACY = 0xa08fc9ec383eec2bff554c64085bed809160241b89cee84cf2c8f27170a7e41f;
    bytes32 private constant COMBINED = 0xec304529f49e7ddc777e0ca78b189acec753d4fb18aafe15761e686ea3596b7f;
    bytes32 private constant TIME_ROLLING = 0xd5f91874cea4e4eade6ac7f31b2ada7a2902e71e065d02a476dc6e646da1a38f;
    bytes32 private constant VERSION_TAG = keccak256(
        "hegemon.bitcoin80.mining-version-v1\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    );

    struct Header {
        bytes32 id;
        uint64 height;
        bytes32 historyRoot;
    }

    function rulesAt(uint64 height) private pure returns (bytes32) {
        if (height >= TIME_ROLLING_HEIGHT) return TIME_ROLLING;
        return height >= ASERT_HEIGHT ? COMBINED : LEGACY;
    }

    function sha256d(bytes memory data) private pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(data)));
    }

    function prehash(bytes calldata raw, uint64 height) private pure returns (bytes32) {
        string memory domain = "hegemon.pow.header-v2";
        if (height >= TIME_ROLLING_HEIGHT) {
            return Blake3.hash(abi.encodePacked(
                domain, raw[:72], bytes8(0), raw[80:432], bytes32(0), bytes16(0), raw[480:644], raw[676:]
            ));
        }
        if (height >= ASERT_HEIGHT) {
            return Blake3.hash(abi.encodePacked(
                domain, raw[:432], bytes32(0), bytes16(0), raw[480:644], raw[676:]
            ));
        }
        return Blake3.hash(abi.encodePacked(domain, raw[:644], raw[676:]));
    }

    function check(bytes calldata raw) internal pure returns (Header memory h) {
        require(raw.length == Native.SIZE && bytes32(raw[:32]) == CHAIN, "pre-mainnet header");
        h.height = uint64(uint256(Native.reverse(bytes32(bytes8(raw[64:72])))));
        uint64 count = uint64(uint256(Native.reverse(bytes32(bytes8(raw[632:640])))));
        require(h.height > 0 && count == h.height && bytes32(raw[32:64]) == rulesAt(h.height), "height or rules");
        uint64 time = uint64(uint256(Native.reverse(bytes32(bytes8(raw[72:80])))));
        require(time > GENESIS_TIME && time / 1000 <= type(uint32).max, "header time");
        if (h.height >= TIME_ROLLING_HEIGHT) require(time % 1000 == 0, "time precision");
        require(
            bytes32(raw[256:288]) == 0 && bytes16(raw[288:304]) == 0 &&
            bytes32(raw[384:416]) == 0 && bytes16(raw[416:432]) == 0 &&
            bytes32(raw[480:512]) == 0 && bytes16(raw[512:528]) == 0,
            "projection fields"
        );
        bytes4 version = 0x00000020;
        if (h.height >= ASERT_HEIGHT) {
            version = bytes4(raw[432:436]);
            uint32 decoded = uint32(uint256(Native.reverse(bytes32(version))));
            require(
                decoded & 0xe000001f == 0x20000000 && keccak256(raw[436:480]) == VERSION_TAG,
                "mining version"
            );
        } else {
            require(bytes32(raw[432:464]) == 0 && bytes16(raw[464:480]) == 0, "legacy version");
        }

        h.historyRoot = bytes32(raw[600:632]);
        uint32 bits = uint32(uint256(Native.reverse(bytes32(bytes4(raw[640:644])))));
        uint256 target = Native.target(bits);
        bytes32 coinbase = sha256d(abi.encodePacked(
            hex"0100000001", bytes32(0), hex"ffffffff5a4c58", "hegemon.bitcoin-asic.pow-v1", bytes1(0),
            prehash(raw, h.height), raw[648:676], hex"ffffffff010000000000000000016a00000000"
        ));
        h.id = Native.reverse(sha256d(abi.encodePacked(
            version, Native.reverse(bytes32(raw[80:112])), coinbase, Native.le32(uint32(time / 1000)),
            raw[640:644], raw[644:648]
        )));
        require(uint256(h.id) <= target, "insufficient PoW");
    }
}
