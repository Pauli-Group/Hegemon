// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Native header/MMR preimages on this bounded network fit one BLAKE3 chunk.
library Blake3 {
    function hash(bytes memory input) internal pure returns (bytes32 digest) {
        require(input.length <= 1024, "BLAKE3 chunk length");
        assembly ("memory-safe") {
            function swap32(x) -> y {
                y := or(or(shl(24, and(x, 255)), shl(8, and(x, 0xff00))),
                        or(and(shr(8, x), 0xff00), and(shr(24, x), 255)))
            }
            function rotate(x, n) -> y {
                y := or(shr(n, x), and(shl(sub(32, n), x), 0xffffffff))
            }
            function g(a, b, c, d, x, y) {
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
            let cv := add(m, 512)
            mstore(cv, 0x6a09e667) mstore(add(cv,32), 0xbb67ae85)
            mstore(add(cv,64), 0x3c6ef372) mstore(add(cv,96), 0xa54ff53a)
            mstore(add(cv,128), 0x510e527f) mstore(add(cv,160), 0x9b05688c)
            mstore(add(cv,192), 0x1f83d9ab) mstore(add(cv,224), 0x5be0cd19)
            let len := mload(input)
            for { let pos := 0 } 1 { pos := add(pos,64) } {
                let size := sub(len,pos)
                if gt(size,64) { size := 64 }
                for { let i := 0 } lt(i, 8) { i := add(i,1) } {
                    mstore(add(v,shl(5,i)),mload(add(cv,shl(5,i))))
                }
                mstore(add(v,256), 0x6a09e667) mstore(add(v,288), 0xbb67ae85)
                mstore(add(v,320), 0x3c6ef372) mstore(add(v,352), 0xa54ff53a)
                mstore(add(v,384), 0) mstore(add(v,416), 0)
                mstore(add(v,448), size)
                let last := eq(add(pos,size),len)
                mstore(add(v,480), or(iszero(pos),mul(last,10)))
                for { let i := 0 } lt(i,64) { i := add(i,4) } {
                    let x := 0
                    if lt(i,size) {
                        x := shr(224,mload(add(add(add(input,32),pos),i)))
                        if lt(sub(size,i),4) { x := and(x,shl(mul(sub(4,sub(size,i)),8),0xffffffff)) }
                    }
                    mstore(add(m,mul(i,8)),swap32(x))
                }
                for { let r := 0 } lt(r,7) { r := add(r,1) } {
                    // Each nibble selects one little-endian message word.
                    let order
                    switch r
                    case 0 { order := 0x0123456789abcdef }
                    case 1 { order := 0x263a704d1bc59ef8 }
                    case 2 { order := 0x34acd27e6590bf81 }
                    case 3 { order := 0xa7c9e3df40b25816 }
                    case 4 { order := 0xcd9bfae872530164 }
                    case 5 { order := 0x9eb58cf1d30a2647 }
                    case 6 { order := 0xbf501986ea2c347d }
                    g(v,add(v,128),add(v,256),add(v,384),word(m,order,0),word(m,order,1))
                    g(add(v,32),add(v,160),add(v,288),add(v,416),word(m,order,2),word(m,order,3))
                    g(add(v,64),add(v,192),add(v,320),add(v,448),word(m,order,4),word(m,order,5))
                    g(add(v,96),add(v,224),add(v,352),add(v,480),word(m,order,6),word(m,order,7))
                    g(v,add(v,160),add(v,320),add(v,480),word(m,order,8),word(m,order,9))
                    g(add(v,32),add(v,192),add(v,352),add(v,384),word(m,order,10),word(m,order,11))
                    g(add(v,64),add(v,224),add(v,256),add(v,416),word(m,order,12),word(m,order,13))
                    g(add(v,96),add(v,128),add(v,288),add(v,448),word(m,order,14),word(m,order,15))
                }
                for { let i := 0 } lt(i,256) { i := add(i,32) } {
                    let x := xor(mload(add(v,i)), mload(add(add(v,256),i)))
                    mstore(add(cv,i),x)
                    if last { digest := or(shl(32,digest),swap32(x)) }
                }
                if last { break }
            }
        }
    }
}
