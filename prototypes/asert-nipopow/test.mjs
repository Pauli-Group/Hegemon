import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { hexlify } from 'ethers';
import { blake3 } from '@noble/hashes/blake3';
import { compile } from './compile.mjs';
import { ethereum } from './evm.mjs';

const source = `pragma solidity 0.8.30;
import {NativeHeader as N} from "./NativeHeader.sol";
import {Blake3} from "./Blake3.sol";
contract Primitives {
    function digest(bytes calldata b) external pure returns (bytes32) {return Blake3.hash(b);}
    function bits(uint64 h, uint64 t) external pure returns (uint32) {return N.expectedBits(h,t);}
    function decode(uint32 b) external pure returns (uint256) {return N.target(b);}
}`;
const evm = await ethereum(mkdtempSync(join(tmpdir(), 'hegemon-nipopow-unit-')));
try {
    const c = await evm.deploy(
        compile({ 'Primitives.sol': { content: source } })['Primitives.sol'].Primitives,
    );
    for (const size of [0, 1, 3, 4, 26, 63, 64, 65, 94, 128, 257, 713, 1024]) {
        const input = Uint8Array.from({ length: size }, (_, i) => (i * 73 + size) & 255);
        assert.equal(
            (await c.call('digest', [input]))[0],
            hexlify(blake3(input)),
            'BLAKE3 length ' + size,
        );
    }
    await assert.rejects(c.call('digest', [new Uint8Array(1025)]), /BLAKE3 chunk length/);
    const start = 1_782_840_600_000;
    for (const [h, t, want] of [
        [0, start, 0x203fffff],
        [1, start + 60000, 0x203fffff],
        [60, start + 3600000 + 3600000, 0x207ffffe],
        [60, start + 3600000 - 3600000, 0x201fffff],
        [1, start + 1000000000, 0x207fffff],
    ]) {
        assert.equal(Number((await c.call('bits', [h, t]))[0]), want);
    }
    assert.equal(Number((await c.call('bits', [65535, start]))[0]), 0x01010000);
    for (const bits of [0, 0x20800001, 0x21000100, 0x20000001])
        await assert.rejects(c.call('decode', [bits]));
    console.log(
        'BLAKE3 single-chunk differential, ASERT anchor, clamp, negative exponent and compact rejection passed',
    );
} finally {
    await evm.close();
}
