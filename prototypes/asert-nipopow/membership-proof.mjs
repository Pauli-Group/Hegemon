import assert from 'node:assert/strict';
import { blake3 } from '@noble/hashes/blake3';
import { getBytes, hexlify, isHexString } from 'ethers';
import { rpc } from './native.mjs';

// Each packet gives a contiguous suffix ending at an immutable tip ID. The
// parent of its first row names the tip of the next, earlier packet.
export async function historyFromNode(url, tip, height, epoch) {
    assert.ok(Number.isSafeInteger(height) && height >= 0 && height <= 4095);
    const blockIds = new Array(height + 1);
    blockIds[height] = tip;
    let tipHeader = '0x';
    for (let end = height; end > 0; ) {
        const p = await rpc(url, 'hegemon_nipopowProof', [blockIds[end], epoch]);
        assert.equal(p.tip, blockIds[end]);
        assert.equal(p.height, end);
        assert.ok(Number.isInteger(p.baseHeight) && p.baseHeight >= 0 && p.baseHeight < end);
        assert.equal(p.suffix.length, end - p.baseHeight);
        assert.equal(p.suffix.at(-1), p.tipRow);
        if (end === height) tipHeader = p.tipRow;
        for (const [index, row] of p.suffix.entries()) {
            const parentHeight = p.baseHeight + index;
            assert.ok(isHexString(row, 724), 'expected a native header projection');
            const bytes = Buffer.from(row.slice(2), 'hex');
            assert.equal(bytes.readBigUInt64LE(64), BigInt(parentHeight + 1));
            blockIds[parentHeight] = hexlify(bytes.subarray(80, 112));
        }
        end = p.baseHeight;
    }
    return { tipHeader, blockIds };
}

const domain = Buffer.from('hegemon.header-mmr.node-v2');
export function parent(level, left, right) {
    const depth = Buffer.alloc(4);
    depth.writeUInt32LE(level);
    const hash = blake3.create().update(domain).update(depth);
    return hexlify(hash.update(getBytes(left)).update(getBytes(right)).digest());
}

export function membershipProof({ blockIds, tipHeader }, height) {
    // The tip's MMR contains its predecessors, starting with genesis at index zero.
    const count = blockIds.length - 1;
    assert.ok(count >= 0, 'missing accepted tip');
    assert.ok(Number.isSafeInteger(height) && height >= 0 && height <= count, 'invalid block height');
    if (height === count) return { tipHeader: '0x', peaks: [], siblings: [] };
    const peaks = [];
    const siblings = [];
    let start = 0;
    // Each set bit contributes one complete tree, largest first. Only the tree
    // containing the selected height contributes siblings to its opening.
    for (let depth = Math.floor(Math.log2(count)); depth >= 0; --depth) {
        const size = 2 ** depth;
        if (Math.floor(count / size) % 2 === 0) continue;
        let row = blockIds.slice(start, start + size);
        let index = height - start;
        for (let level = 1; row.length > 1; ++level) {
            if (index >= 0 && index < row.length)
                siblings.push(row[index % 2 === 0 ? index + 1 : index - 1]);
            const parents = [];
            for (let i = 0; i < row.length; i += 2) parents.push(parent(level, row[i], row[i + 1]));
            row = parents;
            index = Math.floor(index / 2);
        }
        peaks.push(row[0]);
        start += size;
    }
    return { tipHeader, peaks, siblings };
}
