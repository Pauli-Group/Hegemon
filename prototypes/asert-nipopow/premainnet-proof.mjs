import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { blake3 } from '@noble/hashes/blake3';
import { hexlify } from 'ethers';
import { parent } from './membership-proof.mjs';

export const genesis = '0xd9a8cfc158790b0251c7493d7261da771f7d57be63bce750ba8c1af5d92a9ad3';
const chainId = '0x7b7b0899d5444ffd92c38b38188e9ce4f891913ca7cca854fdcae0aa22ca1b49';
const width = 724;
const activation = 18_660;
const timeRolling = 28_860;
const prehashDomain = Buffer.from('hegemon.pow.header-v2');
const coinbasePrefix = Buffer.concat([
    Buffer.from('0100000001', 'hex'),
    Buffer.alloc(32),
    Buffer.from('ffffffff5a4c58', 'hex'),
    Buffer.from('hegemon.bitcoin-asic.pow-v1\0'),
]);
const coinbaseSuffix = Buffer.from('ffffffff010000000000000000016a00000000', 'hex');
const legacyVersion = Buffer.from('00000020', 'hex');

function sha256d(...pieces) {
    const first = createHash('sha256');
    for (const piece of pieces) first.update(piece);
    return createHash('sha256').update(first.digest()).digest();
}

export function headerId(row) {
    assert.equal(row.length, width, 'invalid V2 header width');
    const height = row.readBigUInt64LE(64);
    const preimage = Buffer.concat([prehashDomain, row.subarray(0, 644), row.subarray(676)]);
    if (height >= activation) preimage.fill(0, prehashDomain.length + 432, prehashDomain.length + 480);
    if (height >= timeRolling) preimage.fill(0, prehashDomain.length + 72, prehashDomain.length + 80);
    const coinbase = sha256d(coinbasePrefix, blake3(preimage), row.subarray(648, 676), coinbaseSuffix);
    const time = Buffer.alloc(4);
    time.writeUInt32LE(Number(row.readBigUInt64LE(72) / 1000n));
    return hexlify(sha256d(
        height < activation ? legacyVersion : row.subarray(432, 436),
        Buffer.from(row.subarray(80, 112)).reverse(),
        coinbase, time, row.subarray(640, 648),
    ).reverse());
}

export function readArchive(path) {
    const data = readFileSync(path);
    return indexArchive(data[0] === 0x1f && data[1] === 0x8b ? gunzipSync(data) : data);
}

export function indexArchive(bytes) {
    assert.ok(bytes.length > 0 && bytes.length % width === 0, 'expected consecutive 724-byte headers');
    const blockIds = [genesis];
    const roots = [[]];
    const frontier = [genesis];
    const height = bytes.length / width;
    for (let i = 1; i <= height; i++) {
        const row = bytes.subarray((i - 1) * width, i * width);
        assert.equal(row.readBigUInt64LE(64), BigInt(i), 'header height at ' + i);
        assert.equal(hexlify(row.subarray(0, 32)), chainId, 'chain ID at ' + i);
        assert.equal(hexlify(row.subarray(80, 112)), blockIds[i - 1], 'header linkage at ' + i);
        const id = headerId(row);
        blockIds.push(id);
        const peaks = [];
        let n = i;
        for (let level = 0; n; level++, n = Math.floor(n / 2)) {
            if (n % 2 === 1) peaks.push(frontier[level]);
        }
        peaks.reverse();
        const count = Buffer.alloc(12);
        count.writeBigUInt64LE(BigInt(i));
        count.writeUInt32LE(peaks.length, 8);
        const commitment = blake3(Buffer.concat([
            Buffer.from('hegemon.header-mmr.root-v2'), count,
            ...peaks.map(hash => Buffer.from(hash.slice(2), 'hex')),
        ]));
        assert.equal(hexlify(commitment), hexlify(row.subarray(600, 632)), 'history root at ' + i);
        roots.push(peaks);
        let carry = id;
        let level = 0;
        for (let remaining = i; remaining % 2 === 1; remaining = Math.floor(remaining / 2)) {
            carry = parent(level + 1, frontier[level], carry);
            level++;
        }
        frontier[level] = carry;
    }
    function header(at) {
        assert.ok(Number.isSafeInteger(at) && at >= 0 && at <= height, 'invalid header height');
        return at === 0 ? '0x' : hexlify(bytes.subarray((at - 1) * width, at * width));
    }
    function batch(from, through) {
        assert.ok(Number.isSafeInteger(through) && through > from && through <= height, 'invalid batch tip');
        return [header(from), roots[from], hexlify(bytes.subarray(from * width, through * width))];
    }
    return { height, blockIds, header, batch };
}

if (process.argv[1]?.endsWith('/premainnet-proof.mjs')) {
    const [, , archive, from, through] = process.argv;
    if (!archive || from === undefined || through === undefined) {
        throw Error('Usage: node premainnet-proof.mjs ARCHIVE FROM_HEIGHT THROUGH_HEIGHT');
    }
    const history = readArchive(archive);
    const [startHeader, peaks, headers] = history.batch(Number(from), Number(through));
    console.log(JSON.stringify({
        from: Number(from), through: Number(through), tip: history.blockIds[Number(through)],
        startHeader, peaks, headers,
    }));
}
