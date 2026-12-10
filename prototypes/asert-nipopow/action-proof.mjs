import assert from 'node:assert/strict';
import { compress, IV } from '@noble/hashes/blake2s';
import { getBytes, hexlify, isHexString } from 'ethers';

const chunkSize = 1024;
const idLength = 48;
const prefixLength = 32;
const permutation = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const order = [...Array(16).keys()];
const schedule = [];
let round = order;
for (let i = 0; i < 7; i++) {
    schedule.push(...round);
    round = permutation.map(j => round[j]);
}

// BLAKE3 reuses the compression rounds exposed by the pinned BLAKE2s
// library with its own schedule, counter, block length and flags.
function chainingValue(state, block, length, index, flags) {
    const words = Array.from({ length: 16 }, (_, i) => block.readUInt32LE(i * 4));
    const compressed = compress(schedule, 0, words, 7, ...state, ...IV.slice(0, 4), index, 0, length, flags);
    return Array.from({ length: 8 }, (_, i) => (compressed[`v${i}`] ^ compressed[`v${i + 8}`]) >>> 0);
}

function encode(words) {
    const bytes = Buffer.alloc(words.length * 4);
    for (const [index, word] of words.entries()) bytes.writeUInt32LE(word, index * 4);
    return bytes;
}

function chunkChainingValue(input, chunkIndex) {
    const chunk = input.subarray(chunkIndex * chunkSize, (chunkIndex + 1) * chunkSize);
    const work = Buffer.alloc(64);
    let state = IV;
    for (let offset = 0; offset < chunk.length; offset += work.length) {
        const block = chunk.subarray(offset, offset + work.length);
        const start = offset === 0 ? 1 : 0;
        const end = offset + block.length === chunk.length ? 2 : 0;
        work.fill(0);
        block.copy(work);
        state = chainingValue(state, work, block.length, chunkIndex, start | end);
    }
    return state;
}

const leftSubtreeSize = (count) => 2 ** Math.floor(Math.log2(count - 1));

function subtree(input, start, count) {
    if (count === 1) return chunkChainingValue(input, start);
    const left = leftSubtreeSize(count);
    const words = [...subtree(input, start, left), ...subtree(input, start + left, count - left)];
    return chainingValue(IV, encode(words), 64, 0, 4);
}

function open(input, index) {
    const chunk = input.subarray(index * chunkSize, (index + 1) * chunkSize);
    const siblings = [];
    let count = Math.ceil(input.length / chunkSize);
    let start = 0;
    while (count > 1) {
        const left = leftSubtreeSize(count);
        if (index < start + left) {
            siblings.push(subtree(input, start + left, count - left));
            count = left;
        } else {
            siblings.push(subtree(input, start, left));
            start += left;
            count -= left;
        }
    }
    return { data: hexlify(chunk), siblings: siblings.reverse().map(cv => hexlify(encode(cv))) };
}

/// Build the Solidity action witness from the block's ordered 48-byte IDs.
export function actionProof(actionIds, index) {
    assert.ok(actionIds.length <= 10_000, 'too many native actions');
    assert.ok(Number.isInteger(index) && index >= 0 && index < actionIds.length, 'invalid action index');
    const prefix = Buffer.alloc(prefixLength);
    prefix.write('hegemon-native-extrinsics-v1');
    prefix.writeUInt32LE(actionIds.length, 28);
    const ids = actionIds.map(id => {
        assert.ok(isHexString(id, idLength), 'expected a 48-byte Hegemon transaction ID');
        return getBytes(id);
    });
    const input = Buffer.concat([prefix, ...ids]);
    const start = prefixLength + index * idLength;
    const first = Math.floor(start / chunkSize);
    const split = start % chunkSize + idLength > chunkSize;
    return {
        index,
        first: open(input, first),
        second: split ? open(input, first + 1) : { data: '0x', siblings: [] },
    };
}
