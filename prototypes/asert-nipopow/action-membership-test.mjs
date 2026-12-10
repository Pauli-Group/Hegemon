import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { blake3 } from '@noble/hashes/blake3';
import { concat, getBytes, hexlify, toBeHex } from 'ethers';
import { actionProof } from './action-proof.mjs';
import { compile } from './compile.mjs';
import { ethereum } from './evm.mjs';
import { deployFollower } from './follow.mjs';
import { membershipProof } from './membership-proof.mjs';
import { epoch } from './native.mjs';

const actionHarness = `pragma solidity 0.8.30;
import {ActionInclusion} from "./ActionInclusion.sol";
import {Blake3Tree} from "./Blake3Tree.sol";
import {PremainnetHeader} from "./PremainnetHeader.sol";
contract ActionHarness {
    function contains(bytes calldata row, bytes calldata id, ActionInclusion.Proof calldata proof)
        external pure returns (bool) {
        return ActionInclusion.verify(row, id, proof);
    }
    function digest(bytes calldata data) external pure returns (bytes32) {
        return Blake3Tree.hash(data);
    }
    function identify(bytes calldata row) external pure returns (bytes32) {
        return PremainnetHeader.check(row).id;
    }
}
contract RecordedWinner {
    bytes32 public constant genesis = PremainnetHeader.GENESIS;
    bytes32 private immutable tip;
    uint64 private immutable height;
    constructor(bytes32 id, uint64 h) { tip = id; height = h; }
    function best() external view returns (bytes32, uint64, uint128, uint256) {
        return (tip, height, 0, 0);
    }
}`;

const { chain, genesis, rules } = JSON.parse(readFileSync(new URL('./evidence/summary.json', import.meta.url)));
const noAncestors = { tipHeader: '0x', peaks: [], siblings: [] };
const knownIds = Array.from({ length: 10_000 }, (_, index) =>
    '0x' + createHash('sha384').update('action for Solidity test ' + index).digest('hex'),
);
const flip = (hex) => toBeHex(BigInt(hex) ^ 1n, getBytes(hex).length);

function actionCommitment(ids) {
    const count = Buffer.alloc(4);
    count.writeUInt32LE(ids.length);
    const preimage = Buffer.concat([
        Buffer.from('hegemon-native-extrinsics-v1'), count, ...ids.map(getBytes),
    ]);
    return blake3(preimage);
}

function fixtureRow(ids) {
    const row = Buffer.alloc(724);
    row.set(actionCommitment(ids), 352);
    row.writeUInt32LE(ids.length, 544);
    return row;
}

function le(value, length) {
    return getBytes(toBeHex(value, length)).reverse();
}

function sha256d(input) {
    return createHash('sha256').update(createHash('sha256').update(input).digest()).digest();
}

// Header-only fixtures with the isolated Development profile, real PoW and
// exact roots. The action IDs exercise membership independently of a wallet.
function mineFixture(preceding, ids) {
    const row = fixtureRow(ids);
    const height = preceding.length;
    const tip = preceding.at(-1);
    const peaks = membershipProof({ blockIds: [...preceding, null] }, 0).peaks;
    const root = blake3(getBytes(concat([
        Buffer.from('hegemon.header-mmr.root-v2'), le(height, 8), le(peaks.length, 4), ...peaks,
    ])));
    const time = 1_782_840_600_000 + 60_000 * height;
    row.set(getBytes(chain), 0);
    row.set(getBytes(rules), 32);
    row.writeBigUInt64LE(BigInt(height), 64);
    row.writeBigUInt64LE(BigInt(time), 72);
    row.set(getBytes(tip), 80);
    row.set(root, 600);
    row.writeBigUInt64LE(BigInt(height), 632);
    row.writeUInt32LE(0x203fffff, 640);
    row.set(getBytes(toBeHex(4 * height, 48)), 676);
    const prehash = blake3(getBytes(concat([
        Buffer.from('hegemon.pow.header-v2'), row.subarray(0, 644), row.subarray(676),
    ])));
    const merkle = sha256d(getBytes(concat([
        '0x0100000001', Buffer.alloc(32), '0xffffffff5a4c58',
        Buffer.from('hegemon.bitcoin-asic.pow-v1\x00'), prehash, row.subarray(648, 676),
        '0xffffffff010000000000000000016a00000000',
    ])));
    for (let nonce = 0; ; ++nonce) {
        row.writeUInt32LE(nonce, 644);
        const id = hexlify(sha256d(getBytes(concat([
            '0x00000020', getBytes(tip).reverse(), merkle, le(time / 1000, 4), row.subarray(640, 648),
        ]))).reverse());
        if (BigInt(id) <= (0x3fffffn << 232n)) return { row, id };
    }
}

async function submit(follower, branch, label) {
    const last = branch.at(-1);
    await follower.tx('begin', [last.id, last.row, '0x', [], [], []], label + '/begin');
    await follower.tx('advance', [concat(branch.map(block => block.row))], label + '/advance');
    await follower.tx('finish', [], label + '/finish');
}

const evm = await ethereum(mkdtempSync(join(tmpdir(), 'hegemon-action-membership-')));
try {
    const artifacts = compile({ 'ActionHarness.sol': { content: actionHarness } });
    const harness = await evm.deploy(artifacts['ActionHarness.sol'].ActionHarness);
    const contains = async (row, id, proof) => (await harness.call('contains', [row, id, proof]))[0];
    for (const size of [1023, 1024, 1025, 2048, 2049, 2054]) {
        const bytes = Uint8Array.from({ length: size }, (_, i) => (i * 17 + (i >> 8)) & 255);
        assert.equal((await harness.call('digest', [bytes]))[0], hexlify(blake3(bytes)));
    }
    for (const count of [1, 20, 21, 22, 42, 43, 64, 106, 10_000]) {
        const ids = knownIds.slice(0, count);
        const row = fixtureRow(ids);
        const indices = new Set([0, count - 1, Math.floor(count / 2)]);
        if (count > 20) indices.add(20);
        for (const index of indices) {
            const proof = actionProof(ids, index);
            assert.equal(await contains(row, ids[index], proof), true, `action ${index} of ${count}`);
            assert.equal(await contains(row, flip(ids[index]), proof), false);
        }
    }
    const ids = knownIds.slice(0, 22);
    const id = ids[20];
    const split = actionProof(ids, 20);
    const row = fixtureRow(ids);
    assert.ok(split.second.siblings.length > 0);
    assert.equal(await contains(row, id, { ...split, second: { data: '0x', siblings: [] } }), false);
    assert.equal(await contains(row, id, { ...split, index: 19 }), false);
    const altered = {
        ...split, first: { ...split.first, siblings: split.first.siblings.map(flip) },
    };
    assert.equal(await contains(row, id, altered), false);
    const padded = {
        ...split, second: { ...split.second, data: split.second.data + '00' },
    };
    assert.equal(await contains(row, id, padded), false);
    row.writeUInt32LE(ids.length + 1, 544);
    assert.equal(await contains(row, id, split), false);
    assert.equal(await contains(fixtureRow([]), id, split), false);

    const follower = await deployFollower(evm, artifacts['AsertFollower.sol'].AsertFollower, epoch);
    const member = await evm.deploy(
        artifacts['AsertChainMembership.sol'].AsertChainMembership, ['address'], [follower.address],
    );
    const check = async (target, proof = noAncestors, action = split, claimed = id) =>
        (await member.call('verifyTransaction', [claimed, target, proof, action]))[0];
    const first = mineFixture([genesis], ids);
    const second = mineFixture([genesis, first.id], []);
    assert.equal(await check(first.row), false);
    await submit(follower, [first], 'action/tip');
    assert.equal((await member.call('verifyBlock', [1, first.id, noAncestors]))[0], true);
    assert.equal(await check(first.row), true);
    assert.equal(await check(first.row, noAncestors, split, ids[19]), false);
    assert.equal(await check(first.row, noAncestors, altered), false);

    await submit(follower, [first, second], 'action/ancestor');
    const proof = membershipProof({ tipHeader: second.row, blockIds: [genesis, first.id, second.id] }, 1);
    assert.equal((await member.call('verifyBlock', [1, first.id, proof]))[0], true);
    assert.equal(await check(first.row, proof), true);
    assert.equal(await check(first.row), false);
    assert.equal(await check(second.row), false);

    const other = mineFixture([genesis], [knownIds[24]]);
    const otherSecond = mineFixture([genesis, other.id], []);
    const otherThird = mineFixture([genesis, other.id, otherSecond.id], []);
    await submit(follower, [other, otherSecond, otherThird], 'action/reorg');
    const newProof = membershipProof({
        tipHeader: otherThird.row, blockIds: [genesis, other.id, otherSecond.id, otherThird.id],
    }, 1);
    assert.equal(await check(first.row, proof), false);
    assert.equal(await check(first.row, newProof), false);
    assert.equal(await check(other.row, newProof, actionProof([knownIds[24]], 0), knownIds[24]), true);
    console.log('Transaction membership passed for up to 10,000 actions, split IDs, invalid witnesses and fork changes.');

    const pre = JSON.parse(readFileSync(new URL('./evidence/premainnet-membership-fixtures.json', import.meta.url)));
    const premainnetArtifact = artifacts['PremainnetChainMembership.sol'].PremainnetChainMembership;
    async function withWinner(id, height) {
        const f = await evm.deploy(artifacts['ActionHarness.sol'].RecordedWinner, ['bytes32', 'uint64'], [id, height]);
        return evm.deploy(premainnetArtifact, ['address'], [f.address]);
    }
    const real = await withWinner(pre.real.id, pre.real.height);
    const [included] = pre.real.actionIds;
    const action = actionProof(pre.real.actionIds, 0);
    const genesisOpening = { tipHeader: pre.real.header, peaks: [pre.genesis], siblings: [] };
    assert.equal((await real.call('verifyBlock', [pre.real.height, pre.real.id, noAncestors]))[0], true);
    assert.equal((await real.call('verifyBlock', [0, pre.genesis, genesisOpening]))[0], true);
    assert.equal((await real.call('verifyTransaction', [included, pre.real.header, noAncestors, action]))[0], true);
    assert.equal((await real.call('verifyTransaction', [flip(included), pre.real.header, noAncestors, action]))[0], false);
    const wide = await withWinner(pre.wide.tip, pre.wide.height);
    assert.equal((await harness.call('identify', [pre.wide.leafHeader]))[0], pre.wide.leafId);
    assert.equal((await wide.call('verifyBlock', [pre.wide.leafHeight, pre.wide.leafId, pre.wide.proof]))[0], true);
    assert.equal((await wide.call('verifyBlock', [pre.wide.leafHeight + 1, pre.wide.leafId, pre.wide.proof]))[0], false);
    console.log('Verified the canonical pre-mainnet block 1 action and a 50,000-header research MMR opening.');
} finally {
    await evm.close();
}
