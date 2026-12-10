import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { getBytes, hexlify, toBeHex } from 'ethers';
import { compile } from './compile.mjs';
import { ethereum } from './evm.mjs';
import { deployFollower, submit } from './follow.mjs';
import { membershipProof } from './membership-proof.mjs';
import { epoch } from './native.mjs';

function load(file) {
    return JSON.parse(gunzipSync(readFileSync(new URL('./evidence/' + file, import.meta.url))));
}
const packets = load('proofs.json.gz');
const archive = load('membership-history.json.gz');
const nominal = packets.find(p => p.height === 1500);
const fast = packets.find(p => p.height === 1400);
const extension = packets.find(p => p.height === 1750);
const prefix = { tipHeader: nominal.tipRow, blockIds: archive.blockIds.slice(0, nominal.height + 1) };
const empty = { tipHeader: '0x', peaks: [], siblings: [] };
const flip = word => toBeHex(BigInt(word) ^ 1n, 32);
const genesis = archive.blockIds[0];

// The native proof builder independently supplied these historical openings.
assert.equal(archive.tipHeader, extension.tipRow);
assert.equal(archive.blockIds.at(-1), extension.tip);
assert.equal(prefix.blockIds.at(-1), nominal.tip);
assert.deepEqual(membershipProof(archive, 0).siblings, extension.genesisPath);
for (const sample of extension.samples) {
    const height = Number(Buffer.from(sample.row.slice(2), 'hex').readBigUInt64LE(64));
    const proof = membershipProof(archive, height);
    assert.deepEqual(proof.peaks, extension.tipPeaks);
    assert.deepEqual(proof.siblings, sample.siblings);
}

const artifacts = compile();
const evm = await ethereum(mkdtempSync(join(tmpdir(), 'hegemon-membership-')));
try {
    const follower = await deployFollower(evm, artifacts['AsertFollower.sol'].AsertFollower, epoch);
    const companion = await evm.deploy(
        artifacts['AsertBlockMembership.sol'].AsertBlockMembership, ['address'], [follower.address],
    );
    const check = async (height, id, proof) => (await companion.call('verifyBlock', [height, id, proof]))[0];
    assert.equal(await check(0, genesis, empty), true);
    assert.equal(await check(0, flip(genesis), empty), false);
    assert.equal(await check(1, genesis, empty), false);

    await submit(evm, follower, nominal, 'membership/nominal');
    const oldProof = membershipProof(prefix, 37);
    assert.equal(await check(37, archive.blockIds[37], oldProof), true);
    await submit(evm, follower, fast, 'membership/fast');
    assert.equal(await check(37, archive.blockIds[37], oldProof), false);
    assert.equal(await check(fast.height, fast.tip, empty), true);
    const fastGenesis = { tipHeader: fast.tipRow, peaks: fast.tipPeaks, siblings: fast.genesisPath };
    assert.equal(await check(0, genesis, fastGenesis), true);

    await submit(evm, follower, extension, 'membership/extension');
    assert.equal(await check(0, genesis, fastGenesis), false);
    assert.equal(await check(37, archive.blockIds[37], oldProof), false);
    for (const height of [0, 1, 37, 1023, 1024, 1535, 1536, 1748, 1749, 1750])
        assert.equal(await check(height, archive.blockIds[height], membershipProof(archive, height)), true);
    assert.equal(await check(fast.height, fast.tip, membershipProof(archive, fast.height)), false);
    assert.equal(await check(extension.height + 1, extension.tip, empty), false);

    const h = 37, id = archive.blockIds[h], proof = membershipProof(archive, h);
    assert.equal(await check(h, flip(id), proof), false);
    assert.equal(await check(h + 1, id, proof), false);
    assert.equal(await check(extension.height, extension.tip, proof), false);
    const changedTip = getBytes(proof.tipHeader);
    changedTip[600] ^= 1; // The history root in the native tip header.
    for (const changed of [
        { tipHeader: '0x01' },
        { tipHeader: hexlify(changedTip) },
        { peaks: proof.peaks.slice(1) },
        { peaks: [flip(proof.peaks[0]), ...proof.peaks.slice(1)] },
        { siblings: proof.siblings.slice(1) },
        { siblings: [flip(proof.siblings[0]), ...proof.siblings.slice(1)] },
    ]) assert.equal(await check(h, id, { ...proof, ...changed }), false);
    console.log('Read-only membership passed for genesis, the tip, arbitrary ancestors, fork changes and invalid proofs.');
} finally {
    await evm.close();
}
