import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { actionProof } from './action-proof.mjs';
import { compile } from './compile.mjs';
import { ethereum } from './evm.mjs';
import { membershipProof } from './membership-proof.mjs';
import { indexArchive, readArchive, genesis } from './premainnet-proof.mjs';

const source = `pragma solidity 0.8.30;
import {PremainnetDifficulty as Difficulty} from "./PremainnetDifficulty.sol";
contract DifficultyHarness {
    function asert(uint64 height, uint64 parentTime, uint64 anchorTime, uint32 anchorBits)
        external pure returns (uint32)
    {
        return Difficulty.asert(height, parentTime, anchorTime, anchorBits);
    }
}`;
const artifacts = compile({ 'DifficultyHarness.sol': { content: source } });
const follower = artifacts['PremainnetFollower.sol'].PremainnetFollower;
const member = artifacts['PremainnetChainMembership.sol'].PremainnetChainMembership;
const chain = artifacts['PremainnetChain.sol'].PremainnetChain;
const fixture = JSON.parse(readFileSync(new URL('./evidence/premainnet-membership-fixtures.json', import.meta.url)));
const history = indexArchive(Buffer.from(fixture.real.header.slice(2), 'hex'));
const canonical = readArchive(fileURLToPath(new URL('./evidence/premainnet-bootstrap-headers.scale.gz', import.meta.url)));
const research = readArchive(fileURLToPath(new URL('./evidence/premainnet-retarget-fixture.scale.gz', import.meta.url)));
const evm = await ethereum(mkdtempSync(join(tmpdir(), 'hegemon-premainnet-follower-')));
try {
    const live = await evm.deploy(follower);
    const viewer = await evm.deploy(member, ['address'], [live.address]);
    const best = async () => [...await live.call('best')];
    assert.deepEqual(await best(), [genesis, 0n, 0n, 0n]);
    assert.equal(history.blockIds[1], fixture.real.id);
    const proof = ['0x', [], []];
    const action = fixture.real.actionIds[0];
    const claimed = [action, history.header(1), proof, actionProof(fixture.real.actionIds, 0)];
    assert.equal((await viewer.call('verifyTransaction', claimed))[0], false);
    await live.tx('submit', history.batch(0, 1));
    assert.deepEqual(await best(), [fixture.real.id, 1n, 0n, 1_000_000n]);
    assert.equal((await viewer.call('verifyBlock', [1, fixture.real.id, proof]))[0], true);
    assert.equal((await viewer.call('verifyTransaction', claimed))[0], true);

    const combined = await evm.deploy(chain, ['address'], [live.address]);
    assert.deepEqual([...await combined.call('best')], await best());
    assert.equal((await combined.call('verifyTransaction', claimed))[0], true);
    await combined.tx('submit', canonical.batch(1, 2));
    assert.equal((await combined.call('best'))[0], canonical.blockIds[2]);
    assert.equal((await best())[0], fixture.real.id);
    assert.equal((await combined.call('verifyBlock', [2, canonical.blockIds[2], proof]))[0], true);
    const historical = membershipProof({ blockIds: canonical.blockIds.slice(0, 3), tipHeader: canonical.header(2) }, 1);
    assert.equal((await combined.call('verifyBlock', [1, fixture.real.id, historical]))[0], true);
    assert.equal((await combined.call('verifyTransaction', [action, history.header(1), historical, claimed[3]]))[0], true);
    assert.equal((await combined.call('verifyTransaction', claimed))[0], false);
    await assert.rejects(combined.call('importCheckpoint', [canonical.blockIds[3]]), /unverified previous checkpoint/);
    await assert.rejects(evm.deploy(chain, ['address'], [viewer.address]), /wrong previous follower/);

    // A separate research chain from the same genesis crosses the first
    // legacy retarget. The batch prefix must previously have been verified.
    await assert.rejects(live.call('submit', research.batch(10, 20)), /unverified prefix/);
    await live.tx('submit', research.batch(0, 10));
    assert.equal((await best())[0], research.blockIds[10]);
    assert.equal((await viewer.call('verifyTransaction', claimed))[0], false);
    const [start, , end] = research.batch(10, 20);
    await assert.rejects(live.call('submit', [start, [], end]), /peak count/);
    await live.tx('submit', research.batch(10, 20));
    assert.equal((await best())[0], research.blockIds[20]);
    assert.equal((await best())[1], 20n);
    await assert.rejects(combined.call('submit', research.batch(10, 20)), /unverified prefix/);
    await combined.tx('importCheckpoint', [research.blockIds[10]]);
    assert.equal((await combined.call('best'))[0], canonical.blockIds[2]);
    await combined.tx('submit', research.batch(10, 20));
    assert.deepEqual([...await combined.call('best')], await best());
    assert.equal((await combined.call('verifyBlock', [1, fixture.real.id, historical]))[0], false);

    const math = await evm.deploy(artifacts['DifficultyHarness.sol'].DifficultyHarness);
    const anchorTime = 1_794_592_031_158;
    const anchorBits = 0x1a232fe5;
    for (const [height, time, expected] of [
        [18_660, 1_794_592_234_495, 0x1a242c86],
        [18_661, 1_794_592_251_572, 0x1a23e01a],
        [28_860, 1_795_189_792_108, 0x1a023e13],
        [28_861, 1_795_189_925_000, 0x1a024633],
    ]) {
        assert.equal((await math.call('asert', [height, time, anchorTime, anchorBits]))[0], BigInt(expected));
    }
    console.log('Accepted real block 1 and its action, checked competing history and the released retarget schedule.');
    console.log('The combined contract migrated the winner, followed independent updates, and checked membership against its own tip.');
} finally {
    await evm.close();
}
