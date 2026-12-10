import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import {
    AbiCoder,
    Interface,
    concat,
    getCreateAddress,
    getBytes,
    keccak256,
    toBeHex,
} from 'ethers';
import { followerArtifact, startArgs, suffixBatches } from './follow.mjs';

export const chainId = 11155111;
export const genesisHash = '0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9';
export const maxFeePerGas = 2_000_000n;
export const maxPriorityFeePerGas = 1_000_000n;
const evidence = new URL('./evidence/', import.meta.url);
const sha256 = (data) => createHash('sha256').update(data).digest('hex');

export function runtimeCode(artifact, immutableValue) {
    const runtime = getBytes('0x' + artifact.evm.deployedBytecode.object);
    const refs = Object.values(artifact.evm.deployedBytecode.immutableReferences);
    assert.equal(refs.length, 1, 'expected one immutable');
    for (const { start, length } of refs[0])
        runtime.set(getBytes(toBeHex(immutableValue, length)), start);
    return runtime;
}

export function runtimeHash(artifact, immutableValue) {
    return keccak256(runtimeCode(artifact, immutableValue));
}

export function buildPlan(from, nonce) {
    const summary = JSON.parse(readFileSync(new URL('summary.json', evidence)));
    function load(name) {
        const bytes = gunzipSync(readFileSync(new URL(name + '.gz', evidence)));
        assert.equal(sha256(bytes), summary.fileSha256[name], name + ' digest');
        return JSON.parse(bytes);
    }
    const packets = load('proofs.json');
    const ledger = load('transactions.json');
    const reports = [...summary.rounds[0].reports, summary.extension];
    const prefixes = reports.map((r) => r.finalization.label.slice(0, -'/finish'.length));
    // The public network charges substantially more for code deposit and new
    // storage than Cancun Anvil. These limits cover the Sepolia simulations.
    const limits = {
        deploy: 26_000_000,
        begin: 12_000_000,
        sample: 3_000_000,
        advance: 15_000_000,
        finish: 1_000_000,
    };
    let referenceGas = 0;
    for (const t of ledger) {
        if (!t.status) continue;
        const deploy = t.label === 'deploy/order-0';
        if (!deploy && !prefixes.some((p) => t.label.startsWith(p + '/'))) continue;
        referenceGas += t.gas;
    }
    const contract = getCreateAddress({ from, nonce });
    const artifact = followerArtifact();
    const iface = new Interface(artifact.abi);
    const epoch = summary.epoch;
    const codeHash = runtimeHash(artifact, epoch);
    const steps = [];
    function add(kind, data, phase, to = contract) {
        const gasLimit = limits[kind];
        assert.ok(Number.isSafeInteger(gasLimit));
        steps.push({ kind, data, gasLimit, phase, to });
    }
    add(
        'deploy',
        concat([
            '0x' + artifact.evm.bytecode.object,
            AbiCoder.defaultAbiCoder().encode(['uint64'], [epoch]),
        ]),
        -1,
        null,
    );
    const checks = [];
    for (const [phase, r] of reports.entries()) {
        const p = packets.find((p) => p.tip === r.candidate);
        const oracle = summary.nativeFullReplay.find((o) => o.tip === r.candidate);
        assert.equal(sha256(JSON.stringify(p)), oracle.packetJsonSha256);
        assert.equal(p.work, oracle.work);
        assert.equal(p.height, oracle.height);
        assert.ok(p.samples.length > 0 && p.baseHeight > 0);
        const call = (name, args) => add(name, iface.encodeFunctionData(name, args), phase);
        call('begin', startArgs(p));
        for (const s of p.samples) call('sample', [s.row, s.siblings]);
        for (const batch of suffixBatches(p)) call('advance', [batch]);
        call('finish', []);
        // Each successive candidate in this particular recorded order wins by work.
        assert.equal(r.best.tip, oracle.tip);
        checks.push({
            tip: oracle.tip,
            height: oracle.height,
            work: oracle.work,
            index: steps.length - 1,
        });
    }
    assert.equal(steps.length, 1 + reports.reduce((sum, r) => sum + r.transactions, 0));
    const gasBound = steps.reduce((sum, s) => sum + BigInt(s.gasLimit), 0n);
    const digest = sha256(
        JSON.stringify({
            chainId,
            from,
            nonce,
            contract,
            codeHash,
            epoch,
            steps,
            maxFeePerGas: String(maxFeePerGas),
            maxPriorityFeePerGas: String(maxPriorityFeePerGas),
        }),
    );
    return {
        chainId,
        contract,
        codeHash,
        epoch,
        steps,
        checks,
        referenceGas,
        gasBound,
        digest,
        iface,
        network: { genesis: summary.genesis, chain: summary.chain, rules: summary.rules },
    };
}
