import assert from 'node:assert/strict';
import { concat } from 'ethers';
import { compile } from './compile.mjs';

export function followerArtifact() {
    return compile()['AsertFollower.sol'].AsertFollower;
}
export const deployFollower = (evm, artifact, epoch, label) =>
    evm.deploy(artifact, ['uint64'], [epoch], label);
export const startArgs = (p) => [p.tip, p.tipRow, p.base, p.basePeaks, p.tipPeaks, p.genesisPath];

export function* suffixBatches(p) {
    const batchSize = 16;
    for (let i = 0; i < p.suffix.length; i += batchSize)
        yield concat(p.suffix.slice(i, i + batchSize));
}

export async function best(follower) {
    const [id, height, work] = await follower.call('best');
    return { tip: id, height: Number(height), work: work.toString() };
}

export async function submit(evm, c, p, label, probe = false) {
    const initial = await best(c);
    const receipts = [];
    const record = async (method, args) => {
        const receipt = await c.tx(method, args, label + '/' + method);
        receipts.push(receipt);
        return receipt;
    };
    await record('begin', startArgs(p));
    let rejected;
    if (probe) {
        await assert.rejects(c.call('finish'), /incomplete proof/);
        const s = p.samples.find((s) => s.siblings.length > 0);
        const invalid = s.siblings.slice();
        invalid[0] = '0x' + (BigInt(invalid[0]) ^ 1n).toString(16).padStart(64, '0');
        await assert.rejects(c.call('sample', [s.row, invalid]), /terminal MMR opening/);
        rejected = await c.tx('sample', [s.row, invalid], label + '/corrupt-opening', false);
        assert.deepEqual(await best(c), initial);
        // A valid mined row in the wrong place also fails a consecutive transition.
        await assert.rejects(c.call('advance', [p.suffix[1]]), /suffix linkage/);
        await assert.rejects(
            c.call('begin', [initial.tip, ...startArgs(p).slice(1)]),
            /advertised tip/,
        );
    }
    const samples = p.samples.slice();
    // Leave the last historical opening until after the entire suffix is verified.
    const last = probe ? samples.pop() : undefined;
    for (const s of samples) await record('sample', [s.row, s.siblings]);
    // A group of native headers fits one ordinary 30M-gas local Ethereum block.
    for (const batch of suffixBatches(p)) await record('advance', [batch]);
    if (last) {
        assert.ok((await c.call('progress', [evm.from]))[1] > 0n);
        await assert.rejects(c.call('finish'), /incomplete proof/);
        assert.deepEqual(await best(c), initial);
        await record('sample', [last.row, last.siblings]);
    }
    const result = await record('finish', []);
    const summary = {
        candidate: p.tip,
        height: p.height,
        work: p.work,
        baseHeight: p.baseHeight,
        suffixHeaders: p.suffix.length,
        sampledHeaders: p.samples.length,
        transactions: receipts.length,
        gas: receipts.reduce((sum, r) => sum + r.gas, 0),
        maxTransactionGas: Math.max(...receipts.map((r) => r.gas)),
        calldataBytes: receipts.reduce((sum, r) => sum + r.calldataBytes, 0),
        finalization: result,
        best: await best(c),
        ...(rejected ? { rejectedOpening: rejected } : {}),
    };
    console.log(
        label,
        summary.transactions,
        'transactions, gas',
        summary.gas,
        'best',
        summary.best.tip,
    );
    return summary;
}
