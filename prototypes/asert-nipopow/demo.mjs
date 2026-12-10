import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { withForks, rpc, epoch } from './native.mjs';
import { ethereum, blockGas, txGas } from './evm.mjs';
import { relay } from './relay.mjs';
import { followerArtifact, deployFollower, submit, best } from './follow.mjs';

const args = process.argv.slice(2);
let out,
    keep = false;
for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out' && args[i + 1]) out = resolve(args[++i]);
    else if (args[i] === '--keep-running') keep = true;
    else throw new Error('Usage: npm run demo -- [--out NEW_DIRECTORY] [--keep-running]');
}
if (out) mkdirSync(out);
else out = mkdtempSync(join(tmpdir(), 'hegemon-ethereum-'));
function save(file, data) {
    const bytes = JSON.stringify(data, null, 2) + '\n';
    writeFileSync(join(out, file), bytes);
    return createHash('sha256').update(bytes).digest('hex');
}
console.log('Run directory', out);
const artifact = followerArtifact();
const evm = await ethereum(out);
const packetDigest = (p) => createHash('sha256').update(JSON.stringify(p)).digest('hex');
const packSummary = (x) => ({
    tip: x.native.tip,
    height: x.native.height,
    work: x.native.work,
    baseHeight: x.proof.baseHeight,
    suffixHeaders: x.proof.suffix.length,
    sampledHeaders: x.proof.samples.length,
    packetJsonSha256: packetDigest(x.proof),
});
try {
    await withForks(out, async (a, b) => {
        await Promise.all([a.mineTo(1400), b.mineTo(1500)]);
        const [fast, nominal] = await Promise.all([a.candidate(1400), b.candidate(1500)]);
        assert.equal(await a.idAt(1), await b.idAt(1));
        assert.notEqual(await a.idAt(2), await b.idAt(2));
        const nativeOrders = await Promise.all([
            a.compare(fast, nominal),
            b.compare(nominal, fast),
        ]);
        assert.deepEqual(nativeOrders, [fast.native.tip, fast.native.tip]);
        assert.ok(
            fast.native.height < nominal.native.height &&
                BigInt(fast.native.work) > BigInt(nominal.native.work),
        );
        for (const x of [fast, nominal]) {
            assert.ok(x.proof.samples.length && x.proof.baseHeight > 0);
            assert.ok(x.proof.suffix.length + x.proof.samples.length + 2 < x.native.height);
        }
        const deploy = async (label) => {
            const c = await deployFollower(evm, artifact, epoch, label);
            for (const [method, val] of [
                ['genesis', fast.native.genesis],
                ['chain', fast.native.chainId],
                ['rules', fast.native.rules],
            ])
                assert.equal((await c.call(method))[0], val);
            return c;
        };
        const rounds = [];
        for (const [i, order] of [
            [nominal, fast],
            [fast, nominal],
        ].entries()) {
            const c = await deploy('deploy/order-' + i);
            const reports = [];
            for (const [j, x] of order.entries()) {
                const report = await submit(
                    evm,
                    c,
                    x.proof,
                    'order-' + i + '/height-' + x.native.height,
                    i === 0 && j === 1,
                );
                assert.equal(report.best.tip, j === 0 ? x.native.tip : fast.native.tip);
                reports.push(report);
            }
            const actual = await best(c);
            assert.equal(actual.tip, nativeOrders[i]);
            assert.equal(actual.work, fast.native.work);
            assert.equal(actual.height, fast.native.height);
            rounds.push({
                c,
                address: c.address,
                order: order.map((x) => x.native.tip),
                reports,
                best: actual,
            });
        }
        // Mine more blocks on the losing fork after the first comparison is final on Ethereum.
        await b.mineTo(1750);
        const extension = await b.candidate(1750);
        const laterOrders = await Promise.all([
            a.compare(fast, extension),
            b.compare(extension, fast),
        ]);
        assert.deepEqual(laterOrders, [extension.native.tip, extension.native.tip]);
        const updated = await relay(b.url, evm, rounds[0].c, 1750, 'newly-mined-extension');
        assert.equal(updated.best.tip, extension.native.tip);

        const tieResults = [];
        async function tie(kind, ha, hb) {
            const [x, y] = await Promise.all([a.candidate(ha), b.candidate(hb)]);
            assert.equal(x.native.work, y.native.work);
            const preferred = await a.compare(x, y);
            assert.equal(preferred, await b.compare(y, x));
            const expected =
                ha === hb
                    ? [x.native.tip, y.native.tip].sort()[0]
                    : ha > hb
                      ? x.native.tip
                      : y.native.tip;
            assert.equal(preferred, expected);
            const others = x.native.tip === expected ? [y, x] : [x, y];
            const checks = [];
            for (const [idx, order] of [others, others.toReversed()].entries()) {
                const c = await deploy('deploy/' + kind + '-' + idx);
                for (const [j, candidate] of order.entries()) {
                    const r = await submit(evm, c, candidate.proof, kind + '-' + idx + '-' + j);
                    assert.equal(r.best.tip, j === 0 ? candidate.native.tip : expected);
                }
                checks.push({ address: c.address, best: await best(c) });
            }
            tieResults.push({
                kind,
                candidates: [packSummary(x), packSummary(y)],
                native: preferred,
                checks,
            });
        }
        await tie('equal-work-height-ID', 2, 2);
        // Find a shorter fast fork whose work is an exact multiple of four.
        let tieHeight;
        for (let h = 35; h <= 65; h++) {
            const header = await rpc(a.url, 'chain_getHeader', [await a.idAt(h)]);
            const w = BigInt(header.cumulativeWork);
            if (w % 4n === 0n && w / 4n > BigInt(h)) {
                tieHeight = [h, Number(w / 4n)];
                break;
            }
        }
        assert.ok(tieHeight, 'equal-work different-height comparison');
        await tie('equal-work-different-height', ...tieHeight);
        const files = {
            'proofs.json': save('proofs.json', [fast.proof, nominal.proof, extension.proof]),
            'transactions.json': save('transactions.json', evm.receipts),
            'receipts.json': save('receipts.json', evm.rawReceipts),
        };
        const summary = {
            schema: 1,
            profile: 'Hegemon ASERT Development',
            epoch,
            genesis: fast.native.genesis,
            chain: fast.native.chainId,
            rules: fast.native.rules,
            forkHeight: 1,
            nativeFullReplay: [fast, nominal, extension].map(packSummary),
            nativeOrders,
            laterOrders,
            policy: {
                profile: 'three-quarters',
                lambda: 8,
                grindingBits: 16,
                creditCap: 6,
                drawsPerWidth: 275,
            },
            ethereum: {
                client: await rpc(evm.url, 'web3_clientVersion'),
                chainId: Number(await rpc(evm.url, 'eth_chainId')),
                hardfork: 'cancun',
                blockGasLimit: blockGas,
                transactionGasLimit: txGas,
                solc: '0.8.30',
                bytecodeBytes: artifact.evm.deployedBytecode.object.length / 2,
                blocks: Number(await rpc(evm.url, 'eth_blockNumber')),
            },
            rounds: rounds.map(({ c, ...r }) => r),
            extension: updated,
            tieResults,
            receiptCount: evm.receipts.length,
            fileSha256: files,
        };
        save('summary.json', summary);
        console.log('Both initial orders and the newly mined extension agree with native replay.');
        console.log('Evidence', join(out, 'summary.json'));
        if (keep) {
            save('endpoints.json', {
                fast: a.url,
                nominal: b.url,
                ethereum: evm.url,
                follower: rounds[0].address,
            });
            console.log(
                'Hegemon RPC',
                a.url,
                b.url,
                'Ethereum RPC',
                evm.url,
                'follower',
                rounds[0].address,
            );
            console.log('Press Ctrl-C to stop these three local nodes.');
            await new Promise((resolve) => {
                const done = () => {
                    process.off('SIGINT', done);
                    process.off('SIGTERM', done);
                    resolve();
                };
                process.on('SIGINT', done);
                process.on('SIGTERM', done);
            });
        }
    });
} finally {
    await evm.close();
}
