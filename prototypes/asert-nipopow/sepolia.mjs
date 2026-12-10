import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFile, writeFile, mkdir, link, unlink, rename } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { formatEther, getAddress, Interface, keccak256, toQuantity, Wallet } from 'ethers';
import { followerArtifact } from './follow.mjs';
import { auditFinalized } from './sepolia-audit.mjs';
import {
    runtimeHash,
    buildPlan,
    chainId,
    genesisHash,
    maxFeePerGas,
    maxPriorityFeePerGas,
} from './sepolia-plan.mjs';

const mode = process.argv[2] || 'preflight';
if (!['preflight', 'run', 'status', 'audit'].includes(mode))
    throw Error('Usage: npm run sepolia -- preflight|run|status [CONTRACT]|audit [RECEIPT_FILE]');
const defaultRpc =
    mode === 'audit'
        ? 'https://sepolia.gateway.tenderly.co'
        : 'https://ethereum-sepolia-rpc.publicnode.com';
const url = process.env.SEPOLIA_RPC_URL || defaultRpc;
if (new URL(url).protocol !== 'https:') throw Error('Expected an HTTPS Sepolia RPC endpoint');
const dir = process.env.SEPOLIA_RUN_DIR ? resolve(process.env.SEPOLIA_RUN_DIR) : null;
if (mode === 'run' && !dir)
    throw Error('Set SEPOLIA_RUN_DIR to a persistent private run directory');
const windowSize = 6;

async function rpc(method, params) {
    let lastError;
    for (let attempt = 0; attempt < 6; attempt++) {
        let res;
        try {
            res = await fetch(url, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
                signal: AbortSignal.timeout(30_000),
            });
        } catch (e) {
            lastError = e;
        }
        if (res?.ok) {
            const a = await res.json();
            if (a.error) {
                const msg = String(a.error.message).slice(0, 320);
                if (!/too many requests|rate limit|temporarily unavailable/i.test(msg))
                    throw Error(method + ' ' + msg);
                lastError = Error(method + ' ' + msg);
            } else {
                if (!Object.hasOwn(a, 'result')) throw Error(method + ' returned no result');
                return a.result;
            }
        } else if (res) {
            lastError = Error(method + ' HTTP ' + res.status);
            if (![408, 425, 429, 500, 502, 503, 504].includes(res.status)) throw lastError;
        }
        const retrySeconds = Number(res?.headers.get('retry-after') || 0);
        await sleep(
            Math.max(Number.isFinite(retrySeconds) ? retrySeconds * 1000 : 0, 1000 * 2 ** attempt),
        );
    }
    throw lastError;
}

async function readJSON(path) {
    try {
        return JSON.parse(await readFile(path, 'utf8'));
    } catch (e) {
        if (e.code === 'ENOENT') return null;
        throw e;
    }
}
async function save(path, obj, exclusive = false) {
    const temp = path + '.' + randomUUID() + '.tmp';
    await writeFile(temp, JSON.stringify(obj, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
    if (!exclusive) {
        await rename(temp, path);
        return;
    }
    try {
        await link(temp, path);
    } catch (e) {
        if (e.code !== 'EEXIST') throw e;
    } finally {
        await unlink(temp);
    }
}

assert.equal(Number(await rpc('eth_chainId', [])), chainId, 'Ethereum Sepolia chain ID');
assert.equal(
    (await rpc('eth_getBlockByNumber', ['0x0', false])).hash,
    genesisHash,
    'Ethereum Sepolia genesis',
);
if (mode === 'audit') {
    const path = process.argv[3] || new URL('./evidence/sepolia.json', import.meta.url);
    const record = JSON.parse(await readFile(path, 'utf8'));
    console.log(JSON.stringify(await auditFinalized(rpc, record), null, 2));
    process.exit(0);
}
if (mode === 'status') {
    const address = getAddress(process.argv[3] || '0xdf5843bf9CcDb9acC4a961b0A3e96D5AbCCA39B0');
    const artifact = followerArtifact();
    const iface = new Interface(artifact.abi);
    const status = { chainId, address };
    for (const tag of ['latest', 'finalized']) {
        const block = await rpc('eth_getBlockByNumber', [tag, false]);
        const code = await rpc('eth_getCode', [address, block.number]);
        if (code === '0x') {
            status[tag] = { block: Number(block.number), deployed: false };
            continue;
        }
        async function call(method) {
            return iface.decodeFunctionResult(
                method,
                await rpc('eth_call', [
                    { to: address, data: iface.encodeFunctionData(method) },
                    block.number,
                ]),
            );
        }
        const [epoch] = await call('epoch');
        assert.equal(keccak256(code), runtimeHash(artifact, epoch), 'unexpected follower bytecode');
        const [tip, height, work] = await call('best');
        status[tag] = {
            block: Number(block.number),
            blockHash: block.hash,
            tip,
            height: Number(height),
            work: String(work),
        };
    }
    console.log(JSON.stringify(status, null, 2));
    process.exit(0);
}
const from = getAddress(process.env.SEPOLIA_ADDRESS || '');
if (dir) await mkdir(dir, { recursive: true, mode: 0o700 });
const manifestPath = dir && join(dir, 'manifest.json');
const previous = dir && (await readJSON(manifestPath));
const pending = Number(BigInt(await rpc('eth_getTransactionCount', [from, 'pending'])));
const firstNonce = previous?.firstNonce ?? pending;
const plan = buildPlan(from, firstNonce);
const manifest = {
    schema: 1,
    chainId,
    from,
    firstNonce,
    contract: plan.contract,
    planSha256: plan.digest,
    codeHash: plan.codeHash,
    epoch: plan.epoch,
    transactions: plan.steps.length,
};
if (previous) assert.deepEqual(previous, manifest, 'run manifest changed');
const balance = BigInt(await rpc('eth_getBalance', [from, 'latest']));
const b = await rpc('eth_getBlockByNumber', ['latest', false]);
const base = BigInt(b.baseFeePerGas);
const quote = BigInt(plan.referenceGas) * (base + maxPriorityFeePerGas);
const maxCost = plan.gasBound * maxFeePerGas;
assert.ok(maxCost <= 10_000_000_000_000_000n, 'run exceeds 0.01 Sepolia ETH');
assert.ok(plan.steps.every((s) => BigInt(s.gasLimit) <= BigInt(b.gasLimit)));
const existingCode = previous ? await rpc('eth_getCode', [plan.contract, 'latest']) : '0x';
if (existingCode === '0x') {
    const creation = { from, data: plan.steps[0].data, gas: toQuantity(plan.steps[0].gasLimit) };
    const simulated = await rpc('eth_call', [creation, 'latest']);
    assert.equal(
        keccak256(simulated),
        plan.codeHash,
        'Sepolia creation simulation differs from compiled runtime',
    );
} else {
    assert.equal(keccak256(existingCode), plan.codeHash, 'existing deployment bytecode mismatch');
}
console.log(
    JSON.stringify(
        {
            ...manifest,
            head: Number(b.number),
            balanceETH: formatEther(balance),
            referenceGas: plan.referenceGas,
            quotedETH: formatEther(quote),
            maximumETH: formatEther(maxCost),
            baseFeeWei: String(base),
            maxFeePerGasWei: String(maxFeePerGas),
        },
        null,
        2,
    ),
);
if (!previous && balance >= maxCost) {
    for (const [phase] of plan.checks.entries()) {
        const selected = [
            plan.steps[0],
            ...['begin', 'sample', 'advance'].map((k) =>
                plan.steps.find((s) => s.kind === k && s.phase === phase),
            ),
        ];
        const calls = selected.map((s, i) => ({
            from,
            ...(s.to ? { to: s.to } : {}),
            data: s.data,
            gas: toQuantity(s.gasLimit),
            nonce: toQuantity(firstNonce + i),
            maxFeePerGas: toQuantity(maxFeePerGas),
            maxPriorityFeePerGas: toQuantity(maxPriorityFeePerGas),
        }));
        const response = await rpc('eth_simulateV1', [
            { blockStateCalls: [{ calls }], validation: true },
            'latest',
        ]);
        assert.equal(response[0].calls.length, calls.length);
        for (const [i, r] of response[0].calls.entries())
            assert.equal(
                Number(r.status),
                1,
                'Sepolia simulation of ' + selected[i].kind + ' for phase ' + phase,
            );
        console.log(
            'Simulated deployment, begin, sample and advance for tip',
            plan.checks[phase].height,
            response[0].calls.map((r) => Number(r.gasUsed)),
        );
    }
}
if (mode === 'preflight') process.exit(0);

if (!previous && pending !== Number(await rpc('eth_getTransactionCount', [from, 'latest'])))
    throw Error('Dedicated signer has unrelated pending transactions');
await save(manifestPath, manifest, true);
assert.deepEqual(await readJSON(manifestPath), manifest, 'conflicting run directory');
const signer = await Wallet.fromEncryptedJson(
    await readFile(process.env.SEPOLIA_KEYSTORE, 'utf8'),
    (await readFile(process.env.SEPOLIA_PASSWORD_FILE, 'utf8')).trimEnd(),
);
assert.equal(signer.address, from, 'keystore belongs to a different address');
const txs = [];
for (const [i, s] of plan.steps.entries()) {
    const raw = await signer.signTransaction({
        chainId,
        type: 2,
        nonce: firstNonce + i,
        to: s.to,
        value: 0,
        gasLimit: s.gasLimit,
        maxFeePerGas,
        maxPriorityFeePerGas,
        data: s.data,
    });
    txs.push({ raw, hash: keccak256(raw) });
}
const transactions = [];
const winners = [];
const barriers = [0, ...plan.checks.map((c) => c.index)];
const client = await rpc('web3_clientVersion', []);
const outFile = join(dir, 'sepolia-result.json');
const statusFile = join(dir, 'progress.json');
const explorer = 'https://sepolia.etherscan.io';

// Send identical EIP-1559 bytes after a timeout or restart. Each new window
// waits for all prior nonces. A failed mined transaction halts the run.
async function broadcast(index) {
    const { hash, raw } = txs[index];
    const known = await rpc('eth_getTransactionByHash', [hash]);
    if (known) return;
    try {
        assert.equal(await rpc('eth_sendRawTransaction', [raw]), hash);
    } catch (e) {
        if (
            !/already known|already imported|known transaction|nonce too low|nonce too high|transaction nonce is too high|max fee per gas less than block base fee/i.test(
                e.message,
            )
        )
            throw e;
    }
}
async function mineWindow(first, end) {
    const unresolved = new Set();
    for (let i = first; i < end; i++) unresolved.add(i);
    let poll = 0;
    while (unresolved.size) {
        for (const i of [...unresolved]) {
            const hash = txs[i].hash;
            const r = await rpc('eth_getTransactionReceipt', [hash]);
            if (r) {
                assert.equal(r.transactionHash, hash);
                assert.equal(Number(r.status), 1, 'reverted ' + plan.steps[i].kind + ' ' + hash);
                assert.equal(getAddress(r.from), from);
                if (i === 0) assert.equal(getAddress(r.contractAddress), plan.contract);
                else assert.equal(getAddress(r.to), plan.contract);
                transactions[i] = r;
                unresolved.delete(i);
            } else if (poll % 6 === 0) {
                const confirmed = Number(await rpc('eth_getTransactionCount', [from, 'latest']));
                if (confirmed > firstNonce + i) {
                    // Load-balanced RPC backends can lag by a block. Recheck both
                    // the hash and receipt before diagnosing an externally used nonce.
                    const included = await rpc('eth_getTransactionByHash', [hash]);
                    if (!included && poll >= 6)
                        throw Error('Unexpected nonce consumption at ' + (firstNonce + i));
                    continue;
                }
                await broadcast(i);
            }
        }
        if (unresolved.size) {
            poll++;
            await sleep(4000);
        }
    }
}

async function stateAt(method, block) {
    const input = plan.iface.encodeFunctionData(method, []);
    return plan.iface.decodeFunctionResult(
        method,
        await rpc('eth_call', [{ to: plan.contract, data: input }, block]),
    );
}
async function checkpoint(i) {
    const r = transactions[i];
    if (i === 0) {
        assert.equal(
            keccak256(await rpc('eth_getCode', [plan.contract, r.blockNumber])),
            plan.codeHash,
        );
        for (const [method, val] of Object.entries(plan.network))
            assert.equal((await stateAt(method, r.blockNumber))[0], val);
        assert.equal((await stateAt('epoch', r.blockNumber))[0], BigInt(plan.epoch));
        console.log(
            'Sepolia deployment',
            explorer + '/address/' + plan.contract,
            'transaction',
            r.transactionHash,
        );
        return;
    }
    const expect = plan.checks.find((c) => c.index === i);
    const [id, height, work] = await stateAt('best', r.blockNumber);
    assert.deepEqual([id, Number(height), String(work)], [expect.tip, expect.height, expect.work]);
    const events = r.logs
        .filter((l) => getAddress(l.address) === plan.contract)
        .map((l) => plan.iface.parseLog(l));
    assert.ok(
        events.some(
            (e) =>
                e?.name === 'VerifiedTip' &&
                e.args.id === id &&
                e.args.height === height &&
                e.args.work === work &&
                e.args.becameBest,
        ),
    );
    winners.push({
        tip: id,
        height: Number(height),
        work: String(work),
        transaction: r.transactionHash,
        block: Number(r.blockNumber),
        blockHash: r.blockHash,
    });
    console.log(
        'Verified Sepolia winner',
        Number(height),
        String(work),
        explorer + '/tx/' + r.transactionHash,
    );
}

let first = 0;
for (const barrier of barriers) {
    while (first <= barrier) {
        const end = Math.min(first + windowSize, barrier + 1);
        await mineWindow(first, end);
        if (end - 1 === barrier) await checkpoint(barrier);
        first = end;
        await save(statusFile, {
            ...manifest,
            confirmed: first,
            total: plan.steps.length,
            winners,
            lastTransaction: transactions[first - 1].transactionHash,
        });
        console.log('Confirmed', first, 'of', plan.steps.length);
    }
}
const last = transactions.at(-1);
let finalized = await rpc('eth_getBlockByNumber', ['finalized', false]);
while (Number(finalized.number) < Number(last.blockNumber)) {
    await sleep(24000);
    finalized = await rpc('eth_getBlockByNumber', ['finalized', false]);
}
for (const r of [transactions[0], ...plan.checks.map((c) => transactions[c.index])]) {
    assert.equal(
        (await rpc('eth_getBlockByNumber', [r.blockNumber, false])).hash,
        r.blockHash,
        'reorganized milestone',
    );
}
const result = {
    ...manifest,
    client,
    explorer: explorer + '/address/' + plan.contract,
    deployment: transactions[0].transactionHash,
    finalizedAtBlock: Number(finalized.number),
    gasUsed: String(transactions.reduce((n, r) => n + BigInt(r.gasUsed), 0n)),
    gasPaidWei: String(
        transactions.reduce((n, r) => n + BigInt(r.gasUsed) * BigInt(r.effectiveGasPrice), 0n),
    ),
    winners,
    receipts: transactions.map((r, i) => ({
        method: plan.steps[i].kind,
        phase: plan.steps[i].phase,
        hash: r.transactionHash,
        block: Number(r.blockNumber),
        gas: Number(r.gasUsed),
        effectiveGasPriceWei: String(BigInt(r.effectiveGasPrice)),
        status: Number(r.status),
    })),
};
await save(outFile, result);
console.log('Finalized Sepolia evidence', outFile);
