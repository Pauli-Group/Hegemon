import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { AbiCoder, concat, formatEther, getAddress, getCreateAddress, Interface, keccak256, toBeHex, toQuantity, Wallet } from 'ethers';
import { actionProof } from './action-proof.mjs';
import { compile } from './compile.mjs';
import { membershipProof } from './membership-proof.mjs';
import { genesis, indexArchive, readArchive } from './premainnet-proof.mjs';
import { chainId, genesisHash, maxFeePerGas, maxPriorityFeePerGas, runtimeHash } from './sepolia-plan.mjs';
import { connectSepoliaRpc } from './sepolia-rpc.mjs';

const [mode = 'preflight', archivePath, through] = process.argv.slice(2);
assert.ok(['preflight', 'deploy', 'submit', 'status'].includes(mode),
    'Usage: npm run premainnet:sepolia -- preflight | deploy | status [BLOCK_TAG] [ARCHIVE] | submit ARCHIVE [THROUGH_HEIGHT]');
const directory = process.env.SEPOLIA_RUN_DIR;
assert.ok(directory || mode === 'status', 'set SEPOLIA_RUN_DIR');
if (directory && mode !== 'status') mkdirSync(directory, { recursive: true, mode: 0o700 });
const planFile = directory && join(directory, 'premainnet-plan.json');
const published = new URL('./evidence/premainnet-live-sepolia.json', import.meta.url);
const existing = planFile
    ? existsSync(planFile) && JSON.parse(readFileSync(planFile, 'utf8'))
    : JSON.parse(readFileSync(published, 'utf8')).plan;
assert.ok(mode === 'preflight' || mode === 'deploy' || existing, 'deployment plan missing');
const rpc = connectSepoliaRpc(process.env.SEPOLIA_RPC_URL || 'https://ethereum-sepolia-rpc.publicnode.com');
assert.equal(Number(await rpc('eth_chainId')), chainId);
assert.equal((await rpc('eth_getBlockByNumber', ['0x0', false])).hash, genesisHash);
const from = getAddress(process.env.SEPOLIA_ADDRESS || existing?.from || '');
const signerNonce = async (tag) => Number(await readChain('eth_getTransactionCount', [from, tag]));
const firstNonce = existing?.firstNonce ?? await signerNonce('pending');
const follower = getCreateAddress({ from, nonce: firstNonce });
const membership = getCreateAddress({ from, nonce: firstNonce + 1 });
const contracts = compile();
const followerArtifact = contracts['PremainnetFollower.sol'].PremainnetFollower;
const membershipArtifact = contracts['PremainnetChainMembership.sol'].PremainnetChainMembership;
const followABI = new Interface(followerArtifact.abi);
const memberABI = new Interface(membershipArtifact.abi);
const fixture = JSON.parse(readFileSync(new URL('./evidence/premainnet-membership-fixtures.json', import.meta.url)));
const blockOne = indexArchive(Buffer.from(fixture.real.header.slice(2), 'hex'));
assert.equal(blockOne.blockIds[1], fixture.real.id);

const followerCodeHash = keccak256('0x' + followerArtifact.evm.deployedBytecode.object);
const membershipCodeHash = runtimeHash(membershipArtifact, follower);
const deployment = [
    {
        data: '0x' + followerArtifact.evm.bytecode.object,
        creates: follower,
        gasLimit: 23_000_000,
    },
    {
        data: concat([
            '0x' + membershipArtifact.evm.bytecode.object,
            AbiCoder.defaultAbiCoder().encode(['address'], [follower]),
        ]),
        creates: membership,
        gasLimit: 23_000_000,
    },
    {
        to: follower,
        data: followABI.encodeFunctionData('submit', blockOne.batch(0, 1)),
        gasLimit: 2_000_000,
    },
];
const plan = {
    chainId, from, firstNonce, follower, membership, followerCodeHash, membershipCodeHash,
    transactions: deployment.map(step => ({ hash: keccak256(step.data), gasLimit: step.gasLimit })),
};
if (existing) assert.deepEqual(plan, existing, 'deployment plan changed');

const encode = (iface, method, args = []) => iface.encodeFunctionData(method, args);
async function readChain(method, params) {
    for (let attempt = 0; ; attempt++) {
        try {
            return await rpc(method, params);
        } catch (error) {
            // The receipt may reach one backend before the same block is
            // accepted by the backend that serves the state query.
            if (attempt >= 11 || !/not currently canonical|header not found|unknown block/i.test(error.message)) {
                throw error;
            }
            await sleep(2_000);
        }
    }
}
async function call(to, iface, method, args, at) {
    const value = await readChain('eth_call', [{ to, data: encode(iface, method, args) }, at]);
    return iface.decodeFunctionResult(method, value);
}
const empty = ['0x', [], []];
const transactionId = fixture.real.actionIds[0];
const opening = actionProof(fixture.real.actionIds, 0);
const verifyBlock = (proof) => [1, fixture.real.id, proof];
const verifyAction = (proof) => [transactionId, fixture.real.header, proof, opening];
const checks = [
    [membership, memberABI, 'verifyBlock', verifyBlock(empty)],
    [membership, memberABI, 'verifyTransaction', verifyAction(empty)],
];

const balance = await rpc('eth_getBalance', [from, 'latest']);
const maxCost = (gas) => BigInt(gas) * maxFeePerGas;
if (!existing) {
    assert.equal(await signerNonce('latest'), firstNonce, 'signer has pending transactions');
    assert.ok(BigInt(balance) >= maxCost(deployment.reduce((gas, step) => gas + step.gasLimit, 0)),
        'insufficient Sepolia test ETH');
    const calls = [...deployment, ...checks.map(([to, iface, method, args]) => ({
        to, data: encode(iface, method, args), gasLimit: 2_000_000,
    }))].map((step, i) => ({
        from, ...(step.to ? { to: step.to } : {}), data: step.data,
        nonce: toQuantity(firstNonce + i), gas: toQuantity(step.gasLimit),
        maxFeePerGas: toQuantity(maxFeePerGas), maxPriorityFeePerGas: toQuantity(maxPriorityFeePerGas),
    }));
    const result = (await rpc('eth_simulateV1', [{ blockStateCalls: [{ calls }], validation: true }, 'latest']))[0].calls;
    for (const [i, receipt] of result.entries()) {
        assert.equal(Number(receipt.status), 1,
            'Sepolia simulation call ' + i + ' failed: ' + (receipt.error?.message || receipt.error?.data || receipt.gasUsed));
    }
    assert.equal(result.length, 5);
    assert.equal(keccak256(result[0].returnData), followerCodeHash);
    assert.equal(keccak256(result[1].returnData), membershipCodeHash);
    for (const [i, [, iface, method]] of checks.entries()) {
        assert.equal(iface.decodeFunctionResult(method, result[deployment.length + i].returnData)[0], true);
    }
    console.log(JSON.stringify({ ...plan, balance: formatEther(BigInt(balance)),
        simulated: result.map(receipt => Number(receipt.gasUsed)) }));
}
if (mode === 'preflight') process.exit(0);

const signer = (mode === 'deploy' || mode === 'submit') && await Wallet.fromEncryptedJson(
    readFileSync(process.env.SEPOLIA_KEYSTORE, 'utf8'),
    readFileSync(process.env.SEPOLIA_PASSWORD_FILE, 'utf8').trimEnd(),
);
if (signer) assert.equal(signer.address, from, 'keystore address');
if (!existing) writeFileSync(planFile, JSON.stringify(plan, null, 2) + '\n', { mode: 0o600, flag: 'wx' });

async function send(step, nonce) {
    const raw = await signer.signTransaction({
        nonce, chainId, type: 2, to: step.to, data: step.data, value: 0,
        gasLimit: step.gasLimit, maxFeePerGas, maxPriorityFeePerGas,
    });
    const hash = keccak256(raw);
    console.log('Sepolia transaction', hash);
    for (let attempt = 0; ; attempt++) {
        const receipt = await rpc('eth_getTransactionReceipt', [hash]);
        if (receipt) {
            assert.equal(Number(receipt.status), 1, 'Sepolia transaction reverted ' + hash);
            assert.equal(getAddress(receipt.from), from);
            if (step.creates) assert.equal(getAddress(receipt.contractAddress), step.creates);
            else assert.equal(getAddress(receipt.to), step.to);
            const block = await rpc('eth_getBlockByNumber', [receipt.blockNumber, false]);
            if (block?.hash === receipt.blockHash) return {
                hash, block: Number(receipt.blockNumber), blockHash: receipt.blockHash,
                gasUsed: Number(receipt.gasUsed), feeWei: String(BigInt(receipt.gasUsed) * BigInt(receipt.effectiveGasPrice)),
            };
        }
        if (attempt % 5 === 0 && !await rpc('eth_getTransactionByHash', [hash])) {
            assert.ok(await signerNonce('latest') <= nonce, 'signer nonce consumed by another transaction');
            try {
                assert.equal(await rpc('eth_sendRawTransaction', [raw]), hash);
            } catch (error) {
                if (!/already known|already imported|known transaction|nonce too low/i.test(error.message)) throw error;
            }
        }
        await sleep(4_000);
    }
}

async function state(at) {
    const block = await rpc('eth_getBlockByNumber', [at, false]);
    const ref = { blockHash: block.hash, requireCanonical: true };
    assert.equal(keccak256(await readChain('eth_getCode', [follower, ref])), followerCodeHash);
    assert.equal(keccak256(await readChain('eth_getCode', [membership, ref])), membershipCodeHash);
    assert.equal((await call(follower, followABI, 'genesis', [], ref))[0], genesis);
    assert.equal((await call(membership, memberABI, 'follower', [], ref))[0], follower);
    const [tip, height, high, low] = await call(follower, followABI, 'best', [], ref);
    const result = { follower, membership, sepoliaBlock: Number(block.number), sepoliaBlockHash: block.hash,
        tip, height: Number(height), cumulativeWork: String((high << 256n) | low) };
    return { ref, result };
}

async function report(at, archive) {
    const { ref, result } = await state(at);
    if (archive && result.height > 0 && archive.blockIds[result.height] === result.tip) {
        const proof = membershipProof({
            blockIds: archive.blockIds.slice(0, result.height + 1),
            tipHeader: archive.header(result.height),
        }, 1);
        result.blockOne = (await call(membership, memberABI, 'verifyBlock', verifyBlock(proof), ref))[0];
        const params = verifyAction(proof);
        result.blockOneTransaction = (await call(membership, memberABI, 'verifyTransaction', params, ref))[0];
        const wrong = toBeHex(BigInt(transactionId) ^ 1n, 48);
        result.wrongTransaction = (await call(membership, memberABI, 'verifyTransaction', [wrong, ...params.slice(1)], ref))[0];
        assert.deepEqual([result.blockOne, result.blockOneTransaction, result.wrongTransaction], [true, true, false]);
    }
    return result;
}

async function idleNonce(minimum) {
    // After a receipt, load-balanced RPC backends can disagree for a block
    // on the latest and pending sender nonce. Wait for a consistent read.
    for (let attempt = 0; attempt < 20; attempt++) {
        const [latest, pending] = await Promise.all([signerNonce('latest'), signerNonce('pending')]);
        if (latest >= minimum && pending === latest) return latest;
        await sleep(1_000);
    }
    throw Error('signer still has a pending transaction or a lagging RPC');
}

if (mode === 'deploy') {
    const receipts = [];
    for (const [i, step] of deployment.entries()) receipts.push(await send(step, firstNonce + i));
    const result = await report('latest', blockOne);
    assert.ok(result.height >= 1, 'bootstrap did not advance');
    const record = { ...plan, deployment: receipts, initialCheck: result };
    writeFileSync(join(directory, 'premainnet-deployment.json'), JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
    console.log(JSON.stringify(record, null, 2));
} else if (mode === 'submit') {
    assert.ok(archivePath, 'supply a canonical header archive');
    const archive = readArchive(archivePath);
    const goal = through === undefined ? archive.height : Number(through);
    assert.ok(Number.isSafeInteger(goal) && goal > 0 && goal <= archive.height, 'invalid target height');
    const { ref, result } = await state('latest');
    assert.equal(result.tip, archive.blockIds[result.height], 'archive does not extend the accepted tip');
    let receiptRef = ref;
    let nextNonce = await signerNonce(ref);
    for (let at = result.height; at < goal; ) {
        let end = Math.min(at + 16, goal);
        let data;
        let gasLimit;
        while (true) {
            data = encode(followABI, 'submit', archive.batch(at, end));
            const gas = Number(await readChain('eth_estimateGas', [{ from, to: follower, data }, receiptRef]));
            gasLimit = Math.ceil(gas * 1.15);
            if (gasLimit <= 15_000_000) break;
            assert.ok(end > at + 1, 'single header exceeds configured gas limit');
            end = at + Math.floor((end - at) / 2);
        }
        const nonce = await idleNonce(nextNonce);
        const receipt = await send({ to: follower, data, gasLimit }, nonce);
        receiptRef = { blockHash: receipt.blockHash, requireCanonical: true };
        nextNonce = nonce + 1;
        const [tip, height] = await call(follower, followABI, 'best', [], receiptRef);
        assert.equal(tip, archive.blockIds[end], 'another branch won');
        assert.equal(Number(height), end);
        console.log(JSON.stringify({ height: end, tip, ...receipt }));
        at = end;
    }
    console.log(JSON.stringify(await report('latest', archive), null, 2));
} else {
    const archive = through ? readArchive(through)
        : directory ? blockOne
        : readArchive(new URL('./evidence/premainnet-bootstrap-headers.scale.gz', import.meta.url));
    console.log(JSON.stringify(await report(archivePath || 'finalized', archive), null, 2));
}
