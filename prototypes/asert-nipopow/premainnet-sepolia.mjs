import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, linkSync, mkdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { AbiCoder, concat, formatEther, getAddress, getCreateAddress, Interface, keccak256, toBeHex, toQuantity, Wallet } from 'ethers';
import { actionProof } from './action-proof.mjs';
import { compile } from './compile.mjs';
import { membershipProof } from './membership-proof.mjs';
import { rpc as nativeRpc } from './native.mjs';
import { genesis, indexArchive, readArchive } from './premainnet-proof.mjs';
import { chainId, genesisHash, maxFeePerGas, maxPriorityFeePerGas, runtimeHash } from './sepolia-plan.mjs';
import { connectSepoliaRpc } from './sepolia-rpc.mjs';

const [mode = 'preflight', archivePath, through] = process.argv.slice(2);
assert.ok(['preflight', 'deploy', 'submit', 'status', 'watch', 'preflight-chain', 'deploy-chain'].includes(mode),
    'Usage: npm run premainnet:sepolia -- preflight | deploy | preflight-chain ARCHIVE | deploy-chain ARCHIVE | status [BLOCK_TAG] [ARCHIVE] | submit ARCHIVE [THROUGH_HEIGHT] | watch ARCHIVE [--once]');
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
const previousFollower = getCreateAddress({ from, nonce: firstNonce });
const previousMembership = getCreateAddress({ from, nonce: firstNonce + 1 });
const contracts = compile();
const followerArtifact = contracts['PremainnetFollower.sol'].PremainnetFollower;
const membershipArtifact = contracts['PremainnetChainMembership.sol'].PremainnetChainMembership;
const chainArtifact = contracts['PremainnetChain.sol'].PremainnetChain;
const chainABI = new Interface(chainArtifact.abi);
const oldTarget = {
    follower: previousFollower,
    membership: previousMembership,
    followABI: new Interface(followerArtifact.abi),
    memberABI: new Interface(membershipArtifact.abi),
    followerCodeHash: keccak256('0x' + followerArtifact.evm.deployedBytecode.object),
    membershipCodeHash: runtimeHash(membershipArtifact, previousFollower),
};
function chainTarget(address) {
    const codeHash = runtimeHash(chainArtifact, previousFollower);
    return {
        follower: address, membership: address, followABI: chainABI, memberABI: chainABI,
        followerCodeHash: codeHash, membershipCodeHash: codeHash,
    };
}
const chainAddress = process.env.SEPOLIA_CHAIN_ADDRESS;
assert.ok(!chainAddress || ['watch', 'submit', 'status'].includes(mode),
    'SEPOLIA_CHAIN_ADDRESS selects an existing combined contract');
const target = chainAddress ? chainTarget(getAddress(chainAddress)) : oldTarget;
const { follower, membership, followABI, memberABI } = target;
const fixture = JSON.parse(readFileSync(new URL('./evidence/premainnet-membership-fixtures.json', import.meta.url)));
const blockOne = indexArchive(Buffer.from(fixture.real.header.slice(2), 'hex'));
assert.equal(blockOne.blockIds[1], fixture.real.id);

const deployment = [
    {
        data: '0x' + followerArtifact.evm.bytecode.object,
        creates: previousFollower,
        gasLimit: 23_000_000,
    },
    {
        data: concat([
            '0x' + membershipArtifact.evm.bytecode.object,
            AbiCoder.defaultAbiCoder().encode(['address'], [previousFollower]),
        ]),
        creates: previousMembership,
        gasLimit: 23_000_000,
    },
    {
        to: previousFollower,
        data: oldTarget.followABI.encodeFunctionData('submit', blockOne.batch(0, 1)),
        gasLimit: 2_000_000,
    },
];
const plan = {
    chainId, from, firstNonce, follower: previousFollower, membership: previousMembership,
    followerCodeHash: oldTarget.followerCodeHash, membershipCodeHash: oldTarget.membershipCodeHash,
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
    assert.equal(keccak256(result[0].returnData), oldTarget.followerCodeHash);
    assert.equal(keccak256(result[1].returnData), oldTarget.membershipCodeHash);
    for (const [i, [, iface, method]] of checks.entries()) {
        assert.equal(iface.decodeFunctionResult(method, result[deployment.length + i].returnData)[0], true);
    }
    console.log(JSON.stringify({ ...plan, balance: formatEther(BigInt(balance)),
        simulated: result.map(receipt => Number(receipt.gasUsed)) }));
}
if (mode === 'preflight') process.exit(0);

const signer = ['deploy', 'submit', 'watch', 'deploy-chain'].includes(mode) && await Wallet.fromEncryptedJson(
    readFileSync(process.env.SEPOLIA_KEYSTORE, 'utf8'),
    readFileSync(process.env.SEPOLIA_PASSWORD_FILE, 'utf8').trimEnd(),
);
if (signer) assert.equal(signer.address, from, 'keystore address');
if (!existing) writeFileSync(planFile, JSON.stringify(plan, null, 2) + '\n', { mode: 0o600, flag: 'wx' });

async function send(step, nonce) {
    const raw = await signer.signTransaction({
        nonce, chainId, type: 2, to: step.to, data: step.data, value: 0,
        gasLimit: step.gasLimit, maxFeePerGas,
        maxPriorityFeePerGas: step.priorityFeeWei === undefined ? maxPriorityFeePerGas : BigInt(step.priorityFeeWei),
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
                if (!/already known|already imported|known transaction|nonce too (low|high)|max fee per gas less than block base fee/i.test(error.message)) throw error;
            }
        }
        await sleep(4_000);
    }
}

async function state(at, checked = target) {
    const { follower, membership, followABI, memberABI, followerCodeHash, membershipCodeHash } = checked;
    const block = await rpc('eth_getBlockByNumber', [at, false]);
    const ref = { blockHash: block.hash, requireCanonical: true };
    assert.equal(keccak256(await readChain('eth_getCode', [follower, ref])), followerCodeHash);
    assert.equal((await call(follower, followABI, 'genesis', [], ref))[0], genesis);
    if (follower === membership) {
        assert.equal((await call(follower, followABI, 'previousFollower', [], ref))[0], previousFollower);
    } else {
        assert.equal(keccak256(await readChain('eth_getCode', [membership, ref])), membershipCodeHash);
        assert.equal((await call(membership, memberABI, 'follower', [], ref))[0], follower);
    }
    const [tip, height, high, low] = await call(follower, followABI, 'best', [], ref);
    const result = { follower, membership, sepoliaBlock: Number(block.number), sepoliaBlockHash: block.hash,
        tip, height: Number(height), cumulativeWork: String((high << 256n) | low) };
    return { ref, result };
}

async function report(at, archive, checked = target) {
    const { membership, memberABI } = checked;
    const { ref, result } = await state(at, checked);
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

const runCommand = promisify(execFile);
const maxRelayGas = 15_000_000;
const relayPriorityFeeWei = '200000';
const relayThreshold = 50;
const relayPollMs = 30_000;

async function nativeStatus(height) {
    const node = process.env.HEGEMON_RPC || 'http://127.0.0.1:9944';
    const command = process.env.HEGEMON_STATUS_COMMAND;
    let status;
    if (command) {
        const { stdout } = await runCommand(command, height === undefined ? [] : [String(height)], { timeout: 20_000 });
        status = JSON.parse(stdout);
    } else {
        const [identity, tip, ancestor] = await Promise.all([
            nativeRpc(node, 'chain_getBlockHash', [0]),
            nativeRpc(node, 'hegemon_consensusStatus'),
            height === undefined ? null : nativeRpc(node, 'chain_getBlockHash', [height]),
        ]);
        status = { genesis: identity, height: tip.height, tip: tip.best_hash, ancestor };
    }
    assert.equal(status.genesis, genesis, 'wrong Hegemon network');
    assert.ok(Number.isSafeInteger(status.height) && status.height >= 0, 'invalid Hegemon height');
    return status;
}

async function prepareWindow(archive, startHeight, goal, stateRef) {
    const block = await readChain('eth_getBlockByHash', [stateRef.blockHash, false]);
    assert.ok(block && BigInt(block.baseFeePerGas) <= maxFeePerGas,
        'Sepolia base fee exceeds the relay fee ceiling');
    const nonce = await idleNonce(await signerNonce(stateRef));
    const gasFailure = /out of gas|gas limit|gas cap|gas required exceeds|intrinsic gas too low|insufficient (funds|balance).*gas/i;
    const balanceAt = async (at) => BigInt(await readChain('eth_getBalance', [from, at]));
    let availableGas = (await balanceAt(stateRef)) / maxFeePerGas;
    for (let count = 4, size = 16; ; ) {
        const steps = [];
        for (let height = startHeight; height < goal && steps.length < count; ) {
            const end = Math.min(goal, height + size);
            steps.push({ to: follower, data: encode(followABI, 'submit', archive.batch(height, end)),
                height: end, id: archive.blockIds[end], priorityFeeWei: relayPriorityFeeWei });
            height = end;
        }
        // Reserve the maximum fees for the whole pending window.
        const gasLimit = Math.min(maxRelayGas, Number(availableGas / BigInt(steps.length)));
        let simulation;
        if (gasLimit >= 21_000) {
            const calls = steps.map((step, i) => ({
                from, to: step.to, data: step.data, nonce: toQuantity(nonce + i), gas: toQuantity(gasLimit),
                maxFeePerGas: toQuantity(maxFeePerGas), maxPriorityFeePerGas: toQuantity(relayPriorityFeeWei),
            }));
            try {
                [simulation] = await rpc('eth_simulateV1', [
                    { blockStateCalls: [{ calls }], validation: true }, block.number,
                ]);
                assert.ok(simulation, 'empty Sepolia simulation');
            } catch (error) {
                if (!gasFailure.test(error.message)) throw error;
            }
        }
        if (simulation) {
            assert.equal((await rpc('eth_getBlockByNumber', [block.number, false])).hash, stateRef.blockHash,
                'Sepolia changed during simulation');
            assert.equal(simulation.calls.length, steps.length, 'incomplete Sepolia simulation');
            const failed = simulation.calls.find((result) => Number(result.status) !== 1);
            if (failed) {
                assert.match(failed.error?.message || '', gasFailure,
                    failed.error?.message || 'Sepolia rejected a header batch');
            } else {
                const gas = simulation.calls.map((result) => Math.min(gasLimit, Math.ceil(Number(result.gasUsed) * 1.12)));
                const currentBalance = await balanceAt('latest');
                const budget = gas.reduce((sum, limit) => sum + maxCost(limit), 0n);
                if (budget <= currentBalance) {
                    return { firstNonce: nonce, steps: steps.map((step, i) => ({ ...step, gasLimit: gas[i] })) };
                }
                availableGas = currentBalance / maxFeePerGas;
            }
        }
        if (steps.length > 1) count = Math.floor(steps.length / 2);
        else {
            const headerCount = steps[0].height - startHeight;
            assert.ok(headerCount > 1, availableGas < BigInt(maxRelayGas)
                ? 'waiting for enough Sepolia ETH for a one-header batch'
                : 'single Hegemon header exceeds the relay gas limit');
            size = Math.floor(headerCount / 2);
        }
    }
}

async function publishWindow(window, journal) {
    const settled = await Promise.allSettled(window.steps.map(async (step, i) => {
        assert.equal(step.to, follower, 'relay journal destination');
        const receipt = await send(step, window.firstNonce + i);
        return { height: step.height, tip: step.id, ...receipt };
    }));
    const failed = settled.find((outcome) => outcome.status === 'rejected');
    if (failed) throw failed.reason;
    const results = settled.map((outcome) => outcome.value);
    const last = results.at(-1);
    const [id, height] = await call(follower, followABI, 'best', [],
        { blockHash: last.blockHash, requireCanonical: true });
    assert.ok(Number(height) > last.height || (Number(height) === last.height && id === last.tip),
        'Sepolia did not accept the relayed history');
    for (const result of results) console.log(JSON.stringify({ event: 'submitted', ...result }));
    unlinkSync(journal);
}

function saveWindow(journal, window) {
    const temporary = `${journal}.${randomUUID()}.tmp`;
    writeFileSync(temporary, JSON.stringify(window) + '\n', { flag: 'wx', mode: 0o600 });
    try {
        linkSync(temporary, journal);
    } finally {
        unlinkSync(temporary);
    }
}

async function watch() {
    assert.ok(archivePath && (through === undefined || through === '--once'),
        'supply a header archive path and optionally --once');
    const journal = join(directory, follower === membership ? 'premainnet-chain-relay-window.json' : 'premainnet-relay-window.json');
    let archive;
    let archiveStamp;
    let catchupGoal = 0;
    let verifiedTip;
    function loadArchive() {
        if (!existsSync(archivePath)) return;
        const metadata = statSync(archivePath);
        const stamp = `${metadata.ino}:${metadata.size}:${metadata.mtimeMs}`;
        if (stamp === archiveStamp) return;
        archive = readArchive(archivePath);
        archiveStamp = stamp;
        verifiedTip = undefined;
    }
    do {
        try {
            if (existsSync(journal)) await publishWindow(JSON.parse(readFileSync(journal, 'utf8')), journal);
            const [{ ref, result }, native] = await Promise.all([state('latest'), nativeStatus()]);
            const lag = native.height - result.height;
            console.log(JSON.stringify({ event: 'checked', time: new Date().toISOString(),
                sepoliaHeight: result.height, nodeHeight: native.height, lag, threshold: relayThreshold }));
            if (lag > relayThreshold) catchupGoal = native.height;
            const goal = Math.min(native.height, catchupGoal);
            if (result.height < goal) {
                loadArchive();
                if (!archive || archive.height <= result.height || archive.blockIds[result.height] !== result.tip) {
                    const refresh = process.env.HEGEMON_REFRESH_HEADERS;
                    if (refresh) {
                        await runCommand(refresh, [archivePath], { timeout: 270_000 });
                        loadArchive();
                    }
                }
                assert.ok(archive, 'waiting for a canonical header archive');
                assert.equal(result.tip, archive.blockIds[result.height],
                    'current archive and Sepolia do not share the selected tip');
                const end = Math.min(archive.height, goal);
                assert.ok(end > result.height, 'waiting for a newer canonical header archive');
                if (verifiedTip !== `${native.tip}:${archive.blockIds[end]}`) {
                    const observed = await nativeStatus(end);
                    assert.equal(observed.ancestor, archive.blockIds[end], 'header archive differs from the current Hegemon chain');
                    verifiedTip = `${observed.tip}:${observed.ancestor}`;
                }
                const window = await prepareWindow(archive, result.height, end, ref);
                saveWindow(journal, window);
                await publishWindow(window, journal);
                if (through !== '--once') continue;
            }
            if (through === '--once') return;
        } catch (error) {
            if (through === '--once') throw error;
            console.error(JSON.stringify({ event: 'retrying', time: new Date().toISOString(), error: error.message }));
        }
        await sleep(relayPollMs);
    } while (true);
}

async function deployCombined() {
    assert.ok(archivePath && through === undefined, 'supply the canonical header archive');
    const archive = readArchive(archivePath);
    const planPath = join(directory, 'premainnet-chain-plan.json');
    const oldJournal = join(directory, 'premainnet-relay-window.json');
    const broadcast = mode === 'deploy-chain';
    if (broadcast && existsSync(oldJournal)) {
        await publishWindow(JSON.parse(readFileSync(oldJournal, 'utf8')), oldJournal);
    }

    const { ref, result: source } = await state('latest', oldTarget);
    assert.ok(source.height > 0, 'the previous follower has no verified headers');
    assert.equal(archive.blockIds[source.height], source.tip, 'archive must contain the current winning tip');
    const recovered = broadcast && existsSync(planPath) && JSON.parse(readFileSync(planPath, 'utf8'));
    const minedNonce = await signerNonce(ref);
    const nonce = recovered?.nonce ?? (broadcast ? await idleNonce(minedNonce) : minedNonce);
    const address = getCreateAddress({ from, nonce });
    const combined = chainTarget(address);
    const creation = {
        creates: address,
        data: concat([
            '0x' + chainArtifact.evm.bytecode.object,
            AbiCoder.defaultAbiCoder().encode(['address'], [previousFollower]),
        ]),
        gasLimit: 36_000_000,
    };
    const migration = {
        chainId, from, nonce, address, previousFollower, codeHash: combined.followerCodeHash,
        creationHash: keccak256(creation.data), gasLimit: creation.gasLimit,
    };
    if (recovered) {
        assert.deepEqual(recovered, migration, 'combined deployment plan changed');
    } else {
        const end = Math.min(source.height + 8, archive.height);
        const proof = membershipProof({
            blockIds: archive.blockIds.slice(0, end + 1), tipHeader: archive.header(end),
        }, 1);
        const entry = (method, args = [], gasLimit = 2_000_000) => ({
            to: address, data: encode(chainABI, method, args), gasLimit,
        });
        const steps = [creation, entry('best')];
        if (end > source.height) steps.push(entry('submit', archive.batch(source.height, end), maxRelayGas));
        const verifyAt = steps.length;
        steps.push(entry('best'), entry('verifyBlock', verifyBlock(proof)), entry('verifyTransaction', verifyAction(proof)));
        const calls = steps.map((step, i) => ({
            from, ...(step.to ? { to: step.to } : {}), data: step.data,
            nonce: toQuantity(nonce + i), gas: toQuantity(step.gasLimit),
            maxFeePerGas: toQuantity(maxFeePerGas), maxPriorityFeePerGas: toQuantity(maxPriorityFeePerGas),
        }));
        const blockTag = toQuantity(source.sepoliaBlock);
        const [simulated] = await rpc('eth_simulateV1', [{ blockStateCalls: [{ calls }], validation: true }, blockTag]);
        assert.equal((await rpc('eth_getBlockByNumber', [blockTag, false])).hash, source.sepoliaBlockHash);
        assert.equal(simulated.calls.length, steps.length);
        for (const [i, receipt] of simulated.calls.entries()) {
            assert.equal(Number(receipt.status), 1, receipt.error?.message || 'combined simulation call ' + i);
        }
        const returned = simulated.calls.map((r) => r.returnData);
        assert.equal(keccak256(returned[0]), migration.codeHash, 'simulated runtime mismatch');
        const imported = chainABI.decodeFunctionResult('best', returned[1]);
        assert.deepEqual([imported[0], Number(imported[1]), String((imported[2] << 256n) | imported[3])],
            [source.tip, source.height, source.cumulativeWork]);
        const updated = chainABI.decodeFunctionResult('best', returned[verifyAt]);
        assert.deepEqual([updated[0], Number(updated[1])], [archive.blockIds[end], end]);
        assert.equal(chainABI.decodeFunctionResult('verifyBlock', returned[verifyAt + 1])[0], true);
        assert.equal(chainABI.decodeFunctionResult('verifyTransaction', returned[verifyAt + 2])[0], true);
        console.log(JSON.stringify({ ...migration, simulatedFrom: source.height, simulatedThrough: end,
            simulatedGas: simulated.calls.map((r) => Number(r.gasUsed)) }));
        if (!broadcast) return;
        saveWindow(planPath, migration);
    }

    const receipt = await send(creation, nonce);
    const at = toQuantity(receipt.block);
    const [prior, initial] = await Promise.all([state(at, oldTarget), report(at, archive, combined)]);
    assert.deepEqual([initial.tip, initial.height, initial.cumulativeWork],
        [prior.result.tip, prior.result.height, prior.result.cumulativeWork]);
    assert.equal(initial.blockOne, true);
    assert.equal(initial.blockOneTransaction, true);
    const record = { ...migration, receipt, initial };
    writeFileSync(join(directory, 'premainnet-chain-deployment.json'), JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
    console.log(JSON.stringify(record, null, 2));
}

if (mode === 'deploy') {
    const receipts = [];
    for (const [i, step] of deployment.entries()) receipts.push(await send(step, firstNonce + i));
    const result = await report('latest', blockOne);
    assert.ok(result.height >= 1, 'bootstrap did not advance');
    const record = { ...plan, deployment: receipts, initialCheck: result };
    writeFileSync(join(directory, 'premainnet-deployment.json'), JSON.stringify(record, null, 2) + '\n', { mode: 0o600 });
    console.log(JSON.stringify(record, null, 2));
} else if (mode === 'preflight-chain' || mode === 'deploy-chain') {
    await deployCombined();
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
} else if (mode === 'watch') {
    await watch();
} else {
    const archive = through ? readArchive(through)
        : directory ? blockOne
        : readArchive(new URL('./evidence/premainnet-bootstrap-headers.scale.gz', import.meta.url));
    console.log(JSON.stringify(await report(archivePath || 'finalized', archive), null, 2));
}
