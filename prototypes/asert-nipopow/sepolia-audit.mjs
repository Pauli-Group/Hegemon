import assert from 'node:assert/strict';
import { getAddress, keccak256, toBeHex } from 'ethers';
import { buildPlan, chainId, maxFeePerGas, maxPriorityFeePerGas } from './sepolia-plan.mjs';

// Read-only verification. All inputs are public and each calldata payload is
// rebuilt from the locally mined native packets independently of the signer.
export async function auditFinalized(rpc, record) {
    const from = getAddress(record.from);
    const plan = buildPlan(from, record.firstNonce);
    assert.equal(record.chainId, chainId);
    assert.equal(record.planSha256, plan.digest);
    assert.equal(record.contract, plan.contract);
    assert.equal(record.codeHash, plan.codeHash);
    assert.equal(record.epoch, plan.epoch);
    assert.equal(record.transactions, plan.steps.length);
    assert.equal(record.winners.length, plan.checks.length);
    assert.equal(record.receipts.length, plan.steps.length);
    const finalized = await rpc('eth_getBlockByNumber', ['finalized', false]);
    assert.ok(Number.isSafeInteger(record.finalizedAtBlock));
    assert.ok(
        record.finalizedAtBlock <= Number(finalized.number),
        'recorded finality is ahead of the RPC',
    );
    const witnesses = [];
    const blockTransactions = new Map();
    let paid = 0n,
        gas = 0n;

    for (let first = 0; first < plan.steps.length; first += 4) {
        const group = record.receipts.slice(first, first + 4);
        const batch = await Promise.all(
            group.map(({ hash }) =>
                Promise.all([
                    rpc('eth_getTransactionByHash', [hash]),
                    rpc('eth_getTransactionReceipt', [hash]),
                ]),
            ),
        );
        for (const [offset, [tx, receipt]] of batch.entries()) {
            const i = first + offset,
                step = plan.steps[i],
                entry = group[offset];
            assert.ok(tx && receipt, 'missing Sepolia transaction ' + entry.hash);
            assert.equal(entry.method, step.kind);
            assert.equal(entry.phase, step.phase);
            assert.equal(entry.status, 1);
            assert.equal(tx.hash, entry.hash);
            assert.equal(receipt.transactionHash, entry.hash);
            assert.equal(Number(tx.chainId), chainId);
            assert.equal(Number(tx.nonce), record.firstNonce + i);
            assert.equal(getAddress(tx.from), from);
            assert.equal(tx.to && getAddress(tx.to), step.to);
            assert.equal(tx.input, step.data, 'unexpected proof calldata at nonce ' + tx.nonce);
            assert.equal(BigInt(tx.value), 0n);
            assert.equal(Number(tx.gas), step.gasLimit);
            assert.equal(BigInt(tx.maxFeePerGas), maxFeePerGas);
            assert.equal(BigInt(tx.maxPriorityFeePerGas), maxPriorityFeePerGas);
            assert.equal(Number(receipt.status), 1);
            assert.equal(tx.blockHash, receipt.blockHash);
            assert.equal(tx.blockNumber, receipt.blockNumber);
            assert.equal(Number(receipt.blockNumber), entry.block);
            assert.equal(Number(receipt.gasUsed), entry.gas);
            assert.equal(BigInt(receipt.effectiveGasPrice), BigInt(entry.effectiveGasPriceWei));
            assert.ok(
                entry.block <= record.finalizedAtBlock,
                'receipt exceeds the recorded finalized block',
            );
            const list = blockTransactions.get(receipt.blockNumber) || [];
            list.push({ hash: entry.hash, blockHash: receipt.blockHash });
            blockTransactions.set(receipt.blockNumber, list);
            paid += BigInt(receipt.gasUsed) * BigInt(receipt.effectiveGasPrice);
            gas += BigInt(receipt.gasUsed);
            witnesses.push(receipt);
        }
    }

    for (const [number, entries] of blockTransactions) {
        const b = await rpc('eth_getBlockByNumber', [number, false]);
        const contents = new Set(b.transactions);
        for (const e of entries) {
            assert.equal(b.hash, e.blockHash, 'noncanonical receipt');
            assert.ok(contents.has(e.hash), 'missing canonical block transaction');
        }
    }
    assert.equal(paid, BigInt(record.gasPaidWei));
    assert.equal(gas, BigInt(record.gasUsed));
    assert.ok(paid <= plan.gasBound * maxFeePerGas);
    assert.equal(witnesses[0].transactionHash, record.deployment);
    assert.equal(getAddress(witnesses[0].contractAddress), plan.contract);
    assert.equal(
        keccak256(await rpc('eth_getCode', [plan.contract, finalized.number])),
        plan.codeHash,
    );
    async function call(method, args, block) {
        const data = plan.iface.encodeFunctionData(method, args);
        return plan.iface.decodeFunctionResult(
            method,
            await rpc('eth_call', [{ from, to: plan.contract, data }, block]),
        );
    }
    for (const [method, expected] of Object.entries(plan.network))
        assert.equal((await call(method, [], witnesses[0].blockNumber))[0], expected);
    assert.equal((await call('epoch', [], witnesses[0].blockNumber))[0], BigInt(plan.epoch));
    for (const [phase, c] of plan.checks.entries()) {
        const r = witnesses[c.index];
        const [tip, height, work] = await call('best', [], r.blockNumber);
        assert.deepEqual([tip, Number(height), String(work)], [c.tip, c.height, c.work]);
        const [event] = r.logs
            .filter((l) => getAddress(l.address) === plan.contract)
            .map((l) => plan.iface.parseLog(l));
        assert.ok(
            event?.name === 'VerifiedTip' &&
                event.args.id === tip &&
                event.args.height === height &&
                event.args.work === work &&
                event.args.becameBest,
        );
        assert.deepEqual(record.winners[phase], {
            tip,
            height: Number(height),
            work: String(work),
            transaction: r.transactionHash,
            block: Number(r.blockNumber),
            blockHash: r.blockHash,
        });
    }
    // A historical eth_call cannot spend funds or change the deployed state.
    const block = witnesses[1].blockNumber;
    const sample = plan.steps.find((s) => s.kind === 'sample');
    const [row, proof] = plan.iface.decodeFunctionData('sample', sample.data);
    const wrong = [...proof];
    wrong[0] = toBeHex(BigInt(wrong[0]) ^ 1n, 32);
    await assert.rejects(call('sample', [row, wrong], block), /terminal MMR opening/);
    await assert.rejects(call('finish', [], block), /incomplete proof/);
    return {
        contract: plan.contract,
        runtimeKeccak256: plan.codeHash,
        verifiedTransactions: witnesses.length,
        verifiedCalldataBytes: plan.steps.reduce((sum, s) => sum + (s.data.length - 2) / 2, 0),
        canonicalBlocks: blockTransactions.size,
        checkedFinalizedBlock: Number(finalized.number),
        checkedFinalizedHash: finalized.hash,
        gasUsed: String(gas),
        gasPaidWei: String(paid),
        maximumRunCostWei: String(plan.gasBound * maxFeePerGas),
        negativeCalls: {
            block: Number(block),
            blockHash: witnesses[1].blockHash,
            corruptedOpening: 'terminal MMR opening',
            prematureFinish: 'incomplete proof',
        },
    };
}
