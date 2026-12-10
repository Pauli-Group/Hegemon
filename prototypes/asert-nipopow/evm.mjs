import { Interface, concat, AbiCoder, toQuantity } from 'ethers';
import { setTimeout as sleep } from 'node:timers/promises';
import { join } from 'node:path';
import { freePort, launch, ready, rpc, stop } from './native.mjs';

export const blockGas = 30_000_000;
export const txGas = 15_000_000;
export async function ethereum(out) {
    const port = await freePort();
    const url = 'http://127.0.0.1:' + port;
    const child = launch(
        process.env.ANVIL_BIN || 'anvil',
        [
            '--host',
            '127.0.0.1',
            '--port',
            String(port),
            '--hardfork',
            'cancun',
            '--chain-id',
            '31337',
            '--gas-limit',
            String(blockGas),
            '--silent',
        ],
        {},
        join(out, 'anvil.log'),
    );
    try {
        await ready(child, url, 'eth_chainId');
        return { ...(await connectEthereum(url)), close: () => stop(child) };
    } catch (e) {
        await stop(child);
        throw e;
    }
}

export async function connectEthereum(url) {
    if (Number(await rpc(url, 'eth_chainId')) !== 31337)
        throw new Error('Expected local Ethereum chain 31337');
    const [from] = await rpc(url, 'eth_accounts');
    const receipts = [];
    const rawReceipts = [];
    async function send(to, data, label, success = true) {
        const tx = { from, data, gas: toQuantity(txGas), ...(to ? { to } : {}) };
        const hash = await rpc(url, 'eth_sendTransaction', [tx]);
        let r;
        for (let i = 0; i < 500 && !r; i++) {
            r = await rpc(url, 'eth_getTransactionReceipt', [hash]);
            if (!r) await sleep(20);
        }
        if (!r) throw new Error('Missing receipt for ' + label);
        const entry = {
            label,
            tx: hash,
            block: Number(r.blockNumber),
            gas: Number(r.gasUsed),
            status: Number(r.status),
            calldataBytes: (data.length - 2) / 2,
            contract: to || r.contractAddress,
        };
        receipts.push(entry);
        rawReceipts.push(r);
        if (Boolean(entry.status) !== success) {
            if (success) await rpc(url, 'eth_call', [tx, r.blockNumber]);
            throw new Error(label + ' unexpected receipt status ' + r.status);
        }
        return entry;
    }
    async function deploy(artifact, types = [], args = [], label = 'deploy') {
        const init = concat([
            '0x' + artifact.evm.bytecode.object,
            AbiCoder.defaultAbiCoder().encode(types, args),
        ]);
        const { contract } = await send(null, init, label);
        return attach(artifact, contract);
    }
    function attach(artifact, contract) {
        const iface = new Interface(artifact.abi);
        return {
            address: contract,
            tx: (method, args, label = method, success = true) =>
                send(contract, iface.encodeFunctionData(method, args), label, success),
            async call(method, args = []) {
                const data = iface.encodeFunctionData(method, args);
                const raw = await rpc(url, 'eth_call', [
                    { from, to: contract, data, gas: toQuantity(txGas) },
                    'latest',
                ]);
                return iface.decodeFunctionResult(method, raw);
            },
        };
    }
    return { url, from, receipts, rawReceipts, deploy, attach };
}
