import { spawn, execFileSync } from 'node:child_process';
import { existsSync, openSync, closeSync, writeFileSync } from 'node:fs';
import { once } from 'node:events';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { createServer } from 'node:net';

export const epoch = 1_782_840_600_000 + 4095 * 60_000;
const defaultTarget = fileURLToPath(new URL('../../target', import.meta.url));
const builtNode = resolve(
    process.env.CARGO_TARGET_DIR || defaultTarget,
    'release',
    process.platform === 'win32' ? 'hegemon-node.exe' : 'hegemon-node',
);
export const nodeBin =
    process.env.HEGEMON_NODE_BIN || (existsSync(builtNode) ? builtNode : 'hegemon-node');

export async function freePort() {
    const server = createServer();
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address();
    await new Promise((resolve) => server.close(resolve));
    return port;
}

export function launch(bin, args, env, log) {
    const fd = openSync(log, 'w');
    const child = spawn(bin, args, { env: { ...process.env, ...env }, stdio: ['ignore', fd, fd] });
    closeSync(fd);
    child.on('error', (err) => {
        child.launchError = err;
    });
    return child;
}

export async function stop(child) {
    if (!child || child.exitCode !== null || child.signalCode || child.launchError) return;
    const done = once(child, 'exit');
    child.kill('SIGTERM');
    const timer = setTimeout(() => child.kill('SIGKILL'), 5000);
    try {
        await done;
    } finally {
        clearTimeout(timer);
    }
}

export async function rpc(url, method, params = []) {
    const response = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: AbortSignal.timeout(120000),
    });
    const answer = await response.json();
    if (answer.error) throw new Error(method + ' ' + JSON.stringify(answer.error));
    return answer.result;
}

export async function ready(child, url, method) {
    for (let attempt = 0; attempt < 200; attempt++) {
        if (child.launchError) throw child.launchError;
        if (child.exitCode !== null)
            throw new Error('Process exited before RPC was ready at ' + url);
        try {
            await rpc(url, method);
            return;
        } catch {
            await sleep(100);
        }
    }
    throw new Error('RPC startup timed out at ' + url);
}

export async function withForks(out, run) {
    const manifest = join(out, 'manifest.json');
    writeFileSync(manifest, execFileSync(nodeBin, ['nipopow-manifest']));
    const nodes = [];
    async function fork(label, early) {
        const port = await freePort();
        const url = 'http://127.0.0.1:' + port;
        const child = launch(
            nodeBin,
            [
                '--dev',
                '--network',
                'development',
                '--network-manifest',
                manifest,
                '--base-path',
                join(out, label),
                '--listen-addr',
                '127.0.0.1:0',
                '--rpc-port',
                String(port),
                '--rpc-methods',
                'unsafe',
                '--name',
                'local-asert-' + label,
            ],
            {
                HEGEMON_SEEDS: '',
                HEGEMON_MINE: '0',
                HEGEMON_MINER_ADDRESS: '',
                HEGEMON_NIPOPOW_EARLY_MS: String(early),
                RAYON_NUM_THREADS: '1',
                TOKIO_WORKER_THREADS: '2',
                RUST_LOG: 'warn',
            },
            join(out, label + '.log'),
        );
        nodes.push(child);
        await ready(child, url, 'system_health');
        const config = await rpc(url, 'rpc_methods');
        if (!config.methods.includes('hegemon_nipopowProof'))
            throw new Error('local proof RPC unavailable');
        const idAt = (h) => rpc(url, 'chain_getBlockHash', [h]);
        async function mineTo(height) {
            await rpc(url, 'hegemon_startMining', { threads: 1 });
            try {
                const deadline = Date.now() + 600_000;
                while (Number((await rpc(url, 'chain_getHeader')).number) < height) {
                    if (Date.now() > deadline) throw new Error('Mining timed out on ' + label);
                    await sleep(100);
                }
            } finally {
                await rpc(url, 'hegemon_stopMining');
            }
        }
        async function candidate(height) {
            const id = await idAt(height);
            const native = await rpc(url, 'hegemon_nipopowReplay', [id, epoch]);
            const proof = await rpc(url, 'hegemon_nipopowProof', [id, epoch]);
            if (
                native.tip !== id ||
                proof.tip !== id ||
                proof.work !== native.work ||
                proof.height !== native.height
            )
                throw new Error('Native proof generator and full replay disagree');
            return { native, proof };
        }
        return {
            url,
            idAt,
            mineTo,
            candidate,
            async compare(own, other) {
                return (
                    await rpc(url, 'hegemon_nipopowReplay', [own.native.tip, epoch, other.native])
                ).best;
            },
        };
    }
    try {
        const fast = await fork('fast', 30000);
        const nominal = await fork('nominal', 0);
        return await run(fast, nominal);
    } finally {
        await Promise.all(nodes.map(stop));
    }
}
