import { readFileSync, readdirSync } from 'node:fs';
import solc from 'solc';
const dir = new URL('./contracts/', import.meta.url);

export function compile(extra = {}) {
    const sources = { ...extra };
    for (const f of readdirSync(dir).filter((f) => f.endsWith('.sol')))
        sources[f] = { content: readFileSync(new URL(f, dir), 'utf8') };
    const settings = {
        optimizer: { enabled: true, runs: 200 },
        viaIR: true,
        evmVersion: 'cancun',
        outputSelection: {
            '*': {
                '*': [
                    'abi',
                    'evm.bytecode.object',
                    'evm.deployedBytecode.object',
                    'evm.deployedBytecode.immutableReferences',
                ],
            },
        },
    };
    const out = JSON.parse(
        solc.compile(JSON.stringify({ language: 'Solidity', sources, settings })),
    );
    const errors = (out.errors ?? []).filter((e) => e.severity === 'error');
    if (errors.length) throw new Error(errors.map((e) => e.formattedMessage).join('\n'));
    return out.contracts;
}

if (process.argv[1]?.endsWith('/compile.mjs')) {
    const c = compile()['AsertFollower.sol'].AsertFollower;
    console.log('Runtime bytecode', c.evm.deployedBytecode.object.length / 2, 'bytes');
}
