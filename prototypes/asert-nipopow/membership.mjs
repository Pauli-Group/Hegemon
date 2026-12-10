import assert from 'node:assert/strict';
import { randomInt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { gunzipSync } from 'node:zlib';
import { Interface, isHexString, keccak256, toQuantity } from 'ethers';
import { compile } from './compile.mjs';
import { rpc } from './native.mjs';
import { connectSepoliaRpc } from './sepolia-rpc.mjs';
import { historyFromNode, membershipProof } from './membership-proof.mjs';
import { chainId, genesisHash, runtimeHash } from './sepolia-plan.mjs';

const { values } = parseArgs({
    options: {
        height: { type: 'string' },
        'block-id': { type: 'string' },
        at: { type: 'string', default: 'finalized' },
        proof: { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
    },
});
if (values.help) {
    console.log('npm run membership -- [--height HEGEMON_HEIGHT [--block-id HASH]] [--at finalized|latest|SEPOLIA_BLOCK] [--proof]');
    console.log('Set HEGEMON_RPC to read the mined history from a node. SEPOLIA_RPC_URL selects the Ethereum RPC.');
    process.exit(0);
}
const claimedId = values['block-id'];
if (claimedId !== undefined)
    assert.ok(
        values.height !== undefined && isHexString(claimedId, 32),
        'use --block-id with a 32-byte ID and --height',
    );
const url = process.env.SEPOLIA_RPC_URL || 'https://sepolia.gateway.tenderly.co';
const eth = connectSepoliaRpc(url);
assert.equal(Number(await eth('eth_chainId')), chainId, 'expected Ethereum Sepolia');
assert.equal((await eth('eth_getBlockByNumber', ['0x0', false])).hash, genesisHash);
const tag = /^\d+$/.test(values.at) ? toQuantity(BigInt(values.at)) : values.at;
assert.ok(['latest', 'finalized'].includes(tag) || /^0x[\da-f]+$/i.test(tag), 'invalid Sepolia block');
const block = await eth('eth_getBlockByNumber', [tag, false]);
assert.ok(block, 'unknown Sepolia block');
const ref = { blockHash: block.hash, requireCanonical: true };
const evidence = new URL('./evidence/', import.meta.url);
const { deployment } = JSON.parse(readFileSync(new URL('sepolia-membership.json', evidence)));
assert.ok(Number(block.number) >= deployment.block, 'the requested block predates the membership contract');
const artifacts = compile();
const source = artifacts['AsertFollower.sol'].AsertFollower;
const member = artifacts['AsertBlockMembership.sol'].AsertBlockMembership;
const followerAbi = new Interface(source.abi);
const memberAbi = new Interface(member.abi);
async function read(to, abi, method, args = []) {
    const data = abi.encodeFunctionData(method, args);
    return abi.decodeFunctionResult(method, await eth('eth_call', [{ to, data }, ref]));
}
const [[pointer], best, [epoch], code, sourceCode] = await Promise.all([
    read(deployment.contract, memberAbi, 'follower'),
    read(deployment.follower, followerAbi, 'best'),
    read(deployment.follower, followerAbi, 'epoch'),
    eth('eth_getCode', [deployment.contract, ref]),
    eth('eth_getCode', [deployment.follower, ref]),
]);
assert.equal(pointer, deployment.follower, 'unexpected source follower');
assert.equal(keccak256(code), runtimeHash(member, deployment.follower), 'unexpected membership bytecode');
assert.equal(keccak256(sourceCode), runtimeHash(source, epoch), 'unexpected follower bytecode');
const tipHeight = Number(best.height);
assert.ok(values.height === undefined || /^\d+$/.test(values.height), 'invalid Hegemon height');
const height = values.height === undefined ? randomInt(tipHeight + 1) : Number(values.height);
assert.ok(Number.isSafeInteger(height) && height >= 0 && height <= tipHeight, 'height outside accepted history');
const nativeUrl = process.env.HEGEMON_RPC;
const history = nativeUrl
    ? await historyFromNode(nativeUrl, best.id, tipHeight, Number(epoch))
    : JSON.parse(gunzipSync(readFileSync(new URL('membership-history.json.gz', evidence))));
if (history.blockIds.length !== tipHeight + 1 || history.blockIds.at(-1) !== best.id)
    throw Error('Recorded history does not cover accepted tip ' + best.id + '. Set HEGEMON_RPC to a node that holds it.');
if (nativeUrl) {
    const header = await rpc(nativeUrl, 'chain_getHeader', [history.blockIds[height]]);
    assert.ok(header && Number(header.number) === height, 'native block lookup disagrees with proof height');
}
const blockId = claimedId ?? history.blockIds[height];
const proof = membershipProof(history, height);
const calldata = memberAbi.encodeFunctionData('verifyBlock', [height, blockId, proof]);
const result = await eth('eth_call', [{ to: deployment.contract, data: calldata }, ref]);
const [verified] = memberAbi.decodeFunctionResult('verifyBlock', result);
console.log(JSON.stringify({
    sepoliaBlock: Number(block.number),
    sepoliaBlockHash: block.hash,
    follower: deployment.follower,
    membershipContract: deployment.contract,
    acceptedTip: best.id,
    acceptedHeight: tipHeight,
    acceptedWork: String(best.work),
    source: nativeUrl ? 'Hegemon node' : 'recorded Hegemon history',
    height,
    blockId,
    verified,
    ...(values.proof ? { proof, calldata } : {}),
}, null, 2));
if (!verified) process.exitCode = 1;
