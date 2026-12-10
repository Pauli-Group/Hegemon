import { pathToFileURL } from 'node:url';
import { isAddress } from 'ethers';
import { connectEthereum } from './evm.mjs';
import { followerArtifact, submit } from './follow.mjs';
import { rpc } from './native.mjs';

/// Fetch a proof for the pinned contract epoch. The node's suggested score is
/// informational. Every state change goes through the deployed Solidity verifier.
export async function relay(node, evm, follower, height, label = 'relay') {
    const params = height === undefined ? [] : [height];
    const tip = await rpc(node, 'chain_getBlockHash', params);
    if (!tip) throw new Error('Hegemon node has no block at the requested height');
    const [epoch] = await follower.call('epoch');
    const packet = await rpc(node, 'hegemon_nipopowProof', [tip, Number(epoch)]);
    if (packet.tip !== tip) throw new Error('Proof RPC returned a different tip');
    return submit(evm, follower, packet, label);
}

function localUrl(raw) {
    const u = new URL(raw);
    if (u.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname))
        throw new Error('Expected a loopback HTTP RPC URL');
    return u.href;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
    const [nodeUrl, ethUrl, address, value, ...extra] = process.argv.slice(2);
    const height = value === undefined ? undefined : Number(value);
    if (
        !isAddress(address ?? '') ||
        extra.length ||
        (height !== undefined && (!Number.isSafeInteger(height) || height < 1 || height > 4095))
    )
        throw new Error('Usage: npm run submit -- HEGEMON_RPC ETHEREUM_RPC FOLLOWER [HEIGHT]');
    const evm = await connectEthereum(localUrl(ethUrl));
    const follower = evm.attach(followerArtifact(), address);
    const result = await relay(localUrl(nodeUrl), evm, follower, height);
    console.log(JSON.stringify(result, null, 2));
}
