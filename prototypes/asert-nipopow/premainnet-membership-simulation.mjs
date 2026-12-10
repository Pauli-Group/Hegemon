import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Interface, hexlify, isHexString, toBeHex } from 'ethers';
import { actionProof } from './action-proof.mjs';
import { compile } from './compile.mjs';
import { chainId, genesisHash, runtimeCode } from './sepolia-plan.mjs';
import { connectSepoliaRpc } from './sepolia-rpc.mjs';

const fixture = JSON.parse(
    readFileSync(new URL('./evidence/premainnet-membership-fixtures.json', import.meta.url)),
);
const { id, height, header, actionIds } = fixture.real;
assert.ok(isHexString(id, 32) && height === 1);
const input = `pragma solidity 0.8.30;
import {PremainnetHeader} from "./PremainnetHeader.sol";
contract RecordedBlockOne {
    bytes32 public constant genesis = PremainnetHeader.GENESIS;
    function best() external pure returns (bytes32, uint64, uint128, uint256) {
        return (${id}, 1, 0, 1_000_000);
    }
}`;
const artifacts = compile({ 'RecordedBlockOne.sol': { content: input } });
const followerArtifact = artifacts['RecordedBlockOne.sol'].RecordedBlockOne;
const artifact = artifacts['PremainnetChainMembership.sol'].PremainnetChainMembership;
const iface = new Interface(artifact.abi);
const follower = '0x0000000000000000000000000000000000a5e471';
const membership = '0x0000000000000000000000000000000000a5e472';
const eth = connectSepoliaRpc(process.env.SEPOLIA_RPC_URL || 'https://ethereum-sepolia-rpc.publicnode.com');
assert.equal(Number(await eth('eth_chainId')), chainId);
assert.equal((await eth('eth_getBlockByNumber', ['0x0', false])).hash, genesisHash);
const block = await eth('eth_getBlockByNumber', [process.argv[2] || 'finalized', false]);
assert.ok(block, 'unknown Sepolia block');
const ref = { blockHash: block.hash, requireCanonical: true };
const override = {
    [follower]: { code: '0x' + followerArtifact.evm.deployedBytecode.object },
    [membership]: { code: hexlify(runtimeCode(artifact, follower)) },
};
async function call(method, args) {
    const data = iface.encodeFunctionData(method, args);
    const response = await eth('eth_call', [{ to: membership, data }, ref, override]);
    return iface.decodeFunctionResult(method, response)[0];
}

const ancestry = { tipHeader: '0x', peaks: [], siblings: [] };
const genesisOpening = { tipHeader: header, peaks: [fixture.genesis], siblings: [] };
const proof = actionProof(actionIds, 0);
const transactionId = actionIds[0];
const checks = {
    includedBlock: await call('verifyBlock', [height, id, ancestry]),
    includedAncestor: await call('verifyBlock', [0, fixture.genesis, genesisOpening]),
    includedTransaction: await call('verifyTransaction', [transactionId, header, ancestry, proof]),
    differentTransaction: await call('verifyTransaction', [
        toBeHex(BigInt(transactionId) ^ 1n, 48), header, ancestry, proof,
    ]),
    invalidTransactionIndex: await call('verifyTransaction', [
        transactionId, header, ancestry, { ...proof, index: 1 },
    ]),
};
assert.deepEqual(Object.values(checks), [true, true, true, false, false]);
console.log(JSON.stringify({
    chainId, sepoliaBlock: Number(block.number), sepoliaBlockHash: block.hash,
    simulation: 'eth_call with a recorded pre-mainnet winner in the state override',
    blockId: id, height, transactionId, index: proof.index, checks,
}, null, 2));
