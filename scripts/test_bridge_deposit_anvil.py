"""Replay the public node-test receipt on a new private Anvil chain. No external RPC."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import time


SOURCE = bytes.fromhex("c76f13d908fd004f83314f759ac46ac5cb8ecb66a558fdc8d4d2f013e87bfe86")
GENESIS = bytes.fromhex("4a815cc3651a6c042e6b088b7aaeba73eb9328792cd8bb242a909e1eab99c279")

PROBE = """// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.30;
import {BridgeDeposit} from "./contracts/BridgeDeposit.sol";

// This probe has no mint authority.
contract Probe {
    function check(bytes memory header, bytes memory tags,
                   bytes32 recipient, uint64 atoms) external view returns (bytes memory) {
        require(block.chainid == 31337);
        BridgeDeposit.Route memory r = BridgeDeposit.Route(
            0xSOURCE_PIN, 0xGENESIS_PIN, 1, bytes32(block.chainid),
            bytes32(uint256(uint160(address(this))))
        );
        return BridgeDeposit.verifyMessage(
            header, r, BridgeDeposit.Claim(tags, recipient, atoms), 0, ""
        );
    }
}
""".replace("SOURCE_PIN", SOURCE.hex()).replace("GENESIS_PIN", GENESIS.hex())


def compile_probe(bridge):
    sources = {"Probe.sol": {"content": PROBE}}
    for name in ("BridgeDeposit", "Blake3Xof", "HegemonHeaderVerifier", "Checkpoint"):
        path = f"contracts/{name}.sol"
        sources[path] = {"content": (bridge / path).read_text()}
    sources["risc0/Util.sol"] = {"content": (bridge / "vendor/risc0/Util.sol").read_text()}
    request = dict(language="Solidity", sources=sources, settings={
        "evmVersion": "cancun", "viaIR": True,
        "optimizer": {"enabled": True, "runs": 200},
        "outputSelection": {"Probe.sol": {"Probe": ["evm.bytecode.object"]}},
    })
    result = json.loads(subprocess.check_output(
        ["solc", "--standard-json"], input=json.dumps(request), text=True))
    for diagnostic in result.get("errors", []):
        if diagnostic["severity"] == "error":
            raise ValueError(diagnostic["formattedMessage"])
    return "0x" + result["contracts"]["Probe.sol"]["Probe"]["evm"]["bytecode"]["object"]


def exercise(bridge, log):
    # Use the same disposable, private Unix socket helper as the relay tests.
    sys.path.insert(0, str(bridge / "scripts"))
    from anvil import cast, check, local_chain, word

    lines = log.read_text().splitlines()
    records = [json.loads(line.split("M4_RECEIPT ", 1)[1])
               for line in lines if "M4_RECEIPT " in line]
    check(len(records) == 1 and any("test result: ok" in s for s in lines),
          "expected exactly one passing node-test receipt")
    record = records[0]
    message = bytes.fromhex(record["message"])
    root = bytes.fromhex(record["root"])
    check(len(message) == 355 and len(root) == 48, "wrong receipt shape")
    check(int.from_bytes(message[32:64], "big") == 31337 and message[64:66] == b"BD",
          "wrong destination")
    payload = message[140:]
    check(payload[:8] == b"HGBDEP01" and payload[138] == 1, "wrong payload")
    check(message[:32] == SOURCE and payload[8:40] == GENESIS, "wrong testnet")
    recipient = payload[171:203]
    atoms = int.from_bytes(payload[207:], "little")
    check(recipient == b"\0" * 12 + b"\x50" * 20, "wrong test recipient")
    check(payload[203:207] == b"HGN\0" and atoms == 100_000_000, "wrong payout")
    # This synthetic header tests only the message commitment. There is no PoW,
    # ancestry or settlement claim in this check.
    header = bytearray(724)
    header[:32] = message[:32]
    header[64:72] = message[82:90]
    header[548:596] = root
    header[596] = 1
    code = compile_probe(bridge)
    with local_chain(1_797_623_916) as rpc:
        check(int(rpc("eth_chainId"), 16) == 31337, "not a local devnet")
        tx = {"from": rpc("eth_accounts")[0], "gas": hex(8_000_000), "data": code}
        txid = rpc("eth_sendTransaction", tx)
        for _ in range(100):
            receipt = rpc("eth_getTransactionReceipt", txid)
            if receipt:
                break
            time.sleep(0.05)
        check(receipt and int(receipt["status"], 16) == 1, "local deployment failed")
        check(payload[139:171] == bytes.fromhex(receipt["contractAddress"][2:]).rjust(32, b"\0"),
              "the wallet did not authorize this local contract")

        def verify(amount, revert=None, payee=recipient):
            data = cast("calldata", "check(bytes,bytes,bytes32,uint64)",
                        "0x" + header.hex(),
                        "0x" + payload[40:136].hex(), "0x" + payee.hex(), str(amount))
            return rpc("eth_call", {"to": receipt["contractAddress"], "data": data},
                       "latest", revert=revert)

        check(verify(atoms) == "0x" + (word(32) + word(48)).hex()
              + record["id"] + "00" * 16, "wrong deposit ID")
        verify(atoms + 1, "RootMismatch()")
        verify(atoms, "RootMismatch()", payee=recipient[:-1] + b"\x51")
        header[0] ^= 1
        verify(atoms, "InvalidHeader()")
        header[0] ^= 1
        header[596] = 19
        verify(atoms, "InvalidWitness()")
        header[596] = 1
        header[595] ^= 1
        verify(atoms, "RootMismatch()")
    print("Anvil 31337 accepted the native deposit ID and rejected changes to the "
          "amount, recipient, source, count and root.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bridge", type=Path, help="trusted relay implementation directory")
    parser.add_argument("log", type=Path, help="output of the native deposit lifecycle test")
    args = parser.parse_args()
    exercise(args.bridge.resolve(), args.log)
