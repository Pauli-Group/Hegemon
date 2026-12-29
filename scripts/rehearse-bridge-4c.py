"""Run the activation rehearsal in a disposable source tree, with no remote node."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCHEDULE = Path("protocol/kernel/src/bridge/bridge_deposit/schedule.rs")
MANIFEST = Path("node/testdata/bridge-deposit/bridge-4c-manifest.json")
SHA256 = "293ec2a6c6d4ee23e7cd301affa1438850cf53771a73d4feacd80eebb9ad746b"
RELATION = bytes.fromhex(
    "7b0f0b03e8c5882824a9a1ec7625a25e3130da26fc69dd645e6f88f2f00f9079"
    "e9294c891e2a183dedc02ae81561b013"
)
DISABLED = "pub const RELEASE: Option<Activation> = None;"
INPUTS = """
Cargo.toml Cargo.lock rust-toolchain.toml .cargo/config.toml consensus-light-client
protocol crypto circuits consensus network node pq-noise state tests tools wallet
walletd zk fuzz third_party
config/mainnet/0.12/smzl.json config/testnet/0.11/network-manifest.json
formal/core/treasury_batch_supply_vectors.json
testdata/formal_core_vectors/poseidon2_v8_relation_program*.bin
testdata/native_backend_vectors/smallwood_v8_lifetime_accounting.json
scripts/tests/fixtures/expired-release-scope/Cargo.lock.txt
""".split()


def replace_once(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError(f"Unexpected source in {path.name}")
    path.write_text(text.replace(old, new))


def prepare(tree):
    if any(tree.iterdir()):
        raise ValueError("Expected an empty temporary directory")
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", *INPUTS], cwd=ROOT
    ).decode().split("\0")
    for path in sorted(set(filter(None, tracked)) | {str(SCHEDULE), str(MANIFEST)}):
        source = ROOT / path
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"Expected source file {path}")
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, tree / path)
    if hashlib.sha256((tree / MANIFEST).read_bytes()).hexdigest() != SHA256:
        raise ValueError("Wrong testnet manifest")
    # No runtime override, CLI address, release binary or network service.
    replace_once(tree / SCHEDULE, DISABLED,
                 "pub const RELEASE: Option<Activation> = Some(Activation {"
                 "height: 121, settlement: [0x4c; 20], relation: "
                 + str(list(RELATION)) + "});")
    # A new genesis may be less than 133 simulated blocks old. Only advance
    # the disposable test process's view of wall time. Keep the skew check.
    replace_once(tree / "node/src/native/util.rs",
                 "fn current_time_ms() -> u64 {\n    SystemTime::now()",
                 "fn current_time_ms() -> u64 {\n    (SystemTime::now()"
                 " + std::time::Duration::from_secs(86400))")


def exercise(tree):
    env = {k: v for k, v in os.environ.items() if not k.startswith("HEGEMON_")}
    env["CARGO_TARGET_DIR"] = str(tree / "target")
    command = [
        "cargo", "test", "--release", "--locked", "--offline", "-p", "hegemon-node",
        "--lib", "--features", "bridge-deposit-fixtures", "mined_bridge_round_trip",
        "--", "--ignored", "--nocapture",
    ]
    passed = False
    dedicated = False
    with subprocess.Popen(command, cwd=tree, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True) as process:
        for line in process.stdout:
            sys.stdout.write(line)
            passed |= "test result: ok. 1 passed; 0 failed" in line
            dedicated |= "activation 121 EVM 11155111" in line
    if process.returncode or not passed or not dedicated:
        raise SystemExit("Dedicated activation rehearsal failed or did not run")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="bridge-4c-") as tmp:
        prepare(Path(tmp))
        exercise(Path(tmp))
