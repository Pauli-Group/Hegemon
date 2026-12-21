"""Use the release's locked BLAKE3 library for public maintenance headers."""
import atexit
import os
from pathlib import Path
import subprocess
import tempfile
import threading


_lock = threading.Lock()
_worker = None


def _start():
    source = Path(__file__).resolve().parent / "maintenance" / "digest"
    workspace = tempfile.TemporaryDirectory(prefix="hegemon-v012-digest-")
    root = Path(workspace.name)
    try:
        (root / "src").mkdir()
        for name in ("Cargo.toml", "Cargo.lock", "src/main.rs"):
            (root / name).write_bytes((source / name).read_bytes())
        env = dict(os.environ, RUSTUP_TOOLCHAIN="1.91.1", CARGO_TARGET_DIR=str(root / "target"),
                   CARGO_BUILD_BUILD_DIR=str(root / "target"))
        for name in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_TARGET",
                     "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
            env.pop(name, None)
        subprocess.run(["cargo", "build", "--locked", "--quiet"], cwd=root, env=env,
                       stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=240)
        binary = "hegemon-maintenance-digest" + (".exe" if os.name == "nt" else "")
        worker = subprocess.Popen([str(root / "target" / "debug" / binary)], cwd=root,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    except BaseException:
        workspace.cleanup()
        raise

    def close():
        with worker:
            worker.stdin.close()
            worker.wait()
        workspace.cleanup()

    atexit.register(close)
    return worker


def digest(raw: bytes) -> bytes:
    """One little-endian u64 length and payload per 32-byte response."""
    global _worker
    if not isinstance(raw, bytes):
        raise TypeError("BLAKE3 input must be bytes")
    with _lock:
        if _worker is None:
            _worker = _start()
        _worker.stdin.write(len(raw).to_bytes(8, "little"))
        _worker.stdin.write(raw)
        _worker.stdin.flush()
        result = _worker.stdout.read(32)
        if len(result) != 32:
            raise ValueError("maintenance digest worker closed early")
        return result
