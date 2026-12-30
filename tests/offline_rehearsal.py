"""Check the pinned backend from a fresh offline install and a known EVTX fixture."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import venv

ROOT = Path(__file__).resolve().parents[1]
EVTX_SHA256 = "5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d"


def main():
    wheels = ROOT / ".venv/verified-wheels"
    lock = ROOT / "backend/requirements-win312.lock"
    pins = (ROOT / "backend/requirements.lock").read_text().splitlines()
    if pins != [line.split(" --hash=")[0] for line in lock.read_text().splitlines()]:
        raise SystemExit("Windows hash lock and backend pins disagree")
    fixture = ROOT / (os.getenv("EVTX_FIXTURE") or ".venv/test-security.evtx")
    if not fixture.is_file() or hashlib.sha256(fixture.read_bytes()).hexdigest() != EVTX_SHA256:
        raise SystemExit("Expected the known 2,261-record EVTX fixture. Check EVTX_FIXTURE.")
    with tempfile.TemporaryDirectory(prefix="round3-") as tmp:
        home = Path(tmp)
        env = home / "env"
        venv.EnvBuilder(with_pip=True).create(env)
        python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        settings = {k: v for k, v in os.environ.items() if not k.startswith("CYBERTRACE_")}
        settings.update(EVTX_FIXTURE=str(fixture), CYBERTRACE_HOME=str(home / "case"),
                        PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1")

        def run(*args):
            subprocess.run([str(python), "-I", "-B", "-m", *args],
                           check=True, cwd=ROOT, env=settings)

        run("pip", "install", "--no-index", "--no-cache-dir", "--find-links", str(wheels),
            "--require-hashes", "--only-binary=:all:", "-r", str(lock), "-q")
        run("pip", "check")
        run("pytest", "-q", "-rs", "--tb=short", "--durations=3", "-o", "pythonpath=.")


if __name__ == "__main__":
    main()
