"""Launch a fresh Rust process for local tests. No network calls beyond loopback."""
import os
import secrets
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sdk.client import AgentTrust

EXE = ROOT / "target" / "release" / ("agenttrust.exe" if os.name == "nt" else "agenttrust")

@contextmanager
def runtime(demo=False, database=":memory:", admin=None, sandbox="fixture", dsn=None, production=False, origin=None, image=None):
    admin = admin or "lab." + secrets.token_hex(32)
    env = dict(os.environ, AT_ADMINS=admin, AT_SQLITE_PATH=str(database), AT_SANDBOX=sandbox)
    for name in ("AT_DATABASE_URL","AT_PUBLIC_ORIGIN","AT_ADMINS_FILE","AT_WORKER_IMAGE"):
        env.pop(name,None)
    if dsn: env["AT_DATABASE_URL"]=dsn
    if origin: env["AT_PUBLIC_ORIGIN"]=origin
    if image: env["AT_WORKER_IMAGE"]=image
    args = [str(EXE), "--port", "0"] + (["--demo"] if demo else ["--production"] if production else [])
    with subprocess.Popen(args, env=env, cwd=ROOT, stdout=subprocess.PIPE, text=True) as proc:
        try:
            url = proc.stdout.readline().strip()
            if not url.startswith("http://127.0.0.1:"):
                raise RuntimeError("Rust gateway did not start")
            port = int(url.rstrip("/").split(":")[-1])
            yield port, AgentTrust(admin, port)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait(timeout=5)


if __name__ == "__main__":
    with runtime(demo=True) as (port, _):
        env = dict(os.environ, AT_URL="http://127.0.0.1:%d/" % port)
        subprocess.run(["node", "tests/screens.cjs"], cwd=ROOT, env=env, check=True)
