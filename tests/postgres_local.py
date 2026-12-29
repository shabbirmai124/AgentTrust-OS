"""Reproducible, isolated RLS, TLS, SDK and cross-process tests on a disposable database.

Requires PostgreSQL 17 binaries in AT_PG_BIN, a current Python with psycopg[binary],
cryptography and LangChain core, and an all-features Rust release build.
Never uses a configured application database. No Docker daemon required here.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from harness import AgentTrust, ROOT, runtime
from langchain_tools_test import check_tools


def certificates(data):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=2))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(private_key, hashes.SHA256()))
    (data / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key = data / "server.key"
    key.write_bytes(private_key.private_bytes(serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key.chmod(0o600)


@contextmanager
def disposable():
    binary = Path(os.environ["AT_PG_BIN"]).resolve(strict=True)
    suffix = ".exe" if os.name == "nt" else ""
    initdb = binary / ("initdb" + suffix)
    postgres = binary / ("postgres" + suffix)
    if suffix:
        os.environ["AT_LIBPQ_PATH"] = str(binary / "libpq.dll")
    with tempfile.TemporaryDirectory(prefix="atpg-") as directory:
        base = Path(directory).resolve()
        data = base / "cluster"
        pw = base / "initial.pw"
        pw.write_text(secrets.token_hex(32), encoding="ascii")
        pwd = pw.read_text()
        runtime_password = secrets.token_hex(32)
        subprocess.run([initdb, "-D", data, "--auth=scram-sha-256", "--username=postgres",
                        "--pwfile", pw, "--encoding=UTF8", "--no-locale", "--no-sync"],
                       check=True, timeout=90, stdout=subprocess.DEVNULL)
        pw.unlink()
        certificates(data)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with (base / "postgres.log").open("w") as log:
            args = [postgres, "-D", data, "-p", str(port), "-h", "127.0.0.1",
                    "-c", "ssl=on", "-c", "max_connections=20", "-c", "shared_buffers=16MB"]
            with subprocess.Popen(args, stdout=log, stderr=log, cwd=base) as pg:
                try:
                    end = time.monotonic() + 25
                    while True:
                        try:
                            conn = psycopg.connect(host="127.0.0.1", port=port, dbname="postgres",
                                user="postgres", password=pwd, sslmode="verify-full",
                                sslrootcert=str(data / "server.crt"), connect_timeout=3, autocommit=True)
                            break
                        except psycopg.OperationalError:
                            if time.monotonic() >= end or pg.poll() is not None:
                                raise RuntimeError("Disposable PostgreSQL failed to start. " +
                                    (base / "postgres.log").read_text(errors="replace")[-800:])
                            time.sleep(.25)
                    with conn:
                        migration = (ROOT / "db/postgres.sql").read_text().replace(
                            "\\set ON_ERROR_STOP on", "").replace("\\ir schema.sql",
                            (ROOT / "db/schema.sql").read_text())
                        for _ in range(2):
                            conn.execute(migration)
                        conn.execute(psycopg.sql.SQL(
                            "CREATE ROLE integration_runner LOGIN PASSWORD {} IN ROLE agenttrust_app"
                        ).format(psycopg.sql.Literal(runtime_password)))
                        dsn = (f"postgresql://integration_runner:{runtime_password}@127.0.0.1:{port}/postgres"
                               f"?sslmode=verify-full&sslrootcert={quote(str(data / 'server.crt'),safe='')}")
                        yield dsn, conn, migration
                finally:
                    if pg.poll() is None:
                        try:
                            subprocess.run([binary / ("pg_ctl" + suffix), "-D", data, "-m", "fast",
                                            "-w", "-t", "12", "stop"], check=True, timeout=15,
                                           stdout=subprocess.DEVNULL)
                        except (subprocess.SubprocessError, OSError):
                            pg.terminate()
                    pg.wait(timeout=15)


def run():
    if not __debug__:
        raise RuntimeError("Integration checks require Python assertions")
    with disposable() as (dsn, conn, migration):
        print("PASS PostgreSQL", conn.info.server_version, "TLS and migration reapplication", flush=True)
        env = dict(os.environ, AT_TEST_DATABASE_URL=dsn, AT_SANDBOX="fixture")
        def rust_test(name):
            subprocess.run(["cargo", "test", "--locked", "--offline", "--features", "postgres",
                            name, "--", "--ignored"], cwd=ROOT, env=env, check=True, timeout=120)

        rust_test("postgres_rls")
        rows = conn.execute("SELECT count(*) FROM public.ledger").fetchone()[0]
        assert rows > 0
        conn.execute(migration)
        assert conn.execute("SELECT count(*) FROM public.ledger").fetchone()[0] == rows
        conn.execute("CREATE POLICY ci_drift ON public.ledger FOR SELECT TO agenttrust_app USING (false)")
        try:
            rust_test("postgres_rejects_extra_policy")
        finally:
            conn.execute("DROP POLICY ci_drift ON public.ledger")
        print("PASS populated migration and policy drift rejection", flush=True)
        subprocess.run([sys.executable, "tests/live_integrations.py", "--postgres-only"],
                       cwd=ROOT, env=env, check=True, timeout=90)
        k1, k2 = "alpha."+secrets.token_hex(32), "beta."+secrets.token_hex(32)
        keys = k1 + "," + k2
        with runtime(admin=keys, dsn=dsn) as (p1,_), runtime(admin=keys, dsn=dsn) as (p2,_):
            one, two = AgentTrust(k1,p1), AgentTrust(k1,p2)
            key = one._post("register",dict(name="Case Agent",hours=1,scopes=["ticket.create"]))["key"]
            client = AgentTrust(key,p1)
            req = client.call("ticket.create","incident","disposable-01")
            assert AgentTrust(k2,p2)._post("snapshot",{})["events"] == []
            def approve(op):
                try:
                    return op._post("review",dict(seq=req["seq"],action="approve"))["decision"]
                except RuntimeError as exc:
                    return str(exc).split()[0]
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = sorted(pool.map(approve,[one,two]))
                assert outcomes == ["409","allow"], outcomes
            assert two._post("verify",{})["events"] == 3
            assert conn.execute("SELECT count(*) FROM pg_stat_ssl s JOIN pg_stat_activity a "
                                "ON s.pid=a.pid WHERE s.ssl AND a.usename='integration_runner'").fetchone()[0] == 2
        print("PASS two certificate-verified Rust connections; single-use cross-process approval")
        with runtime(admin=keys, dsn=dsn) as (port,_):
            assert AgentTrust(key,port).status(req["request_id"])["reason"] == "approved"
            check_tools(port,AgentTrust(k2,port))
            assert AgentTrust(k1,port)._post("verify",{})["events"] == 3
        print("PASS persistence, tenant isolation, LangChain tool calls and status on PostgreSQL")


if __name__ == "__main__":
    run()
