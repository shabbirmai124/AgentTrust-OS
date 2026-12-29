"""Mandatory end-to-end integration gate. Run ONLY against disposable test infrastructure."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import os
import secrets
import subprocess
from harness import AgentTrust, runtime


def main():
    if not __debug__:
        raise RuntimeError("The integration gate requires Python assertions")
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--postgres-only", action="store_true",
                        help="Check a disposable database using synthetic local tools")
    partial = parser.parse_args().postgres_only
    dsn = os.environ["AT_TEST_DATABASE_URL"]
    if not dsn.strip():
        raise ValueError("A disposable PostgreSQL database is required")
    if partial:
        prod_dsn, image, sandbox = dsn, None, "fixture"
    else:
        prod_dsn = os.environ["AT_TEST_PRODUCTION_DSN"]
        image = os.environ["AT_TEST_WORKER_IMAGE"]
        assert image.startswith("sha256:") and len(image) == 71
        sandbox = "docker"
    # Error loudly if the actual framework or daemon has not been installed.
    from langchain_tools_test import check_tools
    admin = "ci" + secrets.token_hex(8) + "." + secrets.token_hex(32)
    other = "ci" + secrets.token_hex(8) + "." + secrets.token_hex(32)
    # Two gateway instances exercise PostgreSQL's transaction locks, not just one process mutex.
    with runtime(admin=admin+","+other, dsn=dsn, sandbox=sandbox, image=image) as (port, _):
        op = AgentTrust(admin,port)
        key = op._post("register",dict(name="Race Agent",hours=1,scopes=["ticket.create"]))["key"]
        agent = AgentTrust(key,port)
        req = agent.call("ticket.create","incident","cross-process-001")
        with runtime(admin=admin+","+other, dsn=dsn, sandbox=sandbox, image=image) as (port2, _):
            op2 = AgentTrust(admin,port2)
            assert AgentTrust(other,port2)._post("snapshot",{})["events"] == []
            def complete(operator):
                try:
                    return operator._post("review",dict(seq=req["seq"],action="approve"))["decision"]
                except RuntimeError as exc:
                    return str(exc).split()[0]
            with ThreadPoolExecutor(max_workers=2) as pool:
                actual=list(pool.map(complete,[op,op2]))
                assert sorted(actual)==["409","allow"],actual
            assert AgentTrust(key,port2).status(req["request_id"])["decision"]=="allow"
            assert op2._post("verify",{})["events"]==3
    # The full run must verify the disposable CI CA and probe the pinned worker.
    with runtime(admin=admin+","+other, dsn=prod_dsn, sandbox=sandbox, image=image,
                 production=not partial, origin="https://trust.example.test") as (port,_):
        # Both previous gateway processes have exited. Reconcile the same receipt.
        recovered = AgentTrust(key, port).status(req["request_id"])
        assert recovered["decision"] == "allow"
        assert AgentTrust(admin, port)._post("verify", {})["events"] == 3
        op=AgentTrust(other,port)
        assert op._post("demo",{})=={"key":None}
        check_tools(port,op)
        conn=HTTPConnection("127.0.0.1",port,timeout=5)
        conn.request("GET","/readyz")
        assert conn.getresponse().status==200
        conn.close()
    if partial:
        print("PASS PostgreSQL restart, cross-process approval and LangChain with local fixtures")
        return
    remaining=subprocess.check_output(["docker","ps","-aq","--filter","label=com.agenttrust.worker=true"],text=True).strip()
    assert not remaining, "worker container leaked"
    print("PASS: PostgreSQL TLS/RLS, cross-process approval, Docker lifecycle, real LangChain tools")


if __name__=="__main__":
    main()
