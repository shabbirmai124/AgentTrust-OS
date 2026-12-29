"""Exercise the release binary over real ephemeral loopback sockets."""
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from importlib.util import find_spec
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from harness import AgentTrust, ROOT, runtime, EXE


def register(operator):
    return operator._post("register", dict(name="Atlas", hours=1,
                          scopes=["catalog.read", "ticket.create", "report.export"]))


class Integration(unittest.TestCase):
    def test_python(self):
        with runtime() as (port, operator):
            agent = AgentTrust(register(operator)["key"], port)
            read = agent.call("catalog.read", "runbook")
            self.assertEqual(read["decision"], "allow")
            request = agent.call("ticket.create", "billing")
            self.assertEqual(agent.status(request["request_id"])["decision"], "review")
            operator._post("review", dict(seq=request["seq"], action="approve"))
            self.assertEqual(agent.status(request["request_id"])["decision"], "allow")
            self.assertEqual(agent.call("report.export", "unknown")["decision"], "deny")
            self.assertEqual(operator._post("verify", {})["events"], 5)

    def test_typescript(self):
        with runtime() as (port, operator):
            env = dict(os.environ, AT_PORT=str(port), AT_AGENT=register(operator)["key"])
            subprocess.run(["node", "tests/sdk.mjs"], cwd=ROOT, env=env, check=True, timeout=10)

    def test_concurrent_approval(self):
        with runtime() as (port, operator):
            agent = AgentTrust(register(operator)["key"], port)
            request = agent.call("report.export", "daily")

            def approve(_):
                try:
                    return operator._post("review", dict(seq=request["seq"], action="approve"))["decision"]
                except RuntimeError as e:
                    return str(e).split()[0]

            with ThreadPoolExecutor(max_workers=8) as pool:
                self.assertCountEqual(pool.map(approve, range(8)), ["allow"] + ["409"] * 7)
            self.assertEqual(operator._post("verify", {})["events"], 3)

    def test_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workspace.sqlite"
            with runtime(database=path) as (port, operator):
                agent_key = register(operator)["key"]
                original = AgentTrust(agent_key, port).call("ticket.create", "incident")
                self.assertIsNone(operator._post("demo", {})["key"])
            # Operator key rotation preserves tenant data.
            with runtime(database=path) as (port, operator):
                pending = operator._post("snapshot", {})["pending"]
                self.assertEqual(pending[0]["seq"], original["seq"])
                operator._post("review", dict(seq=original["seq"], action="reject"))
                result = AgentTrust(agent_key, port).status(original["request_id"])
                self.assertEqual(result["reason"], "rejected")

    def test_http_boundary(self):
        with runtime() as (port, _):
            for extra, expected in [({"Host": "example.test"}, 403), ({"Origin": "https://example.test"}, 403),
                                    ({"Content-Type": "text/plain"}, 415), ({}, 401)]:
                c = HTTPConnection("127.0.0.1", port, timeout=4)
                c.request("POST", "/api/snapshot", "{}", {"Content-Type": "application/json", **extra})
                self.assertEqual(c.getresponse().status, expected)
                c.close()

    def test_rejected_split_post_returns_complete_json(self):
        import json
        import socket
        import time
        from http.client import HTTPResponse

        with runtime() as (port, operator):
            cases = [
                ("example.test", "application/json", "", 403),
                (f"127.0.0.1:{port}", "text/plain", "", 415),
                (f"127.0.0.1:{port}", "application/json",
                 "Origin: https://example.test\r\n", 403),
            ]
            for host, mime, origin, status in cases:
                with self.subTest(host=host, mime=mime, origin=origin):
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                        request = (f"POST /api/snapshot HTTP/1.1\r\nHost: {host}\r\n"
                                   f"{origin}Content-Type: {mime}\r\n"
                                   "Content-Length: 4096\r\n\r\n")
                        sock.sendall(request.encode("ascii"))
                        time.sleep(0.015)
                        sock.sendall(b"{}" + b" " * 4094)
                        with HTTPResponse(sock) as response:
                            response.begin()
                            self.assertEqual(response.status, status)
                            body = response.read()
                            self.assertEqual(len(body), int(response.getheader("Content-Length")))
                            self.assertIn("error", json.loads(body))
            self.assertEqual(operator._post("verify", {})["events"], 0)

    def test_no_fallback_when_docker_unavailable(self):
        # An empty process search path forces the optional worker to be unavailable.
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"PATH": tmp}):
            with runtime(sandbox="docker") as (port, operator):
                client = AgentTrust(register(operator)["key"], port)
                with self.assertRaisesRegex(RuntimeError, "503"):
                    client.call("catalog.read", "handbook")
                self.assertEqual(operator._post("verify", {})["events"], 1)

    def test_health_and_strict_http(self):
        with runtime(origin="https://trust.example.test") as (port, operator):
            for path in ("/healthz","/readyz"):
                http=HTTPConnection("127.0.0.1",port,timeout=3)
                http.request("GET",path)
                response=http.getresponse()
                self.assertEqual(response.status,200)
                response.read();http.close()
            http=HTTPConnection("127.0.0.1",port,timeout=3)
            http.request("POST","/api/snapshot","{}", {"Content-Type":"application/json",
                         "Origin":"https://trust.example.test"})
            self.assertEqual(http.getresponse().status,401);http.close()
            import socket
            for request in (
                b"POST /api/demo HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: +2\r\n\r\n{}",
                b"POST /api/demo HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
                b"GET / HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\n\r\n{}"):
                with socket.create_connection(("127.0.0.1",port),timeout=3) as conn:
                    conn.sendall(request % ("127.0.0.1:%d" % port).encode())
                    self.assertIn(b" 400 ",conn.recv(1024))

    def test_production_refuses_incomplete_configuration(self):
        env=dict(os.environ, AT_SANDBOX="fixture")
        proc=subprocess.run([str(EXE),"--production","--port","0"],env=env,capture_output=True,timeout=5)
        self.assertNotEqual(proc.returncode,0)
        self.assertIn(b"production requires",proc.stderr)

    def test_sdk_https_and_retry(self):
        from sdk.client import GatewayError
        for url in ("http://example.test","https://user@host.test","https://host.test/path"):
            with self.assertRaises(ValueError):
                AgentTrust("example",base_url=url)
        with runtime() as (port, operator):
            client=AgentTrust(register(operator)["key"], port)
            first=client.call("catalog.read","runbook","sdk-retry")
            self.assertEqual(client.call("catalog.read","runbook","sdk-retry"),first)
            with self.assertRaises(GatewayError) as outcome:
                client.call("catalog.read","handbook","sdk-retry")
            self.assertEqual(outcome.exception.request_id,"sdk-retry")

    @unittest.skipUnless(find_spec("langchain_core"), "optional LangChain dependency absent")
    def test_langchain(self):
        from langchain_tools_test import check_tools
        with runtime() as (port, operator):
            check_tools(port,operator)
