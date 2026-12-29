"""Synchronous Python SDK. Remote endpoints require certificate-verified HTTPS."""
import json
import uuid
from http.client import HTTPConnection, HTTPSConnection
from urllib.parse import urlsplit
import ssl


class GatewayError(RuntimeError):
    """A failed HTTP operation. A caller can reconcile using request_id."""
    def __init__(self, message, request_id=None):
        super().__init__(message)
        self.request_id = request_id


class AgentTrust:
    def __init__(self, key, port=8741, *, base_url=None, timeout=30, ca_file=None):
        self._key = key
        url = urlsplit(base_url or "http://127.0.0.1:%d" % int(port))
        if (url.path not in ("", "/") or url.query or url.fragment or
                url.username is not None or url.password is not None or
                not url.hostname or url.scheme not in ("http", "https") or
                (url.scheme == "http" and url.hostname != "127.0.0.1")):
            raise ValueError("Use an HTTPS origin or the explicit loopback HTTP origin")
        if not 0 < timeout <= 120:
            raise ValueError("Invalid timeout")
        self.port = url.port or (443 if url.scheme == "https" else 80)
        self._host, self._https, self._timeout = url.hostname, url.scheme == "https", timeout
        self._context = ssl.create_default_context(cafile=ca_file) if self._https else None

    def _post(self, path, data):
        http = (HTTPSConnection(self._host, self.port, timeout=self._timeout, context=self._context)
                if self._https else HTTPConnection(self._host, self.port, timeout=self._timeout))
        try:
            http.request("POST", "/api/"+path, json.dumps(data),
                         {"Authorization":"Bearer "+self._key, "Content-Type":"application/json"})
            response = http.getresponse()
            if not response.getheader("Content-Type", "").startswith("application/json"):
                raise GatewayError("%d invalid response" % response.status)
            raw = response.read(2_000_001)
            if len(raw) > 2_000_000:
                raise GatewayError("gateway response exceeds limit")
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise GatewayError("invalid gateway response")
            if response.status != 200:
                raise GatewayError(str(response.status) + " " + str(body.get("error", "request failed")))
            return body
        except GatewayError:
            raise
        except Exception:
            # Do not include arbitrary response data or credentials in exceptions.
            raise GatewayError("gateway transport or response failure") from None
        finally:
            http.close()

    @staticmethod
    def _receipt(body):
        if (body.get("decision") not in ("allow", "review", "deny") or
                type(body.get("seq")) is not int or body["seq"] < 1 or
                not isinstance(body.get("reason"), str) or
                (body["decision"] == "allow" and not isinstance(body.get("output"), str)) or
                (body["decision"] != "allow" and body.get("output") is not None)):
            raise GatewayError("invalid decision receipt")
        return body

    def call(self, tool, resource, request_id=None):
        rid = request_id if request_id is not None else uuid.uuid4().hex
        try:
            return dict(self._receipt(self._post("call", dict(tool=tool, resource=resource, request_id=rid))), request_id=rid)
        except GatewayError as exc:
            exc.request_id = rid
            raise

    def status(self, request_id):
        try:
            return dict(self._receipt(self._post("status", dict(request_id=request_id))), request_id=request_id)
        except GatewayError as exc:
            exc.request_id = request_id
            raise
