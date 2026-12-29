"""LangChain tool adapter. ToolCall IDs are injected by the framework."""
import hashlib
import json
import uuid
from typing import Annotated, Literal
from .client import AgentTrust, GatewayError


def guarded_tools(key, port=8741, *, base_url=None, run_id=None, ca_file=None):
    """Bind a key and trusted workflow namespace outside model-visible arguments.

    Reuse run_id across retries of the same workflow. Use a fresh namespace for a
    distinct workflow. Invoke tools with a complete LangChain ToolCall object.
    """
    from langchain_core.messages import ToolMessage
    from langchain_core.tools import tool, InjectedToolCallId

    client = AgentTrust(key, port, base_url=base_url, ca_file=ca_file)
    namespace = run_id if run_id is not None else uuid.uuid4().hex
    if not isinstance(namespace, str) or not 1 <= len(namespace) <= 256:
        raise ValueError("Invalid run namespace")

    def invoke(target, resource, call_id):
        if not isinstance(call_id, str) or not 1 <= len(call_id) <= 512:
            raise ValueError("Missing or invalid framework tool call ID")
        rid = hashlib.sha256(json.dumps([namespace, call_id, target],
                                        separators=(",", ":")).encode()).hexdigest()
        return client.call(target, resource, rid)

    def receipt(name, call_id, fn):
        try:
            result = fn()
            # A review is a pending decision, never a completed action.
            return ToolMessage(content=json.dumps(result), artifact=result,
                               name=name, tool_call_id=call_id,
                               status="error" if result["decision"] == "deny" else "success")
        except GatewayError as error:
            result = {"decision": "unavailable", "request_id": error.request_id,
                      "reason": "gateway failed; reconcile status before retrying"}
            return ToolMessage(content=json.dumps(result), artifact=result,
                               name=name, tool_call_id=call_id, status="error")

    @tool
    def read_catalog(resource: Literal["runbook", "handbook"],
                     tool_call_id: Annotated[str, InjectedToolCallId]) -> ToolMessage:
        """Read a governed catalog entry."""
        return receipt("read_catalog", tool_call_id,
                       lambda: invoke("catalog.read", resource, tool_call_id))

    @tool
    def create_ticket(resource: Literal["billing", "incident"],
                      tool_call_id: Annotated[str, InjectedToolCallId]) -> ToolMessage:
        """Request a synthetic ticket; review means no ticket was created."""
        return receipt("create_ticket", tool_call_id,
                       lambda: invoke("ticket.create", resource, tool_call_id))

    @tool
    def export_report(resource: Literal["daily", "weekly"],
                      tool_call_id: Annotated[str, InjectedToolCallId]) -> ToolMessage:
        """Request a governed report; wait for operator review when required."""
        return receipt("export_report", tool_call_id,
                       lambda: invoke("report.export", resource, tool_call_id))

    @tool
    def get_request_status(request_id: str,
                           tool_call_id: Annotated[str, InjectedToolCallId]) -> ToolMessage:
        """Check the outcome of an existing request made by this agent."""
        return receipt("get_request_status", tool_call_id,
                       lambda: client.status(request_id))

    return [read_catalog, create_ticket, export_report, get_request_status]
