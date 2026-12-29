"""Shared real framework assertions. No model provider or API key is required."""
def check_tools(port,operator):
    from sdk.langchain_tools import guarded_tools
    key=operator._post("register",dict(name="Framework Agent",hours=1,
                scopes=["catalog.read","ticket.create","report.export"]))["key"]
    read,ticket,export,status=guarded_tools(key,port,run_id="ci-workflow-001")
    def invoke(tool,id,args):
        return tool.invoke({"type":"tool_call","name":tool.name,"id":id,"args":args}).artifact
    first=invoke(read,"lc-read-1",{"resource":"runbook"})
    assert first["decision"]=="allow"
    assert invoke(read,"lc-read-1",{"resource":"runbook"})==first
    req=invoke(ticket,"lc-ticket-1",{"resource":"billing"})
    assert req["decision"]=="review" and req["output"] is None
    operator._post("review",dict(seq=req["seq"],action="approve"))
    result=invoke(status,"lc-status-1",{"request_id":req["request_id"]})
    assert result["decision"]=="allow"
    report=invoke(export,"lc-export-1",{"resource":"weekly"})
    assert report["decision"]=="review"
    assert set(read.tool_call_schema.model_json_schema().get("properties",{}))=={"resource"}
    assert operator._post("verify",{})["events"]==5
    operator._post("review", dict(seq=report["seq"], action="reject"))
    rejected = status.invoke({"type": "tool_call", "name": status.name,
                              "id": "lc-status-2", "args": {"request_id": report["request_id"]}})
    assert rejected.status == "error"
    assert rejected.artifact["decision"] == "deny"
    assert rejected.artifact["output"] is None
    assert operator._post("verify", {})["events"] == 6
