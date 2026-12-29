import assert from "node:assert/strict"
import {AgentTrust} from "../sdk/client.js"
const client = new AgentTrust(process.env.AT_AGENT,Number(process.env.AT_PORT))
const read=await client.call("catalog.read","handbook","ts-read-01")
assert.equal(read.decision,"allow")
assert.equal((await client.status(read.request_id)).seq,read.seq)
const report=await client.call("report.export","weekly","ts-report-2")
assert.equal(report.decision,"review")
assert.equal(report.output,null)
