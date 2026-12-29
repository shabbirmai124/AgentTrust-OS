# AgentTrust OS

**Version 0.3  ·  Rust application  ·  Hardened deployment candidate**

AgentTrust OS checks AI tool calls against scoped credentials and tenant rules. It can authorize a catalog read, hold a ticket or report for human approval, or deny the request. A reviewer can inspect the decision and replay it against current policy without invoking the tool again.

[Architecture and security](docs/ARCHITECTURE.md) · [HTTP API](docs/API.md) · [Deployment and testing](docs/DEPLOY.md) · [Measured results](research/results.json)

![Security overview with synthetic activity](docs/screens/01-overview.png)

## Launch

From the project folder in Windows PowerShell, run the following.

```powershell
.\Run.ps1
```

Alternatively, use Cargo directly with a current Rust toolchain and a working linker.

```sh
cargo run --release --offline --locked -- --demo
```

Open [the local dashboard](http://127.0.0.1:8741/). The synthetic workspace is automatically unlocked for local clients. It resets on restart. Keep this demo on a trusted host and use only test values.

The **application server is Rust**. A single executable includes the HTTP routes, scoped identity checks, rules, approvals, data access, audit verification and compiled browser interface. Rust uses native SQLite and platform cryptographic libraries. Windows uses WinSQLite3 and CNG. Linux needs SQLite and OpenSSL development libraries. The dashboard source is strict TypeScript. Python and Node are optional for SDKs, research, testing and UI development.

## Try the governance workflow

1. Under **Simulator**, choose Atlas Support, catalog.read and runbook. Observe an allowed preview. Switch to report.export to see a missing-scope denial.
2. Under **Approvals**, inspect a pending ticket and approve once. Find the corresponding resolution in **Audit trail**. Only a local fixture receipt is created.
3. Under **Policies**, set catalog.read to deny. Reopen a previously allowed read in the audit trail and replay it. The comparison should show the new denial without executing the tool.
4. Click **Verify ledger** to recompute the sequence and check it against the stored head. Save the head independently if you need a reference for later reviews.
5. Under **Agents**, issue a short-lived identity for testing. Copy the credential to a secret manager. Revoke the identity when done.

## Tool contract

| Tool | Resources | Minimum policy |
| --- | --- | --- |
| catalog.read | runbook, handbook | Scoped access |
| ticket.create | billing, incident | Human approval |
| report.export | daily, weekly | Human approval |
| Unknown targets or inactive identities | Any | Deny |

The server evaluates decisions with the Rust [policy module](src/lib.rs). The [request coordinator](src/gateway.rs) serializes changes in tenant transactions. [SQLite](src/sqlite.rs) is the default local store. An optional [PostgreSQL backend](src/postgres.rs) uses [forced row security](db/postgres.sql). Docker mode requires a matching result from a fixed, isolated worker and successful container removal before returning success.

## Hardened deployment

The new production profile requires PostgreSQL with certificate-verified TLS, a SHA-256 pinned Docker worker, an exact HTTPS public origin and a successful startup sandbox probe. It uses separate database-role checks, statement and lock timeouts, process-level rate limits, local health/readiness probes, automatic approval expiry and credential-file support. The application remains a loopback service. A private reverse proxy terminates HTTPS.

- [Deployment runbook](docs/DEPLOY.md)
- [Security and architecture map](docs/ARCHITECTURE.md)
- [Rootless-Docker user service](deploy/agenttrust.service)
- [Environment template](deploy/runtime.env.example)
- [TLS reverse-proxy template](deploy/nginx.conf.example)
- [Required live integration gate](tests/live_integrations.py)

The profile can be exercised on a configured Windows development host with `.\Run.ps1 -Mode production`. The recommended deployment path is Linux with rootless Docker. The included pipeline performs real PostgreSQL, TLS, Docker and LangChain verification in a disposable environment. That pipeline has not run here.

## SDK examples

Set AT_AGENT in a trusted server-side process using a key from the registry. Keep request IDs stable across retries. Never expose an operator token to an agent.

```python
from os import environ
from sdk.client import AgentTrust

client = AgentTrust(environ["AT_AGENT"])
receipt = client.call("catalog.read", "handbook", "case-0001-read")
print(receipt["decision"], receipt["reason"])
```

```ts
import { AgentTrust } from "./sdk/client.js"

const client = new AgentTrust(process.env.AT_AGENT!)
const result = await client.call("ticket.create", "incident", "case-0001-ticket")
if (result.decision === "review") {
  console.log("Waiting for an operator", result.seq)
  // After review, retrieve the completed outcome through client.status(result.request_id).
}
```

Reapply the [PostgreSQL migration](db/postgres.sql) before starting the revised gateway. Follow the [upgrade order](docs/DEPLOY.md#postgresql-integration) in staging.

The [LangChain adapter](sdk/langchain_tools.py) exposes three guarded tools plus a receipt-status tool. Configure a stable workflow namespace in the calling application. The framework injects its call ID and the SDK derives a stable request ID. Neither the agent credential nor namespace is model-visible.

```python
from os import environ
from sdk.langchain_tools import guarded_tools

tools = guarded_tools(environ["AT_AGENT"], run_id="workflow-001")
message = tools[0].invoke({
    "type": "tool_call", "name": "read_catalog",
    "id": "read-001", "args": {"resource": "runbook"}
})
print(message.artifact)
```

Use base_url="https://trust.example.com" for the Python SDK or adapter. For TypeScript, pass that HTTPS origin as the second constructor argument. Keep the default for a local demo. Both SDKs reject non-loopback plain HTTP and preserve request IDs in gateway errors for reconciliation.

## Verification record

The current Windows build passed the tests below. The browser screenshots and benchmark are retained from the earlier 0.3 run.

| Check | Observed on Windows |
| --- | --- |
| Rust policy, gateway and storage | 35 local tests passed. Both additional PostgreSQL tests passed on the disposable server. |
| Process-level HTTP and SDK checks | 11 passed on Python 3.12, including split POST requests, both Windows HTTP regression checks and real LangChain Core 1.9.8 tool calls. |
| PostgreSQL 17.12 | Verified TLS, tenant isolation, policy drift rejection, migration with existing records, restart recovery and concurrent approval from two Rust processes. [Local test](tests/postgres_local.py) |
| Concurrent review | One success and seven conflicts for eight competing attempts |
| Restart and recovery | Pending request persisted through restart and operator key rotation |
| Docker failure mode | Unavailable worker failed closed without a committed tool receipt; bounded output and image pinning tested |
| Frontend | Strict compilation passed using locally available TypeScript 4.1.4 |
| Chrome | Registration, approval, simulation, audit verification, replay, investigation and mobile width checks passed |
| Rust tooling | Release build, formatting and Clippy with all features and warnings denied passed |
| Remaining integration checks | Successful Docker worker lifecycle, Linux deployment and hosted CI |

The [CI workflow](.github/workflows/check.yml) defines additional checks for an environment with PostgreSQL, Docker and package access. It has not been run on a hosted runner here.

## Evaluation

[Benchmark notebook](research/01-benchmark.ipynb) · [Error analysis](research/02-error-analysis.ipynb) · [Reproduction script](research/evaluate.py)

A fixed synthetic generator produced 250 development episodes and 500 held-out calls. The baseline intercepted every explicit scope and target violation. It allowed 53 simulated misuse cases with valid, in-scope credentials. That distinction matters when deciding whether to rely on deterministic enforcement alone.

| Method | Unauthorized blocked | Missed | False blocks |
| --- | --- | --- | --- |
| Deployed Rust rules | 106 of 159 (66.7%) | 53 | 0 of 341 |
| Offline behavioral heuristic | 123 of 159 (77.4%) | 36 | 0 of 341 |

The offline heuristic denies when the simulated prior count reaches 14. This threshold was selected on the development split. The generator limits ordinary traffic to 13 previous calls. A separate stress scenario that added six calls to each legitimate history falsely blocked 77 of 657 episodes. The heuristic is experimental and is excluded from runtime decisions.

The v0.3 saved benchmark measured **17.427 ms p95**. That run used serial loopback HTTP, release Rust, in-memory SQLite and a Python client. These timings include client and transport overhead. They exclude human wait time, external integrations, concurrent load and TLS. The notebook cells were run as Python code.

## Operating limits

This release is a locally verified deployment candidate for authorized test environments. The catalog, ticket and report handlers are synthetic. The gateway cannot govern a tool reached through a different credential or network path. Operator keys represent workspaces rather than individual reviewers. Individual operator identity, immutable external checkpoints, actual downstream tool controls and production load/penetration tests remain release prerequisites. Review the [security register](docs/ARCHITECTURE.md) before any customer deployment.

## Console gallery

All ten images, including the overview above, were captured from the running Rust release through [the browser checks](tests/screens.cjs).

### Agent registry

Inspect the scopes and lifetime of each synthetic identity.

![Agent registry](docs/screens/02-agents.png)

### Create an identity

Select only the tools the agent needs. Keys appear once after submission.

![Create an identity](docs/screens/03-registration.png)

### Policy rules

Compare per-tool policy with the minimum control.

![Policy rules](docs/screens/04-policies.png)

### Policy revision

Increment the revision when changing authorization. Older reviews become ineligible.

![Policy revision](docs/screens/05-policy-editor.png)

### Approval queue

Inspect outstanding actions in order and check their remaining time.

![Approval queue](docs/screens/06-approvals.png)

### Single-use approval

The operator authorizes the stored resource and cannot edit the requested payload.

![Single-use approval](docs/screens/07-review.png)

### Evidence ledger

Filter prior actions and run the full chain check.

![Evidence ledger](docs/screens/08-audit.png)

### Replay comparison

Re-evaluate a captured request under current rules without running the tool.

![Replay comparison](docs/screens/09-replay.png)

### Simulator

Check a missing-scope decision without modifying the ledger.

![Simulator](docs/screens/10-simulator.png)
