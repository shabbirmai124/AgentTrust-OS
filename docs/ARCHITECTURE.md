# AgentTrust OS 0.3 · Runtime map

The Rust application owns the HTTP interface, registry, policy, approval state, persistence, and evidence. TypeScript runs in the browser. Python is used for the optional SDK, framework wrapper, HTTP tests and research. No Python process runs in the application.

```mermaid
flowchart TD
  Agent["Agent or LangChain tool"] --> Client["Scoped SDK request"]
  Client --> HTTP["Loopback Rust gateway"]
  Admin["Operator console"] --> HTTP
  HTTP --> Auth["Verify identity and tenant"]
  Auth --> Rules["Scope, resource and rule"]
  Rules -->|Deny| Ledger["Append evidence"]
  Rules -->|Review| Queue["Store one pending request"]
  Queue --> Human["Approve or reject"]
  Human --> Check["Recheck expiry, identity and revision"]
  Rules -->|Allow| Fixture["Controlled fixture"]
  Check -->|Permitted| Fixture
  Check -->|Denied| Ledger
  Fixture --> Ledger
  Ledger --> Commit["Commit transaction"]
```

## Code ownership

| Source | Responsibility |
| --- | --- |
| src/main.rs, src/http.rs | Configuration, bounded local transport, embedded UI and role dispatch |
| src/gateway.rs | Tenant context, registry, per-agent request IDs, one-time reviews, replay and evidence |
| src/lib.rs | Typed authorization and the three allowed resource pairs |
| src/input.rs | JSON field types, duplicate rejection, identifier grammar and scope validation |
| src/store.rs, src/sqlite.rs, src/postgres.rs | Transaction boundaries and parameterized native database access |
| src/platform.rs | Random 256-bit keys and SHA-256 via OS libraries |
| src/sandbox.rs | Fixture execution and optional Docker verification |
| src/demo.rs | Repeatable synthetic workload through ordinary gateway calls |
| web/app.ts | Operator console, evidence filters, risk overview, replay and simulation |
| src/tests.rs, tests/ | Rust tests, process-level SDK checks and browser assertions |

## Security decisions

1. The caller cannot supply a tenant, scope mask, review mode or policy revision in a tool call. Agent keys carry a tenant prefix and a random secret. Only digests are stored in the registry.
2. The policy accepts six fixed tool and resource combinations. A caller needs the matching scope. Ticket creation and report export retain a human approval floor even when a tenant rule is misconfigured.
3. Each authenticated call uses a per-agent request identifier. Retrying the same input returns the original receipt. Reusing the ID with different arguments fails with a conflict.
4. Reviews accept only an original sequence number and a decision. The server loads the bound target and rechecks eligibility, revision and a 15-minute deadline. The committed outcome consumes the review. Snapshot, status and new reviewable calls close expired requests with a system denial.
5. The audit sequence links each payload to the preceding SHA-256 digest. Startup verification checks configured persistent tenants, and operators can verify again in the console. Compare results with an external checkpoint for independent assurance. A sufficiently privileged writer can recompute the entire local ledger.
6. Every fixture is synthetic. The only durable effect of an approved ticket is its recorded receipt. Direct credentials or unmanaged tools outside the gateway bypass its decisions.

## Risk register and release gates

| Risk | Local evidence | Before customer access |
| --- | --- | --- |
| Confused tenant or role | Negative tests for wrong keys and roles | Run the PostgreSQL isolation test under the actual runtime role |
| Stale or duplicated authorization | Revision, expiry, revocation and concurrent review tests | Integrate human identities, MFA and approver separation |
| Lost evidence | Rollback test and ledger corruption test | Store signed checkpoints independently and rehearse disaster recovery |
| Valid-key misuse | 53 synthetic cases escaped deterministic rules | Run representative shadow traces with buyer-approved labels and review thresholds |
| Direct tool access | Explicit allowlist and argument limits | Remove direct credentials and enforce network restrictions at every tool |
| Untrusted execution | No user code, fixed templates, optional Docker path | Independently verify worker image, resource limits, egress and cleanup |
| Volume or operational failure | Bounded request size and concurrency | Load test, enforce quotas, monitor errors and define a recovery owner |

## Hardened deployment profile

The application keeps its loopback listener. A local TLS reverse proxy terminates HTTPS and forwards the fixed loopback Host header. The Rust process refuses production startup without a PostgreSQL DSN, verified database TLS, a pinned local Docker image, an HTTPS browser origin and a successful isolated fixture probe. The operator key may be injected from an absolute credential file. Health and readiness are local monitoring endpoints.

PostgreSQL queries use libpq parameters, statement and row-lock timeouts, forced RLS, checks against privileged runtime roles and transactional approval consumption. Windows can load trusted libpq.dll by absolute path. A production Docker worker is created before start, has bounded output and lifetime, and is explicitly removed before an allow receipt commits. A dedicated rootless daemon on Linux is the recommended deployment boundary. The service account and Docker daemon remain trusted.

The LangChain wrapper injects framework call IDs and keeps the agent key and workflow namespace outside the tool schema. It derives a stable request identifier for retries and provides a read-only status tool. Clients support verified HTTPS. See the production runbook for the mandatory live integration check. Production mode still operates synthetic tools and workspace bearer credentials.

## Pilot sequence

**Days 1–30** — Interview security leads, compare IAM and gateway controls on the same trace, and obtain approval for data scope and reviewer access.

**Days 31–60** — Run PostgreSQL and Docker checks, repeat the benchmark under realistic load and walk through credential rotation, queue expiry and recovery.

**Days 61–90** — Offer a time-limited, paid shadow evaluation to one consenting engineering team. Measure unauthorized execution, false blocks, reviewer workload, latency and renewal interest. Require security sign-off before connecting any live write tool.

[OWASP authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) · [OWASP agent security](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) · [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) · [LangChain tools](https://docs.langchain.com/oss/python/langchain/tools)
