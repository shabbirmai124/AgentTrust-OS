# AgentTrust OS 0.3 deployment and verification

## Quick start on Windows

Run from the directory containing Cargo.toml. The local Rust executable uses the system WinSQLite3 and Windows CNG. Cargo downloads no Rust dependencies.

```powershell
.\Run.ps1
```

Open http://127.0.0.1:8741/. Demo mode exposes a synthetic operator credential to local clients and resets on restart. Keep it on a trusted workstation. Use Ctrl+C to stop. For Linux install Rust, libsqlite3-dev and libssl-dev, then run `cargo run --release --locked --offline -- --demo`.

To use persistent local SQLite, set AT_ADMINS to a securely generated tenant key or set AT_ADMINS_FILE to an absolute credential file. Generate a key with `.\Run.ps1 -Mode key -Tenant acme`. Start with `.\Run.ps1 -Mode serve`. AT_SQLITE_PATH defaults to agenttrust-v2.sqlite. Use an access-restricted encrypted directory. No automatic migration from the old Python prototype is included.

## PostgreSQL integration

**Upgrade order** — Apply the updated migration to a backed-up staging database first. The revised gateway requires one permissive isolation policy and one restrictive tenant policy on each table. The migration stops on unexpected policies and preserves them for review. The startup check verifies policy metadata. Review the actual policy expressions separately and run the tenant isolation test. The earlier gateway can run with the new policies during a binary rollback.

Provision a separate database, migration owner and runtime login. Never use a live customer database for integration tests. On Linux install libpq-dev and build:

```sh
psql -d agenttrust -f db/postgres.sql
cargo build --release --locked --features postgres
```

The migration creates or checks the agenttrust_app group, revokes public access, grants only required privileges and installs tenant RLS policies. Reapplying preserves rows. Run it as the owner of existing tables. Create a distinct runtime login, grant membership in agenttrust_app and provision its password through your PostgreSQL administration process. Keep the runtime login separate from all owner, superuser and BYPASSRLS roles.

Inject AT_DATABASE_URL using a protected configuration source. Prefer a DSN without an inline password and provide a protected PGPASSFILE or managed secret. The production profile overrides SSL mode to verify-full, disables GSS encryption negotiation and checks SSL is in use. Configure the CA and use a DNS hostname matching the certificate. Never disable certificate verification to make production startup work. The driver applies connect, statement, lock and idle transaction timeouts. The local service fails closed if the database is unavailable. It does not automatically reconnect or guarantee availability.

For Windows PostgreSQL integration, install trusted 64-bit PostgreSQL client binaries, including libpq.dll and its matching dependencies. Set AT_LIBPQ_PATH to the absolute libpq.dll path in that installation. Run `.\Run.ps1 -Mode serve -Postgres`. The Rust feature builds without a Windows libpq import library and loads the selected DLL at runtime. Protect that installation directory from modification by the service account. The Windows DLL loading path was exercised with the matching PostgreSQL 17.12 client library.

Test PostgreSQL row policies with a disposable database:

```sh
cargo test --locked --features postgres postgres_rls -- --ignored
```

Set AT_TEST_DATABASE_URL for the disposable migrated database before invoking the test. It verifies tenant-specific access and a failed cross-tenant write. The required live gate below adds two independent Rust service instances and a contested approval, verifying transaction behavior across processes.

The shared runtime login can deliberately set tenant context. RLS reduces accidental query mistakes; it does not protect against a compromised gateway or database login. For stronger tenant separation, use dedicated database roles or databases. A privileged database owner can rewrite the audit chain. Export and retain trusted checkpoints independently.

For a smaller integration run, use a disposable migrated database, a release build with the postgres feature, the LangChain dependency and AT_TEST_DATABASE_URL. On Windows configure AT_LIBPQ_PATH as well. Run `python tests/live_integrations.py --postgres-only` to check multi-process approval, restart recovery and real LangChain tool calls with the synthetic fixture executor. The full command without this flag still requires a real Docker worker and verified PostgreSQL TLS.

## Disposable PostgreSQL test

The [local integration test](../tests/postgres_local.py) starts a temporary PostgreSQL cluster on loopback with a short-lived TLS certificate. It needs trusted PostgreSQL 17 binaries with SSL support, an unprivileged account, Python 3.12 and a release build. Set AT_PG_BIN to the directory containing initdb, postgres and pg_ctl. On Windows, the same directory must contain libpq.dll and its dependencies. Use a private temporary directory.

Run these commands from the project root in a virtual environment.

~~~sh
cargo build --locked --offline --all-features --release
python -m pip install -r sdk/requirements-langchain.txt "psycopg[binary]>=3.2,<4" "cryptography>=44"
python tests/postgres_local.py
~~~

The script uses disposable secrets, creates the runtime role and runs the migrations, including a repeat with existing records. It checks TLS, policy drift, cross-tenant access, concurrent approval, restart recovery and actual LangChain tools. The fixture executor keeps these tests independent of Docker. The Windows test machine reported restricted-token initialization errors from initdb, which still exited successfully. The server then completed the tests. Confirm the OS account and process isolation independently before any deployment.

## Docker integration

Use a dedicated Linux service user and a rootless Docker engine with cgroup v2 resource enforcement. Do not share its socket with agents. Verify `docker info` shows rootless mode. Build from reviewed source:

```sh
docker build -t agenttrust-worker:local -f deploy/Dockerfile.worker .
docker image inspect agenttrust-worker:local --format '{{.Id}}'
```

Set AT_SANDBOX=docker and AT_WORKER_IMAGE to the returned sha256 image ID. Production requires the ID. The worker has no network or bind mounts, a read-only root, unprivileged UID/GID, dropped capabilities, no privilege escalation, bounded memory, swap, CPU and process count. The parent starts and removes the worker by ID, checks its output against the 4 KiB cap and requires a clean exit with no out-of-memory termination. If creation fails, cleanup requires a matching per-run label and full container ID. If the daemon fails, the cleanup attempt also fails closed. Monitor logged cleanup failures and inspect the labeled containers before restarting; do not blindly remove other running workers. Commands never contain agent-provided shell text or application keys.

Docker startup probes run in the hardened profile. Demo mode requires fixture execution so the synthetic history does not launch hundreds of containers. Use persistent local or PostgreSQL mode for sandbox testing.

## LangChain and SDKs

Install the actual framework into a Python 3.11+ virtual environment.

```sh
python -m pip install -r sdk/requirements-langchain.txt
```

Use a durable application-generated workflow namespace. The LangChain adapter receives an injected tool-call ID, derives a bounded retry identifier, and exposes read_catalog, create_ticket, export_report and get_request_status. Reuse run_id for retries of one workflow. When invoking outside an agent loop, pass a complete ToolCall object with name, args, id and type. A pending tool result never represents completion. Retrieve the status after human review. A transport failure returns an unavailable ToolMessage and includes the request ID for reconciliation.

Both SDKs accept an HTTPS origin for deployment and allow insecure HTTP only on literal 127.0.0.1. The Python client accepts an optional CA file to verify private PKI. Node clients should use trusted CA configuration. Never pass a key inside model-visible arguments, logs or system prompts. Keep direct tool credentials out of the agent process.

## Hardened service on Linux

1. Build the release executable with the postgres feature. Provision PostgreSQL verified TLS and the dedicated runtime login, then build and inspect the isolated Docker worker.
2. Install the Rust binary as `~/.local/bin/agenttrust` under the dedicated user. Create `~/.local/share/agenttrust` and `~/.config/agenttrust` with restricted permissions. Use [runtime.env.example](../deploy/runtime.env.example) as the template for a mode-0600 configuration file and protected credential file. Generate a secure operator key using the executable's --new-key command.
3. Install the [user service](../deploy/agenttrust.service) as `~/.config/systemd/user/agenttrust.service`. Ensure the rootless Docker user service is active. Verify the actual host environment and start with `systemctl --user daemon-reload` and `systemctl --user enable --now agenttrust`. The service refuses incomplete production configuration.
4. Configure [the reverse proxy template](../deploy/nginx.conf.example) with your hostname and certificates. Use a VPN or identity-aware private edge before granting access. Validate Nginx configuration before reloading. Keep Rust bound to loopback and prevent direct access. The upstream Host is the literal loopback address; the configured browser origin is exact HTTPS.
5. Check `curl --fail http://127.0.0.1:8741/healthz` and `curl --fail http://127.0.0.1:8741/readyz` locally. Check worker availability separately. A shared global budget and per-key rate limit apply in production; tune infrastructure limits and monitor denial patterns under realistic load before customer access.
6. Use PostgreSQL encrypted backup, restore into a separate environment, re-run ledger verification, compare an independent checkpoint and review active identities and queue state. Retain the last known-good binary and configuration for rollback.

## Release gate and test commands

Run the available local regressions with:

```sh
cargo fmt --check
cargo clippy --locked --offline --all-targets --all-features -- -D warnings
cargo test --locked --offline --all-features
cargo build --locked --release --offline --all-features
python -m unittest discover -s tests -v
python research/evaluate.py
```

Rebuild frontend JS with npm install and npm run build before rebuilding the Rust executable. After installing Playwright Chromium, run python tests/harness.py to verify the browser UI and capture screenshots.

[The CI workflow](../.github/workflows/check.yml) provisions a disposable PostgreSQL service, configures certificate-verified test TLS, builds the actual Docker image, installs LangChain core and invokes [the combined live gate](../tests/live_integrations.py). This gate requires AT_TEST_DATABASE_URL, AT_TEST_PRODUCTION_DSN and AT_TEST_WORKER_IMAGE and fails if a dependency is missing. Run only on disposable test infrastructure. It verifies cross-process approval races, PostgreSQL isolation and persistence, the real container lifecycle, verified PostgreSQL TLS and actual framework tool invocations. It is not a load test or a penetration test.

**Release status** - The Windows release passed 35 local Rust tests, both database-specific Rust tests, 11 HTTP and SDK tests, and the disposable PostgreSQL 17.12 run. Docker failure handling passed. The successful Docker lifecycle, combined production profile and Linux service remain unverified.

## Customer deployment limitations

Production-profile startup gates strengthen the MVP but do not establish production certification. The HTTP listener is a bounded, bespoke loopback adapter; do not expose it directly. Integrate individually identifiable operator authentication, SSO/MFA and role-separated approvers. Audit records need external signed checkpoints and retention/recovery controls. Verify network and credential containment at downstream tools, conduct threat modeling, code review, penetration tests, load testing and restore exercises. Current actions remain synthetic and there is no durable external side-effect outbox. Do not claim live customer deployment until those capabilities and operational controls are validated.
