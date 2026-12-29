# Local HTTP API

For local evaluation, use the exact origin `http://127.0.0.1:8741`. The server uses JSON POST for every API endpoint and a 4,096-byte request limit. Set `Content-Type: application/json` and `Authorization: Bearer <key>`. Keys have a tenant routing prefix. The server verifies a digest within that tenant. There is no client-supplied tenant, scope or approved flag on calls.

| POST route | Credential | JSON fields | Result |
| --- | --- | --- | --- |
| /api/demo | None | Empty object | An ephemeral operator key only in explicitly selected isolated demo mode. Returns null in persistent mode. |
| /api/register | Operator | name, scopes, hours | id and one-time key. Use a unique 2-32 character name, one or more distinct tools and 1-720 hours. |
| /api/revoke | Operator | agent | Irreversible registry event. Issue a new identity to restore access. |
| /api/call | Agent | tool, resource, request_id | Decision receipt. Use the same request ID for retries of the same input. |
| /api/status | Agent | request_id | Own initial receipt or resolution. Expired reviews are closed with a system denial when queried. |
| /api/verify | Operator | Empty object | Verify the full SHA-256 chain and return the event count and current head. |
| /api/snapshot | Operator | Empty object | Tenant, server time, agents, rules, revision, open reviews and latest 1,000 events. |
| /api/policy | Operator | tool, rule, revision | New revision. Supply the current revision. Allowed values are allow, review and deny. Only catalog.read accepts allow. |
| /api/review | Operator | seq, action | Resolution of the original call. Use approve or reject. No editable payload. |
| /api/simulate | Operator | agent, tool, resource | Current rule outcome without ledger insertion or tool execution. |
| /api/replay | Operator | seq | Simulate the original call under the current policy. No execution. |

## Health and remote deployment

GET /healthz confirms that the listener is responding. GET /readyz checks database availability and can return 503 while the serialized gateway is busy. Both endpoints are intended for local monitoring. They do not demonstrate Docker or database TLS health after startup.

The production profile accepts requests through a local TLS reverse proxy with a configured HTTPS origin. Agent clients may use that origin over verified HTTPS. Request and approval mutations still require bearer keys. Production requests are capped by an in-process fixed-window limit of 600 authenticated-header attempts per minute across the instance and 120 per key digest; the example proxy also applies connection and source-address limits. Repeated invalid credentials consume the shared budget. The proxy must sit behind an authenticated edge or private network.

Expired reviews are automatically recorded as terminal denials on snapshot, agent status, or a new reviewable request. An exact retry of the original call still returns its original receipt; use status to retrieve the resolution. The snapshot can therefore append expiry evidence but never executes a tool.

## Example

```json
{"tool":"ticket.create","resource":"incident","request_id":"example-0001"}
```

The client should branch on the decision. HTTP 200 includes policy denials. Only an allow with output indicates a completed fixture. Review is pending, and deny has no result. Poll status with the same ID after a human decision. Retrying call returns the original receipt, even after resolution. Request IDs accept 8-80 ASCII letters, digits, underscores or hyphens. Tool names accept lowercase letters and dots. Resource names accept lowercase letters and hyphens. Both are limited to 32 characters.

A request outside the known catalog is denied and the unknown target text is replaced with an unknown marker in evidence. A fingerprint is retained for conflict detection. Never put sensitive information in identifiers or names.

## Errors and operations

| HTTP code | Interpretation |
| --- | --- |
| 400, 413, 415 | Invalid input, body size or content type |
| 401, 403 | Credential, role, origin or host check failed |
| 404 | Unknown route or resource in the current tenant |
| 409 | Idempotency conflict, duplicate name, stale policy or closed review |
| 429 | More than 32 active connections, 1,000 registered identities 1,000 unresolved reviews or configured rate budget exhausted |
| 503 | Runtime or storage unavailable. Halt execution and inspect the local service. |

Revoke a suspected agent key through Agents. Review its audit records, reject open requests and issue a replacement under a new name. To rotate an operator key, stop the service and replace the secret while retaining the tenant prefix. A Docker worker failure aborts the transaction. Check the image before retrying. The ledger records authenticated action decisions and management changes. It excludes malformed traffic, sign-in failures and simulations. Collect access telemetry separately before introducing a real identity provider.
