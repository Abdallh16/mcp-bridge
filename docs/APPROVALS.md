# Stage 3: tool classification and approval workflow

Stage 3 removes model self-approval from **product mode**. `confirm_write`
is a deprecated no-op everywhere, and upstream `readOnlyHint` /
`destructiveHint` annotations are hints shown to operators, never
authorization. This is still not gateway OAuth/OIDC, quotas, or a
production-ready multi-tenancy claim (later stages).

## Model

Migration 3 adds:

- `tool_classifications`: operator-owned classification per
  `(tenant_id, server_id, tool_name)`: `read | write | destructive |
  unknown`, bound to the `catalog_digest` of the exact catalog entry the
  operator reviewed (server, tool name, description, input schema,
  annotations), with `reviewed_by`/`reviewed_at`, the upstream hints at
  review time, and notes. If the upstream catalog entry changes, the
  classification is **stale** and the tool is treated as `unknown` until
  re-reviewed. Unclassified tools are `unknown`.
- `tenant_policy_state`: tenant-wide monotonic policy version. Every
  classification or server-grant change bumps it in the same transaction.
- `server_grants` policy fields: `write_policy`
  (`allow | require_approval | deny`; legacy `confirm` values are migrated
  to `require_approval`), `unknown_tool_policy`
  (`require_approval | deny`, default `require_approval`),
  `required_approvers` (`1 | 2`, default: 2 for destructive and unknown, 1 for classified write),
  and a per-grant `policy_version`.
- `approvals`: state machine
  `pending -> approved -> consumed`, with `denied`, `expired`, `cancelled`,
  and `execution_unknown` terminal states. Each approval binds tenant,
  requesting user, requesting API token, gateway session, server, tool,
  classification, catalog digest, policy version, canonical-arguments
  SHA-256 digest, a redacted argument summary (full arguments are never
  stored), a nonce hash, required approver count, and expiry (default
  5 minutes, `MCP_BRIDGE_APPROVAL_TTL_MS`, clamped to 30s–30m).
- `approval_decisions`: one row per approver (`approve | deny`, channel
  `web | api | cli`), primary key `(tenant, approval, approver_user)` so
  the same user cannot count twice. A single `deny` is terminal.
- `executions`: one row per product-mode tool execution, inserted
  **before** the upstream call, with idempotency key, arguments/catalog
  digests, policy version, and outcome
  `started | succeeded | failed | execution_unknown`. Response bodies are
  not stored (byte count + digest only).
- `approval_web_sessions`: hashed cookie sessions + hashed CSRF tokens for
  the built-in approval web channel.

New token scopes: `approvals:decide` (decide approvals; members may hold
it, read-only members may not) and `admin:policies` (classify tools;
owner/admin only). Existing tokens do not gain these scopes automatically;
issue dedicated approver tokens.

## Decision rules (product mode)

For `call_tool`, after server-grant/tool-list checks:

| Classification | Outcome |
|---|---|
| `read` (operator-classified, catalog digest current) | Executes; execution recorded. |
| `write` + grant `allow` | Executes without approval; execution recorded. |
| `write` + grant `require_approval` | Human approval required. |
| `destructive` | Human approval always required, even under grant `allow`; 2 distinct approvers by default, neither of them the requester. |
| `unknown` approvers | Distinct approvers other than the requester, like destructive, until classified. |
| `unknown` (unclassified or stale) | Approval required, or denied outright when `unknown_tool_policy=deny`. Grant `allow` never covers unknown tools. |
| any non-read + grant `deny`, or read-only role | Denied. |

Scopes: classified reads need `mcp:read` or `mcp:call`; write, destructive
and unknown tools need `mcp:call` + `mcp:write:request` to even request
approval.

### Policy precedence (fail-closed, both modes)

All applicable layers apply cumulatively — global config policy, user /
principal policy, server-definition policy, and (product mode) every
applicable server grant (user, role, exact-server and wildcard). A
restriction at any layer is never hidden by an allow at another:

1. `denyTools` / `denyServers` at any layer, or exclusion from any
   layer's `allowTools` / `allowServers` list, vetoes the call.
2. `readOnly: true` at any layer (or the product `readonly` role) vetoes
   write/destructive/unknown execution.
3. Explicit write policy resolves most-restrictive-first:
   `deny` > `confirm`/`require_approval` > `allow`, across global + user +
   server + grants. Grant `allow` therefore never overrides a global,
   user, server, role-grant or wildcard-grant restriction, and only ever
   covers operator-classified `write` tools; destructive/unknown always
   require approval (or deny).
4. With no explicit allow anywhere, direct write execution is denied /
   approval-gated by default.

Explicitness is derived only from the presence of a `writePolicy` /
`write_policy` value in operator config. A raw `writePolicyExplicit`
boolean in config is ignored and cannot downgrade a present policy.
Upstream `readOnlyHint` / `destructiveHint` are untrusted metadata in
both modes and never authorize execution.

Flow:

1. First `call_tool` returns `APPROVAL_REQUIRED` (structured content with
   `approval_id`, `approval_nonce`, classification, required approvers,
   expiry, digests) and does **not** execute. Repeating the identical call
   from the same session returns the same approval with a rotated nonce;
   expiry and recorded decisions are not reset.
2. A human decides in an independent channel (below). The requesting API
   token and requesting gateway session can never decide; for destructive
   tools the requesting user cannot decide at all, and two distinct
   approvers are required by default.
3. The client retries `call_tool` with the **exact same arguments** plus
   `approval_id` and `approval_nonce`. Consumption is one transaction:
   row lock, binding checks (tenant/user/session/server/tool), nonce
   check, status/expiry, arguments digest, catalog digest,
   classification, and current policy version, then
   `approved -> consumed`, execution row, and audit events commit together
   before the upstream call. Exactly one concurrent executor wins;
   replay, tampering, cross-tenant/user/session use, expiry, and
   catalog/policy changes are rejected (cross-boundary IDs answer a
   generic `APPROVAL_NOT_FOUND`).
4. Writes are never automatically retried. If the upstream outcome is
   ambiguous after sending (timeout, client abort, connection reset,
   oversized/truncated response), the execution and approval become
   `execution_unknown` for manual reconciliation instead of a false
   success/failure claim. Definite pre-execution or upstream-error
   outcomes are `failed`; the approval stays consumed either way.

Optional `idempotency_key` on `call_tool` (classified reads and
grant-allowed writes) makes a duplicate submission fail with
`IDEMPOTENCY_CONFLICT` instead of executing twice; no stored result is
replayed. Approved executions use `approval:<id>` as the key.

Legacy `call_mcp_tool` is disabled in product mode: it has no operator
classification or approval binding. Use `call_tool`.

## Approval channels

All channels write the same `approval_decisions` + transactional audit:

- **Web UI**: `GET /approvals` (product mode only). A human signs in with
  a dedicated `approvals:decide` token; it is exchanged for a 30-minute
  `HttpOnly; SameSite=Strict` cookie session (hashed at rest, `Secure`
  behind HTTPS) and is not stored by the page. The UI lists pending
  approvals with server origin, tool, classification, requester, redacted
  argument summary, digests, policy version, approver progress, and
  expiry. Decision POSTs require the per-session `X-CSRF-Token` header
  and a same-origin `Origin` when present; the page is served with a
  restrictive CSP, `X-Frame-Options: DENY`, and `Referrer-Policy:
  no-referrer`. Revoking the approver token, disabling the user/membership,
  or losing the scope kills the web session on the next request.
  `POST /approvals/logout` revokes it.
- **Admin API** (Bearer token; not ambient cookie auth, so no CSRF token):
  `GET /api/v1/approvals[?status=]`, `GET /api/v1/approvals/:id`,
  `POST /api/v1/approvals/:id/decide {decision, reason?}`,
  `POST /api/v1/approvals/:id/cancel`,
  `GET/POST/DELETE /api/v1/tool-classifications`,
  `GET /api/v1/executions`. Requesters see only their own approvals and
  executions; `approvals:decide` holders and policy/server admins see the
  tenant's. Other tenants' IDs return 404.
- **Operator CLI** (`scripts/admin.js`): `classify set|list|delete`,
  `approval list|show|decide|cancel`, `execution list`, plus grant policy
  flags (`--write-policy`, `--unknown-policy`, `--required-approvers`).
  Direct database access is the trust boundary; `approval decide` names
  the approver with `--user-id`, records channel `cli`, and still enforces
  distinct-approver and destructive-not-requester rules. A single-owner
  self-hosted operator can CLI-approve their own non-destructive writes
  because shell access is the independent channel; destructive tools
  still need two other approvers.

Classification workflow: `describe_tool` returns `catalog_digest`,
current `classification`, `classification_stale`, and the upstream hints.
Classify with that exact digest, e.g.:

```bash
node scripts/admin.js classify set --org acme --server docs \
  --tool delete_doc --classification destructive \
  --catalog-digest <sha256 from describe_tool> --reviewed-by <user-uuid>
node scripts/admin.js grant set --org acme --server docs \
  --subject-type role --subject-id member \
  --write-policy require_approval --unknown-policy deny
node scripts/admin.js token create --org acme --user-id <approver-uuid> \
  --name approver --scopes approvals:decide
```

## Legacy mode migration

Legacy JSON/env mode has no database, classification, or approval
channel, so writes are restricted instead of self-approved:

- Upstream annotations are not trusted in legacy mode either. A tool
  executes as a legacy read only when the operator classified it in
  `policy.readTools` (global, user or server policy; globs and
  `server:tool` supported) and it carries no `destructiveHint`.
  `readOnlyHint: true` alone — including with `destructiveHint: true` —
  is treated as write/unknown. Upgrade note: legacy deployments that
  relied on annotated reads must add `readTools` entries or migrate to
  product-mode classification.
- Write/unknown tools and legacy `call_mcp_tool` are denied by default,
  including with `confirm_write: true` (deprecated no-op, still accepted
  in the schema so old clients do not break on shape).
- Explicitly permissive legacy mode — `writePolicy: "allow"` on the user
  or global policy, with no explicit `confirm`/`deny`/`readOnly` at any
  layer —
  executes writes without approval. That is an operator decision for
  private single-user deployments; it is never implied by `confirm`.
- Legacy reads (`connect_mcp`, `discover_mcp_tools`, `mcp_status`,
  search/describe/resources/prompts) are unchanged.
- Migrating to product mode: import users (Stage 2), grant servers,
  classify tools from `describe_tool` digests, issue approver tokens, and
  switch clients to the approval retry flow. Imported `confirm` becomes
  `require_approval`; imported `allow` now covers only operator-classified
  write tools and is reported as an import warning.

## Audit and secret handling

Classification changes, approval request/nonce rotation/decision/denial/
expiry/cancellation/consumption, execution start/outcome, and web-session
creation commit in the same transaction as their hash-chained audit event;
audit failure fails the mutation closed. Audit details carry IDs,
classification, digests, and policy version — never arguments, argument
summaries, nonces, tokens, cookies, or CSRF tokens. Argument summaries
mask secret-named fields and token-shaped values and truncate long
strings, but approvers should still treat summaries as sensitive.

## Limits of this stage

- No gateway OAuth/OIDC login for the approval UI yet; approvers use a
  dedicated API token exchanged for a cookie session (Stage 4).
- No approval notifications (email/webhook/chat); approvers poll the UI,
  API, or CLI. Notification links must never approve by themselves.
- Resources/prompts are not classified in this stage; they remain
  scope/grant gated reads. Do not expose side-effecting resources to
  untrusted tenants.
- Catalogs, dynamic servers, upstream OAuth tokens, and configured server
  definitions are still process/config state; approvals, classifications,
  executions, identity, and audit are durable. Approval consumption is
  replica-safe through PostgreSQL row locks; catalog state is not yet.
- If recording an execution outcome fails after the upstream answered,
  the caller still gets the upstream result/error and the execution row
  remains `started` for reconciliation; this is logged, not hidden.
- `execution_unknown` needs a human/operator reconciliation path per
  upstream system; the gateway deliberately does not guess or retry.
