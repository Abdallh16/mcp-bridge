# Admin API (Stages 7–8)

Versioned, tenant-scoped control plane at `/api/v1`. The machine-readable
contract is served (authenticated) at `GET /api/v1/openapi.json`
(OpenAPI 3.1); `GET /api/v1/version` returns API/gateway/schema versions
and the deprecation list. Every response carries `api-version: v1`.
Other `/api/<version>/` paths fail with `API_VERSION_UNSUPPORTED` instead
of a confusing route 404. There is no v2 yet; see `docs/RELEASE.md` for
the versioning/deprecation policy.

## Authentication and tenancy

Bearer database API token (admin scopes per resource) or gateway OAuth
access token. IDs from another tenant resolve to 404, never to data.
Imported legacy tokens (`must_rotate`) may only use `/me`, `/version`,
`/openapi.json` and token rotation until rotated.

## Pagination

List endpoints accept `?limit=1..200` (default 100) and return the
existing array key plus:

```json
{ "users": [ ... ],
  "pagination": { "limit": 100, "count": 100, "total": 250, "next_cursor": "…" } }
```

Pass `next_cursor` back as `?cursor=` for the next page of the *same*
list/filter; cursors are bound to a filter fingerprint and rejected
elsewhere. Offset paging can shift under concurrent inserts — it is for
operator browsing, not exactly-once export (use `GET /api/v1/export`).
Some backing lists cap at 500 rows (approvals/executions/checkpoints) or
200 (jobs); `total` reflects what the service returned.

## Idempotency

Mutations (`POST`/`PUT`/`PATCH`/`DELETE`) accept `Idempotency-Key`
(1–200 printable chars), stored durably per tenant+actor for 24 hours
(migration 6):

- Same key + same request: stored response replayed with
  `Idempotency-Replayed: true`; the handler does not re-execute.
- Same key + different request: `422 IDEMPOTENCY_KEY_REUSED`.
- Concurrent duplicate still running: `409 IDEMPOTENCY_IN_PROGRESS`.
- A failed handler releases the key, so a corrected retry may reuse it.
- **Secret-issuing endpoints refuse the header** (`400
  IDEMPOTENCY_NOT_SUPPORTED`): `POST /organizations`, `POST /tokens`,
  `POST /tokens/{id}/rotate`, `POST /oauth-clients`,
  `POST /upstream-credentials`. Their responses contain a plaintext
  secret shown once; persisting it for replay would undo hash-only
  storage. After an ambiguous failure there, list the resource to see
  whether the original request succeeded, then revoke/re-issue as needed.

## Optimistic concurrency

`GET /quotas` and `GET /egress-profile` return a strong `ETag` over the
profile; grant/classification creation and membership update return an
`ETag` for the written resource. Send it back as `If-Match` on
`PUT|POST /quotas`, `PUT|POST /egress-profile`, `POST /server-grants`,
`POST /tool-classifications` or `PATCH /users/{id}`: a mismatch is
`412 PRECONDITION_FAILED` and nothing is written. `If-Match: *` means
"must exist". Omitting `If-Match` keeps last-writer-wins for
compatibility — new automation should not omit it on shared resources.

## Servers, export, import

- `GET /api/v1/servers` — configured upstream servers, sanitized: env
  secret *references* (`headers_env`, `client_secret_env`) travel, inline
  header values and endpoint query strings never do.
- `GET /api/v1/export` — tenant configuration bundle
  (`mcp-bridge.export/v1`, `secrets_included: false`): organization,
  users, sanitized servers, grants (user subjects by email),
  classifications, quotas, egress, OAuth clients, external identities,
  upstream credential *metadata*. API tokens, client secrets and
  credential secrets are never exported; there is no flag to include
  them. Approvals/sessions/audit are not in the bundle (audit has its
  own export).
- `POST /api/v1/import?dry_run=1` — validate + plan only. Without
  `dry_run`, imports into the caller's tenant: users created by email
  (existing skipped), grants/classifications upserted, quotas/egress
  replaced, OAuth clients recreated (confidential clients get a *fresh*
  secret in the response, shown once), external identities re-mapped by
  email. Upstream credentials are reported as skipped — users
  re-authorize. Server definitions are validated (tenant egress profile,
  secret-reference shape) and returned as
  `servers_to_merge_into_config` for the operator to merge into the
  deployment config deliberately; the API never rewrites config files.
  A bundle whose organization slug differs from the target tenant is
  refused (`409 TENANT_MISMATCH`) unless `allow_org_mismatch: true`.
  Bundles containing inline secret material anywhere are rejected
  (`SECRET_IN_BUNDLE`).

## Errors

`{ "error": { "type": "…", "message": "…" } }` with HTTP status. Types
are stable machine-readable codes (`FORBIDDEN`, `NOT_FOUND`,
`QUOTA_EXCEEDED`, `PRECONDITION_FAILED`, …); messages are for humans and
may change.

## Tenant data export (Stage 8)

`GET /api/v1/data-export` returns the full tenant data export
(subject-access style: users, token metadata without hashes, grants,
classifications, approvals, executions, credential metadata, external
identities, quotas/egress; never secrets or ciphertext). Tenant-admin
role plus an `admin:` scope is required, and every export is audited.
This is distinct from `GET /api/v1/export`, the restorable
configuration bundle. Retention purge and tenant deletion are
operator CLI actions only (`mcp-bridge data …`); see
`docs/DATA_LIFECYCLE.md`.
