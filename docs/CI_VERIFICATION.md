# CI and release-candidate verification

The `CI` workflow runs on every pull request, pushes to `main`, and manual
dispatch. It needs no repository secrets and grants only `contents: read` to
each job. Third-party actions are pinned to full commit SHAs.

## Jobs

1. **Unit and contract tests** — Node 20.19.0, 22.12.0, and 24.x. Installs
   with `npm ci`, runs syntax checks, then the complete Node test suite with
   spec output in the log and a JUnit artifact.
2. **npm audit and license gate** — writes the full `npm audit --json` report
   from the official registry, fails on high/critical production dependency
   findings, and rejects dependency licenses outside the reviewed permissive
   allowlist in `scripts/ci/check-licenses.js`.
3. **Docker, PostgreSQL, Redis and failure drills** — builds the production
   image without publishing it, starts real PostgreSQL 16 and Redis 7
   containers, bootstraps product mode, verifies encrypted secrets and the
   audit chain, runs MCP `initialize`/`tools/list`, tenant isolation, token
   revocation, approval decision/replay rejection, physical
   `pg_dump`/`pg_restore` into a fresh database, restored-database MCP smoke,
   Redis outage/recovery, PostgreSQL outage/recovery, and graceful shutdown.

The integration script is `scripts/ci/verify-integration.js`. It generates all
credentials per run, keeps them out of evidence, writes
`integration-evidence.json` and a redacted gateway log, and deliberately does
not upload the database dump artifact.

## Local equivalent

With Docker available:

```sh
docker build -t mcp-bridge:ci .
npm run verify:integration
```

The script pulls `postgres:16-bookworm` and `redis:7-bookworm` through Docker
if they are not already present. It creates and removes its own network and
containers; it does not use an operator database.

## Boundaries

CI proves the image and a single-node PostgreSQL/Redis deployment shape. It
does not prove a managed PostgreSQL provider, TLS termination, PgBouncer,
multi-AZ failover, point-in-time recovery, or commercial client compatibility
with Claude Code, Cursor, or ChatGPT. Those require provider/account-specific
acceptance tests before a production or paid-support claim.
