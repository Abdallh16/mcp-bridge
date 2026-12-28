# Release readiness report — Stage 8 security gate

Version: `2.8.0-security.1` · Gate date: 2026-12-28 ·
Stack: PRs #1–#9 open and unmerged, Stage 8 stacked on PR #9
(`cli-admin-api-dx-compat`). No merge, no `main` change, MIT unchanged,
nothing published to Agensi or npm.

## Verdict

**Ready for Abdullah's merge/license decision; not ready for an
unqualified "production-ready" or paid-listing claim yet.**

The security gate itself is complete: threat model updated, parsers
fuzzed and hardened, abuse cases tested, drills executed,
dependency/license/SBOM/secret scan clean, incident runbook and data
lifecycle implemented and documented. What remains is not more
gateway code — it is verification that needs accounts, infrastructure
or a registry this environment does not have, plus the commercial
decisions only the owner can take. Those are listed as blockers below
so the claim boundary is explicit rather than implied.

## Evidence at the gate

- **Full suite:** `npm run check` — 66 passed, 1 skipped (the gated
  live suite). Baseline before Stage 8 was 57 passed, 1 skipped; the
  9 new tests are the security-gate fuzz/abuse/drill/scan suite.
- **Live suite (gated):** `MCP_BRIDGE_LIVE_COMPAT=1 node --test
  test/live-sdk.test.js` — 2/2 passed. Official MCP SDK client through
  the gateway to Microsoft Learn, DeepWiki and Context7 (no account or
  secret) via egress-proxy mode. Context7's first catalog fetch was
  unavailable and succeeded on bounded retry — the same live
  flakiness observed since Stage 2, now handled explicitly in the
  test instead of failing single-shot.
- **Load suite:** `npm run load-test` (simulated coordination) — 50
  cold searches → 1 upstream catalog call; 300 cached searches / 50
  workers, 0 errors, ~763 rps, p50 40 ms, p95 293 ms; slow-consumer
  524,377 bytes with ping 200 in ~3 ms during pause; failure storm
  stops at the circuit breaker; 1,000-ping soak, 0 abort listeners
  after 2,001 SSE chunks; shutdown-during-call drains unforced in
  ~306 ms. Local harness numbers, not a capacity claim.
- **Security scan:** `npm run security-scan` — no findings. 62
  production + 75 development lockfile packages; licenses
  MIT (124), ISC (9), BSD-3-Clause (2), BSD-2-Clause (1),
  Apache-2.0 (1, dev-only PGlite); all exact-pinned direct
  dependencies, sha512 integrity and registry origin verified;
  repository secret scan clean. `npm run sbom` emits a deterministic
  CycloneDX 1.5 SBOM (134 components after de-duplication).
- **Fuzzing/abuse:** deterministic seeded fuzzing of strict JSON
  (duplicate keys), SSE (split-invariance at every byte), proxy HTTP
  parser (split-invariance + smuggling table + byte fuzz), URL/
  hostname egress mutation invariants, OAuth metadata hostile
  documents, and gateway-level ambiguous-JSON-RPC abuse. Vulnerabilities
  found and fixed at the gate, each with regression tests:
  IPv6 zone-ID egress bypass, port-0 origins, whitespace-trimmed
  hostnames, duplicate-JSON-key ambiguity, proxy parser framing
  leniency (duplicate CL, CL+TE, obs-fold, bare LF, trailer framing,
  unbounded downstream buffering), OAuth metadata fragment/control
  characters and unpinned registration/PAR/introspection endpoints,
  substring PKCE check, silently-discarded approved-origin paths,
  external-OIDC claim type gaps, form duplicate fields/no deadline,
  object/array JSON-RPC ids.
- **Drills executed in tests:** logical restore (bundle import +
  audit export verification), key rotation, token revocation with
  live session, audit tamper detection, upgrade idempotence
  (migrate re-run is a no-op), DB outage (readiness 503, auth fails
  closed), retention purge (dry-run + execute + audit), tenant
  deletion (tombstone, anonymization, shared-user preservation,
  chain verification). Redis outage, approval `execution_unknown`
  ambiguity and graceful drain drills are covered by the Stage 3/6
  suites and remain green.

## What may be claimed

- Self-hosted, multi-tenant MCP gateway (product mode on PostgreSQL,
  optional Redis) with lazy tool discovery, operator classification
  and human approval for writes, gateway OAuth/OIDC (external IdP
  and/or embedded authorization server), per-user upstream credential
  vault, tenant quotas/egress profiles, hash-chained audit with
  signed checkpoints, CLI/Admin API, data export/retention/deletion,
  and hardened SSRF-pinned egress — **as tested**: PGlite-backed
  product tests, local mock upstreams, official SDK client, and three
  live public MCP servers through an egress proxy.
- No mandatory paid service for self-hosting. Runtime dependencies
  are permissively licensed (MIT/ISC/BSD); the gateway itself is MIT.
- Security posture per `docs/SECURITY.md`, including its residual
  risks (proxy DNS trust, no DB RLS, prompt injection within granted
  authority, legacy-mode limits).

## What may NOT be claimed yet (blockers)

1. **Claude Code / Cursor / ChatGPT compatibility.** Not live-tested
   (not installed locally; needs the operator's own accounts/
   workspace). Examples are protocol-shaped; the OAuth flow shape
   ChatGPT expects is verified locally only. Do not list these
   clients as verified until each is exercised live.
2. **Docker image.** Dockerfile/Compose are structurally tested; the
   image build was not run (no Docker in the build environment).
   Build and smoke-test in CI before advertising Docker deployment.
3. **Managed PostgreSQL behavior.** Tests use PGlite (real Postgres
   engine, WASM). Network TLS, PgBouncer transaction mode, failover
   and PITR restore on a managed provider are unproven.
4. **`npm audit`.** The registry audit endpoint is policy-denied in
   this environment (`403 policy_denied`, every stage). The offline
   lockfile/license/integrity scan is not a vulnerability-database
   check. Run `npm audit` where reachable and triage before a public
   release claim.
5. **Physical backup/restore execution.** `pg_dump`/`pg_restore`
   paths are guidance + logical drill; execution needs the tools on
   PATH and a scratch-database rehearsal.
6. **Capacity/scale numbers.** Load results are a local harness with
   simulated coordination (real-Redis numbers from Stage 6); no
   multi-host, soak-duration or tenant-count claim is supported.
7. **Compliance.** No SOC 2 / GDPR / HIPAA claim. Data lifecycle
   tooling exists; audit retention, backup expiry and deletion
   promises are operator policy decisions (`docs/DATA_LIFECYCLE.md`).

## License / positioning note (MIT unchanged)

The repository is MIT and Stage 8 does not change that. Consequences
the owner must decide with eyes open:

- Anyone may use, copy, modify and **sell** this code, including a
  competing packaged skill, as long as the copyright/license notice
  is preserved. A paid Agensi listing cannot rely on exclusive access
  to the code; its defensible value is packaging, guided setup,
  support, updates and trust.
- Changing the license later only affects future versions; copies
  already distributed under MIT stay MIT. Relicensing also needs
  contributor consent if outside contributions were merged.
- Dependency licenses (MIT/ISC/BSD, dev-only Apache-2.0) are
  compatible with both keeping MIT and with a future proprietary
  packaging of the owner's own code, provided notices are preserved
  in distributions (the SBOM supports this).
- Trademark/name rights are separate from the code license; "mcp-
  bridge" as a product name is not protected by the MIT grant.

## Decision required from Abdullah (single next decision)

Choose one path; everything else follows from it:

1. **Merge + keep MIT + package for Agensi** as a paid
   setup/support/updates skill, after closing blockers 1, 2 and 4
   (live client checks, Docker build, `npm audit`) so the listing
   claims are honest.
2. **Merge + change license for future versions** before any public
   packaging, accepting that already-distributed MIT copies remain
   MIT and that adoption friction increases.
3. **Keep the stack unmerged** as a private/self-hosted gateway and
   defer commercialization; the code is complete enough for that use
   today within the claim boundary above.

Recommended: option 1, with blockers 1/2/4 closed first — they are
hours of verification with the owner's accounts/CI, not more gateway
development. Do not publish the Agensi listing until the listing copy
matches the "may be claimed" section above.
