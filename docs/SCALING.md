# Scaling, reliability and observability (Stage 6)

Stage 6 makes the gateway safe to run as multiple replicas behind a load
balancer, with **optional** Redis coordination. Single-node remains the
default and needs no Redis. This is still not a production-ready claim;
the limits at the bottom are part of the design.

## Modes

| Mode | How | Coordination |
|---|---|---|
| `single` (default) | no Redis URL | everything in-process, as before |
| `scaled` | `MCP_BRIDGE_SCALING_MODE=scaled` + `MCP_BRIDGE_REDIS_URL` (or `REDIS_URL`) | Redis-shared rate limits, catalog cache/locks, bulkhead leases, legacy sessions, pub/sub invalidation |

Setting a Redis URL without a mode selects `scaled`. Selecting `scaled`
without a URL is a startup error, so replicas are never silently
uncoordinated. Plaintext `redis://` is refused in production
(`NODE_ENV=production`) unless `MCP_BRIDGE_REDIS_ALLOW_PLAINTEXT=true`
(private network only); use `rediss://` otherwise. The Redis client is
the official `redis` package (MIT, pinned exactly), with bounded
connect/command timeouts, bounded reconnect backoff and the offline
queue disabled so an outage fails fast instead of queueing unboundedly.

**PostgreSQL stays authoritative** in product mode for identity, API
tokens, gateway sessions, grants, classifications, approvals,
executions, revocation, quotas, OAuth state and audit. Redis holds only
coordination/ephemeral state. Losing Redis can degrade or fail closed;
it can never grant access, approve a write, or resurrect a revoked
credential, because none of those decisions are cached in Redis.

## What is shared across replicas

- **Rate limits** — fixed-window counters in Redis via an atomic Lua
  `INCR`+`PEXPIRE` script (IP, principal, health, OAuth, approvals and
  failed-session-lookup buckets).
- **Catalog cache + single-flight** — tenant/user/server-scoped catalog
  (plus endpoint origin) cached in Redis with the catalog TTL; a
  cross-replica refresh lock means one replica refreshes while others
  poll the shared cache briefly, then fall back to a bulkhead-bounded
  local fetch. Only the actual refresh consumes catalog quota.
- **Bulkheads** — tenant, user, tenant+server, global per-server and
  HTTP-tenant concurrency become cross-replica leases (sorted-set with
  expiry, so a dead replica's capacity returns on its own). Optional
  bounded wait queue: `MCP_BRIDGE_BULKHEAD_QUEUE_MAX` (default `0` =
  fail-fast, the Stage 5 behavior) with
  `MCP_BRIDGE_BULKHEAD_QUEUE_TIMEOUT_MS`; queue length and wait are both
  hard-capped and an aborting client leaves the queue immediately.
  Cross-replica queueing is bounded polling, not strict FIFO.
- **Legacy quotas** — in legacy mode (no PostgreSQL) quota counters are
  shared through an atomic multi-dimension Lua script, all-or-nothing
  exactly like the Postgres path. Product-mode quotas never touch Redis.
- **Legacy standard-MCP sessions** — stored in Redis (no credentials in
  the record), validated and terminated on any replica; termination
  publishes an invalidation so other replicas drop their local copy.
- **Legacy dynamic `connect_mcp` sessions** — shared only when
  `MCP_BRIDGE_SESSION_ENCRYPTION_KEY` (base64, 32 bytes, same on every
  replica) is set, and only as an AES-256-GCM envelope, because the
  payload may carry forwarded credentials and a token-bearing endpoint.
  Without the key they stay local to one replica (sticky routing).
- **Pub/sub invalidation** — catalog invalidation, tenant quota/egress
  profile invalidation and session termination are published on one
  channel. Messages carry only a SHA-256 hash of the logical key and the
  publishing replica id; every Redis key is likewise hashed, so
  tenant/user/principal/IP material never appears in key names.

Per-replica by design: upstream MCP sessions (each replica initializes
its own), dynamic-server registry definitions, circuit-breaker state,
and the local catalog copy (invalidated via pub/sub). Configured servers
are identical on every replica via the same config file/env.

## Redis outage behavior (fail safe, never fail open)

| Path | Behavior |
|---|---|
| Rate limits | degrade to the bounded per-replica limiter (still limited) |
| Catalog cache/lock | cache miss → local single-flight fetch |
| Bulkheads | degrade to the bounded local semaphore |
| Legacy quotas | degrade to bounded per-replica counters |
| Legacy session create | **fail closed** `503 SCALING_UNAVAILABLE` |
| Legacy session validate/terminate | unknown-session error (no access) |
| Dynamic session create (encrypted sharing on) | **fail closed** `503` |
| Product auth/approvals/quotas/revocation | unaffected (PostgreSQL) |

`/health/ready` reports `redis: "ok" | "degraded" | "not_configured"`
and stays `200` while degraded unless `MCP_BRIDGE_REDIS_REQUIRED=true`,
which makes readiness `503` during an outage (use this if you prefer
the load balancer to drain replicas that lost coordination).
`/health/live` is liveness only. Reconnect is automatic with bounded
backoff; recovery needs no restart.

## Backpressure and streaming

- Upstream SSE is consumed **incrementally**: events are parsed as they
  arrive with per-event (`MCP_BRIDGE_MAX_SSE_EVENT_BYTES`), total-byte,
  event-count and idle-drip (`MCP_BRIDGE_SSE_IDLE_TIMEOUT_MS`) caps, and
  the upstream socket is destroyed as soon as the matching JSON-RPC
  response arrives instead of draining an endless notification stream.
  Exactly one abort listener is held for the whole stream.
- Downstream JSON results larger than 64 KiB are written in bounded
  chunks waiting for socket `drain`, so a slow consumer cannot make the
  gateway buffer unboundedly; a disconnect stops the writer.
- Request/response body, JSON shape and concurrency caps from earlier
  stages are unchanged. Server-initiated SSE (`GET /mcp`) is still not
  offered (`405`).
- **Circuit breakers** per tenant+server (isolation: one tenant's
  failing upstream view never blocks another): open after
  `MCP_BRIDGE_BREAKER_FAILURE_THRESHOLD` consecutive upstream-availability
  failures, reject fast with `CIRCUIT_OPEN` (503 + retry-after),
  half-open admits exactly one probe, probe failure re-opens with
  capped exponential reset backoff (`MCP_BRIDGE_BREAKER_RESET_MS`).
  Policy/quota/auth/client errors never trip the breaker.
- **Retries** remain idempotent-only (initialize/list/read/get/ping),
  now with jittered backoff; `tools/call` and OAuth writes are never
  retried, and an open breaker rejects before any retry. A write whose
  outcome is ambiguous still becomes `execution_unknown`.

## Observability

- `GET /metrics` — Prometheus text exposition, hand-rolled registry
  (no `prom-client` dependency). Loopback-only by default; set
  `MCP_BRIDGE_METRICS_TOKEN` to require a Bearer token instead (required
  behind a proxy, where loopback no longer identifies the scraper).
  `MCP_BRIDGE_METRICS_ENABLED=false` disables it. Metrics: HTTP
  requests/duration/in-flight by **route class**, upstream
  requests/duration/retries by **method class**, breaker state and
  rejections, bulkhead/quota/rate-limit denials, Redis operations and
  up/down, catalog cache results, SSE events, draining, dropped spans,
  process uptime/RSS/heap. Labels are declared per metric and undeclared
  labels are dropped structurally; there are **no** tenant, user,
  server, tool, endpoint or identifier labels, and total series are
  hard-capped (excess dropped and counted).
- **Structured logs** — JSON lines with redaction (existing logger).
  `MCP_BRIDGE_LOG_REQUESTS=true` adds one `http_request` line per
  request (route class, outcome, status, duration, trace id — no
  identity, headers or arguments). Coordination degradation, breaker
  transitions and drain start/complete are always logged (degradation
  throttled).
- **Tracing** — W3C `traceparent` is accepted, propagated to upstreams,
  and spans (`http.request`, `mcp.upstream`) are exported as OTLP/HTTP
  JSON to `MCP_BRIDGE_OTLP_TRACES_ENDPOINT` (any OpenTelemetry
  collector), with `MCP_BRIDGE_OTLP_HEADERS_JSON` for collector auth and
  `MCP_BRIDGE_TRACE_SAMPLE_RATIO` sampling. This is a deliberate
  zero-dependency implementation of the same wire protocols instead of
  the OpenTelemetry SDK tree: auto-instrumentation would capture
  URLs/headers this gateway must never emit. Span attributes are
  allowlisted by key and redacted by value; the exporter queue is
  bounded (drop + count, never block requests, never retry-storm).

Suggested alerts: `mcp_bridge_redis_up == 0` for >1m (scaled mode),
breaker state `2`, rate of `circuit_breaker_rejections_total`,
`quota_denials_total`, HTTP 5xx ratio by route, p95
`upstream_request_duration_seconds`, `draining == 1` outside deploys,
`tracer_dropped_spans_total` increasing.

## Graceful drain

On `SIGTERM`/`SIGINT` (or `gateway.close()`): readiness flips to `503`
and new non-health work is refused with `503 DRAINING` for a propagation
window (`MCP_BRIDGE_DRAIN_PROPAGATION_MS`, default 500ms), then the
listening socket closes, in-flight HTTP/upstream calls (including
writes) get `MCP_BRIDGE_DRAIN_TIMEOUT_MS` (default 15s) to finish,
background jobs are awaited within the same budget, the tracer queue is
flushed, Redis is closed, and PostgreSQL closes last. Work still
running at the deadline is aborted and sockets destroyed; an aborted
write keeps its `execution_unknown` semantics — drain never retries it.

## Load/soak harness

```bash
npm run load-test                                    # simulated coordination
MCP_BRIDGE_LOAD_REDIS_URL=redis://127.0.0.1:6379 npm run load-test
MCP_BRIDGE_TEST_REDIS_URL=redis://127.0.0.1:6379 node --test test/scaling.test.js
```

The harness runs two replicas and reports JSON numbers for cold-catalog
single-flight, cached-search concurrency (rps/p50/p95/errors),
cross-replica sessions, slow-consumer behavior, upstream failure-storm
breaker behavior, a ping soak with heap/listener accounting, and
shutdown during an in-flight call. It is a local regression harness,
not a production capacity claim: numbers depend on the host, and heap
delta without forced GC is not a leak proof.

## Environment reference

```bash
MCP_BRIDGE_SCALING_MODE=scaled
MCP_BRIDGE_REDIS_URL=rediss://:password@redis.example.com:6379/0
MCP_BRIDGE_REDIS_PREFIX=mcp-bridge
MCP_BRIDGE_REDIS_REQUIRED=false
MCP_BRIDGE_REDIS_CONNECT_TIMEOUT_MS=3000
MCP_BRIDGE_REDIS_COMMAND_TIMEOUT_MS=1000
MCP_BRIDGE_SESSION_ENCRYPTION_KEY=BASE64_32_BYTE_KEY_SAME_ON_ALL_REPLICAS
MCP_BRIDGE_METRICS_ENABLED=true
MCP_BRIDGE_METRICS_TOKEN=long-random-scrape-token
MCP_BRIDGE_LOG_REQUESTS=false
MCP_BRIDGE_OTLP_TRACES_ENDPOINT=https://collector.example.com/v1/traces
MCP_BRIDGE_OTLP_HEADERS_JSON={"authorization":"Bearer ..."}
MCP_BRIDGE_TRACE_SAMPLE_RATIO=0.1
MCP_BRIDGE_BREAKER_FAILURE_THRESHOLD=5
MCP_BRIDGE_BREAKER_RESET_MS=30000
MCP_BRIDGE_BULKHEAD_QUEUE_MAX=0
MCP_BRIDGE_BULKHEAD_QUEUE_TIMEOUT_MS=5000
MCP_BRIDGE_DRAIN_TIMEOUT_MS=15000
MCP_BRIDGE_DRAIN_PROPAGATION_MS=500
MCP_BRIDGE_SSE_IDLE_TIMEOUT_MS=30000
MCP_BRIDGE_MAX_SSE_EVENT_BYTES=1048576
```

## Limits

- No Redis Cluster/Sentinel topology management; a single Redis
  endpoint (or a managed endpoint that presents as one) is assumed.
  Redis persistence/HA is the operator's deployment concern — losing
  Redis loses only coordination state, per the outage table above.
- Dynamic-server definitions and upstream sessions are per-replica;
  use configured servers (identical config on every replica) for
  scaled deployments, or sticky routing for dynamic-heavy legacy use.
- Bulkhead leases expire after the upstream deadline plus margin; a
  request that somehow outlives its lease can briefly exceed the
  nominal bulkhead. Quotas/approvals in product mode are unaffected.
- Breaker state is per-replica and per tenant+server; a failing
  upstream is learned independently by each replica.
- DB failover/restart behavior is PostgreSQL's; readiness reports it,
  and in-flight transactions fail rather than duplicate (approvals and
  executions are transactional). Managed-Postgres failover was not
  tested here (PGlite in the suite, local mocks for upstreams).
