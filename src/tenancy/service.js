'use strict';
// Stage 5 multi-tenancy hardening service: durable fixed-window quota
// counters (PostgreSQL, atomic conditional upserts, multi-dimension
// all-or-nothing), in-memory concurrency bulkheads (per replica; Redis
// coordination is Stage 6), per-tenant quota/egress profiles, and a
// tenant-scoped durable background-job queue.
//
// Quota scopes: tenant, user (tenant+user), server (tenant+server) and
// principal (legacy mode, no tenant). Metrics: requests, tool_calls,
// catalog_refreshes, search_fanout (server-units), approvals,
// oauth_flows, dynamic_servers, response_bytes, cost_units.
// Counters are the system of record in product mode, so quota state
// survives restart and is shared by replicas; legacy mode uses the same
// semantics in bounded memory.
const crypto = require('node:crypto');
const { normalizeEgressProfile } = require('./egress');
const { BoundedSemaphore } = require('../scaling/resilience');
const { redactValue } = require('../foundation/redaction');

class QuotaError extends Error {
  constructor(metric, retryAfterMs) {
    super('Quota exceeded for this tenant. Try again later.');
    this.type = 'QUOTA_EXCEEDED'; this.code = 'QUOTA_EXCEEDED'; this.status = 429;
    this.metric = metric; this.retryAfterMs = retryAfterMs;
  }
}
class TenancyError extends Error {
  constructor(code, message, status = 400) {
    super(message); this.type = code; this.code = code; this.status = status;
  }
}
function fail(code, message, status) { throw new TenancyError(code, message, status); }

const METRICS = ['requests', 'tool_calls', 'catalog_refreshes', 'search_fanout',
  'approvals', 'oauth_flows', 'dynamic_servers', 'response_bytes', 'cost_units'];

const DEFAULT_QUOTAS = {
  windowMs: 60_000,
  tenant: { requests: 5000, tool_calls: 2000, catalog_refreshes: 300,
    search_fanout: 5000, approvals: 300, oauth_flows: 120, dynamic_servers: 60,
    response_bytes: 256 * 1024 * 1024, cost_units: 100_000 },
  user: { requests: 2500, tool_calls: 1000, catalog_refreshes: 150,
    search_fanout: 2500, approvals: 150, oauth_flows: 60, dynamic_servers: 30,
    response_bytes: 128 * 1024 * 1024, cost_units: 50_000 },
  server: { requests: 5000, tool_calls: 2000, catalog_refreshes: 120,
    search_fanout: 5000, approvals: 300, oauth_flows: 120, dynamic_servers: 60,
    response_bytes: 256 * 1024 * 1024, cost_units: 100_000 },
  // Standing caps (not per-window): checked against live state.
  maxDynamicServersPerTenant: 50,
  maxDynamicServersPerUser: 20,
  maxPendingApprovalsPerTenant: 200,
  maxPendingApprovalsPerUser: 50,
  maxActiveOAuthFlowsPerTenant: 100,
  maxActiveOAuthFlowsPerUser: 20,
  maxGatewaySessionsPerTenant: 500,
  maxGatewaySessionsPerUser: 100,
  maxSearchFanoutServers: 50,
  concurrency: { tenant: 50, user: 25, tenantServer: 10, globalServer: 50 },
};

function positiveInt(value, label, maximum) {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0 || parsed > maximum) {
    throw new Error(`${label} must be a positive integer up to ${maximum}.`);
  }
  return parsed;
}
function normalizeQuotaScope(raw, defaults, label) {
  const out = { ...defaults };
  if (raw === undefined) return out;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`${label} must be an object.`);
  for (const [key, value] of Object.entries(raw)) {
    const metric = key.replace(/([A-Z])/g, '_$1').toLowerCase();
    if (!METRICS.includes(metric)) throw new Error(`${label}.${key} is not a known quota metric.`);
    out[metric] = positiveInt(value, `${label}.${key}`, 2 ** 40);
  }
  return out;
}
function normalizeQuotas(raw = {}, label = 'quotas') {
  if (raw === null || raw === undefined) raw = {};
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`${label} must be an object.`);
  const out = {
    windowMs: raw.windowMs ?? raw.window_ms ?? DEFAULT_QUOTAS.windowMs,
    tenant: normalizeQuotaScope(raw.tenant, DEFAULT_QUOTAS.tenant, `${label}.tenant`),
    user: normalizeQuotaScope(raw.user, DEFAULT_QUOTAS.user, `${label}.user`),
    server: normalizeQuotaScope(raw.server, DEFAULT_QUOTAS.server, `${label}.server`),
    concurrency: { ...DEFAULT_QUOTAS.concurrency },
  };
  out.windowMs = positiveInt(out.windowMs, `${label}.windowMs`, 24 * 3600 * 1000);
  for (const key of Object.keys(DEFAULT_QUOTAS)) {
    if (key.startsWith('max')) {
      const snake = key.replace(/([A-Z])/g, '_$1').toLowerCase();
      out[key] = positiveInt(raw[key] ?? raw[snake] ?? DEFAULT_QUOTAS[key],
        `${label}.${key}`, 1_000_000);
    }
  }
  if (raw.concurrency !== undefined) {
    if (!raw.concurrency || typeof raw.concurrency !== 'object' || Array.isArray(raw.concurrency)) {
      throw new Error(`${label}.concurrency must be an object.`);
    }
    for (const [key, value] of Object.entries(raw.concurrency)) {
      const camel = key.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
      if (!(camel in DEFAULT_QUOTAS.concurrency)) {
        throw new Error(`${label}.concurrency.${key} is not a known bulkhead.`);
      }
      out.concurrency[camel] = positiveInt(value, `${label}.concurrency.${key}`, 100_000);
    }
  }
  return out;
}
function quotasFromEnv(env = {}, fileConfig = {}) {
  const raw = { ...(fileConfig.quotas || {}) };
  const envMap = {
    MCP_BRIDGE_QUOTA_WINDOW_MS: 'windowMs',
    MCP_BRIDGE_QUOTA_TENANT_REQUESTS: ['tenant', 'requests'],
    MCP_BRIDGE_QUOTA_TENANT_TOOL_CALLS: ['tenant', 'tool_calls'],
    MCP_BRIDGE_QUOTA_TENANT_CATALOG_REFRESHES: ['tenant', 'catalog_refreshes'],
    MCP_BRIDGE_QUOTA_TENANT_SEARCH_FANOUT: ['tenant', 'search_fanout'],
    MCP_BRIDGE_QUOTA_TENANT_APPROVALS: ['tenant', 'approvals'],
    MCP_BRIDGE_QUOTA_TENANT_OAUTH_FLOWS: ['tenant', 'oauth_flows'],
    MCP_BRIDGE_QUOTA_TENANT_DYNAMIC_SERVERS: ['tenant', 'dynamic_servers'],
    MCP_BRIDGE_QUOTA_TENANT_RESPONSE_BYTES: ['tenant', 'response_bytes'],
    MCP_BRIDGE_QUOTA_TENANT_COST_UNITS: ['tenant', 'cost_units'],
    MCP_BRIDGE_QUOTA_USER_REQUESTS: ['user', 'requests'],
    MCP_BRIDGE_QUOTA_USER_TOOL_CALLS: ['user', 'tool_calls'],
    MCP_BRIDGE_QUOTA_MAX_DYNAMIC_SERVERS_PER_TENANT: 'maxDynamicServersPerTenant',
    MCP_BRIDGE_QUOTA_MAX_PENDING_APPROVALS_PER_TENANT: 'maxPendingApprovalsPerTenant',
    MCP_BRIDGE_QUOTA_MAX_SEARCH_FANOUT_SERVERS: 'maxSearchFanoutServers',
  };
  for (const [envName, target] of Object.entries(envMap)) {
    if (env[envName] === undefined || env[envName] === '') continue;
    const value = Number.parseInt(env[envName], 10);
    if (Array.isArray(target)) {
      raw[target[0]] = { ...(raw[target[0]] || {}), [target[1]]: value };
    } else raw[target] = value;
  }
  return raw;
}

// Scope keys are tenant-prefixed by construction; a counter row can never
// be addressed without its tenant (or legacy principal) prefix.
function scopeKeys(principal, serverId = null) {
  if (principal?.tenantId) {
    const keys = [
      { kind: 'tenant', key: `tenant:${principal.tenantId}` },
      { kind: 'user', key: `user:${principal.tenantId}:${principal.userId}` },
    ];
    if (serverId) keys.push({ kind: 'server', key: `server:${principal.tenantId}:${serverId}` });
    return keys;
  }
  const keys = [{ kind: 'user', key: `principal:${principal?.id || 'unauthenticated'}` }];
  if (serverId) keys.push({ kind: 'server', key: `principal-server:${principal?.id || 'unauthenticated'}:${serverId}` });
  return keys;
}

class TenancyService {
  constructor(database, audit, { quotas = {}, egress = {}, now = () => Date.now(),
    allowPrivate = false, store = null, bulkheadQueueMax = 0,
    bulkheadQueueTimeoutMs = 5000, leaseTtlMs = 120_000, replicaId = '',
    onDegrade = null } = {}) {
    this.database = database || null; // null = legacy in-memory mode
    this.auditService = audit || null;
    this.defaultQuotas = normalizeQuotas(quotas);
    this.defaultEgress = normalizeEgressProfile(egress, 'egress', { allowPrivate });
    if (this.database && this.defaultEgress.requireDynamicAllowlist === undefined) {
      this.defaultEgress.requireDynamicAllowlist = true;
    }
    this.allowPrivate = allowPrivate;
    this.now = now;
    this.memoryCounters = new Map(); // key|metric|windowStart -> amount
    this.bulkheads = new Map(); // key -> active count
    this.profileCache = new Map(); // tenantId -> {quotas, egress, expiresAt}
    this.lastCleanup = 0;
    // Stage 6: optional coordination store (Redis in scaled mode).
    // Bulkheads become cross-replica leases and legacy-mode quota
    // counters become shared; product-mode quotas stay in PostgreSQL.
    this.store = store;
    this.bulkheadQueueMax = bulkheadQueueMax;
    this.bulkheadQueueTimeoutMs = bulkheadQueueTimeoutMs;
    this.leaseTtlMs = leaseTtlMs;
    this.replicaId = replicaId;
    this.onDegrade = onDegrade;
    this.semaphores = new Map(); // key -> BoundedSemaphore (local bulkheads)
    this.bulkheadWaiters = new Map(); // key -> queued waiters (distributed)
    this.jobsInFlight = new Set();
  }

  windowStart(at = this.now()) {
    const windowMs = this.defaultQuotas.windowMs;
    return Math.floor(at / windowMs) * windowMs;
  }
  retryAfterMs(at = this.now()) {
    return Math.max(1, this.windowStart(at) + this.defaultQuotas.windowMs - at);
  }

  async profileFor(tenantId) {
    if (!tenantId || !this.database) {
      return { quotas: this.defaultQuotas, egress: this.defaultEgress, source: 'default' };
    }
    const cached = this.profileCache.get(tenantId);
    if (cached && cached.expiresAt > this.now()) return cached.value;
    const { rows } = await this.database.query(
      `SELECT q.profile AS quota_profile, e.profile AS egress_profile
       FROM organizations o
       LEFT JOIN tenant_quotas q ON q.tenant_id = o.id
       LEFT JOIN tenant_egress_profiles e ON e.tenant_id = o.id
       WHERE o.id = $1`, [tenantId]);
    let value = { quotas: this.defaultQuotas, egress: this.defaultEgress, source: 'default' };
    if (rows[0]?.quota_profile || rows[0]?.egress_profile) {
      value = {
        quotas: rows[0].quota_profile
          ? normalizeQuotas({ ...rows[0].quota_profile, windowMs: this.defaultQuotas.windowMs })
          : this.defaultQuotas,
        egress: rows[0].egress_profile
          // Stored profiles were validated at write time; re-reading
          // must not fail if this process has stricter dev flags.
          ? normalizeEgressProfile(rows[0].egress_profile, 'egress', { allowPrivate: true })
          : this.defaultEgress,
        source: 'tenant',
      };
    }
    if (value.egress.requireDynamicAllowlist === undefined) {
      value.egress.requireDynamicAllowlist = true;
    }
    if (this.profileCache.size > 10000) this.profileCache.clear();
    this.profileCache.set(tenantId, { value, expiresAt: this.now() + 5000 });
    return value;
  }
  invalidateProfile(tenantId) { this.profileCache.delete(tenantId); }
  publishProfileInvalidation(tenantId) {
    if (!this.store) return;
    const keyHash = crypto.createHash('sha256').update(String(tenantId)).digest('hex');
    this.store.publish('invalidation',
      { type: 'profile', keyHash, replicaId: this.replicaId }).catch(() => {});
  }

  // Consume amounts across scopes/metrics atomically. entries:
  // [{scope:{kind,key}, metric, amount}] with limits from the tenant
  // profile. All-or-nothing: a denied dimension consumes nothing.
  async consume(principal, amounts, { serverId = null } = {}) {
    const profile = await this.profileFor(principal?.tenantId);
    const quotas = profile.quotas;
    const scopes = scopeKeys(principal, serverId);
    const entries = [];
    for (const scope of scopes) {
      for (const [metric, amount] of Object.entries(amounts)) {
        if (!amount) continue;
        if (!METRICS.includes(metric)) throw new Error(`Unknown quota metric ${metric}.`);
        entries.push({ scope, metric, amount: Math.ceil(amount),
          limit: quotas[scope.kind][metric] });
      }
    }
    if (!entries.length) return { ok: true };
    // Deterministic order prevents deadlocks between concurrent consumers.
    entries.sort((a, b) => `${a.scope.key}|${a.metric}`.localeCompare(`${b.scope.key}|${b.metric}`));
    const at = this.now();
    const windowStart = this.windowStart(at);
    if (!this.database && this.store) {
      try {
        const result = await this.store.consumeQuota(
          entries.map((e) => ({ key: e.scope.key, metric: e.metric,
            amount: e.amount, limit: e.limit })), this.defaultQuotas.windowMs);
        if (!result.ok) throw new QuotaError(result.metric, this.retryAfterMs(at));
        return { ok: true };
      } catch (error) {
        if (error instanceof QuotaError) throw error;
        // Coordination outage degrades to bounded per-replica counters;
        // it never becomes unlimited and never grants access by itself.
        this.onDegrade?.('quota');
      }
    }
    if (!this.database) {
      for (const entry of entries) {
        const key = `${entry.scope.key}|${entry.metric}|${windowStart}`;
        if ((this.memoryCounters.get(key) || 0) + entry.amount > entry.limit) {
          throw new QuotaError(entry.metric, this.retryAfterMs(at));
        }
      }
      for (const entry of entries) {
        const key = `${entry.scope.key}|${entry.metric}|${windowStart}`;
        this.memoryCounters.set(key, (this.memoryCounters.get(key) || 0) + entry.amount);
      }
      this.cleanupMemory(windowStart);
      return { ok: true };
    }
    const tenantId = principal?.tenantId || null;
    await this.database.transaction(async (tx) => {
      for (const entry of entries) {
        // Conditional upsert: the increment lands only if it stays within
        // the limit, so concurrent consumers cannot race past it.
        const { rows } = await tx.query(`
          INSERT INTO quota_counters (scope_key, tenant_id, metric, window_start, amount)
          SELECT $1, $2, $3, to_timestamp($4::bigint / 1000.0), $5::bigint WHERE $5::bigint <= $6::bigint
          ON CONFLICT (scope_key, metric, window_start) DO UPDATE
            SET amount = quota_counters.amount + EXCLUDED.amount, updated_at = now()
            WHERE quota_counters.amount + EXCLUDED.amount <= $6::bigint
          RETURNING amount`,
        [entry.scope.key, tenantId, entry.metric, windowStart, entry.amount, entry.limit]);
        if (!rows.length) throw new QuotaError(entry.metric, this.retryAfterMs(at));
      }
    });
    this.cleanupDurable(windowStart).catch(() => {});
    return { ok: true };
  }

  cleanupMemory(windowStart) {
    if (this.memoryCounters.size < 10000) return;
    for (const key of this.memoryCounters.keys()) {
      const start = Number(key.split('|').pop());
      if (start < windowStart) this.memoryCounters.delete(key);
    }
    // Hard bound: a flood of distinct principals cannot grow this without
    // limit; oldest windows go first, current-window abuse stays counted
    // by the per-IP rate limiter in front.
    while (this.memoryCounters.size > 50000) {
      this.memoryCounters.delete(this.memoryCounters.keys().next().value);
    }
  }
  async cleanupDurable(windowStart) {
    if (this.now() - this.lastCleanup < 60_000) return;
    this.lastCleanup = this.now();
    await this.database.query(
      'DELETE FROM quota_counters WHERE window_start < to_timestamp($1::bigint / 1000.0)',
      [windowStart - 24 * 3600 * 1000]);
  }

  async usage(principal) {
    const profile = await this.profileFor(principal?.tenantId);
    const windowStart = this.windowStart();
    const scopes = scopeKeys(principal);
    const usage = {};
    for (const scope of scopes) {
      usage[scope.kind] = {};
      for (const metric of METRICS) {
        let amount = 0;
        if (this.database) {
          const { rows } = await this.database.query(
            `SELECT amount FROM quota_counters
             WHERE scope_key = $1 AND metric = $2 AND window_start = to_timestamp($3::bigint / 1000.0)`,
            [scope.key, metric, windowStart]);
          amount = Number(rows[0]?.amount || 0);
        } else {
          amount = this.memoryCounters.get(`${scope.key}|${metric}|${windowStart}`) || 0;
        }
        usage[scope.kind][metric] = { used: amount, limit: profile.quotas[scope.kind][metric] };
      }
    }
    return { window_start: new Date(windowStart).toISOString(),
      window_ms: this.defaultQuotas.windowMs, source: profile.source, usage,
      quotas: profile.quotas, egress: profile.egress };
  }

  // Concurrency bulkheads. Single-node: bounded local semaphores
  // (fail-fast by default, optional bounded FIFO queue). Scaled mode:
  // cross-replica leases in the coordination store with a bounded
  // polling wait queue; a Redis outage degrades to the local semaphore
  // (still bounded per replica) rather than unlimited concurrency.
  // Keys are tenant-prefixed; release is idempotent.
  _localSemaphore(key, limit) {
    let semaphore = this.semaphores.get(key);
    if (!semaphore) {
      semaphore = new BoundedSemaphore({ maxConcurrent: limit,
        maxQueue: this.bulkheadQueueMax,
        queueTimeoutMs: this.bulkheadQueueTimeoutMs, scope: 'bulkhead' });
      if (this.semaphores.size > 10000) this.semaphores.clear();
      this.semaphores.set(key, semaphore);
    }
    semaphore.maxConcurrent = limit;
    return semaphore;
  }
  async acquireBulkhead(key, limit, metric = 'concurrency', signal = null) {
    const active = this.bulkheads.get(key) || 0;
    if (this.store) {
      try {
        let token = await this.store.acquireLease(key, limit, this.leaseTtlMs);
        if (!token && this.bulkheadQueueMax > 0) {
          const waiters = this.bulkheadWaiters.get(key) || 0;
          if (waiters < this.bulkheadQueueMax) {
            this.bulkheadWaiters.set(key, waiters + 1);
            try {
              const deadline = Date.now() + this.bulkheadQueueTimeoutMs;
              while (!token && Date.now() < deadline) {
                if (signal?.aborted) {
                  const error = new Error('Client disconnected.');
                  error.type = 'CLIENT_ABORTED'; error.status = 499;
                  throw error;
                }
                await new Promise((r) => setTimeout(r, 25));
                token = await this.store.acquireLease(key, limit, this.leaseTtlMs);
              }
            } finally {
              const current = (this.bulkheadWaiters.get(key) || 1) - 1;
              if (current <= 0) this.bulkheadWaiters.delete(key);
              else this.bulkheadWaiters.set(key, current);
            }
          }
        }
        if (!token) throw new QuotaError(metric, 1000);
        this.bulkheads.set(key, active + 1);
        let released = false;
        return () => {
          if (released) return;
          released = true;
          const current = (this.bulkheads.get(key) || 1) - 1;
          if (current <= 0) this.bulkheads.delete(key);
          else this.bulkheads.set(key, current);
          // Fire-and-forget: the lease also expires on its own, so a
          // failed release can only hold capacity briefly, never leak it.
          this.store.releaseLease(key, token).catch(() => {});
        };
      } catch (error) {
        if (error instanceof QuotaError || error?.type === 'CLIENT_ABORTED') throw error;
        this.onDegrade?.('bulkhead');
        // fall through to the bounded local semaphore
      }
    }
    try {
      const release = await this._localSemaphore(key, limit).acquire(signal);
      this.bulkheads.set(key, (this.bulkheads.get(key) || 0) + 1);
      let released = false;
      return () => {
        if (released) return;
        released = true;
        const current = (this.bulkheads.get(key) || 1) - 1;
        if (current <= 0) this.bulkheads.delete(key);
        else this.bulkheads.set(key, current);
        release();
      };
    } catch (error) {
      if (error?.type === 'CLIENT_ABORTED') throw error;
      throw new QuotaError(metric, 1000);
    }
  }
  async acquireUpstreamBulkheads(principal, serverId, signal = null) {
    const { concurrency } = (await this.profileFor(principal?.tenantId)).quotas;
    const releases = [];
    try {
      if (principal?.tenantId) {
        releases.push(await this.acquireBulkhead(`tenant:${principal.tenantId}`, concurrency.tenant, 'concurrency', signal));
        releases.push(await this.acquireBulkhead(
          `user:${principal.tenantId}:${principal.userId}`, concurrency.user, 'concurrency', signal));
        releases.push(await this.acquireBulkhead(
          `tenant-server:${principal.tenantId}:${serverId}`, concurrency.tenantServer, 'concurrency', signal));
      } else {
        releases.push(await this.acquireBulkhead(`principal:${principal?.id}`, concurrency.user, 'concurrency', signal));
      }
      // Global per-server bulkhead protects the shared upstream itself
      // from every tenant combined (noisy-neighbor stampede).
      releases.push(await this.acquireBulkhead(`server:${serverId}`, concurrency.globalServer, 'concurrency', signal));
    } catch (error) {
      for (const release of releases.reverse()) release();
      throw error;
    }
    let released = false;
    return () => {
      if (released) return;
      released = true;
      for (const release of releases.reverse()) release();
    };
  }

  assertAdmin(actor) {
    if (actor?.system) return;
    if (!actor?.tenantId || !['owner', 'admin'].includes(actor.role) ||
        !(actor.scopes || []).includes('admin:servers')) {
      fail('FORBIDDEN', 'Tenant owner/admin with admin:servers scope is required.', 403);
    }
  }
  async audit(tx, actor, tenantId, eventType, details) {
    if (!this.auditService) return;
    await this.auditService.append({
      tenantId, actorType: actor?.system ? 'system' : 'user',
      actorId: actor?.userId || (actor?.system ? 'system' : null),
      eventType, resourceType: 'tenant', resourceId: tenantId,
      details: redactValue(details),
    }, tx);
  }
  async setTenantQuotas(actor, rawProfile) {
    if (!this.database) fail('NOT_FOUND', 'Tenant quotas are available in product mode only.', 404);
    this.assertAdmin(actor);
    const tenantId = actor.tenantId;
    if (!tenantId) fail('INVALID_ARGUMENTS', 'A tenant is required.');
    const normalized = normalizeQuotas(rawProfile || {});
    // Window length is deployment-global (counter alignment); tenant
    // profiles tune limits/caps inside it.
    const { windowMs, ...stored } = normalized;
    await this.database.transaction(async (tx) => {
      await tx.query(`
        INSERT INTO tenant_quotas (tenant_id, profile, updated_by)
        VALUES ($1, $2::jsonb, $3)
        ON CONFLICT (tenant_id) DO UPDATE SET profile = EXCLUDED.profile,
          updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [tenantId, JSON.stringify(stored), actor.system ? null : actor.userId]);
      await this.audit(tx, actor, tenantId, 'tenant_quotas.updated', { profile: stored });
    });
    this.invalidateProfile(tenantId);
    this.publishProfileInvalidation(tenantId);
    return { tenant_id: tenantId, quotas: normalized };
  }
  async setTenantEgress(actor, rawProfile) {
    if (!this.database) fail('NOT_FOUND', 'Tenant egress profiles are available in product mode only.', 404);
    this.assertAdmin(actor);
    const tenantId = actor.tenantId;
    if (!tenantId) fail('INVALID_ARGUMENTS', 'A tenant is required.');
    const normalized = normalizeEgressProfile(rawProfile || {}, 'egress',
      { allowPrivate: this.allowPrivate });
    await this.database.transaction(async (tx) => {
      await tx.query(`
        INSERT INTO tenant_egress_profiles (tenant_id, profile, updated_by)
        VALUES ($1, $2::jsonb, $3)
        ON CONFLICT (tenant_id) DO UPDATE SET profile = EXCLUDED.profile,
          updated_by = EXCLUDED.updated_by, updated_at = now()`,
      [tenantId, JSON.stringify(normalized), actor.system ? null : actor.userId]);
      await this.audit(tx, actor, tenantId, 'tenant_egress.updated', { profile: normalized });
    });
    this.invalidateProfile(tenantId);
    this.publishProfileInvalidation(tenantId);
    return { tenant_id: tenantId, egress: normalized };
  }

  // Standing-cap helpers (live state, tenant-scoped queries only).
  async countPendingApprovals(tenantId, userId = null) {
    if (!this.database) return 0;
    const { rows } = await this.database.query(
      `SELECT count(*)::int AS n FROM approvals
       WHERE tenant_id = $1 AND status IN ('pending','approved') AND expires_at > now()
         AND ($2::uuid IS NULL OR requester_user_id = $2::uuid)`,
      [tenantId, userId]);
    return rows[0].n;
  }
  async countActiveOAuthFlows(tenantId, userId = null) {
    if (!this.database) return 0;
    const { rows } = await this.database.query(
      `SELECT count(*)::int AS n FROM upstream_oauth_flows
       WHERE tenant_id = $1 AND consumed_at IS NULL AND expires_at > now()
         AND ($2::uuid IS NULL OR user_id = $2::uuid)`,
      [tenantId, userId]);
    return rows[0].n;
  }
  async countGatewaySessions(tenantId, userId = null) {
    if (!this.database) return 0;
    const { rows } = await this.database.query(
      `SELECT count(*)::int AS n FROM gateway_sessions
       WHERE tenant_id = $1 AND revoked_at IS NULL AND absolute_expires_at > now()
         AND ($2::uuid IS NULL OR user_id = $2::uuid)`,
      [tenantId, userId]);
    return rows[0].n;
  }

  // Durable tenant-scoped jobs. Payloads are redacted and must carry the
  // same tenant_id as the row; handlers receive the row tenant and must
  // scope every query by it. Claiming uses SKIP LOCKED so replicas do
  // not double-run a job.
  async enqueueJob(tenantId, kind, payload = {}, { runAfter = new Date() } = {}) {
    if (!this.database) fail('NOT_FOUND', 'Jobs are available in product mode only.', 404);
    if (!/^[a-z][a-z0-9_.-]{1,63}$/.test(kind || '')) fail('INVALID_ARGUMENTS', 'job kind is invalid.');
    const safePayload = redactValue({ ...payload, tenant_id: tenantId });
    const id = crypto.randomUUID();
    const { rows } = await this.database.query(`
      INSERT INTO background_jobs (id, tenant_id, kind, payload, run_after)
      VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING *`,
    [id, tenantId, kind, JSON.stringify(safePayload), runAfter]);
    return publicJob(rows[0]);
  }
  async listJobs(actor, { status, limit = 50 } = {}) {
    if (!this.database) fail('NOT_FOUND', 'Jobs are available in product mode only.', 404);
    this.assertAdmin(actor);
    const bounded = Math.max(1, Math.min(Number(limit) || 50, 200));
    const { rows } = await this.database.query(
      `SELECT * FROM background_jobs WHERE tenant_id = $1
         AND ($2::text IS NULL OR status = $2::text)
       ORDER BY created_at DESC LIMIT $3`,
      [actor.tenantId, status || null, bounded]);
    return rows.map(publicJob);
  }
  async runDueJobs(handlers, { limit = 10 } = {}) {
    const run = this._runDueJobs(handlers, { limit });
    this.jobsInFlight.add(run);
    try { return await run; } finally { this.jobsInFlight.delete(run); }
  }
  async drainJobs(timeoutMs = 10000) {
    if (!this.jobsInFlight.size) return { drained: true };
    let timer;
    const drained = await Promise.race([
      Promise.allSettled([...this.jobsInFlight]).then(() => true),
      new Promise((resolve) => { timer = setTimeout(() => resolve(false), timeoutMs); }),
    ]);
    clearTimeout(timer);
    return { drained };
  }
  async _runDueJobs(handlers, { limit = 10 } = {}) {
    if (!this.database) return { ran: 0, succeeded: 0, failed: 0 };
    const bounded = Math.max(1, Math.min(Number(limit) || 10, 100));
    const claimed = await this.database.transaction(async (tx) => {
      const { rows } = await tx.query(`
        SELECT * FROM background_jobs
        WHERE status = 'pending' AND run_after <= now()
        ORDER BY run_after, created_at LIMIT $1 FOR UPDATE SKIP LOCKED`, [bounded]);
      for (const row of rows) {
        await tx.query(
          `UPDATE background_jobs SET status = 'running', attempts = attempts + 1,
             locked_at = now(), updated_at = now() WHERE tenant_id = $1 AND id = $2`,
          [row.tenant_id, row.id]);
      }
      return rows;
    });
    let succeeded = 0; let failed = 0;
    for (const row of claimed) {
      try {
        const handler = handlers[row.kind];
        if (!handler) throw new Error(`No handler for job kind ${row.kind}.`);
        if (row.payload?.tenant_id !== row.tenant_id) {
          throw new Error('Job payload tenant mismatch; refusing to run.');
        }
        await handler({ id: row.id, tenantId: row.tenant_id, kind: row.kind,
          payload: row.payload, attempts: Number(row.attempts) + 1 });
        await this.database.query(
          `UPDATE background_jobs SET status = 'succeeded', last_error = NULL,
             finished_at = now(), updated_at = now() WHERE tenant_id = $1 AND id = $2`,
          [row.tenant_id, row.id]);
        succeeded += 1;
      } catch (error) {
        failed += 1;
        const retry = Number(row.attempts) + 1 < Number(row.max_attempts);
        await this.database.query(
          `UPDATE background_jobs SET status = $3, last_error = $4,
             run_after = now() + ($5 || ' seconds')::interval,
             finished_at = CASE WHEN $3 = 'failed' THEN now() ELSE NULL END,
             updated_at = now() WHERE tenant_id = $1 AND id = $2`,
          [row.tenant_id, row.id, retry ? 'pending' : 'failed',
            String(error?.type || error?.name || 'JOB_FAILED').slice(0, 128),
            String(Math.min(3600, 30 * 2 ** Number(row.attempts)))]);
      }
    }
    return { ran: claimed.length, succeeded, failed };
  }
}
function publicJob(row) {
  return row && { id: row.id, tenant_id: row.tenant_id, kind: row.kind,
    payload: row.payload, status: row.status, attempts: Number(row.attempts),
    max_attempts: Number(row.max_attempts), run_after: row.run_after,
    last_error: row.last_error, created_at: row.created_at,
    finished_at: row.finished_at };
}

module.exports = { TenancyService, QuotaError, TenancyError, METRICS,
  DEFAULT_QUOTAS, normalizeQuotas, quotasFromEnv, scopeKeys, publicJob };
