'use strict';
// Stage 6 observability: a small Prometheus text-exposition registry.
//
// Cardinality and secrecy rules are structural, not conventional:
//  - every metric declares its label names up front; undeclared labels are
//    dropped, so callers cannot accidentally add tenant/user/tool/server
//    identity labels (which would explode cardinality and leak who called
//    what to anyone who can scrape /metrics);
//  - label values are restricted to a short safe alphabet;
//  - the total number of series is hard-capped; excess series are dropped
//    and counted, never stored.
// No prom-client dependency: the exposition format is small and stable,
// and keeping the dependency surface minimal matters more here than
// default-metric breadth. Process gauges are rendered on scrape.
const SAFE_VALUE = /^[A-Za-z0-9_.:-]{1,64}$/;
const DEFAULT_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30];

class MetricsRegistry {
  constructor({ maxSeries = 2000, prefix = 'mcp_bridge_' } = {}) {
    this.maxSeries = maxSeries;
    this.prefix = prefix;
    this.definitions = new Map(); // name -> {type, help, labelNames, buckets}
    this.series = new Map(); // key -> {name, labels, value|buckets,sum,count}
    this.droppedSeries = 0;
    this.startedAt = Date.now();
  }
  define(name, { type = 'counter', help = '', labels = [], buckets = DEFAULT_BUCKETS } = {}) {
    if (!/^[a-z][a-z0-9_]*$/.test(name)) throw new Error(`invalid metric name ${name}`);
    if (!this.definitions.has(name)) {
      this.definitions.set(name, { type, help, labelNames: [...labels], buckets: [...buckets].sort((a, b) => a - b) });
    }
    return this;
  }
  _key(name, labels) {
    const def = this.definitions.get(name);
    if (!def) return null;
    const clean = {};
    for (const label of def.labelNames) {
      const value = labels?.[label];
      clean[label] = typeof value === 'string' && SAFE_VALUE.test(value) ? value : 'other';
    }
    const key = `${name}|${def.labelNames.map((l) => `${l}=${clean[l]}`).join(',')}`;
    let entry = this.series.get(key);
    if (!entry) {
      if (this.series.size >= this.maxSeries) { this.droppedSeries += 1; return null; }
      entry = def.type === 'histogram'
        ? { name, labels: clean, buckets: new Array(def.buckets.length).fill(0), sum: 0, count: 0 }
        : { name, labels: clean, value: 0 };
      this.series.set(key, entry);
    }
    return entry;
  }
  inc(name, labels = {}, amount = 1) {
    const entry = this._key(name, labels);
    if (entry && Number.isFinite(amount)) entry.value += amount;
  }
  set(name, labels, value) {
    const entry = this._key(name, labels);
    if (entry && Number.isFinite(value)) entry.value = value;
  }
  add(name, labels, amount) { this.inc(name, labels, amount); }
  observe(name, labels, seconds) {
    const entry = this._key(name, labels);
    if (!entry || !Number.isFinite(seconds) || seconds < 0) return;
    const def = this.definitions.get(name);
    def.buckets.forEach((bound, i) => { if (seconds <= bound) entry.buckets[i] += 1; });
    entry.sum += seconds;
    entry.count += 1;
  }
  _labelText(labels) {
    const parts = Object.entries(labels).map(([k, v]) => `${k}="${v}"`);
    return parts.length ? `{${parts.join(',')}}` : '';
  }
  render({ processMetrics = true } = {}) {
    const lines = [];
    const byName = new Map();
    for (const entry of this.series.values()) {
      if (!byName.has(entry.name)) byName.set(entry.name, []);
      byName.get(entry.name).push(entry);
    }
    for (const [name, def] of this.definitions) {
      const entries = byName.get(name) || [];
      if (!entries.length && def.type !== 'gauge') continue;
      lines.push(`# HELP ${this.prefix}${name} ${def.help || name}`);
      lines.push(`# TYPE ${this.prefix}${name} ${def.type}`);
      for (const entry of entries) {
        if (def.type === 'histogram') {
          def.buckets.forEach((bound, i) => {
            lines.push(`${this.prefix}${name}_bucket${this._labelText({ ...entry.labels, le: String(bound) })} ${entry.buckets[i]}`);
          });
          lines.push(`${this.prefix}${name}_bucket${this._labelText({ ...entry.labels, le: '+Inf' })} ${entry.count}`);
          lines.push(`${this.prefix}${name}_sum${this._labelText(entry.labels)} ${entry.sum}`);
          lines.push(`${this.prefix}${name}_count${this._labelText(entry.labels)} ${entry.count}`);
        } else {
          lines.push(`${this.prefix}${name}${this._labelText(entry.labels)} ${entry.value}`);
        }
      }
    }
    if (processMetrics) {
      const mem = process.memoryUsage();
      lines.push(`# HELP ${this.prefix}process_uptime_seconds Process uptime`);
      lines.push(`# TYPE ${this.prefix}process_uptime_seconds gauge`);
      lines.push(`${this.prefix}process_uptime_seconds ${((Date.now() - this.startedAt) / 1000).toFixed(3)}`);
      lines.push(`# HELP ${this.prefix}process_resident_memory_bytes Resident set size`);
      lines.push(`# TYPE ${this.prefix}process_resident_memory_bytes gauge`);
      lines.push(`${this.prefix}process_resident_memory_bytes ${mem.rss}`);
      lines.push(`# HELP ${this.prefix}process_heap_used_bytes Heap used`);
      lines.push(`# TYPE ${this.prefix}process_heap_used_bytes gauge`);
      lines.push(`${this.prefix}process_heap_used_bytes ${mem.heapUsed}`);
      lines.push(`# HELP ${this.prefix}metrics_dropped_series_total Series dropped by the cardinality cap`);
      lines.push(`# TYPE ${this.prefix}metrics_dropped_series_total counter`);
      lines.push(`${this.prefix}metrics_dropped_series_total ${this.droppedSeries}`);
    }
    return lines.join('\n') + '\n';
  }
}

// The gateway's fixed metric set. Labels are deliberately coarse:
// route class, outcome and error type only — never tenant, user, server,
// tool, endpoint or any identifier.
function createGatewayMetrics(options) {
  const metrics = new MetricsRegistry(options);
  metrics.define('http_requests_total', { help: 'HTTP requests by route class and outcome', labels: ['route', 'outcome'] });
  metrics.define('http_request_duration_seconds', { type: 'histogram', help: 'HTTP request duration', labels: ['route'] });
  metrics.define('http_inflight_requests', { type: 'gauge', help: 'In-flight HTTP requests' });
  metrics.define('upstream_requests_total', { help: 'Upstream MCP requests by method class and outcome', labels: ['method_class', 'outcome'] });
  metrics.define('upstream_request_duration_seconds', { type: 'histogram', help: 'Upstream MCP request duration', labels: ['method_class'] });
  metrics.define('upstream_retries_total', { help: 'Idempotent upstream retries', labels: ['method_class'] });
  metrics.define('circuit_breaker_state', { type: 'gauge', help: 'Circuit breaker state 0=closed 1=half_open 2=open (aggregate max)', labels: ['scope'] });
  metrics.define('circuit_breaker_rejections_total', { help: 'Requests rejected by an open circuit breaker', labels: ['scope'] });
  metrics.define('bulkhead_rejections_total', { help: 'Bulkhead/queue rejections', labels: ['scope'] });
  metrics.define('quota_denials_total', { help: 'Quota denials by metric', labels: ['metric'] });
  metrics.define('rate_limit_denials_total', { help: 'Rate-limit denials by bucket class', labels: ['bucket'] });
  metrics.define('redis_operations_total', { help: 'Redis coordination operations by op and outcome', labels: ['op', 'outcome'] });
  metrics.define('redis_up', { type: 'gauge', help: 'Redis reachable (1) or degraded/unreachable (0); absent in single-node mode' });
  metrics.define('cache_operations_total', { help: 'Catalog cache operations', labels: ['result'] });
  metrics.define('sse_events_total', { help: 'Upstream SSE events consumed', labels: ['outcome'] });
  metrics.define('draining', { type: 'gauge', help: '1 while gracefully draining' });
  metrics.define('tracer_dropped_spans_total', { help: 'Spans dropped by the bounded exporter queue' });
  return metrics;
}
module.exports = { MetricsRegistry, createGatewayMetrics };
