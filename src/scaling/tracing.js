'use strict';
// Stage 6 tracing: vendor-neutral W3C Trace Context propagation plus a
// bounded OTLP/HTTP-JSON span exporter.
//
// Why not the OpenTelemetry SDK packages: the gateway needs exactly three
// things — traceparent in/out, a handful of spans with allowlisted
// attributes, and export to an operator collector. The full SDK (api +
// sdk-trace + exporter + context managers) is a large dependency tree for
// that, and auto-instrumentation would capture URLs/headers this gateway
// must never emit. This module speaks the same wire protocols (W3C
// traceparent, OTLP/HTTP JSON) with zero dependencies, so any
// OpenTelemetry collector accepts its spans. Attributes are allowlisted
// by key and redacted by value; tenant/user/tool/endpoint identity is
// never attached.
const crypto = require('node:crypto');
const { redactText } = require('../foundation/redaction');

const TRACEPARENT = /^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const ALLOWED_ATTRIBUTES = new Set([
  'http.route', 'http.response.status_code', 'rpc.method_class',
  'mcp.method_class', 'error.type', 'outcome', 'cache.result',
  'bulkhead.scope', 'breaker.state', 'retry.attempt',
]);

function parseTraceparent(header) {
  if (typeof header !== 'string') return null;
  const match = TRACEPARENT.exec(header.trim().toLowerCase());
  if (!match || /^0+$/.test(match[1]) || /^0+$/.test(match[2])) return null;
  return { traceId: match[1], parentSpanId: match[2],
    sampled: (Number.parseInt(match[3], 16) & 1) === 1 };
}
function formatTraceparent({ traceId, spanId, sampled }) {
  return `00-${traceId}-${spanId}-${sampled ? '01' : '00'}`;
}
function randomHex(bytes) {
  let value = crypto.randomBytes(bytes).toString('hex');
  if (/^0+$/.test(value)) value = value.slice(0, -1) + '1';
  return value;
}

class Tracer {
  constructor({ serviceName = 'mcp-bridge', endpoint = '', headers = {},
    sampleRatio = 1, maxQueue = 1000, flushIntervalMs = 5000,
    exportTimeoutMs = 3000, onSpan = null, fetchImpl = null,
    onDropped = null } = {}) {
    this.serviceName = serviceName;
    this.endpoint = endpoint || '';
    this.headers = headers || {};
    this.sampleRatio = Math.min(1, Math.max(0, sampleRatio));
    this.maxQueue = Math.max(1, maxQueue);
    this.flushIntervalMs = flushIntervalMs;
    this.exportTimeoutMs = exportTimeoutMs;
    this.onSpan = onSpan;
    this.fetchImpl = fetchImpl || ((...args) => fetch(...args));
    this.onDropped = onDropped;
    this.queue = [];
    this.dropped = 0;
    this.closed = false;
    this.timer = null;
    if (this.endpoint && flushIntervalMs > 0) {
      this.timer = setInterval(() => { this.flush().catch(() => {}); }, flushIntervalMs);
      this.timer.unref?.();
    }
  }
  get enabled() { return Boolean(this.endpoint || this.onSpan); }
  startSpan(name, { parent = null, attributes = {} } = {}) {
    const sampled = parent ? parent.sampled
      : this.enabled && Math.random() < this.sampleRatio;
    const context = {
      traceId: parent?.traceId || randomHex(16),
      spanId: randomHex(8),
      parentSpanId: parent?.parentSpanId || parent?.spanId || null,
      sampled: Boolean(sampled),
    };
    const started = Date.now();
    const span = {
      context,
      traceparent: formatTraceparent(context),
      attributes: {},
      setAttribute(key, value) {
        if (!ALLOWED_ATTRIBUTES.has(key)) return;
        span.attributes[key] = typeof value === 'string'
          ? redactText(value).slice(0, 128) : value;
      },
      end: (outcomeAttributes = {}) => {
        for (const [k, v] of Object.entries(outcomeAttributes)) span.setAttribute(k, v);
        if (!context.sampled || this.closed) return;
        const record = {
          name: String(name).slice(0, 64),
          traceId: context.traceId, spanId: context.spanId,
          parentSpanId: context.parentSpanId,
          startTimeUnixNano: String(started * 1_000_000),
          endTimeUnixNano: String(Date.now() * 1_000_000),
          attributes: { ...span.attributes },
        };
        if (this.onSpan) { try { this.onSpan(record); } catch { /* exporter must not break requests */ } }
        if (!this.endpoint) return;
        if (this.queue.length >= this.maxQueue) {
          this.dropped += 1;
          this.onDropped?.();
          return;
        }
        this.queue.push(record);
        if (this.queue.length >= 100) this.flush().catch(() => {});
      },
    };
    for (const [k, v] of Object.entries(attributes)) span.setAttribute(k, v);
    return span;
  }
  _otlpPayload(spans) {
    const attr = (key, value) => ({
      key,
      value: typeof value === 'number'
        ? (Number.isInteger(value) ? { intValue: String(value) } : { doubleValue: value })
        : typeof value === 'boolean' ? { boolValue: value }
        : { stringValue: String(value) },
    });
    return {
      resourceSpans: [{
        resource: { attributes: [attr('service.name', this.serviceName)] },
        scopeSpans: [{
          scope: { name: 'mcp-bridge', version: '2.6.0' },
          spans: spans.map((s) => ({
            traceId: s.traceId, spanId: s.spanId,
            ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
            name: s.name, kind: 2,
            startTimeUnixNano: s.startTimeUnixNano,
            endTimeUnixNano: s.endTimeUnixNano,
            attributes: Object.entries(s.attributes).map(([k, v]) => attr(k, v)),
            status: { code: s.attributes.outcome === 'error' ? 2 : 1 },
          })),
        }],
      }],
    };
  }
  async flush() {
    if (!this.endpoint || !this.queue.length) return { exported: 0 };
    const spans = this.queue.splice(0, this.queue.length);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.exportTimeoutMs);
    timer.unref?.();
    try {
      const response = await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...this.headers },
        body: JSON.stringify(this._otlpPayload(spans)),
        signal: controller.signal,
      });
      // Drain/cancel the body so sockets are released; content is ignored.
      try { await response.body?.cancel?.(); } catch { /* ignore */ }
      if (response.status >= 400) throw new Error(`otlp export HTTP ${response.status}`);
      return { exported: spans.length };
    } catch (error) {
      // Export failure drops the batch (bounded memory beats retry storms);
      // it is counted, never propagated into the request path.
      this.dropped += spans.length;
      this.onDropped?.(spans.length);
      return { exported: 0, error: error?.name || 'EXPORT_FAILED' };
    } finally { clearTimeout(timer); }
  }
  async close() {
    this.closed = true;
    if (this.timer) clearInterval(this.timer);
    await this.flush().catch(() => {});
  }
}
module.exports = { Tracer, parseTraceparent, formatTraceparent };
