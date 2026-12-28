'use strict';
// Stage 6 resilience primitives: circuit breaker and bounded semaphore.
//
// Circuit breaker: per tenant+server (isolation — one tenant's failing
// upstream view never blocks another tenant), closed -> open after N
// consecutive upstream failures, open rejects fast with retry-after,
// half-open admits exactly one probe. Only upstream-availability failures
// count; policy/quota/auth/client errors never trip it, and a probe
// failure re-opens with capped exponential reset backoff.
//
// Bounded semaphore: concurrency bulkhead with an optional bounded FIFO
// wait queue. Queue length and wait time are both hard-capped and an
// aborting client leaves the queue immediately, so backpressure can
// never become unbounded memory or a hung request. Default queue = 0
// preserves the Stage 5 fail-fast behavior.

class CircuitOpenError extends Error {
  constructor(retryAfterMs) {
    super('Upstream MCP server is temporarily unavailable (circuit open). Try again later.');
    this.type = 'CIRCUIT_OPEN';
    this.code = 'CIRCUIT_OPEN';
    this.status = 503;
    this.retryAfterMs = retryAfterMs;
  }
}
const BREAKER_FAILURES = new Set(['CONNECT_FAILED', 'TIMEOUT', 'REMOTE_TOOL_ERROR',
  'REMOTE_RESPONSE_TOO_LARGE']);

class CircuitBreaker {
  constructor({ failureThreshold = 5, resetTimeoutMs = 30_000,
    maxResetTimeoutMs = 300_000, now = () => Date.now(), onTransition = null } = {}) {
    this.failureThreshold = Math.max(1, failureThreshold);
    this.resetTimeoutMs = resetTimeoutMs;
    this.maxResetTimeoutMs = maxResetTimeoutMs;
    this.now = now;
    this.onTransition = onTransition;
    this.state = 'closed'; // closed | open | half_open
    this.consecutiveFailures = 0;
    this.openedAt = 0;
    this.currentResetMs = resetTimeoutMs;
    this.probeInFlight = false;
    this.totalRejections = 0;
  }
  _transition(state) {
    if (this.state === state) return;
    this.state = state;
    this.onTransition?.(state);
  }
  // Returns a token the caller must settle with succeed()/fail(error).
  acquire() {
    const now = this.now();
    if (this.state === 'open') {
      const remaining = this.openedAt + this.currentResetMs - now;
      if (remaining > 0) {
        this.totalRejections += 1;
        throw new CircuitOpenError(remaining);
      }
      this._transition('half_open');
      this.probeInFlight = false;
    }
    if (this.state === 'half_open') {
      if (this.probeInFlight) {
        this.totalRejections += 1;
        throw new CircuitOpenError(Math.min(1000, this.currentResetMs));
      }
      this.probeInFlight = true;
      return { probe: true };
    }
    return { probe: false };
  }
  succeed(token) {
    this.consecutiveFailures = 0;
    this.currentResetMs = this.resetTimeoutMs;
    if (token?.probe) {
      this.probeInFlight = false;
      this._transition('closed');
    }
  }
  fail(token, error) {
    const counts = BREAKER_FAILURES.has(error?.type);
    if (token?.probe) {
      this.probeInFlight = false;
      if (counts) {
        this.currentResetMs = Math.min(this.maxResetTimeoutMs, this.currentResetMs * 2);
        this.openedAt = this.now();
        this._transition('open');
      } else {
        // A policy/auth answer proves the upstream path works.
        this.consecutiveFailures = 0;
        this._transition('closed');
      }
      return;
    }
    if (!counts) return;
    this.consecutiveFailures += 1;
    if (this.consecutiveFailures >= this.failureThreshold && this.state === 'closed') {
      this.openedAt = this.now();
      this._transition('open');
    }
  }
  snapshot() {
    return { state: this.state, consecutiveFailures: this.consecutiveFailures,
      totalRejections: this.totalRejections };
  }
}

class BulkheadRejectedError extends Error {
  constructor(scope) {
    super('Too many concurrent requests. Try again later.');
    this.type = 'RATE_LIMITED';
    this.code = 'RATE_LIMITED';
    this.status = 429;
    this.metric = 'concurrency';
    this.retryAfterMs = 1000;
    this.scope = scope;
  }
}

class BoundedSemaphore {
  constructor({ maxConcurrent, maxQueue = 0, queueTimeoutMs = 5000, scope = 'bulkhead' } = {}) {
    this.maxConcurrent = Math.max(1, maxConcurrent);
    this.maxQueue = Math.max(0, maxQueue);
    this.queueTimeoutMs = queueTimeoutMs;
    this.scope = scope;
    this.active = 0;
    this.queue = []; // FIFO of {resolve, reject, timer, onAbort, signal}
    this.totalRejections = 0;
    this.totalQueued = 0;
  }
  _release() {
    this.active = Math.max(0, this.active - 1);
    while (this.queue.length && this.active < this.maxConcurrent) {
      const next = this.queue.shift();
      clearTimeout(next.timer);
      if (next.signal && next.onAbort) next.signal.removeEventListener('abort', next.onAbort);
      this.active += 1;
      next.resolve(this._makeRelease());
    }
  }
  _makeRelease() {
    let released = false;
    return () => { if (!released) { released = true; this._release(); } };
  }
  // Resolves to an idempotent release function, or rejects with
  // BulkheadRejectedError (full/queue timeout) or the abort error.
  acquire(signal = null) {
    if (signal?.aborted) {
      const error = new Error('Client disconnected.');
      error.type = 'CLIENT_ABORTED'; error.status = 499;
      return Promise.reject(error);
    }
    if (this.active < this.maxConcurrent && this.queue.length === 0) {
      this.active += 1;
      return Promise.resolve(this._makeRelease());
    }
    if (this.queue.length >= this.maxQueue) {
      this.totalRejections += 1;
      return Promise.reject(new BulkheadRejectedError(this.scope));
    }
    this.totalQueued += 1;
    return new Promise((resolve, reject) => {
      const entry = { resolve, reject, signal, timer: null, onAbort: null };
      entry.timer = setTimeout(() => {
        const index = this.queue.indexOf(entry);
        if (index >= 0) this.queue.splice(index, 1);
        if (signal && entry.onAbort) signal.removeEventListener('abort', entry.onAbort);
        this.totalRejections += 1;
        reject(new BulkheadRejectedError(this.scope));
      }, this.queueTimeoutMs);
      entry.timer.unref?.();
      if (signal) {
        entry.onAbort = () => {
          const index = this.queue.indexOf(entry);
          if (index >= 0) this.queue.splice(index, 1);
          clearTimeout(entry.timer);
          const error = new Error('Client disconnected.');
          error.type = 'CLIENT_ABORTED'; error.status = 499;
          reject(error);
        };
        signal.addEventListener('abort', entry.onAbort, { once: true });
      }
      this.queue.push(entry);
    });
  }
  snapshot() {
    return { active: this.active, queued: this.queue.length,
      totalRejections: this.totalRejections, totalQueued: this.totalQueued };
  }
}
module.exports = { CircuitBreaker, CircuitOpenError, BoundedSemaphore, BulkheadRejectedError };
