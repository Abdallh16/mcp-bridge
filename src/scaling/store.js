'use strict';
// Stage 6 coordination store: optional Redis for replica-shared rate
// limits, catalog cache, locks, bulkhead leases, legacy sessions and
// pub/sub invalidation. PostgreSQL remains authoritative for approvals,
// revocation, quotas, identity and gateway sessions in product mode;
// Redis holds only coordination/ephemeral state, so losing it can
// degrade or fail closed but can never grant access.
//
// Every logical key is SHA-256 hashed before it reaches Redis, so tenant
// /user/principal/IP material never appears in key names. Values are
// size-capped JSON. Dynamic-session payloads (which may carry forwarded
// credentials) are only stored AES-256-GCM encrypted (see below).
const crypto = require('node:crypto');

class CoordinationUnavailable extends Error {
  constructor(op) {
    super('Coordination store is temporarily unavailable.');
    this.type = 'SCALING_UNAVAILABLE';
    this.code = 'SCALING_UNAVAILABLE';
    this.status = 503;
    this.op = op;
  }
}
const MAX_VALUE_BYTES = 1024 * 1024;
function hashKey(kind, logicalKey) {
  return `${kind}:${crypto.createHash('sha256').update(String(logicalKey)).digest('hex')}`;
}
function encodeValue(value) {
  const text = JSON.stringify(value);
  if (text === undefined || Buffer.byteLength(text) > MAX_VALUE_BYTES) {
    throw new Error('coordination value too large');
  }
  return text;
}
function decodeValue(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_VALUE_BYTES) return null;
  try { return JSON.parse(text); } catch { return null; }
}

// AES-256-GCM envelope for session payloads stored outside the process.
function encryptJson(key, value, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(String(aad)));
  const body = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return { v: 1, iv: iv.toString('base64url'),
    tag: cipher.getAuthTag().toString('base64url'), body: body.toString('base64url') };
}
function decryptJson(key, envelope, aad) {
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key,
      Buffer.from(envelope.iv, 'base64url'));
    decipher.setAAD(Buffer.from(String(aad)));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64url'));
    const text = Buffer.concat([
      decipher.update(Buffer.from(envelope.body, 'base64url')), decipher.final(),
    ]).toString('utf8');
    return JSON.parse(text);
  } catch { return null; }
}

// In-process backend with the same semantics as the Redis store. Two
// MemoryStore instances sharing one backend simulate two replicas for
// tests/load work; a single instance is also a valid single-node store.
// It is NOT Redis and is never presented as such: backend.down injects
// outages so fail-safe paths are exercised honestly.
function createMemoryBackend() {
  return { entries: new Map(), subscribers: new Map(), down: false };
}
class MemoryStore {
  constructor({ backend = createMemoryBackend(), replicaId = crypto.randomUUID(),
    now = () => Date.now() } = {}) {
    this.kind = 'memory';
    this.backend = backend;
    this.replicaId = replicaId;
    this.now = now;
    this.closed = false;
  }
  _assertUp(op) {
    if (this.closed || this.backend.down) throw new CoordinationUnavailable(op);
  }
  _entry(key) {
    const entry = this.backend.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt && entry.expiresAt <= this.now()) {
      this.backend.entries.delete(key);
      return null;
    }
    return entry;
  }
  async start() { return this; }
  async ping() { return !this.closed && !this.backend.down; }
  async rateLimit(logicalKey, limit, windowMs) {
    this._assertUp('rate_limit');
    const key = hashKey('rate', logicalKey);
    let entry = this._entry(key);
    if (!entry) {
      entry = { value: 0, expiresAt: this.now() + windowMs };
      this.backend.entries.set(key, entry);
    }
    entry.value += 1;
    return { allowed: entry.value <= limit, count: entry.value,
      retryAfterMs: Math.max(1, entry.expiresAt - this.now()) };
  }
  // Atomic multi-dimension fixed-window quota (legacy mode; product
  // quotas are authoritative in PostgreSQL). All-or-nothing.
  async consumeQuota(entries, windowMs) {
    this._assertUp('quota');
    const prepared = entries.map((e) => ({ ...e, key: hashKey('quota', `${e.key}|${e.metric}`) }));
    for (const e of prepared) {
      const entry = this._entry(e.key);
      if ((entry?.value || 0) + e.amount > e.limit) return { ok: false, metric: e.metric };
    }
    for (const e of prepared) {
      let entry = this._entry(e.key);
      if (!entry) {
        entry = { value: 0, expiresAt: this.now() + windowMs };
        this.backend.entries.set(e.key, entry);
      }
      entry.value += e.amount;
    }
    return { ok: true };
  }
  async get(kind, logicalKey) {
    this._assertUp('get');
    const entry = this._entry(hashKey(kind, logicalKey));
    return entry ? decodeValue(entry.value) : null;
  }
  async set(kind, logicalKey, value, ttlMs) {
    this._assertUp('set');
    this.backend.entries.set(hashKey(kind, logicalKey),
      { value: encodeValue(value), expiresAt: ttlMs ? this.now() + ttlMs : 0 });
  }
  async del(kind, logicalKey) {
    this._assertUp('del');
    this.backend.entries.delete(hashKey(kind, logicalKey));
  }
  async acquireLock(logicalKey, ttlMs) {
    this._assertUp('lock');
    const key = hashKey('lock', logicalKey);
    if (this._entry(key)) return null;
    const token = crypto.randomBytes(16).toString('base64url');
    this.backend.entries.set(key, { value: token, expiresAt: this.now() + ttlMs });
    return token;
  }
  async releaseLock(logicalKey, token) {
    this._assertUp('lock_release');
    const key = hashKey('lock', logicalKey);
    if (this._entry(key)?.value === token) this.backend.entries.delete(key);
  }
  async acquireLease(logicalKey, limit, ttlMs) {
    this._assertUp('lease');
    const key = hashKey('lease', logicalKey);
    let entry = this._entry(key);
    if (!entry) { entry = { value: new Map(), expiresAt: 0 }; this.backend.entries.set(key, entry); }
    const now = this.now();
    for (const [token, expiry] of entry.value) if (expiry <= now) entry.value.delete(token);
    if (entry.value.size >= limit) return null;
    const token = crypto.randomBytes(16).toString('base64url');
    entry.value.set(token, now + ttlMs);
    return token;
  }
  async releaseLease(logicalKey, token) {
    this._assertUp('lease_release');
    this._entry(hashKey('lease', logicalKey))?.value?.delete(token);
  }
  async publish(channel, message) {
    this._assertUp('publish');
    const handlers = this.backend.subscribers.get(channel) || new Set();
    const text = encodeValue(message);
    for (const handler of [...handlers]) {
      try { handler(decodeValue(text)); } catch { /* subscriber isolation */ }
    }
  }
  async subscribe(channel, handler) {
    this._assertUp('subscribe');
    if (!this.backend.subscribers.has(channel)) this.backend.subscribers.set(channel, new Set());
    this.backend.subscribers.get(channel).add(handler);
    return async () => { this.backend.subscribers.get(channel)?.delete(handler); };
  }
  async close() { this.closed = true; }
}

const RATE_SCRIPT = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]); ttl = tonumber(ARGV[1]) end
return {count, ttl}`;
const QUOTA_SCRIPT = `
for i = 1, #KEYS do
  local current = tonumber(redis.call('GET', KEYS[i]) or '0')
  if current + tonumber(ARGV[i * 2 - 1]) > tonumber(ARGV[i * 2]) then return i end
end
for i = 1, #KEYS do
  local value = redis.call('INCRBY', KEYS[i], ARGV[i * 2 - 1])
  if value == tonumber(ARGV[i * 2 - 1]) then redis.call('PEXPIRE', KEYS[i], ARGV[#KEYS * 2 + 1]) end
end
return 0`;
const RELEASE_LOCK_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0`;
const LEASE_SCRIPT = `
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
if redis.call('ZCARD', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('ZADD', KEYS[1], ARGV[3], ARGV[4])
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return 1`;

class RedisStore {
  constructor({ url, prefix = 'mcp-bridge', replicaId = crypto.randomUUID(),
    connectTimeoutMs = 3000, commandTimeoutMs = 1000, onEvent = null,
    clientFactory = null } = {}) {
    if (!url) throw new Error('Redis URL is required.');
    let parsed;
    try { parsed = new URL(url); } catch { throw new Error('Redis URL is invalid.'); }
    if (!['redis:', 'rediss:'].includes(parsed.protocol) || !parsed.hostname) {
      throw new Error('Redis URL must use redis:// or rediss://.');
    }
    if (!/^[A-Za-z0-9:_-]{1,64}$/.test(prefix)) throw new Error('Redis key prefix is invalid.');
    this.kind = 'redis';
    this.url = url; // never logged; redaction covers redis:// credentials
    this.prefix = prefix;
    this.replicaId = replicaId;
    this.connectTimeoutMs = connectTimeoutMs;
    this.commandTimeoutMs = commandTimeoutMs;
    this.onEvent = onEvent;
    this.clientFactory = clientFactory;
    this.client = null;
    this.subscriber = null;
    this.up = false;
    this.closed = false;
    this.subscriptions = new Map();
  }
  _key(kind, logicalKey) { return `${this.prefix}:${hashKey(kind, logicalKey)}`; }
  _channel(channel) { return `${this.prefix}:chan:${channel}`; }
  _makeClient() {
    if (this.clientFactory) return this.clientFactory();
    const { createClient } = require('redis');
    return createClient({
      url: this.url,
      disableOfflineQueue: true,
      socket: {
        connectTimeout: this.connectTimeoutMs,
        reconnectStrategy: (retries) => Math.min(5000, 100 * 2 ** Math.min(retries, 6)),
      },
    });
  }
  async start() {
    if (this.client) return this;
    this.client = this._makeClient();
    this.client.on('error', () => { this.up = false; this.onEvent?.('error'); });
    this.client.on('ready', () => { this.up = true; this.onEvent?.('ready'); });
    this.client.on('end', () => { this.up = false; this.onEvent?.('end'); });
    // Bounded initial connect: a down Redis must not hang startup. The
    // client keeps reconnecting in the background (bounded backoff) and
    // commands fail fast meanwhile (disableOfflineQueue).
    await Promise.race([
      this.client.connect().catch(() => {}),
      new Promise((resolve) => { const t = setTimeout(resolve, this.connectTimeoutMs + 500); t.unref?.(); }),
    ]);
    this.up = Boolean(this.client.isReady);
    return this;
  }
  async _command(op, run) {
    if (this.closed || !this.client) throw new CoordinationUnavailable(op);
    let timer;
    try {
      const result = await Promise.race([
        run(this.client),
        new Promise((_, reject) => {
          timer = setTimeout(() => reject(new CoordinationUnavailable(op)), this.commandTimeoutMs);
          timer.unref?.();
        }),
      ]);
      this.up = true;
      return result;
    } catch (error) {
      this.up = false;
      this.onEvent?.('command_error', op);
      if (error instanceof CoordinationUnavailable) throw error;
      throw new CoordinationUnavailable(op);
    } finally { clearTimeout(timer); }
  }
  async ping() {
    try { return (await this._command('ping', (c) => c.ping())) === 'PONG'; }
    catch { return false; }
  }
  async rateLimit(logicalKey, limit, windowMs) {
    const [count, ttl] = await this._command('rate_limit',
      (c) => c.eval(RATE_SCRIPT, { keys: [this._key('rate', logicalKey)], arguments: [String(windowMs)] }));
    return { allowed: Number(count) <= limit, count: Number(count),
      retryAfterMs: Math.max(1, Number(ttl) || windowMs) };
  }
  async consumeQuota(entries, windowMs) {
    const keys = entries.map((e) => this._key('quota', `${e.key}|${e.metric}`));
    const args = [];
    for (const e of entries) args.push(String(e.amount), String(e.limit));
    args.push(String(windowMs));
    const denied = Number(await this._command('quota',
      (c) => c.eval(QUOTA_SCRIPT, { keys, arguments: args })));
    return denied === 0 ? { ok: true } : { ok: false, metric: entries[denied - 1].metric };
  }
  async get(kind, logicalKey) {
    const text = await this._command('get', (c) => c.get(this._key(kind, logicalKey)));
    return text === null ? null : decodeValue(text);
  }
  async set(kind, logicalKey, value, ttlMs) {
    const text = encodeValue(value);
    await this._command('set', (c) => ttlMs
      ? c.set(this._key(kind, logicalKey), text, { PX: Math.max(1, Math.floor(ttlMs)) })
      : c.set(this._key(kind, logicalKey), text));
  }
  async del(kind, logicalKey) {
    await this._command('del', (c) => c.del(this._key(kind, logicalKey)));
  }
  async acquireLock(logicalKey, ttlMs) {
    const token = crypto.randomBytes(16).toString('base64url');
    const result = await this._command('lock', (c) => c.set(
      this._key('lock', logicalKey), token, { NX: true, PX: Math.max(1, Math.floor(ttlMs)) }));
    return result === 'OK' ? token : null;
  }
  async releaseLock(logicalKey, token) {
    await this._command('lock_release', (c) => c.eval(RELEASE_LOCK_SCRIPT,
      { keys: [this._key('lock', logicalKey)], arguments: [token] }));
  }
  async acquireLease(logicalKey, limit, ttlMs) {
    const now = Date.now();
    const token = crypto.randomBytes(16).toString('base64url');
    const result = await this._command('lease', (c) => c.eval(LEASE_SCRIPT, {
      keys: [this._key('lease', logicalKey)],
      arguments: [String(now), String(limit), String(now + ttlMs), token,
        String(Math.max(ttlMs * 2, 1000))],
    }));
    return Number(result) === 1 ? token : null;
  }
  async releaseLease(logicalKey, token) {
    await this._command('lease_release',
      (c) => c.zRem(this._key('lease', logicalKey), token));
  }
  async publish(channel, message) {
    await this._command('publish',
      (c) => c.publish(this._channel(channel), encodeValue(message)));
  }
  async subscribe(channel, handler) {
    if (!this.subscriber) {
      this.subscriber = this._makeClient();
      this.subscriber.on('error', () => { this.onEvent?.('subscriber_error'); });
      await Promise.race([
        this.subscriber.connect().catch(() => {}),
        new Promise((resolve) => { const t = setTimeout(resolve, this.connectTimeoutMs + 500); t.unref?.(); }),
      ]);
    }
    const wrapped = (text) => {
      const message = decodeValue(text);
      if (message) { try { handler(message); } catch { /* subscriber isolation */ } }
    };
    this.subscriptions.set(channel, wrapped);
    // node-redis resubscribes automatically after reconnect.
    await this.subscriber.subscribe(this._channel(channel), wrapped)
      .catch(() => { throw new CoordinationUnavailable('subscribe'); });
    return async () => {
      try { await this.subscriber?.unsubscribe(this._channel(channel), wrapped); } catch { /* closing */ }
    };
  }
  async close() {
    this.closed = true;
    for (const client of [this.subscriber, this.client]) {
      if (!client) continue;
      try { await Promise.race([client.quit(),
        new Promise((resolve) => { const t = setTimeout(resolve, 1000); t.unref?.(); })]); }
      catch { try { client.destroy?.(); } catch { /* already gone */ } }
    }
    this.up = false;
  }
}
module.exports = { MemoryStore, RedisStore, createMemoryBackend,
  CoordinationUnavailable, encryptJson, decryptJson, hashKey };
