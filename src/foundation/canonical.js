'use strict';
const crypto = require('node:crypto');
function canonicalJson(value) {
  // Match JSON storage semantics exactly (undefined object keys dropped,
  // undefined array entries become null) so a hash computed before a
  // JSONB round-trip recomputes identically afterwards.
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}
function sha256Hex(value) { return crypto.createHash('sha256').update(value).digest('hex'); }
module.exports = { canonicalJson, sha256Hex };
