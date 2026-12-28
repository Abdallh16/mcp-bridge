'use strict';
const crypto = require('node:crypto');
function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}
function sha256Hex(value) { return crypto.createHash('sha256').update(value).digest('hex'); }
module.exports = { canonicalJson, sha256Hex };
