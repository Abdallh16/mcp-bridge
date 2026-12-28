'use strict';
const SECRET_KEY = /(authorization|cookie|password|passwd|secret|token|api[-_]?key|private[-_]?key|credential|database_url|redis_url|connection[_-]?string)/i;
function redactValue(value, depth = 0) {
  if (depth > 8) return '[truncated]';
  if (typeof value === 'string') return redactText(value);
  if (Array.isArray(value)) return value.slice(0, 100).map(v => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value).slice(0, 100)) out[k] = SECRET_KEY.test(k) ? '[redacted]' : redactValue(v, depth + 1);
    return out;
  }
  return value;
}
function redactText(text) {
  return String(text)
    .replace(/(postgres(?:ql)?|rediss?):\/\/[^\s/@]+(?::[^\s/@]*)?@/gi, '$1://[redacted]@')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer [redacted]')
    .replace(/\b(authorization|cookie|password|secret|token|api[-_]?key)\s*[:=]\s*[^\s,;]+/gi, '$1=[redacted]')
    .slice(0, 4000);
}
module.exports = { redactValue, redactText };
