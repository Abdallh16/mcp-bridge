'use strict';
// Stage 8 strict JSON parsing for trust-boundary payloads (client request
// bodies and upstream JSON-RPC messages). JSON.parse silently keeps the
// last of duplicate object keys, so a payload like
// {"id":2,"id":1,...} can mean different things to different parsers in
// the chain (proxies, loggers, the upstream). At a security boundary that
// ambiguity is rejected outright instead of guessed at.
//
// Implementation: JSON.parse first (full syntax validation), then a
// bounded structural scan of the already-valid text that tracks object
// key sets, decoding string escapes so "id" and "id" collide.

class StrictJsonError extends Error {
  constructor(message) {
    super(message);
    this.type = 'INVALID_JSON';
    this.code = 'INVALID_JSON';
  }
}

function decodeJsonString(raw) {
  // raw includes the surrounding quotes and came from JSON.parse-validated
  // text, so JSON.parse on the token alone is a safe decoder.
  return JSON.parse(raw);
}

// Scan valid JSON text for duplicate keys at any object level. Iterative
// with an explicit stack so deeply nested input cannot overflow the call
// stack before the caller's shape limits run.
function assertNoDuplicateKeys(text) {
  const n = text.length;
  let i = 0;
  // Stack frames: { kind: 'object'|'array', keys?: Set, expectKey?: bool }
  const stack = [];
  const skipWs = () => {
    while (i < n && (text[i] === ' ' || text[i] === '\t' ||
      text[i] === '\n' || text[i] === '\r')) i += 1;
  };
  const readString = () => {
    const start = i;
    i += 1; // opening quote
    while (i < n) {
      const ch = text[i];
      if (ch === '\\') { i += 2; continue; }
      if (ch === '"') { i += 1; break; }
      i += 1;
    }
    return text.slice(start, i);
  };
  skipWs();
  while (i < n) {
    const ch = text[i];
    const top = stack[stack.length - 1];
    if (ch === '{') {
      stack.push({ kind: 'object', keys: new Set(), expectKey: true });
      i += 1;
    } else if (ch === '[') {
      stack.push({ kind: 'array' });
      i += 1;
    } else if (ch === '}' || ch === ']') {
      stack.pop();
      i += 1;
      if (top && stack.length) {
        const parent = stack[stack.length - 1];
        if (parent.kind === 'object') parent.expectKey = false;
      }
    } else if (ch === '"') {
      const raw = readString();
      if (top && top.kind === 'object' && top.expectKey) {
        const key = decodeJsonString(raw);
        if (top.keys.has(key)) {
          throw new StrictJsonError('Duplicate JSON object keys are not allowed.');
        }
        top.keys.add(key);
        top.expectKey = false;
      }
    } else if (ch === ':') {
      i += 1;
    } else if (ch === ',') {
      i += 1;
      if (top && top.kind === 'object') top.expectKey = true;
    } else {
      // Number / true / false / null literal: consume to a delimiter.
      while (i < n && !' \t\n\r,]}'.includes(text[i])) i += 1;
    }
    skipWs();
  }
}

function parseJsonStrict(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new StrictJsonError('Body must be valid JSON.');
  }
  assertNoDuplicateKeys(String(text));
  return value;
}

module.exports = { parseJsonStrict, assertNoDuplicateKeys, StrictJsonError };
