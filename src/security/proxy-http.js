'use strict';
// Stage 8 strict HTTP/1.1 response parser for the egress-proxy path.
// This is the one place the gateway parses raw HTTP itself (inside the
// CONNECT tunnel, after TLS to the origin), so it is held to
// anti-smuggling rules rather than browser-style leniency:
//
// - status line is exactly HTTP/1.0|1.1, 3-digit code, printable reason;
// - header names are tokens, no obs-fold, values carry no controls,
//   header count/total size are capped;
// - duplicate Content-Length / Transfer-Encoding / Content-Type /
//   Mcp-Session-Id / Location are rejected, as is CL+TE together and
//   any Transfer-Encoding that is not exactly one "chunked" token;
// - chunk sizes are bounded hex with validated extensions, chunk data
//   is followed by exact CRLF, trailers are capped and may not carry
//   framing headers;
// - decoded body bytes are accounted here, so a hostile upstream hits
//   the cap in the parser, not after buffering downstream;
// - 1xx heads are skipped (101 rejected), 204/304 carry no body, and
//   bytes after the final body byte are a protocol error, never a
//   second pipelined response.
//
// push(chunk) returns events: {type:'headers',statusCode,headers},
// {type:'body',chunk}, {type:'end'}. eof() validates stream end.

const TOKEN_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const SINGLE_VALUE_HEADERS = new Set([
  'content-length', 'transfer-encoding', 'content-type',
  'mcp-session-id', 'location', 'host',
]);
const FORBIDDEN_TRAILERS = new Set([
  'content-length', 'transfer-encoding', 'host', 'trailer',
  'content-type', 'content-encoding', 'authorization', 'cookie',
]);

class ProxyHttpError extends Error {
  constructor(message) {
    super(message);
    this.code = 'BRIDGE_PROXY_PARSE';
  }
}
function fail(message) { throw new ProxyHttpError(message); }

function parseHeaderLine(line) {
  if (line.startsWith(' ') || line.startsWith('\t')) {
    fail('Invalid upstream HTTP response header (obs-fold).');
  }
  const colon = line.indexOf(':');
  if (colon <= 0) fail('Invalid upstream HTTP response header.');
  const name = line.slice(0, colon);
  if (!TOKEN_RE.test(name)) fail('Invalid upstream HTTP response header name.');
  const value = line.slice(colon + 1).replace(/^[ \t]+|[ \t]+$/g, '');
  // Field values: HTAB, SP, VCHAR and obs-text only. Anything else
  // (NUL, bare CR/LF, DEL, other controls) is response splitting.
  if (/[^\t\x20-\x7e\x80-\xff]/.test(value)) {
    fail('Invalid upstream HTTP response header value.');
  }
  return [name.toLowerCase(), value];
}

class ProxyHttpResponseParser {
  constructor({
    maxHeaderBytes = 64 * 1024,
    maxHeaders = 100,
    maxBodyBytes = 2 * 1024 * 1024,
    maxTrailerBytes = 8192,
    maxTrailers = 50,
  } = {}) {
    this.maxHeaderBytes = maxHeaderBytes;
    this.maxHeaders = maxHeaders;
    this.maxBodyBytes = maxBodyBytes;
    this.maxTrailerBytes = maxTrailerBytes;
    this.maxTrailers = maxTrailers;
    this.buffer = Buffer.alloc(0);
    this.state = 'head'; // head|length|close|chunk-size|chunk-data|chunk-crlf|trailer|done
    this.remaining = 0;
    this.chunkRemaining = 0;
    this.crlfSeen = 0;
    this.bodyBytes = 0;
    this.trailerBytes = 0;
    this.trailerCount = 0;
    this.statusCode = null;
    this.headers = null;
  }

  get done() { return this.state === 'done'; }

  accountBody(count) {
    this.bodyBytes += count;
    if (this.bodyBytes > this.maxBodyBytes) {
      fail('Upstream response exceeded the configured size limit.');
    }
  }

  push(chunk) {
    if (this.state === 'done') {
      if (chunk.length) fail('Upstream sent bytes after the response body.');
      return [];
    }
    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk;
    const events = [];
    for (;;) {
      if (this.state === 'head') {
        if (!this.parseHead(events)) break;
        if (this.state === 'done') {
          if (this.buffer.length) fail('Upstream sent bytes after the response body.');
          break;
        }
        continue;
      }
      if (this.state === 'length' || this.state === 'close') {
        if (!this.buffer.length) break;
        const take = this.state === 'length'
          ? Math.min(this.remaining, this.buffer.length)
          : this.buffer.length;
        const part = this.buffer.subarray(0, take);
        this.buffer = this.buffer.subarray(take);
        this.accountBody(part.length);
        events.push({ type: 'body', chunk: part });
        if (this.state === 'length') {
          this.remaining -= take;
          if (this.remaining === 0) {
            this.state = 'done';
            events.push({ type: 'end' });
            if (this.buffer.length) fail('Upstream sent bytes after the response body.');
          }
        }
        break;
      }
      if (this.state === 'chunk-size' || this.state === 'trailer') {
        if (!this.parseLineState(events)) break;
        if (this.state === 'done') {
          if (this.buffer.length) fail('Upstream sent bytes after the response body.');
          break;
        }
        continue;
      }
      if (this.state === 'chunk-data') {
        if (!this.buffer.length) break;
        const take = Math.min(this.chunkRemaining, this.buffer.length);
        const part = this.buffer.subarray(0, take);
        this.buffer = this.buffer.subarray(take);
        this.accountBody(part.length);
        events.push({ type: 'body', chunk: part });
        this.chunkRemaining -= take;
        if (this.chunkRemaining === 0) {
          this.state = 'chunk-crlf';
          this.crlfSeen = 0;
          continue;
        }
        break;
      }
      if (this.state === 'chunk-crlf') {
        if (!this.buffer.length) break;
        const expected = this.crlfSeen === 0 ? 13 : 10;
        if (this.buffer[0] !== expected) {
          fail('Invalid chunked upstream response (missing CRLF).');
        }
        this.buffer = this.buffer.subarray(1);
        this.crlfSeen += 1;
        if (this.crlfSeen === 2) this.state = 'chunk-size';
        continue;
      }
      break;
    }
    return events;
  }

  assertNoBareLf(buffer) {
    // A bare LF where CRLF is required is a splitting shape; reject as
    // soon as it arrives instead of waiting for the deadline.
    for (let i = 0; i < buffer.length; i += 1) {
      if (buffer[i] === 10 && buffer[i - 1] !== 13) {
        fail('Invalid upstream HTTP response (bare LF).');
      }
    }
  }

  parseHead(events) {
    const split = this.buffer.indexOf('\r\n\r\n');
    this.assertNoBareLf(split === -1 ? this.buffer : this.buffer.subarray(0, split));
    if (split === -1) {
      if (this.buffer.length > this.maxHeaderBytes) {
        fail('Upstream response headers are too large.');
      }
      return false;
    }
    if (split > this.maxHeaderBytes) fail('Upstream response headers are too large.');
    const head = this.buffer.subarray(0, split).toString('latin1');
    this.buffer = this.buffer.subarray(split + 4);
    const lines = head.split('\r\n');
    const statusMatch = /^HTTP\/1\.([01]) ([0-9]{3})(?: ([^\x00-\x08\x0a-\x1f\x7f]*))?$/
      .exec(lines[0]);
    if (!statusMatch) fail('Invalid upstream HTTP response.');
    const statusCode = Number(statusMatch[2]);
    if (statusCode < 100 || statusCode > 599) fail('Invalid upstream HTTP status.');
    const headerLines = lines.slice(1);
    if (headerLines.length > this.maxHeaders) {
      fail('Upstream response has too many headers.');
    }
    const headers = {};
    for (const line of headerLines) {
      const [name, value] = parseHeaderLine(line);
      if (Object.hasOwn(headers, name)) {
        if (SINGLE_VALUE_HEADERS.has(name)) {
          fail(`Duplicate upstream ${name} header.`);
        }
        headers[name] = `${headers[name]}, ${value}`;
      } else {
        headers[name] = value;
      }
    }
    // Interim 1xx heads (100 Continue, 103 Early Hints) precede the real
    // response; 101 Switching Protocols is never valid here.
    if (statusCode >= 100 && statusCode < 200) {
      if (statusCode === 101) fail('Upstream attempted a protocol switch.');
      return true; // stay in head state for the final response
    }
    const transferEncoding = headers['transfer-encoding'];
    const contentLength = headers['content-length'];
    if (transferEncoding !== undefined && contentLength !== undefined) {
      fail('Upstream sent both Transfer-Encoding and Content-Length.');
    }
    this.statusCode = statusCode;
    this.headers = headers;
    events.push({ type: 'headers', statusCode, headers });
    if (statusCode === 204 || statusCode === 304) {
      if (transferEncoding !== undefined ||
          (contentLength !== undefined && contentLength !== '0')) {
        fail('Upstream sent a body framing header on a no-body status.');
      }
      this.state = 'done';
      events.push({ type: 'end' });
      return true;
    }
    if (transferEncoding !== undefined) {
      // We asked for identity encoding; anything but a single chunked
      // token (gzip, chunked extensions, stacked codings) is refused
      // rather than decoded ambiguously.
      if (transferEncoding.toLowerCase() !== 'chunked') {
        fail('Unsupported upstream Transfer-Encoding.');
      }
      this.state = 'chunk-size';
      return true;
    }
    if (contentLength !== undefined) {
      if (!/^[0-9]+$/.test(contentLength)) {
        fail('Invalid upstream Content-Length.');
      }
      const length = Number(contentLength);
      if (!Number.isSafeInteger(length)) fail('Invalid upstream Content-Length.');
      if (length > this.maxBodyBytes) {
        fail('Upstream response exceeded the configured size limit.');
      }
      this.remaining = length;
      if (length === 0) {
        this.state = 'done';
        events.push({ type: 'end' });
      } else {
        this.state = 'length';
      }
      return true;
    }
    this.state = 'close';
    return true;
  }

  // chunk-size and trailer states consume one CRLF-terminated line.
  parseLineState(events) {
    const split = this.buffer.indexOf('\r\n');
    this.assertNoBareLf(split === -1 ? this.buffer : this.buffer.subarray(0, split));
    if (split === -1) {
      const cap = this.state === 'trailer' ? this.maxTrailerBytes : 256;
      if (this.buffer.length > cap) fail('Invalid chunked upstream response.');
      return false;
    }
    const line = this.buffer.subarray(0, split).toString('latin1');
    this.buffer = this.buffer.subarray(split + 2);
    if (this.state === 'trailer') {
      this.trailerBytes += split + 2;
      if (this.trailerBytes > this.maxTrailerBytes) {
        fail('Upstream response trailers are too large.');
      }
      if (line === '') {
        this.state = 'done';
        events.push({ type: 'end' });
        return true;
      }
      this.trailerCount += 1;
      if (this.trailerCount > this.maxTrailers) {
        fail('Upstream response has too many trailers.');
      }
      const [name] = parseHeaderLine(line);
      if (FORBIDDEN_TRAILERS.has(name)) {
        fail('Upstream sent a forbidden trailer header.');
      }
      return true;
    }
    // chunk-size: 1-8 hex digits, optional validated extensions.
    if (line.length > 256) fail('Invalid chunked upstream response.');
    const match = /^([0-9a-fA-F]{1,8})((?:;[ \t]*[!#$%&'*+.^_`|~0-9A-Za-z-]+(?:=(?:[!#$%&'*+.^_`|~0-9A-Za-z-]+|"(?:[\t\x20-\x21\x23-\x5b\x5d-\x7e\x80-\xff]|\\[\t\x20-\x7e\x80-\xff])*"))?)*)$/
      .exec(line);
    if (!match) fail('Invalid chunked upstream response.');
    const size = Number.parseInt(match[1], 16);
    if (size > this.maxBodyBytes) {
      fail('Upstream response exceeded the configured size limit.');
    }
    if (size === 0) {
      this.state = 'trailer';
      this.trailerBytes = 0;
      this.trailerCount = 0;
    } else {
      this.chunkRemaining = size;
      this.state = 'chunk-data';
    }
    return true;
  }

  eof() {
    if (this.state === 'done') return [];
    if (this.state === 'close') {
      this.state = 'done';
      return [{ type: 'end' }];
    }
    fail('Upstream connection closed before a complete response.');
  }
}

module.exports = { ProxyHttpResponseParser, ProxyHttpError };
