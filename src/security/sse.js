'use strict';
// Stage 8 Server-Sent Events parsing for upstream MCP responses.
// Follows the HTML SSE line rules the previous regex split approximated:
// lines end with CRLF, LF or CR (including a CRLF split across network
// chunks), a leading BOM is stripped, comment lines (":...") are ignored,
// a field without a colon has an empty value, and exactly one leading
// space is removed from a field value. Data payloads are parsed with the
// strict JSON parser, so duplicate-key messages never match a request.
const { parseJsonStrict } = require('./json');

class SseParser {
  constructor() {
    this.buffer = '';
    this.dataLines = [];
    this.eventType = '';
    this.started = false;
  }

  get pendingBytes() {
    return Buffer.byteLength(this.buffer) +
      this.dataLines.reduce((sum, line) => sum + Buffer.byteLength(line) + 1, 0);
  }

  // Feed decoded text; returns dispatched blocks [{ data, event }].
  // Comment-only and field-only blocks are returned with empty data so
  // callers can count them against event caps (flood control), then skip.
  push(text) {
    let input = String(text);
    if (!this.started) {
      this.started = true;
      if (input.startsWith('\uFEFF')) input = input.slice(1);
    }
    this.buffer += input;
    const blocks = [];
    for (;;) {
      const line = this.takeLine(false);
      if (line === null) break;
      const block = this.consumeLine(line);
      if (block) blocks.push(block);
    }
    return blocks;
  }

  // Flush at end of stream: a trailing CR is a line terminator, and a
  // final unterminated block is still dispatched (several MCP servers
  // close without the final blank line).
  end() {
    const blocks = [];
    for (;;) {
      const line = this.takeLine(true);
      if (line === null) break;
      const block = this.consumeLine(line);
      if (block) blocks.push(block);
    }
    if (this.buffer.length) {
      const block = this.consumeLine(this.buffer);
      this.buffer = '';
      if (block) blocks.push(block);
    }
    const final = this.dispatch();
    if (final) blocks.push(final);
    return blocks;
  }

  takeLine(final) {
    const buf = this.buffer;
    for (let i = 0; i < buf.length; i += 1) {
      const ch = buf[i];
      if (ch === '\n') {
        this.buffer = buf.slice(i + 1);
        return buf.slice(0, i);
      }
      if (ch === '\r') {
        if (i + 1 === buf.length && !final) return null; // may be split CRLF
        this.buffer = buf.slice(buf[i + 1] === '\n' ? i + 2 : i + 1);
        return buf.slice(0, i);
      }
    }
    return null;
  }

  consumeLine(line) {
    if (line === '') return this.dispatch();
    if (line.startsWith(':')) return null; // comment / keep-alive
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'data') this.dataLines.push(value);
    else if (field === 'event') this.eventType = value;
    // id/retry and unknown fields are ignored; they never affect matching.
    return null;
  }

  dispatch() {
    if (!this.dataLines.length && !this.eventType) return null;
    const block = { data: this.dataLines.join('\n'), event: this.eventType };
    this.dataLines = [];
    this.eventType = '';
    return block;
  }
}

// Buffered variant (fallback when an upstream answers SSE without the
// event-stream content type). Returns the matching JSON-RPC message or
// null. Throws { type: 'REMOTE_TOOL_ERROR' } on cap breaches so the
// gateway can map it without this module depending on gateway errors.
function parseSse(text, expectedId, maxEvents = 1000, maxEventBytes = 1024 * 1024) {
  const parser = new SseParser();
  const blocks = [...parser.push(String(text)), ...parser.end()];
  if (blocks.length > maxEvents) {
    const error = new Error('Remote MCP returned too many SSE events.');
    error.type = 'REMOTE_TOOL_ERROR';
    error.status = 502;
    throw error;
  }
  const messages = [];
  for (const block of blocks) {
    if (Buffer.byteLength(block.data) > maxEventBytes) {
      const error = new Error('Remote MCP SSE event exceeded the configured size limit.');
      error.type = 'REMOTE_RESPONSE_TOO_LARGE';
      error.status = 502;
      throw error;
    }
    if (!block.data || block.data === '[DONE]') continue;
    try {
      messages.push(parseJsonStrict(block.data));
    } catch {
      // Keep-alive or non-JSON event; a matching message is still required.
    }
  }
  if (expectedId !== undefined) {
    return messages.find((message) =>
      message && typeof message === 'object' && !Array.isArray(message) &&
      message.id === expectedId) || null;
  }
  return [...messages].reverse().find((message) =>
    message && typeof message === 'object' && !Array.isArray(message) &&
    (message.result !== undefined || message.error !== undefined)) || null;
}

module.exports = { SseParser, parseSse };
