'use strict';
const { redactValue } = require('./redaction');
function createLogger({ sink = (line) => console.log(line), now = () => new Date() } = {}) {
  const write = (level, event, fields = {}) => {
    try { sink(JSON.stringify(redactValue({ ts: now().toISOString(), level, event, ...fields }))); } catch { /* logging must not break requests */ }
  };
  return { info: (e, f) => write('info', e, f), warn: (e, f) => write('warn', e, f), error: (e, f) => write('error', e, f) };
}
module.exports = { createLogger };
