'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const { canonicalJson } = require('./canonical');

function parseKey(value, id) {
  const key = Buffer.from(String(value || ''), 'base64');
  if (key.length !== 32) throw new Error(`Master key ${id} must be base64-encoded 32 bytes.`);
  return key;
}
function loadKeyring(env = process.env) {
  let raw = env.MCP_BRIDGE_MASTER_KEYS_JSON;
  if (!raw && env.MCP_BRIDGE_MASTER_KEYS_FILE) {
    try { raw = fs.readFileSync(env.MCP_BRIDGE_MASTER_KEYS_FILE, 'utf8'); }
    catch { throw new Error('MCP_BRIDGE_MASTER_KEYS_FILE could not be read.'); }
  }
  if (!raw && env.MCP_BRIDGE_MASTER_KEY) raw = JSON.stringify({ active: 'primary', keys: { primary: env.MCP_BRIDGE_MASTER_KEY } });
  if (!raw) return null;
  let parsed;
  try { parsed = JSON.parse(raw); } catch { throw new Error('Master key configuration must be valid JSON.'); }
  if (!parsed || typeof parsed !== 'object' || !parsed.keys || typeof parsed.keys !== 'object') {
    throw new Error('Master key configuration must contain active and keys.');
  }
  const keys = new Map();
  for (const [id, value] of Object.entries(parsed.keys)) {
    if (!/^[A-Za-z0-9._-]{1,64}$/.test(id)) throw new Error('Master key id is invalid.');
    keys.set(id, parseKey(value, id));
  }
  if (!keys.has(parsed.active)) throw new Error('Active master key is not present in keys.');
  return { activeKeyId: parsed.active, keys };
}
function aad(context) { return Buffer.from(canonicalJson(context), 'utf8'); }
function encryptWith(key, plaintext, context) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad(context));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { nonce, ciphertext, authTag: cipher.getAuthTag() };
}
function decryptWith(key, record, context) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, record.nonce);
  decipher.setAAD(aad(context));
  decipher.setAuthTag(record.authTag);
  return Buffer.concat([decipher.update(record.ciphertext), decipher.final()]);
}
class SecretCipher {
  constructor(keyring) {
    if (!keyring) throw new Error('A master keyring is required for secret encryption.');
    this.keyring = keyring;
  }
  encrypt(plaintext, context) {
    const dataKey = crypto.randomBytes(32);
    try {
      const data = encryptWith(dataKey, Buffer.from(String(plaintext), 'utf8'), { ...context, purpose: 'secret-data-v1' });
      const wrapped = encryptWith(this.keyring.keys.get(this.keyring.activeKeyId), dataKey,
        { ...context, purpose: 'secret-dek-wrap-v1', key_id: this.keyring.activeKeyId });
      return {
        keyId: this.keyring.activeKeyId,
        wrappedKey: wrapped.ciphertext, wrappedKeyNonce: wrapped.nonce, wrappedKeyTag: wrapped.authTag,
        ciphertext: data.ciphertext, nonce: data.nonce, authTag: data.authTag,
      };
    } finally { dataKey.fill(0); }
  }
  decrypt(record, context) {
    const master = this.keyring.keys.get(record.keyId);
    if (!master) throw new Error('Secret master key is unavailable.');
    const dataKey = decryptWith(master,
      { ciphertext: record.wrappedKey, nonce: record.wrappedKeyNonce, authTag: record.wrappedKeyTag },
      { ...context, purpose: 'secret-dek-wrap-v1', key_id: record.keyId });
    try {
      return decryptWith(dataKey, record, { ...context, purpose: 'secret-data-v1' }).toString('utf8');
    } finally { dataKey.fill(0); }
  }
  rotate(record, context) {
    if (record.keyId === this.keyring.activeKeyId) return { ...record, rotated: false };
    return { ...this.encrypt(this.decrypt(record, context), context), rotated: true };
  }
}
module.exports = { loadKeyring, SecretCipher };
