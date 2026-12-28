'use strict';
// Stage 5 egress policy: IP classification (moved verbatim from the gateway
// transport), hostname/IDNA normalization, egress profiles
// (public-https / allowlisted exact origins), dynamic-server origin
// governance and CONNECT authority construction. The gateway transport
// still owns DNS pinning and socket handling; this module decides whether
// a destination may be attempted at all, before DNS or proxy CONNECT.
const net = require('node:net');
const { domainToASCII } = require('node:url');

class EgressError extends Error {
  constructor(message) { super(message); this.type='INVALID_ENDPOINT'; this.code='INVALID_ENDPOINT'; this.status=403; }
}
function fail(message){ throw new EgressError(message); }

// ---------------------------------------------------------------------------
// IP classification
// ---------------------------------------------------------------------------

function ipv4ToInt(address) {
  return address.split('.').reduce((value, octet) => ((value << 8) | Number(octet)) >>> 0, 0);
}

function ipv4InCidr(value, base, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (value & mask) === (ipv4ToInt(base) & mask);
}

// Every IPv4 range that is not ordinary global unicast for this gateway:
// "this host", RFC1918, CGNAT, loopback, link-local, IETF protocol
// assignments, documentation, benchmarking, multicast and reserved space.
const BLOCKED_IPV4_CIDRS = [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
];

function isBlockedIpv4(address) {
  const value = ipv4ToInt(address);
  return BLOCKED_IPV4_CIDRS.some(([base, prefix]) => ipv4InCidr(value, base, prefix));
}

function ipv6ToBigInt(address) {
  let value = address.toLowerCase().split('%')[0];
  // Expand an embedded dotted-quad tail, e.g. ::ffff:192.0.2.1.
  const lastColon = value.lastIndexOf(':');
  const tail = value.slice(lastColon + 1);
  if (net.isIPv4(tail)) {
    const v4 = ipv4ToInt(tail);
    value = `${value.slice(0, lastColon + 1)}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`;
  }
  const [leftRaw, rightRaw] = value.split('::');
  const left = leftRaw ? leftRaw.split(':').filter(Boolean) : [];
  const right = rightRaw ? rightRaw.split(':').filter(Boolean) : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (value.includes('::') && missing < 1) || (!value.includes('::') && missing !== 0)) {
    return null;
  }
  const groups = [...left, ...Array(missing).fill('0'), ...right];
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  return groups.reduce((result, group) => (result << 16n) | BigInt(Number.parseInt(group, 16)), 0n);
}

function ipv6InCidr(value, base, prefix) {
  const shift = BigInt(128 - prefix);
  return (value >> shift) === (ipv6ToBigInt(base) >> shift);
}

// Special-purpose ranges inside global unicast 2000::/3. Everything outside
// 2000::/3 is blocked outright, which covers ::, ::1, IPv4-mapped and
// IPv4-translated forms, NAT64 (64:ff9b::/96 and 64:ff9b:1::/48), discard
// 100::/64, unique-local fc00::/7, link-local fe80::/10, site-local
// fec0::/10 and multicast ff00::/8 without fragile string prefixes.
const BLOCKED_IPV6_CIDRS = [
  ['2001::', 23], // IETF special-purpose block (Teredo, benchmarking, ORCHID, ...)
  ['2001:db8::', 32], // documentation (already inside the /23, kept explicit)
  ['2002::', 16], // 6to4, embeds an IPv4 address
  ['3fff::', 20], // documentation
  ['5f00::', 16], // SRv6 SIDs
];

function isBlockedIp(address) {
  if (typeof address !== 'string') return true;
  // A zone ID (fe80::1%eth0, or a public address with %zone) names a
  // local interface, never a public destination: block, do not strip.
  if (address.includes('%')) return true;
  const clean = address.replace(/^\[|\]$/g, '');
  if (net.isIPv4(clean)) return isBlockedIpv4(clean);
  if (net.isIPv6(clean)) {
    const value = ipv6ToBigInt(clean);
    if (value === null) return true;
    if (!ipv6InCidr(value, '2000::', 3)) return true;
    return BLOCKED_IPV6_CIDRS.some(([base, prefix]) => ipv6InCidr(value, base, prefix));
  }
  return true;
}

// Backwards-compatible name from the first hardening pass.
const isPrivateIp = isBlockedIp;


// ---------------------------------------------------------------------------
// Hostname / origin normalization
// ---------------------------------------------------------------------------

// Normalize a hostname for policy comparison and CONNECT authority:
// lower-case, strip brackets and one trailing dot, IDNA/punycode via
// domainToASCII. Rejects zone IDs, percent-encoding, underscores, empty
// labels and labels with leading/trailing hyphens. WHATWG URL parsing has
// already normalized ambiguous IPv4 forms (decimal/octal/hex) to
// dotted-quad before this sees them; literal IPs are returned as-is for
// isBlockedIp classification.
function normalizeHostname(hostname) {
  if (typeof hostname !== 'string' || !hostname || hostname.length > 253) return '';
  // No trimming: surrounding whitespace/control characters mean the
  // caller and the wire would see different hosts. Zone IDs are
  // rejected before the IP fast path (net.isIP accepts scoped IPv6).
  if (/[\s\u0000-\u001f\u007f%]/.test(hostname)) return '';
  let host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (net.isIP(host)) return host;
  if (!host || host.includes('%') || host.includes('_') || host.includes('..') ||
      /[\s\u0000-\u001f\u007f/@:?#[\]\\]/.test(host)) return '';
  const ascii = domainToASCII(host);
  if (!ascii || ascii.length > 253) return '';
  const labels = ascii.split('.');
  if (labels.some((label) => !label || label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) return '';
  return ascii;
}

const LOCAL_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa'];
function isLocalHostname(hostname) {
  return hostname === 'localhost' || hostname === 'metadata.google.internal' ||
    LOCAL_SUFFIXES.some((suffix) => hostname.endsWith(suffix));
}

// Exact origin normalization for allowlists: https only (http only when the
// operator explicitly enabled private/dev endpoints), no credentials, no
// path/query/fragment beyond '/', normalized host and explicit port kept.
// Returns e.g. "https://mcp.example.com" or "https://mcp.example.com:8443".
function normalizeOrigin(value, label = 'origin', { allowPrivate = false } = {}) {
  let url;
  try { url = new URL(String(value)); } catch { throw new Error(`${label} must be a valid origin URL.`); }
  if (url.username || url.password || url.search || url.hash ||
      (url.pathname && url.pathname !== '/')) {
    throw new Error(`${label} must be an exact origin without credentials, path, query or fragment.`);
  }
  if (url.protocol !== 'https:' && !(allowPrivate && url.protocol === 'http:')) {
    throw new Error(`${label} must use https.`);
  }
  const hostname = normalizeHostname(url.hostname);
  if (!hostname) throw new Error(`${label} hostname is invalid.`);
  if (!allowPrivate && (isLocalHostname(hostname) ||
      (net.isIP(hostname) ? isBlockedIp(hostname) : !hostname.includes('.')))) {
    throw new Error(`${label} must be a public destination.`);
  }
  const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${label} port is invalid.`);
  }
  const hostPart = net.isIPv6(hostname) ? `[${hostname}]` : hostname;
  const defaultPort = url.protocol === 'https:' ? 443 : 80;
  return `${url.protocol}//${hostPart}${port === defaultPort ? '' : `:${port}`}`;
}

function normalizePorts(value, label) {
  if (value === undefined || value === null) return undefined;
  const list = Array.isArray(value) ? value
    : String(value).split(',').map((v) => v.trim()).filter(Boolean);
  if (!list.length || list.length > 32) throw new Error(`${label} must list 1-32 ports.`);
  const ports = list.map((entry) => {
    const port = Number(entry);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`${label} entries must be ports between 1 and 65535.`);
    }
    return port;
  });
  return [...new Set(ports)].sort((a, b) => a - b);
}

function normalizeOrigins(value, label, options) {
  if (value === undefined || value === null) return undefined;
  const list = Array.isArray(value) ? value
    : String(value).split(',').map((v) => v.trim()).filter(Boolean);
  if (list.length > 200) throw new Error(`${label} must list at most 200 origins.`);
  return [...new Set(list.map((entry) => normalizeOrigin(entry, label, options)))];
}

// Egress profile shape (global, per-server, or per-tenant override):
//   { profile: 'public-https'|'allowlisted',
//     allowedPorts: [443],                 // explicit port allowlist
//     allowedOrigins: ['https://...'],     // exact origins (allowlisted)
//     dynamicAllowedOrigins: ['https://...'], // admin allowlist for dynamic
//     requireDynamicAllowlist: bool }      // product-mode default
// public-https: any public hostname/IP, but only on allowedPorts
// (443 unless the operator explicitly adds ports). allowlisted: the exact
// origin must be listed; its port is then implicitly allowed.
function normalizeEgressProfile(raw = {}, label = 'egress', { allowPrivate = false } = {}) {
  if (raw === null || raw === undefined) raw = {};
  if (typeof raw !== 'object' || Array.isArray(raw)) throw new Error(`${label} must be an object.`);
  const profile = raw.profile || 'public-https';
  if (!['public-https', 'allowlisted'].includes(profile)) {
    throw new Error(`${label}.profile must be public-https or allowlisted.`);
  }
  const allowedOrigins = normalizeOrigins(
    raw.allowedOrigins ?? raw.allowed_origins, `${label}.allowedOrigins`, { allowPrivate }) || [];
  if (profile === 'allowlisted' && allowedOrigins.length === 0) {
    throw new Error(`${label}.allowedOrigins must list at least one exact origin for the allowlisted profile.`);
  }
  return {
    profile,
    allowedPorts: normalizePorts(raw.allowedPorts ?? raw.allowed_ports, `${label}.allowedPorts`) || [443],
    allowedOrigins,
    dynamicAllowedOrigins: normalizeOrigins(
      raw.dynamicAllowedOrigins ?? raw.dynamic_allowed_origins,
      `${label}.dynamicAllowedOrigins`, { allowPrivate }) || [],
    requireDynamicAllowlist: raw.requireDynamicAllowlist ?? raw.require_dynamic_allowlist,
  };
}

function egressFromEnv(env = {}, fileConfig = {}) {
  const raw = { ...(fileConfig.egress || {}) };
  if (env.MCP_BRIDGE_EGRESS_PROFILE) raw.profile = env.MCP_BRIDGE_EGRESS_PROFILE;
  if (env.MCP_BRIDGE_EGRESS_ALLOWED_PORTS) raw.allowedPorts = env.MCP_BRIDGE_EGRESS_ALLOWED_PORTS;
  if (env.MCP_BRIDGE_EGRESS_ALLOWED_ORIGINS) raw.allowedOrigins = env.MCP_BRIDGE_EGRESS_ALLOWED_ORIGINS;
  if (env.MCP_BRIDGE_DYNAMIC_ALLOWED_ORIGINS) {
    raw.dynamicAllowedOrigins = env.MCP_BRIDGE_DYNAMIC_ALLOWED_ORIGINS;
  }
  if (env.MCP_BRIDGE_REQUIRE_DYNAMIC_ALLOWLIST !== undefined) {
    raw.requireDynamicAllowlist =
      ['1', 'true', 'yes', 'on'].includes(String(env.MCP_BRIDGE_REQUIRE_DYNAMIC_ALLOWLIST).toLowerCase());
  }
  return raw;
}

// Decide whether one outbound URL may be attempted under a profile.
// Throws EgressError (403, generic message: the destination is not echoed
// beyond its origin, which the caller already supplied). Returns the
// normalized { hostname, port, origin } used for CONNECT authority, TLS
// SNI/identity and Host, so normalization cannot diverge between the
// policy check and the wire.
function assertEgressAllowed(url, profile, { allowPrivate = false, dynamic = false } = {}) {
  const hostname = normalizeHostname(url.hostname);
  if (!hostname) fail('The destination hostname is invalid.');
  const isHttps = url.protocol === 'https:';
  if (!isHttps && !(allowPrivate && url.protocol === 'http:')) {
    fail('Only HTTPS destinations are allowed.');
  }
  const port = url.port ? Number(url.port) : (isHttps ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fail('The destination port is invalid.');
  }
  const hostPart = net.isIPv6(hostname) ? `[${hostname}]` : hostname;
  const defaultPort = isHttps ? 443 : 80;
  const origin = `${url.protocol}//${hostPart}${port === defaultPort ? '' : `:${port}`}`;
  const effective = profile || normalizeEgressProfile({});
  if (dynamic) {
    // Dynamic allowlist governance applies even in private/dev mode when
    // configured or required; allowPrivate only relaxes destination
    // classification for operator-configured servers.
    const allowlist = effective.dynamicAllowedOrigins || [];
    if (allowlist.length && !allowlist.includes(origin)) {
      fail('Dynamic MCP servers must use an admin-allowlisted exact origin.');
    }
    if (!allowlist.length && effective.requireDynamicAllowlist) {
      fail('Dynamic MCP servers require an admin origin allowlist in this deployment.');
    }
  }
  if (allowPrivate) return { hostname, port, origin };
  if (isLocalHostname(hostname)) fail('Private or local destinations are not allowed.');
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) fail('Private or local destinations are not allowed.');
  } else if (!hostname.includes('.')) {
    // Single-label names resolve through search domains / proxy intranet
    // DNS; never a public destination.
    fail('Private or local destinations are not allowed.');
  }
  if (effective.profile === 'allowlisted') {
    if (!(effective.allowedOrigins || []).includes(origin)) {
      fail('This destination origin is not on the egress allowlist.');
    }
    return { hostname, port, origin };
  }
  if (!(effective.allowedPorts || [443]).includes(port)) {
    fail('This destination port is not on the egress port allowlist.');
  }
  return { hostname, port, origin };
}

// CONNECT authority for the egress proxy: normalized hostname (punycode,
// no trailing dot, bracketed IPv6) + explicit port. The proxy receives
// exactly the authority policy approved; userinfo/path never appear here.
function connectAuthority(hostname, port) {
  const normalized = normalizeHostname(hostname);
  if (!normalized || !Number.isInteger(port) || port < 1 || port > 65535) {
    fail('Invalid CONNECT authority.');
  }
  return `${net.isIPv6(normalized) ? `[${normalized}]` : normalized}:${port}`;
}

module.exports = {
  EgressError, isBlockedIp, isPrivateIp, normalizeHostname, isLocalHostname,
  normalizeOrigin, normalizePorts, normalizeOrigins, normalizeEgressProfile,
  egressFromEnv, assertEgressAllowed, connectAuthority,
};
