#!/usr/bin/env node
'use strict';
// Stage 8 local security release gate: dependency/license/integrity scan
// from the committed lockfile, a deterministic CycloneDX SBOM, and a
// secret scan of the repository tree. No network: `npm audit` needs the
// registry audit endpoint, which this environment's registry policy
// denies (403 policy_denied) — that limit is reported, not hidden, and
// the lockfile checks below are what can be verified offline.
//
// Usage:
//   node scripts/security-scan.js [--json] [--sbom FILE] [--root DIR]
// Exit code 1 when any finding is present.
const fs = require('node:fs');
const path = require('node:path');

const PERMISSIVE_LICENSES = new Set([
  'MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0',
  '0BSD', 'Unlicense', 'CC0-1.0',
]);

function packageNameFromPath(lockPath) {
  const parts = lockPath.split('/node_modules/');
  return parts[parts.length - 1];
}

function scanDependencies(root) {
  const findings = [];
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  if (lock.lockfileVersion !== 3) {
    findings.push({ kind: 'lockfile', detail: `lockfileVersion ${lock.lockfileVersion}, expected 3` });
  }
  for (const [name, range] of Object.entries(pkg.dependencies || {})) {
    if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(range)) {
      findings.push({ kind: 'unpinned-dependency', detail: `${name}@${range} is not exact-pinned` });
    }
  }
  const components = [];
  const licenses = {};
  let production = 0;
  let development = 0;
  for (const [lockPath, meta] of Object.entries(lock.packages || {})) {
    if (!lockPath) continue;
    const name = packageNameFromPath(lockPath);
    const dev = Boolean(meta.dev);
    if (dev) development += 1; else production += 1;
    licenses[meta.license || 'MISSING'] =
      (licenses[meta.license || 'MISSING'] || 0) + 1;
    if (!meta.license || !PERMISSIVE_LICENSES.has(meta.license)) {
      findings.push({ kind: 'license-review',
        detail: `${name}@${meta.version} license ${meta.license || 'MISSING'} is not on the permissive allowlist` });
    }
    if (!meta.integrity || !String(meta.integrity).startsWith('sha512-')) {
      findings.push({ kind: 'integrity',
        detail: `${name}@${meta.version} has no sha512 integrity in the lockfile` });
    }
    if (meta.resolved && !String(meta.resolved).startsWith('https://registry.npmjs.org/')) {
      findings.push({ kind: 'registry',
        detail: `${name}@${meta.version} resolves outside registry.npmjs.org` });
    }
    if (meta.hasInstallScript) {
      findings.push({ kind: 'install-script',
        detail: `${name}@${meta.version} declares an install script (review required)` });
    }
    components.push({ name, version: meta.version, license: meta.license,
      dev, integrity: meta.integrity, resolved: meta.resolved });
  }
  // Nested duplicates of the same name@version collapse to one SBOM
  // component; a production copy wins over a development copy.
  const deduped = new Map();
  for (const component of components) {
    const key = `${component.name}@${component.version}`;
    const existing = deduped.get(key);
    if (!existing || (existing.dev && !component.dev)) deduped.set(key, component);
  }
  components.length = 0;
  components.push(...deduped.values());
  components.sort((a, b) =>
    `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`));
  return { findings, components, licenses, production, development,
    name: pkg.name, version: pkg.version, license: pkg.license };
}

function buildSbom(scan) {
  const purl = (name, version) =>
    `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}@${version}`;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      tools: [{ vendor: 'mcp-bridge', name: 'security-scan', version: '1' }],
      component: {
        type: 'application', name: scan.name, version: scan.version,
        licenses: [{ license: { id: scan.license } }],
        purl: purl(scan.name, scan.version),
      },
    },
    components: scan.components.map((component) => ({
      type: 'library',
      name: component.name,
      version: component.version,
      scope: component.dev ? 'optional' : 'required',
      licenses: component.license
        ? [{ license: { id: component.license } }] : [],
      hashes: component.integrity ? [{
        alg: 'SHA-512',
        content: Buffer.from(
          String(component.integrity).replace(/^sha512-/, ''), 'base64')
          .toString('hex'),
      }] : [],
      purl: purl(component.name, component.version),
      properties: [{ name: 'mcp-bridge:dev', value: String(component.dev) }],
      ...(component.resolved ? {
        externalReferences: [{ type: 'distribution', url: component.resolved }],
      } : {}),
    })),
  };
}

// High-confidence secret shapes apply everywhere, including tests: a real
// key pasted into a fixture is still a leaked key.
const HIGH_CONFIDENCE = [
  ['private-key', /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/],
  ['aws-access-key', /\bAKIA[0-9A-Z]{16}\b/],
  ['github-token', /\bgh[pousr]_[A-Za-z0-9_]{30,}\b/],
  ['github-pat', /\bgithub_pat_[A-Za-z0-9_]{30,}\b/],
  ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
  ['openai-style-key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/],
  ['google-api-key', /\bAIza[0-9A-Za-z_-]{35}\b/],
];
const PLACEHOLDER = /(replace-with|example|canary|test|localhost|USER:PASSWORD|changeme|placeholder|redacted|your-|xxxx|<[^>]+>)/i;

function scanSecrets(root) {
  const findings = [];
  const skipDirs = new Set(['node_modules', '.git']);
  const textExt = new Set(['.js', '.json', '.md', '.yml', '.yaml', '.toml',
    '.env', '.example', '.txt', '.sh', '']);
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      const rel = path.relative(root, full);
      if (entry.isDirectory()) { walk(full); continue; }
      if (entry.name === '.env' || entry.name === '.env.local' ||
          entry.name === 'mcp-bridge.config.json' ||
          /\.(pem|key|p12|pfx)$/.test(entry.name)) {
        findings.push({ kind: 'secret-file', detail: `${rel} must not be in the repository tree` });
        continue;
      }
      if (entry.name === 'package-lock.json') continue;
      if (!textExt.has(path.extname(entry.name)) &&
          !entry.name.startsWith('.env')) continue;
      let text;
      try { text = fs.readFileSync(full, 'utf8'); } catch { continue; }
      if (text.length > 2 * 1024 * 1024) continue;
      const lines = text.split(/\r?\n/);
      lines.forEach((line, index) => {
        for (const [kind, pattern] of HIGH_CONFIDENCE) {
          if (pattern.test(line) && !PLACEHOLDER.test(line)) {
            findings.push({ kind, detail: `${rel}:${index + 1}` });
          }
        }
        const dbUrl = /(?:postgres(?:ql)?|rediss?):\/\/[^\s/@:'"]+:([^\s/@'"]+)@([^\s/@:'"]+)/.exec(line);
        if (dbUrl && !PLACEHOLDER.test(line) &&
            !['localhost', '127.0.0.1', 'HOST'].includes(dbUrl[2])) {
          findings.push({ kind: 'database-url-password', detail: `${rel}:${index + 1}` });
        }
        // Generic assignment scan outside tests/fixtures and examples.
        const isFixture = rel.startsWith(`test${path.sep}`) ||
          rel.includes('.example') || rel.startsWith(`examples${path.sep}`);
        if (!isFixture) {
          const assign = /\b(?:token|secret|password|api[_-]?key|client_secret)\b["']?\s*[:=]\s*["']([^"']{20,})["']/i
            .exec(line);
          if (assign && !PLACEHOLDER.test(assign[1]) &&
              !/process\.env|randomBytes|randomUUID/.test(line)) {
            findings.push({ kind: 'hardcoded-secret', detail: `${rel}:${index + 1}` });
          }
        }
      });
    }
  };
  walk(root);
  return findings;
}

function runScan(root) {
  const dependencies = scanDependencies(root);
  const secretFindings = scanSecrets(root);
  const findings = [...dependencies.findings, ...secretFindings];
  return {
    ok: findings.length === 0,
    package: { name: dependencies.name, version: dependencies.version,
      license: dependencies.license },
    dependencies: {
      production: dependencies.production,
      development: dependencies.development,
      licenses: dependencies.licenses,
    },
    findings,
    npm_audit: 'not run: registry audit endpoint denied by policy in this ' +
      'environment (403 policy_denied); run `npm audit` where the endpoint ' +
      'is reachable before a public release claim',
    sbom: buildSbom(dependencies),
  };
}

function main(argv = process.argv.slice(2)) {
  const rootArg = argv.indexOf('--root');
  const root = rootArg >= 0 ? path.resolve(argv[rootArg + 1])
    : path.resolve(__dirname, '..');
  const result = runScan(root);
  const sbomArg = argv.indexOf('--sbom');
  if (sbomArg >= 0) {
    fs.writeFileSync(path.resolve(argv[sbomArg + 1]),
      JSON.stringify(result.sbom, null, 2) + '\n');
  }
  const { sbom, ...report } = result;
  if (argv.includes('--json')) {
    console.log(JSON.stringify({ ...report,
      sbom_components: sbom.components.length }, null, 2));
  } else {
    console.log(`security-scan ${report.package.name}@${report.package.version} ` +
      `(license ${report.package.license})`);
    console.log(`dependencies: ${report.dependencies.production} production, ` +
      `${report.dependencies.development} development`);
    console.log(`licenses: ${JSON.stringify(report.dependencies.licenses)}`);
    console.log(`sbom: CycloneDX 1.5, ${sbom.components.length} components` +
      (sbomArg >= 0 ? ` written to ${argv[sbomArg + 1]}` : ' (use --sbom FILE)'));
    console.log(`npm audit: ${report.npm_audit}`);
    if (report.findings.length) {
      for (const finding of report.findings) {
        console.log(`FINDING ${finding.kind}: ${finding.detail}`);
      }
    } else {
      console.log('findings: none');
    }
  }
  process.exitCode = result.ok ? 0 : 1;
  return result;
}

if (require.main === module) main();
module.exports = { scanDependencies, scanSecrets, buildSbom, runScan, main };
