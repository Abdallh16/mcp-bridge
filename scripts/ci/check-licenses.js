'use strict';
const fs = require('node:fs');
const lock = JSON.parse(fs.readFileSync('package-lock.json', 'utf8'));
const allowed = new Set(['MIT', 'ISC', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0', '0BSD', 'CC0-1.0', 'Unlicense']);
const counts = {};
const rejected = [];
for (const [name, pkg] of Object.entries(lock.packages || {})) {
  if (!name) continue;
  const license = pkg.license || 'MISSING';
  counts[license] = (counts[license] || 0) + 1;
  // SPDX expressions are rejected for manual review rather than guessed.
  if (!allowed.has(license)) rejected.push({ package: name, version: pkg.version || null, license, dev: Boolean(pkg.dev) });
}
const result = { ok: rejected.length === 0, package_count: Object.keys(lock.packages || {}).length - 1,
  license_counts: counts, rejected };
console.log(JSON.stringify(result, null, 2));
if (!result.ok) process.exit(1);
