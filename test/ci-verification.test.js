'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const workflow = fs.readFileSync(path.join(root, '.github/workflows/ci.yml'), 'utf8');
const integration = fs.readFileSync(path.join(root, 'scripts/ci/verify-integration.js'), 'utf8');

test('CI workflow is least-privilege, secret-free and SHA-pinned', () => {
  assert.match(workflow, /^permissions: \{\}$/m);
  assert.equal((workflow.match(/contents: read/g) || []).length, 3);
  assert.doesNotMatch(workflow, /contents: write|packages: write|id-token: write|secrets\./);
  assert.doesNotMatch(workflow, /pull_request_target|workflow_run/);
  const uses = [...workflow.matchAll(/uses:\s*([^\s]+)/g)].map((match) => match[1]);
  assert.ok(uses.length >= 8);
  for (const action of uses) assert.match(action, /@[0-9a-f]{40}$/, `${action} is not SHA-pinned`);
  assert.match(workflow, /npm audit --omit=dev --audit-level=high/);
  assert.match(workflow, /push: false/);
  assert.doesNotMatch(workflow, /push: true/);
});

test('integration verification covers real services and failure drills', () => {
  for (const expected of [
    'pg_dump', 'pg_restore', 'redis:7-bookworm', 'postgres:16-bookworm',
    'tenant isolation and token revocation', 'approval workflow',
    'Redis outage', 'PostgreSQL outage', 'graceful shutdown',
    "rpc(base, 'initialize'", "rpc(base, 'tools/list'",
  ]) assert.ok(integration.includes(expected), `missing ${expected}`);
  assert.doesNotMatch(integration, /console\.log\([^\n]*\b(masterKey|pgPassword|canary)\b/);
});
