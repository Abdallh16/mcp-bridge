'use strict';
// Stage 7: OpenAPI 3.1 description of the versioned Admin API. The route
// table below is the contract; test/dx.test.js asserts every documented
// path exists in the router and vice versa for the core resources, so the
// document cannot silently drift from the implementation.
const ADMIN_API_VERSION = 'v1';
const DEPRECATIONS = [
  {
    surface: 'legacy MCP methods connect_mcp/discover_mcp_tools/call_mcp_tool/mcp_status/disconnect_mcp',
    status: 'deprecated',
    replacement: 'standard MCP tools/list + tools/call meta-tools (list_servers/search_tools/describe_tool/call_tool)',
    sunset: 'not before the next major gateway release; see docs/RELEASE.md',
  },
  {
    surface: 'confirm_write argument on call_tool',
    status: 'deprecated-no-op',
    replacement: 'human approval workflow (approval_id + approval_nonce)',
    sunset: 'kept as a no-op for client compatibility; never authorizes a write',
  },
  {
    surface: 'writePolicy "confirm" in grants/config',
    status: 'deprecated-alias',
    replacement: 'write_policy "require_approval"',
    sunset: 'alias normalized on write; removal not before the next major release',
  },
];

const ref = (name) => ({ $ref: `#/components/schemas/${name}` });
const ok = (schema) => ({ description: 'OK', content: { 'application/json': { schema } } });
const errors = {
  400: ok(ref('Error')), 401: ok(ref('Error')), 403: ok(ref('Error')),
  404: ok(ref('Error')), 409: ok(ref('Error')), 412: ok(ref('Error')),
  422: ok(ref('Error')), 429: ok(ref('Error')),
};
const paginationParams = [
  { name: 'limit', in: 'query', schema: { type: 'integer', minimum: 1, maximum: 200, default: 100 },
    description: 'Page size. Lists return the first page plus a pagination block.' },
  { name: 'cursor', in: 'query', schema: { type: 'string' },
    description: 'Opaque next_cursor from the previous page of the same list/filter.' },
];
const idempotencyParam = {
  name: 'Idempotency-Key', in: 'header', required: false,
  schema: { type: 'string', maxLength: 200 },
  description: 'Safe-retry key for mutations. Replays the stored response for the same key+request; ' +
    'a different request with the same key is 422. Refused on secret-issuing endpoints.',
};
const ifMatchParam = {
  name: 'If-Match', in: 'header', required: false, schema: { type: 'string' },
  description: 'Strong ETag from a prior GET of the resource. Mismatch is 412 and nothing is written.',
};
const body = (schema) => ({ required: true, content: { 'application/json': { schema } } });
const listOf = (key, item) => ({
  type: 'object', required: [key, 'pagination'],
  properties: { [key]: { type: 'array', items: item }, pagination: ref('Pagination') },
});
const op = (summary, extra = {}) => ({ summary, responses: { 200: ok(ref('Object')), ...errors }, ...extra });

function buildOpenApi({ gatewayVersion = null } = {}) {
  const paths = {
    '/api/v1/openapi.json': { get: op('This OpenAPI document (authenticated)') },
    '/api/v1/version': { get: op('API/gateway/schema versions and deprecations') },
    '/api/v1/me': { get: op('Authenticated principal') },
    '/api/v1/organizations': {
      get: op('List organizations visible to the principal',
        { parameters: paginationParams, responses: { 200: ok(listOf('organizations', ref('Object'))), ...errors } }),
      post: op('Create organization (secret-issuing: returns owner token once)',
        { requestBody: body(ref('Object')), responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/users': {
      get: op('List tenant users', { parameters: paginationParams,
        responses: { 200: ok(listOf('users', ref('Object'))), ...errors } }),
      post: op('Create user', { parameters: [idempotencyParam], requestBody: body(ref('Object')),
        responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/users/{id}': {
      patch: op('Update membership role/status (If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/users/{id}/disable': { post: op('Disable membership', { parameters: [idempotencyParam] }) },
    '/api/v1/users/{id}/enable': { post: op('Enable membership', { parameters: [idempotencyParam] }) },
    '/api/v1/tokens': {
      get: op('List API tokens (metadata only, never hashes or plaintext)',
        { parameters: [...paginationParams,
          { name: 'user_id', in: 'query', schema: { type: 'string', format: 'uuid' } }],
        responses: { 200: ok(listOf('tokens', ref('Object'))), ...errors } }),
      post: op('Create API token (secret-issuing: plaintext shown once, Idempotency-Key refused)',
        { requestBody: body(ref('Object')), responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/tokens/{id}': {
      delete: op('Revoke API token', { parameters: [idempotencyParam] }),
    },
    '/api/v1/tokens/{id}/rotate': {
      post: op('Rotate API token (secret-issuing)', { requestBody: body(ref('Object')),
        responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/tokens/{id}/revoke': { post: op('Revoke API token', { parameters: [idempotencyParam] }) },
    '/api/v1/servers': {
      get: op('Configured upstream servers (sanitized: no header values or secrets)',
        { parameters: paginationParams,
          responses: { 200: ok(listOf('servers', ref('Object'))), ...errors } }),
    },
    '/api/v1/server-grants': {
      get: op('List server grants', { parameters: paginationParams,
        responses: { 200: ok(listOf('grants', ref('Object'))), ...errors } }),
      post: op('Create/replace a server grant (If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')),
          responses: { 201: ok(ref('Object')), ...errors } }),
      delete: op('Delete a server grant', { parameters: [idempotencyParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/tool-classifications': {
      get: op('List operator tool classifications',
        { parameters: [...paginationParams,
          { name: 'server_id', in: 'query', schema: { type: 'string' } }],
        responses: { 200: ok(listOf('classifications', ref('Object'))), ...errors } }),
      post: op('Classify a tool (bound to catalog_digest; If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')),
          responses: { 201: ok(ref('Object')), ...errors } }),
      delete: op('Delete a classification', { parameters: [idempotencyParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/approvals': {
      get: op('List approvals', { parameters: [...paginationParams,
        { name: 'status', in: 'query', schema: { type: 'string' } }],
      responses: { 200: ok(listOf('approvals', ref('Object'))), ...errors } }),
    },
    '/api/v1/approvals/{id}': { get: op('Get one approval') },
    '/api/v1/approvals/{id}/decide': {
      post: op('Approve or deny (requester can never self-approve)',
        { parameters: [idempotencyParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/approvals/{id}/cancel': { post: op('Cancel a pending approval', { parameters: [idempotencyParam] }) },
    '/api/v1/executions': {
      get: op('List execution records', { parameters: paginationParams,
        responses: { 200: ok(listOf('executions', ref('Object'))), ...errors } }),
    },
    '/api/v1/oauth-clients': {
      get: op('List gateway OAuth clients (no secrets)',
        { parameters: paginationParams,
          responses: { 200: ok(listOf('clients', ref('Object'))), ...errors } }),
      post: op('Create OAuth client (secret-issuing for confidential clients)',
        { requestBody: body(ref('Object')), responses: { 201: ok(ref('Object')), ...errors } }),
      delete: undefined,
    },
    '/api/v1/oauth-clients/{id}': { delete: op('Delete OAuth client', { parameters: [idempotencyParam] }) },
    '/api/v1/oauth/revoked-tokens': {
      post: op('Denylist an external IdP token', { parameters: [idempotencyParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/external-identities': {
      get: op('List external identity mappings', { parameters: paginationParams,
        responses: { 200: ok(listOf('external_identities', ref('Object'))), ...errors } }),
      post: op('Map an external identity to a tenant user',
        { parameters: [idempotencyParam], requestBody: body(ref('Object')),
          responses: { 201: ok(ref('Object')), ...errors } }),
      delete: op('Delete an external identity mapping',
        { parameters: [idempotencyParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/upstream-credentials': {
      get: op('List upstream credentials (metadata only)',
        { parameters: paginationParams,
          responses: { 200: ok(listOf('credentials', ref('Object'))), ...errors } }),
      post: op('Create upstream credential (secret-issuing path)',
        { requestBody: body(ref('Object')), responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/upstream-credentials/{id}': {
      delete: op('Revoke upstream credential', { parameters: [idempotencyParam] }),
    },
    '/api/v1/upstream-credentials/{id}/revoke': {
      post: op('Revoke upstream credential', { parameters: [idempotencyParam] }),
    },
    '/api/v1/quotas': {
      get: op('Tenant quota profile and current usage (ETag over the profile)'),
      put: op('Replace tenant quota profile (If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')) }),
      post: op('Replace tenant quota profile (If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/egress-profile': {
      get: op('Tenant egress profile (ETag supported)'),
      put: op('Replace tenant egress profile (If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')) }),
      post: op('Replace tenant egress profile (If-Match supported)',
        { parameters: [idempotencyParam, ifMatchParam], requestBody: body(ref('Object')) }),
    },
    '/api/v1/audit/verify': { get: op('Verify the audit hash chain') },
    '/api/v1/audit/checkpoints': {
      get: op('List signed audit checkpoints', { parameters: paginationParams,
        responses: { 200: ok(listOf('checkpoints', ref('Object'))), ...errors } }),
      post: op('Create a signed audit checkpoint', { parameters: [idempotencyParam],
        responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/audit/export': { get: op('Tenant-scoped audit export') },
    '/api/v1/jobs': {
      get: op('List tenant background jobs', { parameters: [...paginationParams,
        { name: 'status', in: 'query', schema: { type: 'string' } }],
      responses: { 200: ok(listOf('jobs', ref('Object'))), ...errors } }),
      post: op('Enqueue a tenant job (audit.checkpoint | quota.cleanup)',
        { parameters: [idempotencyParam], requestBody: body(ref('Object')),
          responses: { 201: ok(ref('Object')), ...errors } }),
    },
    '/api/v1/export': {
      get: op('Export tenant configuration bundle (never contains secrets)'),
    },
    '/api/v1/data-export': {
      get: op('Export full tenant data (metadata only; never secrets or hashes; tenant admin)'),
    },
    '/api/v1/import': {
      post: op('Import a configuration bundle into this tenant (?dry_run=1 validates and plans only)',
        { parameters: [idempotencyParam,
          { name: 'dry_run', in: 'query', schema: { type: 'string', enum: ['0', '1'] } }],
        requestBody: body(ref('Object')) }),
    },
  };
  for (const pathItem of Object.values(paths)) {
    for (const [method, operation] of Object.entries(pathItem)) {
      if (!operation) { delete pathItem[method]; continue; }
      operation.operationId = operation.summary.toLowerCase()
        .replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 80);
      operation.security = [{ bearerAuth: [] }];
    }
  }
  return {
    openapi: '3.1.0',
    info: {
      title: 'mcp-bridge Admin API',
      version: ADMIN_API_VERSION,
      description: 'Tenant-scoped control plane. Authenticate with a database API token ' +
        '(admin scopes per resource) or a gateway OAuth access token. IDs from another ' +
        'tenant resolve to 404. Lists paginate with limit/cursor; mutations accept ' +
        'Idempotency-Key (except secret-issuing endpoints) and selected resources ' +
        'support ETag/If-Match optimistic concurrency.',
      'x-gateway-version': gatewayVersion,
    },
    servers: [{ url: '/', description: 'This gateway deployment' }],
    paths,
    components: {
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer',
          description: 'Database API token (mb_...) or gateway OAuth access token.' },
      },
      schemas: {
        Object: { type: 'object', additionalProperties: true },
        Error: {
          type: 'object', required: ['error'],
          properties: { error: { type: 'object', required: ['type', 'message'],
            properties: { type: { type: 'string' }, message: { type: 'string' } } } },
        },
        Pagination: {
          type: 'object', required: ['limit', 'count', 'total', 'next_cursor'],
          properties: {
            limit: { type: 'integer' }, count: { type: 'integer' },
            total: { type: 'integer' },
            next_cursor: { type: ['string', 'null'] },
          },
        },
      },
    },
  };
}
module.exports = { buildOpenApi, ADMIN_API_VERSION, DEPRECATIONS };
