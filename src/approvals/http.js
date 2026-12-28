'use strict';
// Built-in authenticated approval web channel. The agent's API token is not
// ambient browser authority: a human exchanges a dedicated approvals:decide
// token once for an HttpOnly SameSite=Strict cookie session, and every
// decision POST additionally requires the per-session CSRF token plus a
// same-origin Origin check when the browser sends one.
const COOKIE_NAME = 'mcp_bridge_approval';

const APPROVAL_PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcp-bridge approvals</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:56rem;padding:0 1rem;line-height:1.45}
.card{border:1px solid #8884;border-radius:.5rem;padding:1rem;margin:1rem 0}
pre{white-space:pre-wrap;word-break:break-word;background:#8882;padding:.75rem;border-radius:.375rem}
button{margin-right:.5rem;padding:.45rem 1rem;cursor:pointer}
input{padding:.45rem;width:min(34rem,90%)}
.muted{opacity:.75}.danger{font-weight:700}
</style></head><body>
<h1>mcp-bridge approvals</h1>
<p class="muted">Sign in with a dedicated API token that has the
<code>approvals:decide</code> scope. The token is exchanged for a short-lived
HttpOnly cookie session and is not stored by this page. The token that
requested a write can never decide it.</p>
<div id="login">
<label>Approver token <input id="token" type="password" autocomplete="off"></label>
<button id="signin" type="button">Sign in</button>
</div>
<p id="status" role="status"></p>
<div id="list"></div>
<script>
'use strict';
let csrf = null;
const statusEl = document.getElementById('status');
const listEl = document.getElementById('list');
function setStatus(text) { statusEl.textContent = text; }
async function api(path, options) {
  const res = await fetch(path, Object.assign({ credentials: 'same-origin',
    headers: { 'content-type': 'application/json' } }, options || {}));
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((body.error && body.error.message) || ('HTTP ' + res.status));
  return body;
}
function el(tag, text) { const n = document.createElement(tag); n.textContent = text; return n; }
async function refresh() {
  const data = await api('/approvals/api/approvals?status=pending');
  listEl.replaceChildren();
  if (!data.approvals.length) { listEl.append(el('p', 'No pending approvals.')); return; }
  for (const a of data.approvals) {
    const card = document.createElement('div'); card.className = 'card';
    const title = el('h2', a.server_id + ' / ' + a.tool_name + ' (' + a.classification + ')');
    if (a.classification === 'destructive') title.className = 'danger';
    card.append(title);
    card.append(el('p', 'Origin: ' + (a.server_origin || 'unknown') +
      ' · Requester: ' + a.requester_user_id +
      ' · Approvals: ' + a.approvals_received + '/' + a.required_approvals +
      ' · Expires: ' + a.expires_at));
    card.append(el('p', 'Arguments digest: ' + a.arguments_digest +
      ' · Catalog digest: ' + a.catalog_digest + ' · Policy version: ' + a.policy_version));
    const pre = el('pre', JSON.stringify(a.argument_summary, null, 2)); card.append(pre);
    for (const decision of ['approve', 'deny']) {
      const button = el('button', decision === 'approve' ? 'Approve' : 'Deny');
      button.type = 'button';
      button.addEventListener('click', async () => {
        button.disabled = true;
        try {
          const result = await api('/approvals/api/approvals/' + encodeURIComponent(a.id) + '/decide', {
            method: 'POST',
            headers: { 'content-type': 'application/json', 'x-csrf-token': csrf },
            body: JSON.stringify({ decision }),
          });
          setStatus('Approval ' + result.approval.status + ' (' +
            result.approval.approvals_received + '/' + result.approval.required_approvals + ').');
          await refresh();
        } catch (error) { setStatus(error.message); button.disabled = false; }
      });
      card.append(button);
    }
    listEl.append(card);
  }
}
document.getElementById('signin').addEventListener('click', async () => {
  const input = document.getElementById('token');
  try {
    const session = await api('/approvals/session', { method: 'POST',
      body: JSON.stringify({ token: input.value }) });
    input.value = '';
    csrf = session.csrf_token;
    document.getElementById('login').remove();
    setStatus('Signed in until ' + session.expires_at + '.');
    await refresh();
  } catch (error) { setStatus(error.message); }
});
</script></body></html>`;

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const index = part.indexOf('=');
    if (index <= 0) continue;
    const name = part.slice(0, index).trim();
    if (name) out[name] = decodeURIComponent(part.slice(index + 1).trim());
  }
  return out;
}
function assertSameOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return; // CSRF token + SameSite=Strict still apply
  let originHost;
  try { originHost = new URL(origin).host; } catch { originHost = null; }
  if (!originHost || originHost !== req.headers.host) {
    const error = new Error('Cross-origin approval requests are rejected.');
    error.type = 'CSRF_FAILED'; error.status = 403;
    throw error;
  }
}
function sessionCookie(value, { secure = false, maxAgeSeconds = 1800 } = {}) {
  return `${COOKIE_NAME}=${encodeURIComponent(value)}; Path=/approvals; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure ? '; Secure' : ''}`;
}
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
};
module.exports = { APPROVAL_PAGE, PAGE_HEADERS, COOKIE_NAME, parseCookies, assertSameOrigin, sessionCookie };
