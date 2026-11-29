const assert = require('node:assert/strict');
const test = require('node:test');
const { createServer } = require('../src/server');

async function startServer(options) {
  const server = createServer(options);
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  return {
    server,
    baseUrl: `http://127.0.0.1:${server.address().port}`,
  };
}

test('sets defensive response headers and escapes greeting input', async (t) => {
  const { server, baseUrl } = await startServer();
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const response = await fetch(`${baseUrl}/greeting?name=%3Cscript%3E`);
  const body = await response.text();

  assert.equal(response.status, 200);
  assert.match(body, /&lt;script&gt;/);
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(response.headers.get('x-frame-options'), 'DENY');
  assert.match(response.headers.get('content-security-policy'), /default-src 'none'/);
});

test('rejects oversized greeting input', async (t) => {
  const { server, baseUrl } = await startServer();
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const response = await fetch(`${baseUrl}/greeting?name=${'a'.repeat(41)}`);

  assert.equal(response.status, 400);
});

test('does not authorize admin requests without configured matching credentials', async (t) => {
  const missingConfig = await startServer({ adminToken: '' });
  t.after(() => new Promise((resolve, reject) => {
    missingConfig.server.close((error) => error ? reject(error) : resolve());
  }));

  const unconfiguredResponse = await fetch(`${missingConfig.baseUrl}/admin`, { method: 'POST' });
  assert.equal(unconfiguredResponse.status, 503);

  const configured = await startServer({ adminToken: 'test-only-token' });
  t.after(() => new Promise((resolve, reject) => {
    configured.server.close((error) => error ? reject(error) : resolve());
  }));

  const denied = await fetch(`${configured.baseUrl}/admin`, { method: 'POST' });
  const allowed = await fetch(`${configured.baseUrl}/admin`, {
    method: 'POST',
    headers: { Authorization: 'Bearer test-only-token' },
  });

  assert.equal(denied.status, 401);
  assert.equal(allowed.status, 200);
});
