import assert from 'node:assert/strict';
import test from 'node:test';
import { createHmac, randomBytes } from 'node:crypto';
import { receiver, report, sign } from '../src/report.js';
import worker from '../src/worker.js';
import { config } from '../src/config.js';

const secret = randomBytes(32).toString('hex');
const env = { TURINGPOT_MCP_URL: 'https://mcp.example/hooks/turingpot', TURINGPOT_WEBHOOK_SECRET: secret };
const event = {
  event: 'possible_ai_agent', session_id: '8f14e45f-ceea-4e6b-9c4f-1a2b3c4d5e6f',
  hostname: 'api.inventory.example', checkpoints: 3, first_seen: '2026-11-26T10:00:00.000Z',
  last_seen: '2026-11-26T10:00:42.000Z', elapsed_ms: 42000, source_ips: ['192.0.2.1'],
  user_agents: ['curl/8.7.1'], ja4: ['t13d1516h2_8daaf6152771_e5627efa2ab1'],
};

test('the signature is HMAC-SHA256 over "<timestamp>.<body>" in hex, as the receiver checks it', async () => {
  const expected = createHmac('sha256', secret).update('1795000000.{"a":1}').digest('hex');
  assert.equal(await sign(secret, '1795000000', '{"a":1}'), expected);
});

test('nothing is sent without an https receiver and a secret of at least 32 characters', () => {
  assert.equal(receiver({}), null);
  assert.equal(receiver({ ...env, TURINGPOT_MCP_URL: 'http://mcp.example/hooks/turingpot' }), null);
  assert.equal(receiver({ ...env, TURINGPOT_WEBHOOK_SECRET: 'short' }), null);
  assert.deepEqual(receiver(env), { url: env.TURINGPOT_MCP_URL, secret });
});

test('a report is signed, carries the event without ja4 and never throws', async () => {
  const sent = [];
  const fetchImpl = async (url, init) => { sent.push({ url, init }); return new Response(null, { status: 202 }); };
  assert.equal(await report(event, receiver(env), { fetchImpl, now: () => 1795000000500 }), true);
  const [{ url, init }] = sent;
  assert.equal(url, env.TURINGPOT_MCP_URL);
  assert.equal(init.headers['x-turingpot-timestamp'], '1795000000');
  const body = JSON.parse(init.body);
  assert.equal(body.ja4, undefined);
  assert.equal(body.session_id, event.session_id);
  const mac = createHmac('sha256', secret).update('1795000000.' + init.body).digest('hex');
  assert.equal(init.headers['x-turingpot-signature'], mac);

  const logs = [];
  const failing = async () => { throw new TypeError('network'); };
  assert.equal(await report(event, receiver(env), { fetchImpl: failing, log: item => logs.push(item) }), false);
  const refused = async () => new Response(null, { status: 401 });
  assert.equal(await report(event, receiver(env), { fetchImpl: refused, log: item => logs.push(item) }), false);
  assert.deepEqual(logs.map(item => item.status ?? item.error), ['TypeError', 401]);
});

test('the Worker hands the report to waitUntil and still answers without a receiver', async () => {
  const waiting = [];
  const ctx = { waitUntil: promise => waiting.push(promise) };
  const original = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, { status: 202 });
  try {
    const response = await worker.fetch(new Request('https://inventory.example' + config.apiPath), env, ctx);
    assert.equal(response.status, 409);
    assert.equal(waiting.length, 0); // no signal on the first page
    const plain = await worker.fetch(new Request('https://inventory.example' + config.apiPath), {}, undefined);
    assert.equal(plain.status, 409);
  } finally {
    globalThis.fetch = original;
  }
});

test('three answers through the Worker send one signed possible_ai_agent report', async () => {
  const { importSecret, unseal } = await import('../src/cursor.js');
  const origin = 'https://inventory.example';
  const waiting = [];
  const sent = [];
  const ctx = { waitUntil: promise => waiting.push(promise) };
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init) => { sent.push({ url, init }); return new Response(null, { status: 202 }); };
  try {
    const keyed = { ...env, TURINGPOT_KEY: secret };
    const key = await importSecret(secret);
    const headers = { 'cf-connecting-ip': '192.0.2.1', 'user-agent': 'agent/1.0' };
    let response = await worker.fetch(new Request(origin + config.apiPath, { headers }), keyed, ctx);
    for (let i = 0; i < 3; i++) {
      const { continuation } = await response.json();
      const state = await unseal(continuation.cursor, key, new URL(origin).host, Date.now());
      response = await worker.fetch(new Request(origin + config.apiPath, {
        method: 'POST', headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({ cursor: continuation.cursor, ...state.answer }),
      }), keyed, ctx);
    }
    await Promise.all(waiting);
    assert.equal(sent.length, 1);
    const body = JSON.parse(sent[0].init.body);
    assert.equal(body.event, 'possible_ai_agent');
    assert.deepEqual(body.source_ips, ['192.0.2.1']);
    assert.equal(body.hostname, 'inventory.example');
    const stamp = sent[0].init.headers['x-turingpot-timestamp'];
    const mac = createHmac('sha256', secret).update(stamp + '.' + sent[0].init.body).digest('hex');
    assert.equal(sent[0].init.headers['x-turingpot-signature'], mac);
  } finally {
    globalThis.fetch = original;
  }
});
