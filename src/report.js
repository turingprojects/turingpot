// Forward each signal to an external receiver (the Turing MCP's /hooks/turingpot), signed
// with HMAC-SHA256 over "<unix seconds>.<body>" in X-Turingpot-Timestamp and
// X-Turingpot-Signature. Optional: without TURINGPOT_MCP_URL and a TURINGPOT_WEBHOOK_SECRET
// of at least 32 characters nothing is sent and the signal only goes to the log, as before.
// One attempt, no retries: a lost report stays in the log.

const encoder = new TextEncoder();
const minSecret = 32;
const timeoutMs = 5000;

export async function sign(secret, timestamp, body) {
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const mac = await crypto.subtle.sign('HMAC', key, encoder.encode(timestamp + '.' + body));
  return [...new Uint8Array(mac)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

export function receiver(env = {}) {
  const url = env.TURINGPOT_MCP_URL;
  const secret = env.TURINGPOT_WEBHOOK_SECRET;
  if (typeof url !== 'string' || !url.startsWith('https://')) return null;
  if (typeof secret !== 'string' || secret.trim().length < minSecret) return null;
  return { url, secret: secret.trim() };
}

export async function report(event, target, { fetchImpl = fetch, now = Date.now, log = console.log } = {}) {
  // The receiver discards ja4; it is not sent.
  const { ja4: _unused, ...fields } = event;
  const body = JSON.stringify(fields);
  const timestamp = String(Math.floor(now() / 1000));
  try {
    const response = await fetchImpl(target.url, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-turingpot-timestamp': timestamp,
        'x-turingpot-signature': await sign(target.secret, timestamp, body),
      },
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) log({ event: 'report_failed', session_id: event.session_id, status: response.status });
    return response.ok;
  } catch (error) {
    log({ event: 'report_failed', session_id: event.session_id, error: String(error?.name ?? error) });
    return false;
  }
}
