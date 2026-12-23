/**
 * Tests for the loopback OAuth callback server.
 *
 * v1.0.4 (PST-2026-015): the loopback now accepts POST /cb only. Tokens
 * are delivered via form-urlencoded POST body, not query string. These
 * tests exercise the POST path and assert that the legacy GET path is
 * rejected with a 405.
 */
import net from 'node:net';
import { describe, it, expect } from 'vitest';
import { startLoopbackServer } from '../../src/bin/loopback.js';

function postForm(url: string, params: Record<string, string>): Promise<Response> {
  const body = new URLSearchParams(params).toString();
  return fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
}

describe('loopback server', () => {
  it('resolves with tokens on a valid POST callback', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    const fetchPromise = postForm(handle.redirectUri, {
      state: handle.state,
      access_token: 'eyJ.access',
      refresh_token: 'rrt_test',
      device_id: 'dev_test',
      expires_in: '900',
      scope: 'specs:read dm:write',
    });

    const result = await handle.result;
    await fetchPromise;

    expect(result.accessToken).toBe('eyJ.access');
    expect(result.refreshToken).toBe('rrt_test');
    expect(result.deviceId).toBe('dev_test');
    expect(result.expiresIn).toBe(900);
    expect(result.scope).toBe('specs:read dm:write');
  });

  it('rejects on state mismatch (CSRF protection)', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    const fetchPromise = postForm(handle.redirectUri, {
      state: 'wrong-state-from-attacker',
      access_token: 'attacker_token',
      refresh_token: 'attacker_rrt',
      device_id: 'dev_attacker',
      expires_in: '900',
    });
    await expect(handle.result).rejects.toThrow(/state mismatch/i);
    await fetchPromise;
  });

  it('rejects when the IdP returns an error', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    const fetchPromise = postForm(handle.redirectUri, {
      state: handle.state,
      error: 'access_denied',
      error_description: 'User denied consent',
    });
    await expect(handle.result).rejects.toThrow(/access_denied|denied consent/i);
    await fetchPromise;
  });

  it('rejects when tokens are missing from a valid-state callback', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    const fetchPromise = postForm(handle.redirectUri, {
      state: handle.state,
    });
    await expect(handle.result).rejects.toThrow(/missing tokens/i);
    await fetchPromise;
  });

  it('returns 405 for GET /cb (legacy query-string delivery is blocked)', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    // PST-2026-015: previously GET /cb?access_token=... was the callback.
    // Now it must be rejected — tokens in query strings land in history
    // and Referer headers.
    const url = new URL(handle.redirectUri);
    url.searchParams.set('state', handle.state);
    url.searchParams.set('access_token', 'should-not-work');
    url.searchParams.set('refresh_token', 'should-not-work');
    url.searchParams.set('device_id', 'should-not-work');
    url.searchParams.set('expires_in', '900');
    const res = await fetch(url.toString());
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toBe('POST');
    handle.close();
  });

  it('rejects non-form POST content types', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    const res = await fetch(handle.redirectUri, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ state: handle.state, access_token: 'x' }),
    });
    expect(res.status).toBe(415);
    handle.close();
  });

  it('returns 404 for non-/cb paths', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 5000 });
    const url = new URL(handle.redirectUri.replace('/cb', '/favicon.ico'));
    const res = await fetch(url.toString());
    expect(res.status).toBe(404);
    handle.close();
  });

  it('times out if no callback arrives', async () => {
    const handle = await startLoopbackServer({ timeoutMs: 200 });
    await expect(handle.result).rejects.toThrow(/timed out/i);
  });

  it('closes spare browser connections, so login can exit', async () => {
    const handle = await startLoopbackServer();
    handle.result.catch(() => {});
    const { port } = new URL(handle.redirectUri);
    const spare = net.connect(Number(port), '127.0.0.1');
    spare.on('error', () => {});
    await new Promise(r => spare.once('connect', r));

    const closed = new Promise(r => spare.once('close', () => r('closed')));
    handle.close();
    expect(await Promise.race([closed, new Promise(r => setTimeout(() => r('still open'), 1500))])).toBe('closed');
  });
});
