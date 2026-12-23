/**
 * Loopback HTTP server for the OAuth desktop flow (RFC 8252 §7.3).
 *
 * The pattern, copied from `gh auth login --web` and every well-behaved
 * desktop OAuth client:
 *
 *   1. CLI starts a tiny HTTP server on 127.0.0.1:0 (kernel picks free port).
 *   2. CLI opens the user's browser to
 *        https://server/cli/authorize?redirect_uri=http://127.0.0.1:NNN/cb&state=<random>
 *   3. User signs in via Google/GitHub on the server.
 *   4. Server redirects the browser to http://127.0.0.1:NNN/cb?access_token=...&...
 *   5. Loopback receives the redirect, validates `state`, returns a "you can
 *      close this tab" page, then shuts itself down.
 *
 * The state parameter is the only thing standing between us and a CSRF where
 * a malicious page would redirect the user to the loopback URL with attacker-
 * chosen tokens. We mint it locally, embed it in the auth URL, and require
 * an exact match on the callback.
 *
 * Single-shot: the server handles exactly one request and then closes. The
 * 5-minute timeout is generous (typical flow is ~15 seconds).
 */

import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { AddressInfo } from 'node:net';

const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;

export interface LoopbackResult {
  accessToken: string;
  refreshToken: string;
  deviceId: string;
  expiresIn: number;
  scope: string;
}

export interface LoopbackHandle {
  /** The full redirect URI to pass to the server (e.g. http://127.0.0.1:54321/cb). */
  redirectUri: string;
  /** Random state value the server must echo back. */
  state: string;
  /** Promise that resolves with the OAuth result, or rejects on timeout/error. */
  result: Promise<LoopbackResult>;
  /** Manually shut down (e.g. on Ctrl-C). */
  close(): void;
}

/**
 * Start a single-shot loopback HTTP server. Returns immediately with the
 * redirect URI to embed in the auth URL and a promise that resolves when the
 * server receives the OAuth callback.
 */
export function startLoopbackServer(opts?: { timeoutMs?: number }): Promise<LoopbackHandle> {
  const timeoutMs = opts?.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const state = randomBytes(24).toString('base64url');

  return new Promise((resolveHandle, rejectHandle) => {
    let resolveResult: (r: LoopbackResult) => void;
    let rejectResult: (e: Error) => void;
    const result = new Promise<LoopbackResult>((res, rej) => {
      resolveResult = res;
      rejectResult = rej;
    });

    const server = http.createServer((req, res) => {
      // Only accept POST /cb. PST-2026-015: the previous GET /cb path
      // delivered tokens via redirect query string, which landed them in
      // browser history, Referer headers, and access logs. The server
      // now serves a form-post page that auto-submits to POST /cb with
      // tokens in the form body. A leaked redirect URL can no longer
      // carry tokens.
      if (!req.url) {
        res.writeHead(404).end();
        return;
      }
      const url = new URL(req.url, `http://127.0.0.1`);
      if (url.pathname !== '/cb') {
        res.writeHead(404).end('Not found');
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { 'Allow': 'POST', 'Content-Type': 'text/plain' });
        res.end('Method Not Allowed');
        return;
      }
      // Content-Type must be form-urlencoded; reject anything else so an
      // accidental GET-style query submission (or a JSON body from a
      // curious tool) can't be confused for a real OAuth callback.
      const ct = (req.headers['content-type'] || '').toLowerCase();
      if (!ct.includes('application/x-www-form-urlencoded')) {
        res.writeHead(415, { 'Content-Type': 'text/plain' });
        res.end('Unsupported Media Type');
        return;
      }

      // Parse the form body. Cap at 8 KB — a legitimate OAuth payload is
      // ~1 KB; anything above that is suspicious.
      const chunks: Buffer[] = [];
      let size = 0;
      const MAX = 8 * 1024;
      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX) {
          res.writeHead(413, { 'Content-Type': 'text/plain' });
          res.end('Payload too large');
          req.destroy();
          rejectResult(new Error('Loopback callback payload too large'));
          cleanup();
          return;
        }
        chunks.push(chunk);
      });
      req.on('end', () => {
        if (closed) return;
        const body = Buffer.concat(chunks).toString('utf-8');
        const params = new URLSearchParams(body);

        // Validate state.
        const presentedState = params.get('state');
        if (presentedState !== state) {
          res.writeHead(400, { 'Content-Type': 'text/html' });
          res.end('<h2>State mismatch.</h2><p>This may indicate a CSRF attempt. Please retry <code>getriff login</code>.</p>');
          rejectResult(new Error('Loopback state mismatch'));
          cleanup();
          return;
        }

        // Surface server-reported errors.
        const oauthError = params.get('error');
        if (oauthError) {
          const desc = params.get('error_description') ?? oauthError;
          res.writeHead(400, { 'Content-Type': 'text/html' });
          res.end(`<h2>Sign-in failed.</h2><p>${escapeHtml(desc)}</p><p>You can close this tab and re-run <code>getriff login</code>.</p>`);
          rejectResult(new Error(`OAuth error: ${oauthError} — ${desc}`));
          cleanup();
          return;
        }

        // Extract tokens.
        const accessToken = params.get('access_token');
        const refreshToken = params.get('refresh_token');
        const deviceId = params.get('device_id');
        const expiresInStr = params.get('expires_in');
        const scope = params.get('scope') ?? '';

        if (!accessToken || !refreshToken || !deviceId || !expiresInStr) {
          res.writeHead(400, { 'Content-Type': 'text/html' });
          res.end('<h2>Missing tokens in callback.</h2><p>The server did not return all expected fields. Please retry.</p>');
          rejectResult(new Error('Loopback callback missing tokens'));
          cleanup();
          return;
        }

        // Success page. Auto-closes after 2s for less friction.
        res.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' });
        res.end(`<!DOCTYPE html><html><head><meta charset="utf-8"><title>Riff: signed in</title>
<style>body{font-family:system-ui;text-align:center;padding:60px;color:#333}h2{margin:0 0 12px}</style>
</head><body>
<h2>You're signed in to Riff.</h2>
<p>You can close this tab and return to your terminal.</p>
<script>setTimeout(function(){window.close()},2000)</script>
</body></html>`);

        resolveResult({
          accessToken,
          refreshToken,
          deviceId,
          expiresIn: parseInt(expiresInStr, 10),
          scope,
        });
        cleanup();
      });
      req.on('error', (err) => {
        if (!closed) {
          rejectResult(err);
          cleanup();
        }
      });
    });

    let closed = false;
    let timeoutHandle: NodeJS.Timeout | null = null;

    function cleanup() {
      if (closed) return;
      closed = true;
      if (timeoutHandle) clearTimeout(timeoutHandle);
      // Close after a short delay to ensure the response actually flushes.
      setTimeout(() => {
        server.close();
        // Browsers open spare connections and never use them; close() alone
        // waits for those, which left `getriff login` hanging after "Done".
        server.closeAllConnections();
      }, 100);
    }

    server.on('error', (err) => {
      if (!closed) {
        rejectResult(err);
        cleanup();
      }
    });

    timeoutHandle = setTimeout(() => {
      if (!closed) {
        rejectResult(new Error(`Loopback server timed out after ${timeoutMs / 1000}s waiting for sign-in`));
        cleanup();
      }
    }, timeoutMs);
    timeoutHandle.unref();

    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as AddressInfo;
      const redirectUri = `http://127.0.0.1:${addr.port}/cb`;
      resolveHandle({
        redirectUri,
        state,
        result,
        close: cleanup,
      });
    });
  });
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
