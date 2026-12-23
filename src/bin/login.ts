/**
 * `getriff login [server]` — the only sign-in command in v1.
 *
 * Tries the desktop loopback flow (RFC 8252 §7.3) first; falls back to the
 * device authorization grant (RFC 8628) for headless environments. Either
 * path lands a refresh token in the per-host keystore at
 * ~/.riff/keys/{host}/credentials.json.
 *
 * After tokens are stored, detected agents (Claude Code, Claude Desktop,
 * Gemini CLI, Codex CLI) are auto-configured to point at this server via
 * the existing helpers in src/bin/setup.ts.
 *
 * Server arg is positional and optional, defaulting to app.getriff.org.
 *
 * Examples:
 *   getriff login
 *   getriff login app.getriff.org
 *   getriff login https://abc.xyz
 *   getriff login localhost:3100
 *   getriff login --device-flow             # force RFC 8628 flow
 */

import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startLoopbackServer } from './loopback.js';
import { openUrl, isHeadless } from './browser.js';
import * as keystore from './keystore.js';
import {
  detectInstalledAgents,
  resolveAgents,
  configureClaudeCode,
  configureClaudeDesktop,
  configureGeminiCli,
  configureCodexCli,
} from './setup.js';

const DEFAULT_SERVER = 'https://app.getriff.org';

interface ParsedLoginArgs {
  server: string;
  forceDeviceFlow: boolean;
  agents?: ('claude' | 'gemini' | 'codex')[];
}

export function parseLoginArgs(args: string[]): ParsedLoginArgs {
  let server: string | null = null;
  let forceDeviceFlow = false;
  let agents: ('claude' | 'gemini' | 'codex')[] | undefined;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--device-flow') {
      forceDeviceFlow = true;
    } else if (a === '--agent' && args[i + 1]) {
      agents = args[++i].split(',').map(s => s.trim().toLowerCase()) as ('claude' | 'gemini' | 'codex')[];
    } else if (a === '--help' || a === '-h') {
      printUsage();
      process.exit(0);
    } else if (!a.startsWith('--') && !server) {
      server = a;
    }
  }

  return {
    server: normalizeServerUrl(server ?? DEFAULT_SERVER),
    forceDeviceFlow,
    agents,
  };
}

function printUsage(): void {
  console.log(`
Usage:
  getriff login [server]            Sign in via the desktop browser flow
  getriff login --device-flow       Force the headless device-code flow
  getriff login --agent claude,gemini,codex

Server arg is optional, defaults to ${DEFAULT_SERVER}.
Examples:
  getriff login
  getriff login abc.xyz
  getriff login localhost:3100
`);
}

/** Normalise a user-supplied server identifier to a clean base URL. */
export function normalizeServerUrl(input: string): string {
  let s = input.trim();
  if (!s) return DEFAULT_SERVER;
  // Strip trailing punctuation pasted from prose ("…app.getriff.org." or a
  // trailing slash). A trailing dot makes the hostname an FQDN that fails
  // TLS/SNI with ERR_SSL_PROTOCOL_ERROR in the browser leg of the flow.
  s = s.replace(/[\/.,;:]+$/, '');
  // Already a full URL? Use as-is.
  if (/^https?:\/\//.test(s)) return s;
  // localhost / 127.0.0.1 with optional port → http://
  if (/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(s)) return `http://${s}`;
  // Bare hostname → https://
  return `https://${s}`;
}

export async function runLogin(args: string[]): Promise<void> {
  const parsed = parseLoginArgs(args);
  const server = parsed.server;

  console.log(`Riff — signing in to ${server}\n`);

  let result: { accessToken: string; refreshToken: string; deviceId: string; expiresIn: number; scope: string };

  if (parsed.forceDeviceFlow || isHeadless()) {
    result = await runDeviceFlow(server);
  } else {
    try {
      result = await runLoopbackFlow(server);
    } catch (err) {
      console.error(`  ⚠ Loopback flow failed: ${(err as Error).message}`);
      console.log('  Falling back to device flow…\n');
      result = await runDeviceFlow(server);
    }
  }

  // Decode the JWT to extract email + userId for the keystore record.
  // We don't *verify* — that's the server's job — we just read the payload.
  const payload = decodeJwtPayload(result.accessToken);
  const email = (payload.email as string | undefined) ?? 'unknown';
  const userId = (payload.sub as string | undefined) ?? 'unknown';
  const expiresAt = new Date(Date.now() + result.expiresIn * 1000).toISOString();

  await keystore.save(server, {
    serverUrl: server,
    email,
    userId,
    deviceId: result.deviceId,
    refreshToken: result.refreshToken,
    accessToken: result.accessToken,
    accessTokenExpiresAt: expiresAt,
    scopes: result.scope ? result.scope.split(' ') : [],
    issuedAt: new Date().toISOString(),
    lastRefreshedAt: new Date().toISOString(),
  });

  console.log(`  ✓ Signed in as ${email}`);
  console.log(`  ✓ Credentials stored at ~/.riff/keys/${hostFromUrl(server)}/credentials.json (mode 0600)`);

  // Configure detected agents.
  const agents = resolveAgents(parsed.agents);
  if (agents.length > 0) {
    console.log('\nConfiguring agents:');
    for (const agent of agents) {
      switch (agent) {
        case 'claude':
          if (configureClaudeCode(server)) console.log('  ✓ Claude Code MCP configured');
          if (configureClaudeDesktop(server)) console.log('  ✓ Claude Desktop MCP configured');
          break;
        case 'gemini':
          if (configureGeminiCli(server)) console.log('  ✓ Gemini CLI MCP configured');
          break;
        case 'codex':
          if (configureCodexCli(server)) console.log('  ✓ Codex CLI MCP configured');
          break;
      }
    }
  } else {
    console.log('\n  ⚠ No AI agents detected. Install Claude Code, Gemini CLI, or Codex CLI to use Riff.');
  }

  // Install riff:// URL handler for deep links from email notifications.
  try {
    const setupDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'setup');
    const handlerScript = path.join(setupDir, 'install-url-handler.sh');
    if (fs.existsSync(handlerScript)) {
      execSync(`bash "${handlerScript}"`, { stdio: 'inherit' });
    }
  } catch { /* non-blocking — URL handler is optional */ }

  console.log('\nDone. Open your AI agent and say: check my riffs');
  console.log(`\nUsing Claude Cowork too? Paste ${server}/mcp into Cowork → Settings → Connectors → Add custom connector. No CLI config needed on that side.`);
}

async function runLoopbackFlow(server: string): Promise<{ accessToken: string; refreshToken: string; deviceId: string; expiresIn: number; scope: string }> {
  const handle = await startLoopbackServer();
  const authUrl = `${server}/cli/authorize?redirect_uri=${encodeURIComponent(handle.redirectUri)}&state=${encodeURIComponent(handle.state)}`;

  console.log(`  Opening browser to sign in…`);
  console.log(`  If nothing happens, visit: ${authUrl}\n`);

  const opened = openUrl(authUrl);
  if (!opened) {
    console.log('  (could not auto-open browser — paste the URL above into any browser on this machine)\n');
  }

  return handle.result;
}

async function runDeviceFlow(server: string): Promise<{ accessToken: string; refreshToken: string; deviceId: string; expiresIn: number; scope: string }> {
  console.log('  Starting device authorization flow…\n');
  const startRes = await fetch(`${server}/oauth/device`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  if (!startRes.ok) {
    throw new Error(`Device authorization start failed: HTTP ${startRes.status}`);
  }
  const startBody = (await startRes.json()) as {
    device_code: string;
    user_code: string;
    verification_uri: string;
    verification_uri_complete?: string;
    expires_in: number;
    interval: number;
  };

  console.log(`  Visit:    ${startBody.verification_uri}`);
  console.log(`  Code:     ${startBody.user_code}\n`);
  console.log('  Waiting for you to complete sign-in in your browser…');

  const startTime = Date.now();
  const expiresMs = startBody.expires_in * 1000;
  let intervalMs = startBody.interval * 1000;

  while (Date.now() - startTime < expiresMs) {
    await sleep(intervalMs);
    const tokRes = await fetch(`${server}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        device_code: startBody.device_code,
      }),
    });
    const tokBody = (await tokRes.json()) as {
      access_token?: string;
      refresh_token?: string;
      device_id?: string;
      expires_in?: number;
      scope?: string;
      error?: string;
      error_description?: string;
    };

    if (tokRes.ok && tokBody.access_token) {
      return {
        accessToken: tokBody.access_token,
        refreshToken: tokBody.refresh_token ?? '',
        deviceId: tokBody.device_id ?? '',
        expiresIn: tokBody.expires_in ?? 0,
        scope: tokBody.scope ?? '',
      };
    }

    if (tokBody.error === 'authorization_pending') continue;
    if (tokBody.error === 'slow_down') {
      intervalMs += 5000;
      continue;
    }
    if (tokBody.error === 'expired_token' || tokBody.error === 'access_denied') {
      throw new Error(tokBody.error_description ?? tokBody.error);
    }
    if (tokBody.error) {
      throw new Error(`${tokBody.error}: ${tokBody.error_description ?? ''}`);
    }
  }

  throw new Error('Device flow timed out — please re-run getriff login');
}

function decodeJwtPayload(jwt: string): Record<string, unknown> {
  try {
    const parts = jwt.split('.');
    if (parts.length !== 3) return {};
    const payload = parts[1];
    // base64url → base64
    const base64 = payload.replace(/-/g, '+').replace(/_/g, '/').padEnd(payload.length + ((4 - payload.length % 4) % 4), '=');
    const json = Buffer.from(base64, 'base64').toString('utf-8');
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function hostFromUrl(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return url;
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise(resolve => setTimeout(resolve, ms));
}
