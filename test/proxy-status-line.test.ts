import { afterEach, expect, it } from 'vitest';
import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';

let child: ChildProcess | undefined;
let server: http.Server | undefined;
afterEach(() => { child?.kill(); server?.close(); });

it('replaces a stale status line at startup, before any tool call', async () => {
  server = http.createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(req.url === '/api/dm/triage' ? { statusLine: 'riff: 3 unread' } : { ok: true }));
  });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'riff-proxy-'));
  const dir = path.join(home, '.riff', 'keys', '127.0.0.1');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const statusFile = path.join(dir, 'status-line.txt');
  fs.writeFileSync(statusFile, 'riff: clear | ⬆ v0.0.1 available');
  fs.writeFileSync(path.join(dir, 'credentials.json'), JSON.stringify({
    serverUrl: url, email: 'a@example.com', userId: 'u', deviceId: 'd',
    refreshToken: 'r', accessToken: 'a', scopes: [],
    accessTokenExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    issuedAt: new Date().toISOString(), lastRefreshedAt: new Date().toISOString(),
  }), { mode: 0o600 });

  child = spawn(process.execPath, ['--import', 'tsx', 'src/mcp-proxy.ts', url], {
    env: { ...process.env, HOME: home, USERPROFILE: home },
    stdio: ['pipe', 'ignore', 'ignore'],
  });

  await expect.poll(() => fs.readFileSync(statusFile, 'utf-8'), { timeout: 15_000, interval: 100 })
    .toMatch(/^riff: 3 unread/);
}, 20_000);
