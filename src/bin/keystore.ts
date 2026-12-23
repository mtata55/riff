/**
 * Client-side credential storage for the Riff CLI.
 *
 * Per the Phase 3 deviation (see PLAN-auth-rework.md): we deliberately do
 * NOT use keytar / @napi-rs/keyring / OS keychain APIs. Instead, refresh
 * tokens are stored in a 0600-mode file under
 *
 *     ~/.riff/keys/{hostname}/credentials.json
 *
 * Reasoning, in short:
 *   - keytar is abandoned (last release 2022-08, "no longer maintained" in
 *     its README), is a native module that breaks installs on Apple Silicon,
 *     headless Linux, WSL2, Codespaces, and Docker, and the security
 *     improvement over a 0600 file is small given that the load-bearing
 *     security property (short-lived JWTs + per-device revocation + audit
 *     log) is server-side.
 *   - 0600 files are how `gh`, `npm`, and most CLIs store credentials by
 *     default.
 *   - Multi-server users (someone with both app.getriff.org and a self-
 *     hosted instance) get parallel directories with no collision.
 *
 * The on-disk shape:
 *
 *   {
 *     "serverUrl":    "https://app.getriff.org",
 *     "email":        "you@example.com",
 *     "userId":       "usr_...",
 *     "deviceId":     "dev_...",
 *     "refreshToken": "rrt_...",
 *     "accessToken":  "eyJ...",          // optional cache, may be expired
 *     "accessTokenExpiresAt": "2026-...", // ISO timestamp
 *     "scopes":       ["specs:read", ...],
 *     "issuedAt":     "2026-...",
 *     "lastRefreshedAt": "2026-..."
 *   }
 *
 * Concurrency: refresh round-trips are wrapped in a `proper-lockfile` lock
 * scoped to the per-server directory. Two parallel proxy processes (Code +
 * Desktop on the same Mac, multiple Code instances) racing on token refresh
 * will serialise correctly. The lock is held only for the duration of the
 * `/oauth/token` HTTP call (~100ms typical).
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import lockfile from 'proper-lockfile';

export interface StoredCredentials {
  serverUrl: string;
  email: string;
  userId: string;
  deviceId: string;
  refreshToken: string;
  accessToken?: string;
  accessTokenExpiresAt?: string;
  scopes: string[];
  issuedAt: string;
  lastRefreshedAt: string;
}

/** Per-host directory under ~/.riff/keys/{host}/. */
export function getKeystoreDir(serverUrl: string): string {
  const host = hostFromUrl(serverUrl);
  return path.join(os.homedir(), '.riff', 'keys', host);
}

function getCredentialsPath(serverUrl: string): string {
  return path.join(getKeystoreDir(serverUrl), 'credentials.json');
}

function hostFromUrl(serverUrl: string): string {
  try {
    return new URL(serverUrl).hostname;
  } catch {
    // Permissive fallback — strip protocol manually so a bare hostname
    // ("abc.xyz") still produces a usable directory name.
    return serverUrl.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:.+$/, '');
  }
}

/** Ensure the per-host keystore directory exists with mode 0700. */
async function ensureDir(serverUrl: string): Promise<string> {
  const dir = getKeystoreDir(serverUrl);
  await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
  // mkdir's mode is masked by umask; tighten explicitly.
  try {
    await fsp.chmod(dir, 0o700);
  } catch { /* best-effort on platforms that ignore */ }
  return dir;
}

/** Load credentials for a server, or null if none exist. */
export async function load(serverUrl: string): Promise<StoredCredentials | null> {
  const file = getCredentialsPath(serverUrl);
  try {
    const data = await fsp.readFile(file, 'utf-8');
    return JSON.parse(data) as StoredCredentials;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

/** Synchronous load — used by mcp-proxy boot path so we don't have to make
 *  the entire startup async. */
export function loadSync(serverUrl: string): StoredCredentials | null {
  const file = getCredentialsPath(serverUrl);
  try {
    const data = fs.readFileSync(file, 'utf-8');
    return JSON.parse(data) as StoredCredentials;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

/** Persist a fresh credential record (full overwrite). Sets file mode 0600. */
export async function save(serverUrl: string, creds: StoredCredentials): Promise<void> {
  const dir = await ensureDir(serverUrl);
  const file = path.join(dir, 'credentials.json');
  const json = JSON.stringify(creds, null, 2);
  // Write to a temp file first then rename, so a crash mid-write can't
  // leave partial JSON on disk.
  const tmp = `${file}.tmp.${process.pid}`;
  await fsp.writeFile(tmp, json, { mode: 0o600 });
  await fsp.rename(tmp, file);
  // chmod again in case the platform applied umask to the rename.
  try {
    await fsp.chmod(file, 0o600);
  } catch { /* best-effort */ }
}

/** Delete credentials for a server. Used by `getriff logout` (future) and
 *  by the proxy when refresh fails irrecoverably. */
export async function clear(serverUrl: string): Promise<void> {
  const file = getCredentialsPath(serverUrl);
  try {
    await fsp.unlink(file);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
}

/**
 * Run a critical-section callback under a per-host file lock. Used by the
 * proxy's refresh path to serialise concurrent refreshes from multiple
 * processes.
 */
export async function withKeystoreLock<T>(serverUrl: string, fn: () => Promise<T>): Promise<T> {
  const dir = await ensureDir(serverUrl);
  // proper-lockfile needs an existing target file to lock against.
  const lockTarget = path.join(dir, '.lock');
  try {
    await fsp.writeFile(lockTarget, '', { flag: 'wx' });
  } catch { /* already exists */ }
  const release = await lockfile.lock(lockTarget, {
    retries: { retries: 10, factor: 1.5, minTimeout: 100, maxTimeout: 2000 },
    stale: 30000,
  });
  try {
    return await fn();
  } finally {
    await release();
  }
}

/**
 * Update only the access-token portion (typically after a successful refresh).
 * The refresh token + device id are preserved. Caller must hold the keystore
 * lock when calling this from a refresh path.
 */
export async function updateAccessToken(
  serverUrl: string,
  update: { accessToken: string; accessTokenExpiresAt: string; refreshToken?: string },
): Promise<void> {
  const existing = await load(serverUrl);
  if (!existing) {
    throw new Error(`No credentials found for ${serverUrl}; cannot update access token`);
  }
  const next: StoredCredentials = {
    ...existing,
    accessToken: update.accessToken,
    accessTokenExpiresAt: update.accessTokenExpiresAt,
    ...(update.refreshToken ? { refreshToken: update.refreshToken } : {}),
    lastRefreshedAt: new Date().toISOString(),
  };
  await save(serverUrl, next);
}

/** Return true if the cached access token has at least `marginSeconds` of
 *  life left. Otherwise the caller should refresh before using it. */
export function isAccessTokenFresh(creds: StoredCredentials, marginSeconds = 30): boolean {
  if (!creds.accessToken || !creds.accessTokenExpiresAt) return false;
  const expiresAt = new Date(creds.accessTokenExpiresAt).getTime();
  return expiresAt - Date.now() > marginSeconds * 1000;
}
