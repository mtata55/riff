/**
 * Tests for the client-side credential keystore.
 *
 * The keystore writes to ~/.riff/keys/{host}/credentials.json. We override
 * HOME for the duration of each test so we never touch the real user dir.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

// HOME must be set BEFORE the keystore module is imported, since it uses
// os.homedir() at call time (not import time, so this is safe).
let tmpHome: string;
let originalHome: string | undefined;

beforeEach(async () => {
  originalHome = process.env.HOME;
  tmpHome = await fsp.mkdtemp(path.join(os.tmpdir(), 'riff-keystore-test-'));
  process.env.HOME = tmpHome;
});

afterEach(async () => {
  process.env.HOME = originalHome;
  try {
    await fsp.rm(tmpHome, { recursive: true, force: true });
  } catch { /* best-effort */ }
});

describe('keystore', () => {
  it('returns null when no credentials exist', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    const result = await keystore.load('https://app.getriff.org');
    expect(result).toBeNull();
  });

  it('saves and loads credentials round-trip', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    const creds = {
      serverUrl: 'https://app.getriff.org',
      email: 'test@example.com',
      userId: 'usr_test',
      deviceId: 'dev_test',
      refreshToken: 'rrt_secret',
      accessToken: 'eyJ.fake.jwt',
      accessTokenExpiresAt: new Date(Date.now() + 900_000).toISOString(),
      scopes: ['specs:read', 'dm:write'],
      issuedAt: new Date().toISOString(),
      lastRefreshedAt: new Date().toISOString(),
    };
    await keystore.save('https://app.getriff.org', creds);
    const loaded = await keystore.load('https://app.getriff.org');
    expect(loaded).toEqual(creds);
  });

  it('writes credentials file with mode 0600', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    await keystore.save('https://app.getriff.org', {
      serverUrl: 'https://app.getriff.org',
      email: 'a@b.c',
      userId: 'u',
      deviceId: 'd',
      refreshToken: 'r',
      scopes: [],
      issuedAt: '',
      lastRefreshedAt: '',
    });
    const file = path.join(tmpHome, '.riff', 'keys', 'app.getriff.org', 'credentials.json');
    const stat = fs.statSync(file);
    // Mode 0600 → owner rw, no group or other access. Mask out file type bits.
    const perms = stat.mode & 0o777;
    expect(perms).toBe(0o600);
  });

  it('per-host directories do not collide', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    await keystore.save('https://app.getriff.org', {
      serverUrl: 'https://app.getriff.org',
      email: 'prod@ex.com',
      userId: 'u1', deviceId: 'd1', refreshToken: 'r1', scopes: [],
      issuedAt: '', lastRefreshedAt: '',
    });
    await keystore.save('http://localhost:3100', {
      serverUrl: 'http://localhost:3100',
      email: 'dev@ex.com',
      userId: 'u2', deviceId: 'd2', refreshToken: 'r2', scopes: [],
      issuedAt: '', lastRefreshedAt: '',
    });
    const prod = await keystore.load('https://app.getriff.org');
    const dev = await keystore.load('http://localhost:3100');
    expect(prod?.email).toBe('prod@ex.com');
    expect(dev?.email).toBe('dev@ex.com');
  });

  it('clear() deletes the credentials file', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    await keystore.save('https://x.y', {
      serverUrl: 'https://x.y', email: 'a@b.c', userId: 'u', deviceId: 'd',
      refreshToken: 'r', scopes: [], issuedAt: '', lastRefreshedAt: '',
    });
    expect(await keystore.load('https://x.y')).not.toBeNull();
    await keystore.clear('https://x.y');
    expect(await keystore.load('https://x.y')).toBeNull();
  });

  it('clear() is a no-op when nothing exists', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    await expect(keystore.clear('https://nonexistent.example')).resolves.toBeUndefined();
  });

  it('updateAccessToken preserves refresh token and other fields', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    const initial = {
      serverUrl: 'https://app.getriff.org',
      email: 'test@example.com',
      userId: 'usr_keep',
      deviceId: 'dev_keep',
      refreshToken: 'rrt_old',
      accessToken: 'access_v1',
      accessTokenExpiresAt: new Date(Date.now() - 1000).toISOString(),
      scopes: ['specs:read'],
      issuedAt: '2026-01-01T00:00:00Z',
      lastRefreshedAt: '2026-01-01T00:00:00Z',
    };
    await keystore.save('https://app.getriff.org', initial);

    await keystore.updateAccessToken('https://app.getriff.org', {
      accessToken: 'access_v2',
      accessTokenExpiresAt: new Date(Date.now() + 900_000).toISOString(),
      refreshToken: 'rrt_new',
    });

    const after = await keystore.load('https://app.getriff.org');
    expect(after?.accessToken).toBe('access_v2');
    expect(after?.refreshToken).toBe('rrt_new');
    expect(after?.userId).toBe('usr_keep');
    expect(after?.deviceId).toBe('dev_keep');
    expect(after?.scopes).toEqual(['specs:read']);
    // lastRefreshedAt was bumped
    expect(after?.lastRefreshedAt).not.toBe(initial.lastRefreshedAt);
  });

  it('isAccessTokenFresh returns false for expired tokens', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    const expired = {
      serverUrl: 'https://x.y', email: 'a@b.c', userId: 'u', deviceId: 'd',
      refreshToken: 'r',
      accessToken: 'a',
      accessTokenExpiresAt: new Date(Date.now() - 1000).toISOString(),
      scopes: [], issuedAt: '', lastRefreshedAt: '',
    };
    expect(keystore.isAccessTokenFresh(expired)).toBe(false);
  });

  it('isAccessTokenFresh respects margin', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    const expiringSoon = {
      serverUrl: 'https://x.y', email: 'a@b.c', userId: 'u', deviceId: 'd',
      refreshToken: 'r',
      accessToken: 'a',
      accessTokenExpiresAt: new Date(Date.now() + 10_000).toISOString(), // 10s
      scopes: [], issuedAt: '', lastRefreshedAt: '',
    };
    expect(keystore.isAccessTokenFresh(expiringSoon, 30)).toBe(false);
    expect(keystore.isAccessTokenFresh(expiringSoon, 5)).toBe(true);
  });

  it('serializes concurrent writes via the file lock', async () => {
    const keystore = await import('../../src/bin/keystore.js');
    const base = {
      serverUrl: 'https://x.y', email: 'a@b.c', userId: 'u', deviceId: 'd',
      refreshToken: 'r', scopes: [], issuedAt: '', lastRefreshedAt: '',
    };
    await keystore.save('https://x.y', base);

    let counter = 0;
    const inc = async () => {
      await keystore.withKeystoreLock('https://x.y', async () => {
        const n = counter;
        // Yield to give a racing run a chance to interleave (it shouldn't).
        await new Promise(r => setTimeout(r, 5));
        counter = n + 1;
      });
    };
    await Promise.all([inc(), inc(), inc(), inc(), inc()]);
    expect(counter).toBe(5);
  });
});
