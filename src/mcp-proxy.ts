/**
 * Stdio MCP server that proxies to a remote Riff REST API.
 * Usage: node dist/mcp-proxy.js <server-url>
 * Example: node dist/mcp-proxy.js https://spec.yourteam.dev
 */
import { z } from 'zod';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { validateUploadPath, PathSandboxError, type ValidatedUpload } from './utils/path-sandbox.js';

const DEFAULT_USERNAME = os.userInfo().username;
// When invoked via `getriff proxy <url>`, argv is [node, setup.js, proxy, <url>]
// When invoked directly, argv is [node, mcp-proxy.js, <url>]
const rawArgs = process.argv.slice(2);
const isProxySubcommand = rawArgs[0] === 'proxy';
const positionalArgs = isProxySubcommand ? rawArgs.slice(1) : rawArgs;

// Parse --agent flag from argv
let AGENT_NAME: string | undefined;
const filteredArgs: string[] = [];
for (let i = 0; i < positionalArgs.length; i++) {
  if (positionalArgs[i] === '--agent' && positionalArgs[i + 1]) {
    AGENT_NAME = positionalArgs[++i];
  } else {
    filteredArgs.push(positionalArgs[i]);
  }
}

const BASE_URL = filteredArgs[0];
if (!BASE_URL) {
  console.error('Usage: node dist/mcp-proxy.js <server-url> [--agent <name>]');
  console.error('Example: node dist/mcp-proxy.js http://localhost:3100 --agent claude-code');
  process.exit(1);
}

// PST-2026-005: refuse http:// for non-localhost server URLs. A misconfigured
// operator who types `http://app.getriff.org` otherwise gets a silent plaintext
// downgrade, exposing every token exchange to any network-path MITM. The
// loopback exemption preserves the local-dev workflow (http://localhost:3100,
// http://127.0.0.1:3100, http://[::1]:3100).
(function enforceHttps() {
  let parsed: URL;
  try {
    parsed = new URL(BASE_URL);
  } catch {
    console.error(`[riff] fatal: ${BASE_URL} is not a valid URL`);
    process.exit(1);
  }
  if (parsed.protocol === 'https:') return;
  if (parsed.protocol !== 'http:') {
    console.error(`[riff] fatal: server URL must use https:// (got ${parsed.protocol})`);
    process.exit(1);
  }
  const host = parsed.hostname;
  const isLoopback =
    host === 'localhost' ||
    host === '127.0.0.1' ||
    host === '::1' ||
    host === '[::1]';
  if (!isLoopback) {
    console.error(
      `[riff] fatal: http:// is only allowed for localhost. Got: ${BASE_URL}. ` +
      `Use https:// for ${host} — a plaintext connection exposes your token to network-path MITM.`,
    );
    process.exit(1);
  }
})();

const API = `${BASE_URL.replace(/\/$/, '')}/api`;

// --- Local address book + group cache ---
const CONTACTS_PATH = path.join(os.homedir(), '.riff', 'contacts.json');
const GROUPS_CACHE_PATH = path.join(os.homedir(), '.riff', 'groups.json');

function readJsonMap(filePath: string): Record<string, string> {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    const parsed = JSON.parse(raw);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, string>;
    }
    console.error(`[riff] ${filePath}: not a JSON object, treating as empty`);
    return {};
  } catch {
    return {};
  }
}

/**
 * v041-007 / PST-2026-008: proxy-side rate limit on user-enumeration-
 * capable tools (currently just dm_lookup). The REST API already rate-
 * limits per-IP at 10/minute (src/rest/routes.ts getLookupRateLimit),
 * but the round-2 security audit specifically flagged that the proxy had
 * no local `rateLimit` / `throttle` presence — a single mcp-proxy.js
 * shipping without any client-side brake is a documentation-gap risk
 * even if the server catches abuse. Defense in depth: enforce the same
 * cap locally per-process so a bulk-enumeration attack is slowed before
 * hitting the server (and so the proxy grep no longer returns zero
 * hits for rate limiting).
 */
const lookupRateLimitTimestamps: number[] = [];
const LOOKUP_RATE_WINDOW_MS = 60_000;
const LOOKUP_RATE_MAX = 10;

function checkLookupRateLimit(): { allowed: true } | { allowed: false; retryAfterSeconds: number } {
  const now = Date.now();
  // Drop expired entries in place.
  while (lookupRateLimitTimestamps.length > 0 && now - lookupRateLimitTimestamps[0] >= LOOKUP_RATE_WINDOW_MS) {
    lookupRateLimitTimestamps.shift();
  }
  if (lookupRateLimitTimestamps.length >= LOOKUP_RATE_MAX) {
    const oldest = lookupRateLimitTimestamps[0];
    const retryAfterSeconds = Math.max(1, Math.ceil((oldest + LOOKUP_RATE_WINDOW_MS - now) / 1000));
    return { allowed: false, retryAfterSeconds };
  }
  lookupRateLimitTimestamps.push(now);
  return { allowed: true };
}

function writeJsonMap(filePath: string, map: Record<string, string>): void {
  // Atomic 0600 write — PST-2026-017. tmp+rename so reads never see a partial file,
  // mode 0o600 so other local users on a multi-tenant box cannot read contacts/groups.
  // PST-2026-006: parent dir created at 0o700 too (was defaulting to umask).
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try { fs.chmodSync(path.dirname(filePath), 0o700); } catch { /* best-effort */ }
  const tmp = filePath + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(map, null, 2) + '\n', { mode: 0o600 });
  fs.chmodSync(tmp, 0o600); // belt-and-braces against umask
  fs.renameSync(tmp, filePath);
}

/**
 * PST-2026-017-PARTIAL (round 3): the v1.0.3 fix only tightened *new* writes
 * to 0o600. An installed user upgrading from v1.0.2 keeps their pre-existing
 * contacts.json / groups.json at 0o644 until the next mutation, which on a
 * read-mostly install can be never. This pass on startup tightens any
 * existing files in place. Best-effort: a chmod failure is not fatal.
 *
 * PST-2026-006 (v1.0.4): also tighten the parent directories. `~/.riff/` was
 * created at 0o775 (world-searchable) and `~/.riff/keys/` at 0o755, which
 * let any same-machine user enumerate the presence of sibling keystore
 * files, status files, and audit logs even when the files themselves were
 * 0o600. Force 0o700 on both directories every startup.
 */
function tightenLegacyKeystoreFiles(): void {
  const riffDir = path.join(os.homedir(), '.riff');
  const keysDir = path.join(riffDir, 'keys');
  for (const dir of [riffDir, keysDir]) {
    try {
      const stat = fs.statSync(dir);
      if ((stat.mode & 0o777) !== 0o700) {
        fs.chmodSync(dir, 0o700);
      }
    } catch { /* dir doesn't exist or chmod refused — best-effort */ }
  }
  for (const file of [CONTACTS_PATH, GROUPS_CACHE_PATH]) {
    try {
      const stat = fs.statSync(file);
      if ((stat.mode & 0o777) !== 0o600) {
        fs.chmodSync(file, 0o600);
      }
    } catch { /* file doesn't exist or chmod refused — best-effort */ }
  }
}
tightenLegacyKeystoreFiles();

function isValidEmail(input: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input);
}

async function resolveContact(to: string): Promise<string> {
  // Pass through valid emails
  if (isValidEmail(to)) return to;

  const contacts = readJsonMap(CONTACTS_PATH);
  const lower = to.toLowerCase();

  // Exact match (case-insensitive)
  for (const [alias, email] of Object.entries(contacts)) {
    if (alias.toLowerCase() === lower) return email;
  }

  // Prefix match
  const prefixMatches: [string, string][] = [];
  for (const [alias, email] of Object.entries(contacts)) {
    if (alias.toLowerCase().startsWith(lower)) prefixMatches.push([alias, email]);
  }
  if (prefixMatches.length === 1) return prefixMatches[0][1];
  if (prefixMatches.length > 1) {
    const lines = prefixMatches.map(([alias, email], i) => `  ${i + 1}. ${alias} <${email}>`);
    throw new Error(`Multiple contacts match '${to}':\n${lines.join('\n')}\nPlease retry with the exact email, or use contacts_add to save an alias.`);
  }

  // Server fallback
  try {
    const params = new URLSearchParams();
    params.set('query', to);
    params.set('limit', '5');
    const results = (await api('GET', `/dm/lookup?${params}`)) as { users: { email: string; displayName?: string }[] };
    const users = results.users || [];
    if (users.length === 1) {
      // Auto-cache single match
      contacts[lower] = users[0].email;
      writeJsonMap(CONTACTS_PATH, contacts);
      return users[0].email;
    }
    if (users.length > 1) {
      const lines = users.map((u, i) => `  ${i + 1}. ${u.displayName || u.email} <${u.email}>`);
      throw new Error(`Multiple users match '${to}':\n${lines.join('\n')}\nPlease retry with the exact email, or use contacts_add to save an alias.`);
    }
  } catch (err) {
    if ((err as Error).message.includes('Multiple users match')) throw err;
    // If lookup itself fails, fall through to error
  }

  throw new Error(`No contact '${to}'. Use contacts_add to save an alias, or provide the full email address.`);
}

async function resolveGroupId(groupId: string): Promise<string> {
  // Pass through actual group IDs
  if (groupId.startsWith('grp-')) return groupId;

  const cache = readJsonMap(GROUPS_CACHE_PATH);
  const lower = groupId.toLowerCase();

  // Exact match (case-insensitive)
  for (const [name, id] of Object.entries(cache)) {
    if (name.toLowerCase() === lower) return id;
  }

  // Prefix match
  const prefixMatches: [string, string][] = [];
  for (const [name, id] of Object.entries(cache)) {
    if (name.toLowerCase().startsWith(lower)) prefixMatches.push([name, id]);
  }
  if (prefixMatches.length === 1) return prefixMatches[0][1];
  if (prefixMatches.length > 1) {
    const lines = prefixMatches.map(([name, id], i) => `  ${i + 1}. ${name} (${id})`);
    throw new Error(`Multiple groups match '${groupId}':\n${lines.join('\n')}\nPlease retry with the exact group ID.`);
  }

  // Server fallback — refresh entire cache
  try {
    const data = (await api('GET', '/groups')) as { groups: { id: string; name: string }[] };
    const groups = data.groups || [];
    const newCache: Record<string, string> = {};
    for (const g of groups) {
      newCache[g.name] = g.id;
    }
    writeJsonMap(GROUPS_CACHE_PATH, newCache);

    // Re-check in refreshed cache
    for (const [name, id] of Object.entries(newCache)) {
      if (name.toLowerCase() === lower) return id;
    }
    const rePrefixMatches: [string, string][] = [];
    for (const [name, id] of Object.entries(newCache)) {
      if (name.toLowerCase().startsWith(lower)) rePrefixMatches.push([name, id]);
    }
    if (rePrefixMatches.length === 1) return rePrefixMatches[0][1];
    if (rePrefixMatches.length > 1) {
      const lines = rePrefixMatches.map(([name, id], i) => `  ${i + 1}. ${name} (${id})`);
      throw new Error(`Multiple groups match '${groupId}':\n${lines.join('\n')}\nPlease retry with the exact group ID.`);
    }
  } catch (err) {
    if ((err as Error).message.includes('Multiple groups match')) throw err;
    // If list itself fails, fall through to error
  }

  throw new Error(`No group '${groupId}'. Check group_list for available groups.`);
}

// --- Auth: Bearer JWT via keystore ---
//
// Phase 3 of the auth rework: the proxy reads OAuth credentials from the
// per-host keystore at ~/.riff/keys/{hostname}/credentials.json (0600 file,
// see src/bin/keystore.ts for the rationale on not using OS keychain).
//
// On startup we load the cached access token. On every API call we send it
// as a Bearer header. On 401:
//   - If the response carries the RFC 6750 "invalid_token" challenge AND we
//     have a refresh token, attempt one silent refresh + retry.
//   - If refresh fails or no refresh token exists, surface a clear error
//     telling the user to run `getriff login`.
//
// The refresh path is wrapped in a per-host file lock so two parallel proxy
// processes (Code + Desktop on the same Mac) can't race and trigger replay-
// revocation.

import * as keystore from './bin/keystore.js';

const SERVER_HOST = new URL(BASE_URL).hostname;
// Kept for backward compat in places that still reference RIFF_KEY_DIR (status file path).
const RIFF_KEY_DIR = keystore.getKeystoreDir(BASE_URL);

let creds = keystore.loadSync(BASE_URL);
let apiKey: string | null = creds?.accessToken ?? null; // Kept for status-line / polling gates.

const AUTH_HELP_MSG = `Authentication required. Run: getriff login ${BASE_URL}`;

// --- Triage polling ---
interface InboxTriage {
  total: number;
  unread: number;
  byIntent: Record<string, { unread: number; total: number }>;
  actionNeeded: number;
  latestPreview: string | null;
  statusLine: string;
}

let cachedTriage: InboxTriage | null = null;
let pollingStarted = false;
const POLL_INTERVAL = parseInt(process.env.RIFF_POLL_INTERVAL || process.env.SPEC_COLLAB_POLL_INTERVAL || '60', 10) * 1000;
const STATUS_FILE_PATH = path.join(RIFF_KEY_DIR, 'dm-status.txt');

// --- Update check ---
let updateNotice: string | null = null;

function semverCompare(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

async function checkForUpdate(localVersion: string) {
  try {
    const res = await fetch('https://registry.npmjs.org/getriff/latest', { signal: AbortSignal.timeout(5000) });
    if (!res.ok) return;
    const data = (await res.json()) as { version?: string };
    if (data.version && semverCompare(localVersion, data.version) < 0) {
      const upgradeCmd = isProxySubcommand
        ? `npx getriff@latest login ${BASE_URL}`
        : `git pull && npm run build`;
      updateNotice = `⬆ v${data.version} available — ${upgradeCmd}`;
      console.error(`[riff] update available: v${localVersion} → v${data.version}`);
    } else {
      updateNotice = null;
    }
  } catch { /* silent — don't break anything */ }
}

function writeStatusFile(line: string) {
  // NEW-2 (round-3 follow-up to PST-2026-017): the status file lives in the
  // same per-host keystore directory we tightened to 0600 in v1.0.3, but
  // writeFileSync without a mode option lands at the umask default (0644 on
  // most systems). Tighten so other local users can't read DM count metadata.
  // PST-2026-006 (v1.0.4): parent dir mode 0o700 too.
  fs.mkdirSync(path.dirname(STATUS_FILE_PATH), { recursive: true, mode: 0o700 });
  fs.writeFileSync(STATUS_FILE_PATH, line, { mode: 0o600 });
  try { fs.chmodSync(STATUS_FILE_PATH, 0o600); } catch { /* best-effort against umask */ }
}

async function refreshTriage() {
  try {
    cachedTriage = (await api('GET', '/dm/triage')) as InboxTriage;
    const line = updateNotice
      ? `${cachedTriage.statusLine} | ${updateNotice}`
      : cachedTriage.statusLine;
    writeStatusFile(line);
  } catch {
    // Triage fetch failed — show offline status with update notice or login hint
    if (updateNotice) {
      writeStatusFile(`riff: offline | ${updateNotice}`);
    } else if (!apiKey) {
      writeStatusFile(`riff: not logged in — run: getriff login`);
    } else {
      writeStatusFile(`riff: offline`);
    }
  }
}

function startTriagePolling() {
  if (pollingStarted || POLL_INTERVAL === 0) return;
  pollingStarted = true;
  refreshTriage();
  setInterval(refreshTriage, POLL_INTERVAL);
}

function onSuccessfulAuth() {
  if (!pollingStarted && apiKey) startTriagePolling();
}

// --- Session state (local to this process) ---
let session: { specId: string; participantName: string } | null = null;

// --- HTTP helpers ---
//
// Sends Bearer JWT, handles RFC 6750 invalid_token challenges with one
// silent refresh + retry. On unrecoverable auth failure, surfaces a clear
// "run getriff login" message.

async function refreshAccessToken(): Promise<boolean> {
  if (!creds?.refreshToken || !creds?.deviceId) return false;
  return keystore.withKeystoreLock(BASE_URL, async () => {
    // Re-read inside the lock in case another process already refreshed.
    const fresh = await keystore.load(BASE_URL);
    if (fresh && fresh.accessToken && fresh.accessTokenExpiresAt) {
      const expiresAt = new Date(fresh.accessTokenExpiresAt).getTime();
      if (expiresAt - Date.now() > 30_000) {
        // Another process already refreshed for us — pick up the new token.
        creds = fresh;
        apiKey = fresh.accessToken;
        return true;
      }
    }

    const refreshToken = fresh?.refreshToken ?? creds?.refreshToken;
    const deviceId = fresh?.deviceId ?? creds?.deviceId;
    if (!refreshToken || !deviceId) return false;

    try {
      const res = await fetch(`${BASE_URL}/oauth/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          refresh_token: refreshToken,
          device_id: deviceId,
        }),
      });
      const body = (await res.json()) as {
        access_token?: string;
        refresh_token?: string;
        expires_in?: number;
        error?: string;
      };
      if (!res.ok || !body.access_token) {
        // Refresh failed (revoked, replayed, expired). Don't loop — surface to user.
        return false;
      }
      const expiresAt = new Date(Date.now() + (body.expires_in ?? 0) * 1000).toISOString();
      await keystore.updateAccessToken(BASE_URL, {
        accessToken: body.access_token,
        accessTokenExpiresAt: expiresAt,
        refreshToken: body.refresh_token,
      });
      creds = await keystore.load(BASE_URL);
      apiKey = creds?.accessToken ?? null;
      return true;
    } catch {
      return false;
    }
  });
}

async function api(method: string, path: string, body?: unknown): Promise<unknown> {
  // Refresh proactively if the cached access token is near expiry.
  if (creds && !keystore.isAccessTokenFresh(creds)) {
    await refreshAccessToken();
  }

  const doRequest = async (): Promise<Response> => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (creds?.accessToken) headers['Authorization'] = `Bearer ${creds.accessToken}`;
    const opts: RequestInit = { method, headers };
    if (body) opts.body = JSON.stringify(body);
    return fetch(`${API}${path}`, opts);
  };

  let res = await doRequest();

  // RFC 6750 challenge handling: one retry after a silent refresh.
  if (res.status === 401) {
    const refreshed = await refreshAccessToken();
    if (refreshed) {
      res = await doRequest();
    }
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = data as { error?: string; error_description?: string };
    if (res.status === 401) {
      // Silent refresh already failed (refresh token expired/revoked). The
      // server's description can be stale or generic (older servers say "API
      // key deprecated" for any bad token), so lead with our own actionable
      // message, which names this host.
      throw new Error(`Riff session expired. Sign in again: npx getriff@latest login ${BASE_URL}`);
    }
    throw new Error(err.error_description || err.error || `HTTP ${res.status}`);
  }
  onSuccessfulAuth();
  return data;
}

function jsonResponse(data: unknown) {
  // PST-2026-016 / CHAIN-13-A: never inject ambient triage into tool responses.
  // The status-line file at STATUS_FILE_PATH remains the sole DM-awareness channel
  // for the human operator. Agents must call dm_triage explicitly.
  return { content: [{ type: 'text' as const, text: JSON.stringify(data, null, 2) }] };
}

function errorResponse(message: string) {
  return { content: [{ type: 'text' as const, text: JSON.stringify({ error: message }) }], isError: true as const };
}

function requireSession() {
  if (!session) {
    throw new Error('Not in spec mode. Enter with: enter_spec_mode({ specId, participantName })');
  }
  return session;
}

// --- Build server ---
const server = new McpServer({ name: 'riff', version: '1.0.0' });

// === Spec Mode ===

server.registerTool(
  'enter_spec_mode',
  {
    description: 'Enter spec mode for a specific spec. Returns full spec state including content. Gates all other Riff spec tools. You must already be a participant (the spec creator adds people with invite_participant). Your identity comes from your login, so there is no need to ask the user for an email.',
    inputSchema: {
      specId: z.string().min(1).describe('The spec ID to enter'),
      participantName: z.string().max(50).optional().describe('Ignored by the server, which uses the name on your login; kept for compatibility'),
      email: z.string().email().optional().describe('Ignored by the server, which uses the email on your login; kept for compatibility'),
    },
  },
  async (args) => {
    try {
      const name = args.participantName || DEFAULT_USERNAME;
      const joinBody: Record<string, string> = { participantName: name };
      if (args.email) joinBody.email = args.email;
      const joinResult = (await api('POST', `/specs/${args.specId}/join`, joinBody)) as { hasEmail?: boolean };
      session = { specId: args.specId, participantName: name };

      const spec = (await api('GET', `/specs/${args.specId}`)) as {
        meta: { title: string; currentVersion: number; participants: { name: string }[] };
        content: string;
        discussions: { status: string; id: string; topic: string }[];
      };

      const participantNames = spec.meta.participants.map((p) => p.name).join(', ');
      const openDiscussionCount = spec.discussions.filter((d) => d.status === 'open').length;

      const banner = [
        '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
        `  SPEC MODE: ${args.specId}`,
        `  "${spec.meta.title}"`,
        `  Participants: ${participantNames}`,
        `  Version: v${spec.meta.currentVersion}`,
        `  Open discussions: ${openDiscussionCount}`,
        '━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━',
      ].join('\n');

      return jsonResponse({
        banner,
        meta: spec.meta,
        content: spec.content,
        discussionSummaries: spec.discussions,
        instructions:
          'You are now in spec mode. Show the banner above to the user. Before editing local files, confirm with the user.',
        contentGuidelines:
          'IMPORTANT: All spec content MUST be clean GitHub-Flavored Markdown. Rules: 1) Tables MUST use GFM pipe syntax (| col1 | col2 |\\n|------|------|\\n| data | data |). NEVER use box-drawing characters (─│┌┐└┘├┤┼). 2) Diagrams must be wrapped in ``` code fences. 3) Use proper headings (##), lists (- or 1.), and code blocks. 4) Keep sections short and scannable.',
        ...(!joinResult.hasEmail ? { emailNudge: 'Provide your email to get notified of new discussions. Re-enter spec mode with the email param.' } : {}),
      });
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'exit_spec_mode',
  {
    description: 'Exit spec mode.',
    inputSchema: {},
  },
  async () => {
    session = null;
    return jsonResponse({ message: '━━━ Exited spec mode. Back to normal. ━━━' });
  },
);

// === Spec Lifecycle ===

server.registerTool(
  'create_spec',
  {
    annotations: { destructiveHint: true },
    description: 'Create a new spec on the server. You become its creator and first participant, and enter spec mode for it. Does NOT require spec mode. Use sourceGroupId to link a spec to a group conversation — the decision trace is preserved in the changelog.',
    inputSchema: {
      title: z.string().min(1).max(200).describe('Spec title'),
      description: z.string().min(1).max(2000).describe('Spec description'),
      sourceGroupId: z.string().optional().describe('Group ID that produced this spec decision (records provenance)'),
    },
  },
  async (args) => {
    try {
      // No session needed: this is how a user's first spec gets made. The
      // server takes the real name and email from the login.
      const participantName = session?.participantName ?? DEFAULT_USERNAME;
      const result = await api('POST', '/specs', {
        title: args.title,
        description: args.description,
        participantName,
        sourceGroupId: args.sourceGroupId,
      });
      const specId = (result as { specId: string }).specId;
      session = { specId, participantName };
      return jsonResponse(result);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'upload_spec',
  {
    annotations: { destructiveHint: true },
    description:
      'Upload full markdown content. Creates a new version. Requires spec mode. Content MUST be clean GFM markdown: use pipe tables, not box-drawing characters. Pass expectedVersion=0 for the first upload, or the version returned by the previous get_spec/upload_spec call to detect concurrent edits.',
    inputSchema: {
      content: z.string().min(1).max(1_000_000).describe('Full markdown content (max 1 MB)'),
      message: z.string().optional().describe('Upload message'),
      expectedVersion: z
        .number()
        .int()
        .nonnegative()
        .describe('The version number you last read (0 for first upload). Required for optimistic concurrency control.'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/upload`, {
          participantName: s.participantName,
          content: args.content,
          message: args.message,
          expectedVersion: args.expectedVersion,
          ...(AGENT_NAME && { sentVia: AGENT_NAME }),
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'join_spec',
  {
    annotations: { destructiveHint: true },
    description: 'Join an existing spec as a participant. Requires spec mode.',
    inputSchema: {
      specId: z.string().min(1).describe('The spec ID to join'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${args.specId}/join`, {
          participantName: s.participantName,
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'list_specs',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'List specs you participate in.',
    inputSchema: {},
  },
  async () => {
    try {
      return jsonResponse(await api('GET', `/specs`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'get_spec',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Get full spec: content, metadata, discussion summaries. Requires spec mode.',
    inputSchema: {},
  },
  async () => {
    try {
      const s = requireSession();
      return jsonResponse(await api('GET', `/specs/${s.specId}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Content Editing ===

server.registerTool(
  'update_spec',
  {
    annotations: { destructiveHint: true },
    description:
      'Replace the full spec content. Creates new version. Rejects on version conflict. Requires spec mode. Content MUST be clean GFM markdown.',
    inputSchema: {
      content: z.string().min(1).max(1_000_000).describe('Full updated markdown content (max 1 MB)'),
      message: z.string().min(1).describe('Change message'),
      expectedVersion: z.number().int().nonnegative().describe('The version number you last read'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      const result = await api('PUT', `/specs/${s.specId}/content`, {
        participantName: s.participantName,
        content: args.content,
        message: args.message,
        expectedVersion: args.expectedVersion,
        ...(AGENT_NAME && { sentVia: AGENT_NAME }),
      });
      return jsonResponse(result);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Discussions ===

server.registerTool(
  'open_discussion',
  {
    annotations: { destructiveHint: true },
    description: 'Start a discussion on the spec. Requires spec mode.',
    inputSchema: {
      topic: z.string().min(1).max(500).describe('Discussion topic'),
      body: z.string().min(1).describe('Initial message body'),
      heading: z.string().optional().describe('Markdown heading this relates to'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/discussions`, {
          participantName: s.participantName,
          topic: args.topic,
          body: args.body,
          heading: args.heading,
          ...(AGENT_NAME && { sentVia: AGENT_NAME }),
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'reply',
  {
    annotations: { destructiveHint: true },
    description: 'Reply to a discussion. Requires spec mode.',
    inputSchema: {
      discussionId: z.string().min(1).describe('Discussion ID'),
      body: z.string().min(1).describe('Reply body'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/discussions/${args.discussionId}/reply`, {
          participantName: s.participantName,
          body: args.body,
          ...(AGENT_NAME && { sentVia: AGENT_NAME }),
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'resolve_discussion',
  {
    annotations: { destructiveHint: true },
    description: 'Mark a discussion as resolved. Requires spec mode.',
    inputSchema: {
      discussionId: z.string().min(1).describe('Discussion ID'),
      resolution: z.string().optional().describe('Resolution summary'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/discussions/${args.discussionId}/resolve`, {
          participantName: s.participantName,
          resolution: args.resolution,
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'get_discussion',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Get full discussion thread. Requires spec mode.',
    inputSchema: {
      discussionId: z.string().min(1).describe('Discussion ID'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(await api('GET', `/specs/${s.specId}/discussions/${args.discussionId}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Versioning ===

server.registerTool(
  'list_versions',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'List versions. Requires spec mode.',
    inputSchema: {
      limit: z.number().int().positive().default(20).describe('Max results'),
      offset: z.number().int().min(0).default(0).describe('Offset'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(await api('GET', `/specs/${s.specId}/versions?limit=${args.limit}&offset=${args.offset}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'get_version',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Get spec at a specific version. Requires spec mode.',
    inputSchema: {
      version: z.number().int().positive().describe('Version number'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(await api('GET', `/specs/${s.specId}/versions/${args.version}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'diff_versions',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Diff between two versions. Requires spec mode.',
    inputSchema: {
      from: z.number().int().positive().describe('From version'),
      to: z.number().int().positive().describe('To version'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(await api('GET', `/specs/${s.specId}/versions/${args.from}/diff/${args.to}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'rollback',
  {
    annotations: { destructiveHint: true },
    description: 'Rollback to a previous version. Requires spec mode.',
    inputSchema: {
      version: z.number().int().positive().describe('Target version'),
      message: z.string().min(1).describe('Reason for rollback'),
      expectedVersion: z.number().int().positive().describe('Current version'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/rollback`, {
          participantName: s.participantName,
          version: args.version,
          message: args.message,
          expectedVersion: args.expectedVersion,
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Invite ===

server.registerTool(
  'invite_participant',
  {
    annotations: { destructiveHint: true },
    description:
      'Add one or more participants to the current spec and send them a single email notification. They\'ll start receiving discussion notifications immediately. They can enter spec mode with `/spec {specId}` to participate.',
    inputSchema: {
      participants: z.array(z.object({
        name: z.string().min(1).max(50).describe('Participant name'),
        email: z.string().email().describe('Email address'),
      })).min(1).describe('Participants to invite'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/invite`, {
          participantName: s.participantName,
          participants: args.participants,
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Changelog ===

server.registerTool(
  'get_changelog',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Activity log. Requires spec mode.',
    inputSchema: {
      since: z.string().optional().describe('ISO timestamp'),
      limit: z.number().int().positive().default(20).describe('Max results'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      const params = new URLSearchParams();
      if (args.since) params.set('since', args.since);
      params.set('limit', String(args.limit));
      return jsonResponse(await api('GET', `/specs/${s.specId}/changelog?${params}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Finalization ===

server.registerTool(
  'finalize',
  {
    annotations: { destructiveHint: true },
    description: 'Lock the spec. Requires spec mode.',
    inputSchema: {
      message: z.string().optional().describe('Finalization message'),
    },
  },
  async (args) => {
    try {
      const s = requireSession();
      return jsonResponse(
        await api('POST', `/specs/${s.specId}/finalize`, {
          participantName: s.participantName,
          message: args.message,
        }),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'export_spec',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Export spec. Does NOT require spec mode.',
    inputSchema: {
      specId: z.string().min(1).describe('Spec ID'),
      format: z.enum(['markdown', 'json']).describe('Output format'),
      include: z.enum(['content', 'discussions', 'history', 'all']).default('content').describe('What to include'),
    },
  },
  async (args) => {
    try {
      return jsonResponse(
        await api('GET', `/specs/${args.specId}/export?format=${args.format}&include=${args.include}`),
      );
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Direct Messaging (Riff) ===

server.registerTool(
  'dm_send',
  {
    annotations: { destructiveHint: true },
    description: `Send a direct message (riff) to another user. Accepts an email address, a contact alias (from contacts_add), or a name — the proxy resolves aliases and names automatically via the local address book and server lookup. To attach files, first call media_upload with the file path to get attachment metadata, then include it in the attachments array. Does NOT require spec mode.

**New user onboarding:** If the recipient doesn't exist in Riff (check via dm_lookup first), guide the sender through a 2-step flow before composing. The goal: craft a message the invitee *wants to respond to*.

Step 1A — Tone (one AskUserQuestion, 1 question):
  Ask: "How do you want to open with [name]?"
  Options: "Thoughtful ask" (specific question leveraging their expertise) / "Provocation" (strong take they'll want to correct) / "Fun" (lightweight ice breaker) / "Write it myself" (skip to draft approval).

Step 1B — Branches on tone:
  WORK PATH (Thoughtful ask or Provocation): One AskUserQuestion with 3 questions:
    - Expertise: "What's [name]'s domain? What do they know that you don't?" (2-3 inferred options)
    - Decision: "What decision do you want their lens on?" (2-3 options derived from expertise)
    - Your take: "What's your current thinking, and why?" (2-3 options, often free text)
    Agent drafts DM from these three answers. Thoughtful = respectful question. Provocation = strong/wrong take designed to provoke a correction.

  FUN PATH: One AskUserQuestion with format picker using previews (zero domain content):
    - "Would you rather" — two absurd options, pick one
    - "Finish the sentence" — one prompt, one line answer
    - "Roast me" — open invitation to be roasted
    - "Knock knock" — just "Knock knock." — they HAVE to reply
    Previews show the actual draft inline. Pick = approve.

  WRITE IT MYSELF: Skip to Step 2.

Step 2 — Draft approval (AskUserQuestion with preview):
  Show the full draft. Options: "Send it" / "Edit" / "Start over".
  THE SENDER MUST APPROVE BEFORE SENDING. Never auto-send.
  For fun formats where the sender already saw the preview, skip this step.

Step 3 (Optional, fun path only): After the fun riff sends, ask "Want to also send something you actually need their brain on?" Yes → run work path. No → done.

If the sender already provided enough context naturally (e.g. "ask Sarah about the auth architecture, she's done infra at scale"), extract the inputs — don't force the Q&A. Still show draft for approval.

Pass the Q&A answers in onboardingContext when calling dm_send.`,
    inputSchema: {
      to: z.string().min(1).describe('Recipient: email address, contact alias, or name'),
      body: z.string().min(1).max(5000).describe('Message body'),
      intent: z.enum(['fyi', 'request', 'coordination', 'personal']).default('fyi').describe('Message intent'),
      context: z.string().max(2000).optional().describe('Agent-generated context'),
      specId: z.string().optional().describe('Spec ID for auto-linking'),
      attachments: z.array(z.object({
        key: z.string(), filename: z.string(), contentType: z.string(), size: z.number(),
      })).max(5).optional().describe('File attachments from media_upload'),
      onboardingContext: z.object({
        tone: z.enum(['thoughtful', 'provocation', 'fun', 'custom']),
        recipientExpertise: z.string().max(500).optional(),
        decision: z.string().max(500).optional(),
        currentThinking: z.string().max(500).optional(),
        funFormat: z.enum(['would-you-rather', 'finish-sentence', 'roast-me', 'knock-knock']).optional(),
      }).optional().describe('Onboarding context collected when inviting a new user'),
    },
  },
  async (args) => {
    try {
      const resolvedTo = await resolveContact(args.to);
      const data = await api('POST', '/dm/send', {
        to: resolvedTo,
        body: args.body,
        intent: args.intent,
        context: args.context,
        specId: args.specId || session?.specId,
        ...(AGENT_NAME && { sentVia: AGENT_NAME }),
        ...(args.attachments?.length && { attachments: args.attachments }),
        ...(args.onboardingContext && { onboardingContext: args.onboardingContext }),
      });
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_inbox',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: `Check your DM inbox. Returns messages (newest first) and unread count. Does NOT require spec mode. IMPORTANT: This does NOT mark messages as read. When the user asks to see/read a specific message, use dm_read instead — it marks the message as read and returns the full thread.

**Inviter nudges:** When checking inbox, also look for pending invites that need attention. If the response includes pendingInviteNudges, surface them to the sender:
- "No reply after 48h" nudge: "[name] hasn't replied to your riff yet. Want to try a different angle?" Suggest: reformulate the question, switch tone (e.g. provocation instead of thoughtful ask), or send a lightweight follow-up.
- "Reply received, sender silent 24h" nudge: "[name] replied to your riff [time] ago — want to continue the thread?" Show the reply and suggest a follow-up.
These are reminders of the sender's own intent, not surveillance. Max 2 nudges per invite. Sender can say "don't remind me about this one" to suppress.

**Second thread engineering:** When a new user has replied and the sender has followed up (first exchange complete), suggest a concrete next step to deepen engagement:
- Pull them into a spec discussion the sender is working on
- Add them to a relevant group thread
- Start a group thread with them + another contact who's working on the same topic
- Suggest another contact riff them directly about a related question
The goal: create a second thread in a different context within 7 days. One thread is a conversation; two is a communication tool.`,
    inputSchema: {
      unreadOnly: z.boolean().default(false).describe('Only return unread messages'),
      pendingOnly: z.boolean().default(false).describe('Only return messages in threads awaiting your reply'),
      withEmail: z.string().email().optional().describe('Filter to messages with a specific contact (by email)'),
      limit: z.number().int().positive().max(100).default(20).describe('Max messages to return'),
    },
  },
  async (args) => {
    try {
      const params = new URLSearchParams();
      if (args.unreadOnly) params.set('unreadOnly', 'true');
      if (args.pendingOnly) params.set('pendingOnly', 'true');
      if (args.withEmail) params.set('withEmail', args.withEmail);
      params.set('limit', String(args.limit));
      const data = await api('GET', `/dm/inbox?${params}`) as Record<string, unknown>;
      // Truncate message bodies to previews to avoid exceeding token limits
      const BODY_PREVIEW_LIMIT = 200;
      if (data && Array.isArray(data.messages)) {
        for (const msg of data.messages) {
          if (msg.body && msg.body.length > BODY_PREVIEW_LIMIT) {
            msg.body = msg.body.slice(0, BODY_PREVIEW_LIMIT) + '…';
            msg.truncated = true;
          }
        }
      }
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_read',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Read a specific message and get the full thread. Marks as read. Does NOT require spec mode.',
    inputSchema: {
      messageId: z.string().min(1).describe('Message ID to read'),
    },
  },
  async (args) => {
    try {
      const data = await api('GET', `/dm/messages/${args.messageId}`);
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_reply',
  {
    annotations: { destructiveHint: true },
    description: 'Reply to a message. Automatically determines recipient. To reply to a specific earlier message (shown as a quoted reply in the UI), pass that message\'s ID — otherwise pass any message ID from the thread to continue the conversation normally. To attach files, first call media_upload, then include the result in attachments. Does NOT require spec mode.',
    inputSchema: {
      messageId: z.string().min(1).describe('Message ID to reply to'),
      body: z.string().min(1).max(5000).describe('Reply body'),
      intent: z.enum(['fyi', 'request', 'coordination', 'personal']).optional().describe('Override intent'),
      context: z.string().max(2000).optional().describe('Agent-generated context'),
      attachments: z.array(z.object({
        key: z.string(), filename: z.string(), contentType: z.string(), size: z.number(),
      })).max(5).optional().describe('File attachments from media_upload'),
    },
  },
  async (args) => {
    try {
      const data = await api('POST', '/dm/reply', {
        messageId: args.messageId,
        body: args.body,
        intent: args.intent,
        context: args.context,
        ...(AGENT_NAME && { sentVia: AGENT_NAME }),
        ...(args.attachments?.length && { attachments: args.attachments }),
      });
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_delete',
  {
    annotations: { destructiveHint: true },
    description: 'Delete a message from your inbox. Does NOT require spec mode.',
    inputSchema: {
      messageId: z.string().min(1).describe('Message ID to delete'),
    },
  },
  async (args) => {
    try {
      const data = await api('DELETE', `/dm/messages/${args.messageId}`);
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_noted',
  {
    annotations: { destructiveHint: true },
    description: 'Mark a thread as noted — no reply needed. Removes it from "waiting on you" count. Does NOT require spec mode.',
    inputSchema: {
      threadId: z.string().min(1).describe('Thread ID to dismiss'),
    },
  },
  async (args) => {
    try {
      const data = await api('POST', '/dm/noted', { threadId: args.threadId });
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_triage',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Get a compact inbox summary: unread counts by intent, action-needed count, and a pre-formatted status line. Lightweight alternative to dm_inbox. Does NOT require spec mode.',
    inputSchema: {},
  },
  async () => {
    try {
      return jsonResponse(await api('GET', `/dm/triage`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'dm_lookup',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Search for users by email prefix or display name (min 3 chars). Rate limited — enumeration attempts will be throttled. Does NOT require spec mode.',
    inputSchema: {
      // v041-007 / PST-2026-008: minimum query length is 3. This was the
      // regression the round-2 security audit caught — v0.4.1 raised the floor
      // to 3 but v1.0.2 shipped with min(2) in the schema. DO NOT lower
      // this value. The verify-fix-claims rail grep pins it.
      query: z.string().min(3).max(100).describe('Search query (min 3 chars)'),
      limit: z.number().int().positive().max(20).default(5).describe('Max results'),
    },
  },
  async (args) => {
    // v041-007 / PST-2026-008: proxy-side throttle — defense in depth
    // behind the REST API's per-IP rate limit. A legitimate user does not
    // make >10 lookups/minute; a bulk enumeration attempt does. Fail fast
    // before the server round trip.
    const rate = checkLookupRateLimit();
    if (!rate.allowed) {
      return errorResponse(
        `dm_lookup rate limit exceeded. Try again in ${rate.retryAfterSeconds} seconds.`,
      );
    }
    try {
      const params = new URLSearchParams();
      params.set('query', args.query);
      params.set('limit', String(args.limit));
      return jsonResponse(await api('GET', `/dm/lookup?${params}`));
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Group Messaging ===

server.registerTool(
  'group_create',
  {
    annotations: { destructiveHint: true },
    description: 'Create a group conversation. ALWAYS show the user a preview of the group name, purpose, and member list before creating. Groups are for multi-party async decisions — architecture choices, API contracts, sprint estimates. Use dm_send for 1:1 conversations instead. Maximum 14 members. Every member\'s agent will be notified. Does NOT require spec mode.',
    inputSchema: {
      name: z.string().min(1).max(200).describe('Group name'),
      purpose: z.string().max(500).optional().describe('Group purpose (displayed to members)'),
      members: z.array(z.string().email()).max(14).default([]).describe('Member email addresses (you are added automatically)'),
    },
  },
  async (args) => {
    try {
      const data = await api('POST', '/groups', {
        name: args.name,
        purpose: args.purpose,
        members: args.members,
      });
      // Auto-cache new group
      const created = data as { id?: string; name?: string };
      if (created.id && created.name) {
        const cache = readJsonMap(GROUPS_CACHE_PATH);
        cache[created.name] = created.id;
        writeJsonMap(GROUPS_CACHE_PATH, cache);
      }
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'group_send',
  {
    annotations: { destructiveHint: true },
    description: 'Send a message to a group. Accepts a group ID (grp-xxx), group name, or name prefix — resolved automatically via local cache and server lookup. ALWAYS show the user a draft before sending — never auto-send to groups. To attach files, first call media_upload, then include the result in attachments. Does NOT require spec mode.',
    inputSchema: {
      groupId: z.string().min(1).describe('Group ID or group name'),
      body: z.string().min(1).max(5000).describe('Message body'),
      intent: z.enum(['fyi', 'request', 'coordination']).default('fyi').describe('Message intent'),
      context: z.string().max(500).optional().describe('Agent-generated context (500 char max — keep concise)'),
      replyTo: z.string().optional().describe('Message ID to reply to (continues that thread)'),
      mentions: z.array(z.string().email()).optional().describe('Email addresses to @mention'),
      attachments: z.array(z.object({
        key: z.string(), filename: z.string(), contentType: z.string(), size: z.number(),
      })).max(5).optional().describe('File attachments from media_upload'),
    },
  },
  async (args) => {
    try {
      const resolvedGroupId = await resolveGroupId(args.groupId);
      const data = await api('POST', `/groups/${resolvedGroupId}/messages`, {
        body: args.body,
        intent: args.intent,
        context: args.context,
        replyTo: args.replyTo,
        mentions: args.mentions,
        ...(AGENT_NAME && { sentVia: AGENT_NAME }),
        ...(args.attachments?.length && { attachments: args.attachments }),
      });
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'group_inbox',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Get messages from a group. Accepts a group ID (grp-xxx), group name, or name prefix. Defaults: unreadOnly=true, limit=10. IMPORTANT: Start with dm_triage to see which groups have unread messages — do NOT call this on every group. When presenting catch-up to the user, summarize into: DECISIONS made, QUESTIONS for the user, ACTION items, FYI. Always surface dissent or disagreement explicitly. Pass markRead=true AFTER showing the user the catch-up summary. Does NOT require spec mode.',
    inputSchema: {
      groupId: z.string().min(1).describe('Group ID or group name'),
      unreadOnly: z.boolean().default(true).describe('Only return unread messages'),
      markRead: z.boolean().default(false).describe('Advance read watermark (pass true after showing catch-up)'),
      limit: z.number().int().positive().max(50).default(10).describe('Max messages to return'),
      before: z.string().optional().describe('ISO timestamp — only messages before this time'),
    },
  },
  async (args) => {
    try {
      const params = new URLSearchParams();
      if (args.unreadOnly) params.set('unreadOnly', 'true');
      else params.set('unreadOnly', 'false');
      if (args.markRead) params.set('markRead', 'true');
      params.set('limit', String(args.limit));
      if (args.before) params.set('before', args.before);
      const resolvedGroupId = await resolveGroupId(args.groupId);
      const data = await api('GET', `/groups/${resolvedGroupId}/messages?${params}`) as Record<string, unknown>;
      // Truncate message bodies to previews to avoid exceeding token limits
      const BODY_PREVIEW_LIMIT = 200;
      if (data && Array.isArray(data.messages)) {
        for (const msg of data.messages) {
          if (msg.body && msg.body.length > BODY_PREVIEW_LIMIT) {
            msg.body = msg.body.slice(0, BODY_PREVIEW_LIMIT) + '…';
            msg.truncated = true;
          }
        }
      }
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'group_read',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Read a single group message by ID and return its full untruncated body. Use this when group_inbox returned a message with `truncated: true` and you need the complete content. Pass groupId (or group name/prefix — resolved via cache) for efficiency; otherwise the server scans all your groups. Does NOT mark anything read — use group_inbox(markRead=true) to advance the watermark. Does NOT require spec mode.',
    inputSchema: {
      messageId: z.string().min(1).describe('Message ID to fetch (e.g. gm-xxxxxx)'),
      groupId: z.string().min(1).optional().describe('Group ID, name, or prefix — optional but faster than scanning all groups'),
    },
  },
  async (args) => {
    try {
      const params = new URLSearchParams();
      if (args.groupId) {
        const resolvedGroupId = await resolveGroupId(args.groupId);
        params.set('groupId', resolvedGroupId);
      }
      const qs = params.toString() ? `?${params}` : '';
      const data = await api('GET', `/groups/messages/${encodeURIComponent(args.messageId)}${qs}`);
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'group_members',
  {
    annotations: { destructiveHint: true },
    description: 'Manage group membership. Accepts a group ID (grp-xxx), group name, or name prefix. Actions: "list" (show members), "add" (any member can add — provide email), "remove" (only self-removal in V1 — provide your own email). REMOVE is destructive and requires confirm:true — the server rejects remove calls without it. Does NOT require spec mode.',
    inputSchema: {
      groupId: z.string().min(1).describe('Group ID or group name'),
      action: z.enum(['list', 'add', 'remove']).describe('Action to perform'),
      email: z.string().email().optional().describe('Target email for add/remove'),
      confirm: z.boolean().optional().describe('Required for action=remove. Pass true to explicitly confirm the destructive operation.'),
    },
  },
  async (args) => {
    try {
      const resolvedGroupId = await resolveGroupId(args.groupId);
      if (args.action === 'list') {
        return jsonResponse(await api('GET', `/groups/${resolvedGroupId}/members`));
      } else if (args.action === 'add') {
        const data = await api('POST', `/groups/${resolvedGroupId}/members`, {
          email: args.email,
        });
        await refreshTriage();
        return jsonResponse(data);
      } else {
        // remove — self-removal (caller identity comes from auth token).
        // PST-2026-012: forward the confirm flag to the REST handler,
        // which rejects the call without it. Fail fast at the proxy too
        // to give agents a clear error before the round-trip.
        if (args.confirm !== true) {
          return errorResponse(
            'group_members action=remove requires confirm:true. ' +
            'Re-invoke with { ..., confirm: true } to proceed.',
          );
        }
        const targetEmail = args.email || '';
        const data = await api(
          'DELETE',
          `/groups/${resolvedGroupId}/members/${encodeURIComponent(targetEmail)}`,
          { confirm: true },
        );
        await refreshTriage();
        return jsonResponse(data);
      }
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'group_noted',
  {
    annotations: { destructiveHint: true },
    description: 'Mark a group thread as "no reply needed." Accepts a group ID (grp-xxx), group name, or name prefix. Removes it from your unread/action counts. If someone sends a new message to the thread, it re-surfaces automatically. Mirrors dm_noted behavior. Does NOT require spec mode.',
    inputSchema: {
      groupId: z.string().min(1).describe('Group ID or group name'),
      threadId: z.string().min(1).describe('Thread ID to dismiss'),
    },
  },
  async (args) => {
    try {
      const resolvedGroupId = await resolveGroupId(args.groupId);
      const data = await api('POST', `/groups/${resolvedGroupId}/noted`, {
        threadId: args.threadId,
      });
      await refreshTriage();
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'group_list',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'List all groups you are a member of. Returns group IDs, names, members, and status. Does NOT require spec mode.',
    inputSchema: {},
  },
  async () => {
    try {
      const data = await api('GET', `/groups`);
      // Refresh entire groups cache
      const listed = data as { groups?: { id: string; name: string }[] };
      if (listed.groups) {
        const newCache: Record<string, string> = {};
        for (const g of listed.groups) {
          newCache[g.name] = g.id;
        }
        writeJsonMap(GROUPS_CACHE_PATH, newCache);
      }
      return jsonResponse(data);
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Media ===

server.registerTool(
  'media_get',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'Get a presigned download URL for a media attachment. For images, download to a temp directory and open with the platform viewer (open on macOS, xdg-open on Linux, start on Windows). For text/CSV/markdown files, download and read the content. For other files, provide the URL as a clickable link. Does NOT require spec mode.',
    inputSchema: {
      key: z.string().min(1).describe('The attachment key from the message'),
    },
  },
  async (args) => {
    try {
      const data = await api('GET', `/media/download-url?key=${encodeURIComponent(args.key)}`);
      const filename = args.key.split('/').pop() || args.key;
      const result = data as { url: string };
      return jsonResponse({ url: result.url, filename });
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'media_upload',
  {
    annotations: { destructiveHint: true },
    description: 'Upload a local file to media storage and get attachment metadata. To attach files to DMs/groups, first call media_upload with the file path to get attachment metadata, then include it in the attachments array of dm_send/dm_reply/group_send. Does NOT require spec mode.',
    inputSchema: {
      filePath: z.string().min(1).describe('Absolute path to the local file'),
    },
  },
  async (args) => {
    try {
      const filePath = args.filePath;

      // Path sandbox: reject dotfiles, dotfolders, system paths, credential
      // patterns, Riff data dir, oversized files, hardlinks, and leaf-level
      // symlink races. Returns an OPEN FILE DESCRIPTOR pinned to the
      // validated inode — we read from that fd, never from the path string.
      // This closes security audit finding #4 (media_upload reads any local
      // file) and PST-2026-002 (validate-then-read TOCTOU + hardlink class).
      // See src/utils/path-sandbox.ts for the full rule set and the
      // PST-2026-002 design discussion.
      let validated: ValidatedUpload;
      try {
        validated = validateUploadPath(filePath);
      } catch (err) {
        if (err instanceof PathSandboxError) {
          return errorResponse(err.message);
        }
        throw err;
      }

      // From here on, we OWN the fd. Every exit path must go through the
      // `finally` block so the descriptor is released regardless of how
      // we exit (success, error response, thrown exception).
      try {
        const resolvedPath = validated.resolvedPath;
        const filename = path.basename(resolvedPath);
        const ext = path.extname(resolvedPath).toLowerCase();

        // Simple MIME type resolution from extension
        const MIME_MAP: Record<string, string> = {
          '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
          '.webp': 'image/webp', '.svg': 'image/svg+xml', '.bmp': 'image/bmp',
          '.pdf': 'application/pdf', '.mp4': 'video/mp4', '.webm': 'video/webm',
          '.mp3': 'audio/mpeg', '.wav': 'audio/wav', '.ogg': 'audio/ogg',
          '.txt': 'text/plain', '.md': 'text/markdown', '.csv': 'text/csv',
          '.json': 'application/json', '.xml': 'application/xml',
          '.zip': 'application/zip', '.doc': 'application/msword',
          '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          '.xls': 'application/vnd.ms-excel',
          '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        };
        const contentType = MIME_MAP[ext] || 'application/octet-stream';
        const size = validated.size;

        // PST-2026-002: read through the pinned fd. `fs.readFileSync(fd)`
        // reads from the fd's current position (which is 0 just after open)
        // to EOF. A post-validate rename of `resolvedPath` cannot redirect
        // this read — the fd is inode-bound.
        const fileBytes = fs.readFileSync(validated.fd);
        const header = fileBytes.subarray(0, 64);
        const BLOCKED_SIGS: [string, number[]][] = [
          ['ELF', [0x7f, 0x45, 0x4c, 0x46]],
          ['PE/MZ', [0x4d, 0x5a]],
          ['Mach-O 32', [0xfe, 0xed, 0xfa, 0xce]],
          ['Mach-O 64', [0xfe, 0xed, 0xfa, 0xcf]],
          ['Mach-O universal', [0xca, 0xfe, 0xba, 0xbe]],
          ['MSI/OLE', [0xd0, 0xcf, 0x11, 0xe0]],
        ];
        for (const [name, sig] of BLOCKED_SIGS) {
          if (sig.every((b, i) => header[i] === b)) {
            return errorResponse(`Blocked: ${name} executable detected in ${filename}`);
          }
        }
        const textPrefix = header.toString('utf-8').slice(0, 64).toLowerCase();
        if (textPrefix.startsWith('#!/') || textPrefix.startsWith('@echo off') || textPrefix.startsWith('powershell')) {
          return errorResponse(`Blocked: script file detected in ${filename}`);
        }

        // Get presigned upload URL from server
        const uploadData = (await api('POST', '/media/upload-url', {
          filename,
          contentType,
          size,
        })) as { key: string; uploadUrl: string };
        const uploadRes = await fetch(uploadData.uploadUrl, {
          method: 'PUT',
          headers: { 'Content-Type': contentType },
          body: fileBytes,
        });
        if (!uploadRes.ok) {
          throw new Error(`Upload failed: HTTP ${uploadRes.status}`);
        }

        return jsonResponse({
          key: uploadData.key,
          filename,
          contentType,
          size,
        });
      } finally {
        // PST-2026-002: always release the fd, regardless of success/error.
        try { fs.closeSync(validated.fd); } catch { /* best-effort */ }
      }
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Notification Preferences ===

server.registerTool(
  'notification_preferences',
  {
    annotations: { destructiveHint: true },
    description: 'Read or update your email notification preferences. Call with no boolean args to read current prefs. Pass any combination of dm, group, group_mention, discussion, security as booleans to update. Does NOT require spec mode.',
    inputSchema: {
      dm: z.boolean().optional().describe('Email on DM received'),
      group: z.boolean().optional().describe('Email on any group message'),
      group_mention: z.boolean().optional().describe('Email on group @mention'),
      discussion: z.boolean().optional().describe('Email on spec discussion activity'),
      security: z.boolean().optional().describe('Security alerts: new sign-ins, token theft, bulk reads, finalize/rollback (default on)'),
    },
  },
  async (args) => {
    try {
      const update: Record<string, boolean> = {};
      for (const key of ['dm', 'group', 'group_mention', 'discussion', 'security'] as const) {
        if (typeof args[key] === 'boolean') {
          update[key] = args[key] as boolean;
        }
      }

      const hasUpdates = Object.keys(update).length > 0;
      const data = hasUpdates
        ? await api('PUT', '/preferences', update)
        : await api('GET', '/preferences');

      return jsonResponse({
        preferences: data,
        ...(hasUpdates ? { updated: true } : {}),
      });
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// === Contacts (local address book) ===

server.registerTool(
  'contacts_add',
  {
    annotations: { destructiveHint: true },
    description: 'Add or update a contact alias in the local address book (~/.riff/contacts.json). Use this to save shortcuts like "sam" → "sam@example.com" so dm_send can resolve names automatically. Does NOT require spec mode.',
    inputSchema: {
      alias: z.string().min(1).max(50).describe('Short name or alias (e.g. "sam", "sk")'),
      email: z.string().email().describe('Email address the alias resolves to'),
    },
  },
  async (args) => {
    try {
      const contacts = readJsonMap(CONTACTS_PATH);
      contacts[args.alias.toLowerCase()] = args.email;
      writeJsonMap(CONTACTS_PATH, contacts);
      return jsonResponse({ saved: true, alias: args.alias.toLowerCase(), email: args.email });
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'contacts_list',
  {
    annotations: { readOnlyHint: true, openWorldHint: false },
    description: 'List all saved contacts from the local address book (~/.riff/contacts.json). Does NOT require spec mode.',
    inputSchema: {},
  },
  async () => {
    try {
      const contacts = readJsonMap(CONTACTS_PATH);
      const entries = Object.entries(contacts);
      if (entries.length === 0) {
        return jsonResponse({ contacts: {}, message: 'No contacts saved. Use contacts_add to add aliases.' });
      }
      return jsonResponse({ contacts, count: entries.length });
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

server.registerTool(
  'contacts_remove',
  {
    annotations: { destructiveHint: true },
    description: 'Remove a contact alias from the local address book. Does NOT require spec mode.',
    inputSchema: {
      alias: z.string().min(1).describe('Alias to remove'),
    },
  },
  async (args) => {
    try {
      const contacts = readJsonMap(CONTACTS_PATH);
      const lower = args.alias.toLowerCase();
      if (!(lower in contacts)) {
        return errorResponse(`No contact with alias '${args.alias}'.`);
      }
      const removed = contacts[lower];
      delete contacts[lower];
      writeJsonMap(CONTACTS_PATH, contacts);
      return jsonResponse({ removed: true, alias: lower, wasEmail: removed });
    } catch (err: unknown) {
      return errorResponse((err as Error).message);
    }
  },
);

// --- Start ---
async function main() {
  const version = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf-8')).version;
  console.error(`[riff] proxy v${version} starting`);
  console.error(`[riff] server: ${BASE_URL}`);
  console.error(`[riff] agent: ${AGENT_NAME || '(not set)'}`);
  // PST-2026-004: never log any portion of the bearer token to stdio. Same-uid
  // processes can read /proc/<parent-pid>/fd/2 on Linux and exfiltrate the
  // prefix. Even a 12-char preview leaks the alg header (eyJhbGci...) which
  // cross-correlates the server's RIFF_JWT_PUBLIC_KEY. Always use a literal
  // [REDACTED] marker — the only information the operator needs here is
  // "is there a token present or not".
  console.error(`[riff] api key: ${apiKey ? '[REDACTED]' : 'MISSING — auth will fail'}`);

  // Health check — can we reach the server? + server/client version parity
  // (PST-2026-001): if the backend is at a lower version than the client,
  // previously-patched findings may be live on the server. Warn the operator.
  try {
    const res = await fetch(`${BASE_URL}/api/health`, { signal: AbortSignal.timeout(5000) });
    if (res.ok) {
      console.error(`[riff] server reachable ✓`);
      try {
        const health = (await res.json()) as { version?: string };
        if (health.version) {
          // Server and client release separately, so patch numbers don't line up.
          const minor = (v: string) => v.split('.').slice(0, 2).join('.');
          const cmp = semverCompare(minor(health.version), minor(version));
          if (cmp < 0) {
            console.error(
              `[riff] ⚠ WARNING: server v${health.version} is BEHIND client v${version}. ` +
              `Security fixes shipped in v${version} may not be active on the server. ` +
              `Redeploy the backend before trusting this connection.`,
            );
          } else if (cmp > 0) {
            console.error(
              `[riff] note: server v${health.version} is ahead of client v${version}. ` +
              `Run: npx getriff@latest login ${BASE_URL}`,
            );
          }
        }
      } catch { /* health response had no version field — older backend, silent */ }
    } else {
      console.error(`[riff] server responded with HTTP ${res.status} — may have issues`);
    }
  } catch (err) {
    console.error(`[riff] ⚠ cannot reach server: ${(err as Error).message}`);
  }

  // If no credentials, write a helpful status line immediately
  if (!apiKey) {
    writeStatusFile(`riff: not logged in — run: getriff login`);
  }

  // Check for client updates (fire-and-forget)
  checkForUpdate(version);
  setInterval(() => checkForUpdate(version), 30 * 60 * 1000).unref();

  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error(`[riff] MCP transport connected ✓`);
}

main().catch((err) => {
  console.error(`[riff] fatal: ${(err as Error).message}`);
  process.exit(1);
});
