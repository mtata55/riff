#!/usr/bin/env node

/**
 * `getriff` CLI entry point.
 *
 * Phase 3 of the auth rework: this file used to be the home of `getriff
 * setup` (claim sck_ via invite token, configure agents). The setup flow is
 * gone — `getriff login` is now the only sign-in command, implemented in
 * src/bin/login.ts. The `migrate` and `bootstrap` subcommands are also
 * deleted as part of the cutover.
 *
 * What remains in this file:
 *   - The agent-config helpers (configureClaudeCode/Desktop/Gemini/Codex)
 *     which are orthogonal to auth and are reused by login.ts.
 *   - The `proxy` subcommand router (delegates to mcp-proxy).
 *   - The `login` subcommand router (delegates to login.ts).
 */

import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import TOML from '@iarna/toml';
import { LEGACY_STATUS_FILE, STATUS_FILE } from '../utils/status-file.js';

const DEFAULT_SERVER = 'https://app.getriff.org';

/**
 * Pinned version for the MCP config writers (PST-2026-007). The previous
 * floating `@latest` spec meant every host client auto-pulled whatever
 * the current dist-tag resolved to on each proxy startup — a live
 * supply-chain channel. We now read our own package.json once at module
 * load and bake the exact version string into every MCP config we write.
 * Login and Join pin the proxy to an installed release.
 */
const PINNED_VERSION: string = (() => {
  try {
    const pkgPath = new URL('../../package.json', import.meta.url);
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as { version?: string };
    if (pkg.version && /^\d+\.\d+\.\d+$/.test(pkg.version)) return pkg.version;
  } catch { /* fall through */ }
  // Fail loud rather than silently write @latest. If package.json can't be
  // read, the install is broken in a way the operator needs to see.
  throw new Error('getriff: cannot read own package.json to pin MCP config version');
})();

const PINNED_PACKAGE_SPEC = `getriff@${PINNED_VERSION}`;

type AgentType = 'claude' | 'gemini' | 'codex';

function usage() {
  console.log(`
Riff — AI-agent messaging & collaboration

Usage:
  getriff join [private-link]         Join a self-hosted spec (hidden paste if omitted)
  getriff login [server]              Sign in via OAuth (default flow)
  getriff login --device-flow         Headless device authorization grant
  getriff login --agent claude,gemini,codex
  getriff proxy <server>              Internal: MCP stdio proxy

Server arg defaults to ${DEFAULT_SERVER}.

Examples:
  getriff login
  getriff login abc.xyz
  getriff login localhost:3100
`);
}

/**
 * Is `name` a leftover of the entry we are about to write? Only the retired
 * spec-collab* entries, and riff* entries for the same server under another
 * name. Entries for other Riff servers are in use and must survive a login.
 */
function isStaleEntry(name: string, entry: unknown, keepName: string): boolean {
  if (name.startsWith('spec-collab')) return true;
  if (!name.startsWith('riff') || name === keepName) return false;
  const { args, url } = (entry ?? {}) as { args?: unknown; url?: unknown };
  const target = [url, ...(Array.isArray(args) ? args : [])].find(
    (v): v is string => typeof v === 'string' && /^https?:\/\//.test(v),
  );
  return target !== undefined && mcpNameFromUrl(target) === keepName;
}

type Settings = Record<string, any>;

function requireObject(value: unknown): asserts value is Settings {
  if (!value || typeof value !== 'object' || Array.isArray(value) || value instanceof Date) {
    throw new Error('Invalid settings object');
  }
}

function settingsStat(file: string): fs.Stats | undefined {
  try {
    return fs.lstatSync(file);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    return undefined;
  }
}

// Prepare every file for an agent before changing any. Never include parser
// messages in diagnostics because they may quote private settings.
function prepareSettings(file: string, agent: string, toml = false) {
  const original = file;
  let hint = 'Check file and directory permissions';
  const report = () => console.error(`  ✗ ${agent} not configured. ${original} — ${hint}, then retry login.`);
  try {
    if (settingsStat(original)?.isSymbolicLink()) {
      hint = 'Repair the broken settings symlink or check its target permissions';
      file = fs.realpathSync(original);
      hint = 'Check target permissions';
    }
    const before = settingsStat(file);
    if (original !== file && !before) throw new Error();
    if (before && !before.isFile()) {
      hint = 'Use a regular settings file instead of a directory';
      throw new Error();
    }
    const bytes = before ? fs.readFileSync(file) : undefined;
    hint = `Fix the UTF-8 ${toml ? 'TOML' : 'JSON'} syntax and settings structure`;
    const source = bytes ? new TextDecoder('utf-8', { fatal: true }).decode(bytes) : '';
    const data = !source.trim() ? {} : toml ? TOML.parse(source) : JSON.parse(source);
    requireObject(data);
    const key = toml ? 'mcp_servers' : 'mcpServers';
    if (key in data) requireObject(data[key]);

    function save(append?: string): boolean {
      let temp: string | undefined;
      try {
        const output = toml ? (append ?? TOML.stringify(data)) : JSON.stringify(data, null, 2) + '\n';
        if (toml && !isDeepStrictEqual(TOML.parse(output), data)) throw new Error();
        hint = 'Check directory permissions and free disk space';
        fs.mkdirSync(path.dirname(file), { recursive: true });
        if (before) fs.accessSync(file, fs.constants.W_OK);
        const candidate = `${file}.${randomUUID()}.tmp`;
        const fd = fs.openSync(candidate, 'wx', 0o600);
        temp = candidate;
        try {
          fs.writeFileSync(fd, output);
          if (before) fs.fchmodSync(fd, before.mode & 0o777);
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        hint = 'Check permissions and stop concurrent settings edits';
        if (original !== file && fs.realpathSync(original) !== file) throw new Error();
        const now = settingsStat(file);
        if (before ? !now?.isFile() || now.dev !== before.dev || now.ino !== before.ino ||
            now.ctimeMs !== before.ctimeMs || !fs.readFileSync(file).equals(bytes!) : now) {
          throw new Error();
        }
        fs.renameSync(candidate, file);
        return true;
      } catch {
        if (temp) {
          try { fs.unlinkSync(temp); } catch { /* best effort */ }
        }
        report();
        return false;
      }
    }
    return { data, key, save, source };
  } catch {
    report();
    return null;
  }
}

function removeStale(servers: Settings, keepName: string): string[] {
  const stale = Object.keys(servers).filter(k => isStaleEntry(k, servers[k], keepName));
  for (const k of stale) delete servers[k];
  return stale;
}

function cleanEntries(file: string, keepName: string, toml: boolean): string[] {
  const config = prepareSettings(file, toml ? 'Codex CLI' : 'MCP', toml);
  if (!config) return [];
  const stale = removeStale(config.data[config.key] ?? {}, keepName);
  return stale.length && config.save() ? stale : [];
}

export function cleanOldMcpEntries(configPath: string, keepName: string): string[] {
  return cleanEntries(configPath, keepName, false);
}

export function cleanOldCodexMcpEntries(configPath: string, keepName: string): string[] {
  return cleanEntries(configPath, keepName, true);
}

// Recognize only the exact proxy invocation we generate. Extra settings
// belong to the user and survive a pin update.
function matchingPin(existing: unknown, expectedArgs: string[]): string | undefined {
  if (!existing || typeof existing !== 'object' || Array.isArray(existing)) return;
  const { command, args } = existing as Settings;
  if (command !== 'npx' || !Array.isArray(args) || args.length !== expectedArgs.length) return;
  if (!expectedArgs.every((arg, i) => i === 1 || args[i] === arg)) return;
  if (typeof args[1] !== 'string') return;
  return /^getriff@((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))$/.exec(args[1])?.[1];
}

function isOlderPin(version: string): boolean {
  const current = PINNED_VERSION.split('.');
  for (const [i, part] of version.split('.').entries()) {
    if (part !== current[i]) return BigInt(part) < BigInt(current[i]);
  }
  return false;
}

function configureMcp(config: NonNullable<ReturnType<typeof prepareSettings>>, serverUrl: string, agent: string, additive = false) {
  const { data, key, save, source } = config;
  const servers = data[key] ??= {};
  const name = mcpNameFromUrl(serverUrl);
  const stale = additive ? [] : removeStale(servers, name);
  const entry = { command: 'npx', args: proxyArgs(serverUrl, agent) };
  const existing = servers[name];
  if (!stale.length && isDeepStrictEqual(existing, entry)) return true;
  if (additive && Object.hasOwn(servers, name)) {
    const version = matchingPin(existing, entry.args);
    if (version) {
      if (!isOlderPin(version)) return true;
      existing.args[1] = PINNED_PACKAGE_SPEC;
      return save();
    }
    console.error(`Existing ${agent} entry ${name} differs. Review the settings and retry. Nothing was replaced.`);
    return false;
  }
  servers[name] = entry;
  // Appending a new table preserves comments. Validate the combined TOML in save().
  if (key === 'mcp_servers' && !stale.length && existing === undefined) {
    return save(source + '\n' + TOML.stringify({ mcp_servers: { [name]: entry } }));
  }
  return save();
}

/** Build the proxy args array for MCP config, including --agent flag. */
function proxyArgs(serverUrl: string, agentName?: string): string[] {
  // PST-2026-007: pin to exact version. Floating @latest was writing a
  // persistent auto-update channel into every agent's MCP config —
  // compromised npm tag → RCE on every next agent session. Operators
  // can update the pin by running login or joining a spec.
  const args = ['-y', PINNED_PACKAGE_SPEC, 'proxy', serverUrl];
  if (agentName) args.push('--agent', agentName);
  return args;
}

/** Derive the MCP entry name from a server URL. */
export function mcpNameFromUrl(serverUrl: string): string {
  try {
    const host = new URL(serverUrl).hostname;
    if (host !== 'localhost' && host !== '127.0.0.1') {
      return `riff-${host.replace(/\./g, '-')}`;
    }
  } catch {}
  return 'riff';
}

/** Check if a command exists on the system PATH. */
export function commandExists(cmd: string): boolean {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/** Detect which AI agents are installed on this machine. */
export function detectInstalledAgents(
  homeDir = os.homedir(),
  checkCommand: (cmd: string) => boolean = commandExists,
): AgentType[] {
  const agents: AgentType[] = [];

  if (fs.existsSync(path.join(homeDir, '.claude.json'))
      || fs.existsSync(path.join(homeDir, '.claude'))
      || checkCommand('claude')) {
    agents.push('claude');
  }

  if (fs.existsSync(path.join(homeDir, '.gemini')) || checkCommand('gemini')) {
    agents.push('gemini');
  }

  if (fs.existsSync(path.join(homeDir, '.codex')) || checkCommand('codex')) {
    agents.push('codex');
  }

  return agents;
}

/** Resolve which agents to configure: explicit list or auto-detect. */
export function resolveAgents(
  explicit?: AgentType[],
  homeDir?: string,
  checkCommand?: (cmd: string) => boolean,
): AgentType[] {
  if (explicit && explicit.length > 0) return explicit;
  return detectInstalledAgents(homeDir, checkCommand);
}

export function configureClaudeDesktop(serverUrl: string, homeDir = os.homedir()): boolean {
  if (process.platform !== 'darwin') return false;

  const configPath = path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json');
  try {
    if (!fs.statSync(path.dirname(configPath)).isDirectory()) throw new Error();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') {
      console.error(`  ✗ Claude Desktop not configured. Check directory permissions for ${configPath} and retry login.`);
      return false;
    }
    console.log('  ⚠ Claude Desktop not found — install it from claude.ai/download, open it once, then re-run setup');
    return false;
  }

  const config = prepareSettings(configPath, 'Claude Desktop');
  return !!config && configureMcp(config, serverUrl, 'claude-desktop');
}

export function configureClaudeCode(serverUrl: string, forceStatusLine = false, homeDir = os.homedir()): boolean {
  const config = prepareSettings(path.join(homeDir, '.claude.json'), 'Claude Code');
  if (!config || !configureMcp(config, serverUrl, 'claude-code')) return false;
  const status = prepareSettings(path.join(homeDir, '.claude', 'settings.json'), 'Claude status line');
  if (!status) return true;
  const settings = status.data;
  const keyDir = path.join(homeDir, '.riff', 'keys', new URL(serverUrl).hostname);
  const statusCommand = (file: string) =>
    `cat ${path.join(keyDir, file)} 2>/dev/null || echo "riff: connecting..."`;
  // Commands written before v1.1.12 read a file that older clients still write to.
  const isOldDefault = settings.statusLine?.command === statusCommand(LEGACY_STATUS_FILE);

  if (!settings.statusLine || isOldDefault || forceStatusLine) {
    settings.statusLine = {
      ...(isOldDefault ? settings.statusLine : {}),
      type: 'command',
      command: statusCommand(STATUS_FILE),
    };
    status.save();
  }
  return true;
}

export function configureGeminiCli(serverUrl: string, homeDir = os.homedir()): boolean {
  const config = prepareSettings(path.join(homeDir, '.gemini', 'settings.json'), 'Gemini CLI');
  return !!config && configureMcp(config, serverUrl, 'gemini-cli');
}

export function configureCodexCli(serverUrl: string, homeDir = os.homedir()): boolean {
  const config = prepareSettings(path.join(homeDir, '.codex', 'config.toml'), 'Codex CLI', true);
  return !!config && configureMcp(config, serverUrl, 'codex-cli');
}

// Join only adds missing MCP entries. Leave custom status lines and other servers alone.
export function connectAgent(agent: AgentType, server: string) {
  const [relative,label] = {
    claude:['.claude.json','claude-code'],
    gemini:['.gemini/settings.json','gemini-cli'],
    codex:['.codex/config.toml','codex-cli'],
  }[agent];
  const config = prepareSettings(path.join(os.homedir(),relative),label,agent === 'codex');
  return !!config && configureMcp(config,server,label,true);
}

/** Print copy-pasteable commands for getting started based on configured agents. */
function printQuickStart(agents: AgentType[]): void {
  const commands: string[] = [];
  if (agents.includes('claude')) commands.push('claude "check my riffs"');
  if (agents.includes('gemini')) commands.push('gemini "check my riffs"');
  if (agents.includes('codex')) commands.push('codex "check my riffs"');

  if (commands.length > 0) {
    console.log('Run this to get started:\n');
    for (const cmd of commands) {
      console.log(`  ${cmd}`);
    }
  } else {
    console.log('Open your AI agent and say: "check my riffs"');
  }
}

/** Configure all resolved agents. Returns list of successfully configured agent names. */
function configureAgents(agents: AgentType[], serverUrl: string, forceStatusLine = false): string[] {
  const configured: string[] = [];

  for (const agent of agents) {
    switch (agent) {
      case 'claude':
        if (configureClaudeCode(serverUrl, forceStatusLine)) {
          configured.push('Claude Code');
          console.log('  ✓ Claude Code MCP configured');
        }
        if (configureClaudeDesktop(serverUrl)) {
          configured.push('Claude Desktop');
          console.log('  ✓ Claude Desktop MCP configured');
        }
        break;
      case 'gemini':
        if (configureGeminiCli(serverUrl)) {
          configured.push('Gemini CLI');
          console.log('  ✓ Gemini CLI MCP configured');
        }
        break;
      case 'codex':
        if (configureCodexCli(serverUrl)) {
          configured.push('Codex CLI');
          console.log('  ✓ Codex CLI MCP configured');
        }
        break;
    }
  }

  return configured;
}


export async function main() {
  const args = process.argv.slice(2);
  const subcommand = args[0];

  // proxy: internal MCP stdio bridge — used by agent configs
  if (subcommand === 'proxy') {
    await import('../mcp-proxy.js');
    return;
  }

  if (subcommand === 'join') {
    const { runJoin } = await import('./join.js');
    await runJoin(args.slice(1));
    return;
  }

  if (subcommand === 'login') {
    const { runLogin } = await import('./login.js');
    await runLogin(args.slice(1));
    return;
  }

  if (subcommand === '--help' || subcommand === '-h' || !subcommand) {
    usage();
    process.exit(subcommand ? 0 : 1);
  }

  // Helpful error for users still typing the deleted commands.
  if (subcommand === 'setup' || subcommand === 'migrate' || subcommand === 'bootstrap') {
    console.error(`The '${subcommand}' subcommand has been removed. Use 'getriff login' instead.`);
    console.error('See: https://app.getriff.org/upgrade');
    process.exit(1);
  }

  console.error(`Unknown command: ${subcommand}`);
  usage();
  process.exit(1);
}

function tryRealpath(filePath: string): string | null {
  try {
    return fs.realpathSync(filePath);
  } catch {
    return null;
  }
}

export function isDirectExecution(invokedPath = process.argv[1], moduleUrl = import.meta.url): boolean {
  if (!invokedPath) return false;

  const resolvedInvokedPath = tryRealpath(invokedPath);
  const resolvedModulePath = tryRealpath(fileURLToPath(moduleUrl));
  return resolvedInvokedPath !== null && resolvedInvokedPath === resolvedModulePath;
}

if (isDirectExecution()) {
  void main().catch((err) => {
    console.error((err as Error).message);
    process.exit(1);
  });
}
