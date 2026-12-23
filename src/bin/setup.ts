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
import path from 'node:path';
import os from 'node:os';
import { execSync } from 'node:child_process';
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
 * Operators who want to upgrade must re-run `getriff login`.
 */
const PINNED_VERSION: string = (() => {
  try {
    const pkgPath = new URL('../../package.json', import.meta.url);
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf-8')) as { version?: string };
    if (pkg.version && /^\d+\.\d+\.\d+/.test(pkg.version)) return pkg.version;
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

/**
 * Remove stale MCP entries from a JSON config file (Claude Code, Claude Desktop, or Gemini CLI).
 * See isStaleEntry for what counts as stale.
 * Returns list of removed entry names.
 */
export function cleanOldMcpEntries(configPath: string, keepName: string): string[] {
  try {
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    if (!config.mcpServers) return [];
    const stale = Object.keys(config.mcpServers).filter(k => isStaleEntry(k, config.mcpServers[k], keepName));
    if (stale.length === 0) return [];
    for (const k of stale) delete config.mcpServers[k];
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
    return stale;
  } catch {
    return [];
  }
}

/**
 * Remove stale MCP entries from a Codex CLI TOML config.
 * See isStaleEntry for what counts as stale.
 */
export function cleanOldCodexMcpEntries(configPath: string, keepName: string): string[] {
  try {
    const content = fs.readFileSync(configPath, 'utf-8');
    const config = TOML.parse(content) as Record<string, any>;
    if (!config.mcp_servers) return [];
    const stale = Object.keys(config.mcp_servers).filter(k => isStaleEntry(k, config.mcp_servers[k], keepName));
    if (stale.length === 0) return [];
    for (const k of stale) delete config.mcp_servers[k];
    fs.writeFileSync(configPath, TOML.stringify(config as any));
    return stale;
  } catch {
    return [];
  }
}

/** Build the proxy args array for MCP config, including --agent flag. */
function proxyArgs(serverUrl: string, agentName?: string): string[] {
  // PST-2026-007: pin to exact version. Floating @latest was writing a
  // persistent auto-update channel into every agent's MCP config —
  // compromised npm tag → RCE on every next agent session. Operators who
  // want a new version must re-run `getriff login`.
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
    execSync(`which ${cmd}`, { stdio: 'ignore' });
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
  if (!fs.existsSync(path.dirname(configPath))) {
    console.log('  ⚠ Claude Desktop not found — install it from claude.ai/download, open it once, then re-run setup');
    return false;
  }

  const mcpName = mcpNameFromUrl(serverUrl);

  // Clean stale entries before adding new one
  cleanOldMcpEntries(configPath, mcpName);

  let config: any = {};
  try {
    config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
  } catch {
    console.log('  ℹ No existing Claude Desktop config — creating fresh');
  }

  if (!config.mcpServers) config.mcpServers = {};

  config.mcpServers[mcpName] = {
    command: 'npx',
    args: proxyArgs(serverUrl, 'claude-desktop'),
  };

  try {
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
  } catch (err) {
    console.error(`  ✗ Failed to write Claude Desktop config: ${(err as Error).message}`);
    return false;
  }
  return true;
}

export function configureClaudeCode(serverUrl: string, forceStatusLine = false, homeDir = os.homedir()): boolean {
  const claudeConfigPath = path.join(homeDir, '.claude.json');
  const mcpName = mcpNameFromUrl(serverUrl);

  // Clean stale entries before adding new one
  cleanOldMcpEntries(claudeConfigPath, mcpName);

  let config: any = {};
  try {
    config = JSON.parse(fs.readFileSync(claudeConfigPath, 'utf-8'));
  } catch {
    console.log('  ℹ No existing Claude Code config — creating fresh');
  }

  if (!config.mcpServers) config.mcpServers = {};

  config.mcpServers[mcpName] = {
    command: 'npx',
    args: proxyArgs(serverUrl, 'claude-code'),
  };

  try {
    fs.writeFileSync(claudeConfigPath, JSON.stringify(config, null, 2) + '\n');
  } catch (err) {
    console.error(`  ✗ Failed to write Claude Code config (~/.claude.json): ${(err as Error).message}`);
    return false;
  }

  // Configure statusLine in ~/.claude/settings.json
  const claudeSettingsDir = path.join(homeDir, '.claude');
  fs.mkdirSync(claudeSettingsDir, { recursive: true });
  const claudeSettingsPath = path.join(claudeSettingsDir, 'settings.json');
  let settings: any = {};
  try {
    settings = JSON.parse(fs.readFileSync(claudeSettingsPath, 'utf-8'));
  } catch {
    // Fresh settings file — fine
  }

  const keyDir = path.join(homeDir, '.riff', 'keys', new URL(serverUrl).hostname);
  const statusCommand = (file: string) =>
    `cat ${path.join(keyDir, file)} 2>/dev/null || echo "riff: connecting..."`;
  // Commands written before v1.1.12 read a file that older clients still write to.
  const isOldDefault = settings.statusLine?.command === statusCommand(LEGACY_STATUS_FILE);

  if (!settings.statusLine || isOldDefault || forceStatusLine) {
    try {
      settings.statusLine = {
        ...(isOldDefault ? settings.statusLine : {}),
        type: 'command',
        command: statusCommand(STATUS_FILE),
      };
      fs.writeFileSync(claudeSettingsPath, JSON.stringify(settings, null, 2) + '\n');
    } catch (err) {
      console.error(`  ⚠ Could not configure status line: ${(err as Error).message}`);
    }
  }

  return true;
}

/** Configure Gemini CLI MCP server. Same JSON format as Claude Code. */
export function configureGeminiCli(serverUrl: string, homeDir = os.homedir()): boolean {
  const geminiDir = path.join(homeDir, '.gemini');
  const configPath = path.join(geminiDir, 'settings.json');
  const mcpName = mcpNameFromUrl(serverUrl);

  try {
    fs.mkdirSync(geminiDir, { recursive: true });
  } catch (err) {
    console.error(`  ✗ Could not create ~/.gemini directory: ${(err as Error).message}`);
    return false;
  }

  // Clean stale entries (same JSON format as Claude)
  cleanOldMcpEntries(configPath, mcpName);

  let config: any = {};
  try {
    config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
  } catch {
    // Fresh config — fine
  }

  if (!config.mcpServers) config.mcpServers = {};

  config.mcpServers[mcpName] = {
    command: 'npx',
    args: proxyArgs(serverUrl, 'gemini-cli'),
  };

  try {
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
  } catch (err) {
    console.error(`  ✗ Failed to write Gemini CLI config: ${(err as Error).message}`);
    return false;
  }
  return true;
}

/** Configure Codex CLI MCP server using TOML format. */
export function configureCodexCli(serverUrl: string, homeDir = os.homedir()): boolean {
  const codexDir = path.join(homeDir, '.codex');
  const configPath = path.join(codexDir, 'config.toml');
  const mcpName = mcpNameFromUrl(serverUrl);

  try {
    fs.mkdirSync(codexDir, { recursive: true });
  } catch (err) {
    console.error(`  ✗ Could not create ~/.codex directory: ${(err as Error).message}`);
    return false;
  }

  // Clean stale entries
  cleanOldCodexMcpEntries(configPath, mcpName);

  let config: Record<string, any> = {};
  try {
    const content = fs.readFileSync(configPath, 'utf-8');
    config = TOML.parse(content) as Record<string, any>;
  } catch {
    // Fresh config — fine
  }

  if (!config.mcp_servers) config.mcp_servers = {};

  config.mcp_servers[mcpName] = {
    command: 'npx',
    args: proxyArgs(serverUrl, 'codex-cli'),
  };

  try {
    fs.writeFileSync(configPath, TOML.stringify(config as any));
  } catch (err) {
    console.error(`  ✗ Failed to write Codex CLI config: ${(err as Error).message}`);
    return false;
  }
  return true;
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

  // login: the only sign-in path. Delegated to login.ts.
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
