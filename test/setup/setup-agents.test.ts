/**
 * Unit tests for multi-agent MCP setup configuration.
 *
 * Tests that configureGeminiCli and configureCodexCli write
 * correct config files in the right format for each agent.
 */
import { vi, describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { pathToFileURL } from 'node:url';
import { runLogin } from '../../src/bin/login.js';
import * as keystore from '../../src/bin/keystore.js';
import TOML from '@iarna/toml';
import {
  configureGeminiCli,
  configureCodexCli,
  configureClaudeCode,
  configureClaudeDesktop,
  cleanOldMcpEntries,
  cleanOldCodexMcpEntries,
  mcpNameFromUrl,
  resolveAgents,
  detectInstalledAgents,
  commandExists,
  isDirectExecution,
} from '../../src/bin/setup.js';

// PST-2026-007: setup.ts bakes the package.json version into the MCP
// config. Tests must compare against that same string, not a floating
// `@latest`, or they regress the supply-chain fix silently.
const PKG = JSON.parse(
  fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf-8'),
) as { version: string };
const PINNED = `getriff@${PKG.version}`;

const noPathCheck = () => false;

let tmpHome: string;

beforeEach(() => {
  tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), 'riff-setup-test-'));
});

afterEach(() => {
  fs.rmSync(tmpHome, { recursive: true, force: true });
});

describe('configureGeminiCli', () => {
  it('writes correct JSON with mcpServers entry', () => {
    const result = configureGeminiCli('https://app.getriff.org', tmpHome);
    expect(result).toBe(true);

    const configPath = path.join(tmpHome, '.gemini', 'settings.json');
    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    expect(config.mcpServers['riff-app-getriff-org']).toEqual({
      command: 'npx',
      args: ['-y', PINNED, 'proxy', 'https://app.getriff.org', '--agent', 'gemini-cli'],
    });
  });

  it('preserves existing settings.json keys', () => {
    const geminiDir = path.join(tmpHome, '.gemini');
    fs.mkdirSync(geminiDir, { recursive: true });
    fs.writeFileSync(
      path.join(geminiDir, 'settings.json'),
      JSON.stringify({ theme: 'dark', customKey: 42 }, null, 2) + '\n',
    );

    configureGeminiCli('https://app.getriff.org', tmpHome);

    const config = JSON.parse(fs.readFileSync(path.join(geminiDir, 'settings.json'), 'utf-8'));
    expect(config.theme).toBe('dark');
    expect(config.customKey).toBe(42);
    expect(config.mcpServers['riff-app-getriff-org']).toBeDefined();
  });

  it('creates ~/.gemini/ directory if missing', () => {
    const geminiDir = path.join(tmpHome, '.gemini');
    expect(fs.existsSync(geminiDir)).toBe(false);

    configureGeminiCli('http://localhost:3100', tmpHome);

    expect(fs.existsSync(geminiDir)).toBe(true);
    const config = JSON.parse(fs.readFileSync(path.join(geminiDir, 'settings.json'), 'utf-8'));
    expect(config.mcpServers.riff).toEqual({
      command: 'npx',
      args: ['-y', PINNED, 'proxy', 'http://localhost:3100', '--agent', 'gemini-cli'],
    });
  });

  it('uses "riff" name for localhost URLs', () => {
    configureGeminiCli('http://localhost:3100', tmpHome);
    const config = JSON.parse(
      fs.readFileSync(path.join(tmpHome, '.gemini', 'settings.json'), 'utf-8'),
    );
    expect(config.mcpServers.riff).toBeDefined();
    expect(config.mcpServers['riff-localhost']).toBeUndefined();
  });
});

describe('configureCodexCli', () => {
  it('writes correct TOML with mcp_servers section', () => {
    const result = configureCodexCli('https://app.getriff.org', tmpHome);
    expect(result).toBe(true);

    const configPath = path.join(tmpHome, '.codex', 'config.toml');
    const config = TOML.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, any>;
    expect(config.mcp_servers['riff-app-getriff-org']).toBeDefined();
    expect(config.mcp_servers['riff-app-getriff-org'].command).toBe('npx');
    expect(config.mcp_servers['riff-app-getriff-org'].args).toEqual([
      '-y', PINNED, 'proxy', 'https://app.getriff.org', '--agent', 'codex-cli',
    ]);
  });

  it('preserves existing TOML content', () => {
    const codexDir = path.join(tmpHome, '.codex');
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(
      path.join(codexDir, 'config.toml'),
      'model = "gpt-5.4"\nmodel_reasoning_effort = "high"\n',
    );

    configureCodexCli('https://app.getriff.org', tmpHome);

    const config = TOML.parse(
      fs.readFileSync(path.join(codexDir, 'config.toml'), 'utf-8'),
    ) as Record<string, any>;
    expect(config.model).toBe('gpt-5.4');
    expect(config.model_reasoning_effort).toBe('high');
    expect(config.mcp_servers['riff-app-getriff-org']).toBeDefined();
  });

  it('updates its own entry on a second login and keeps other Riff servers', () => {
    configureCodexCli('https://my-server.com', tmpHome);
    configureCodexCli('https://app.getriff.org', tmpHome);
    configureCodexCli('https://app.getriff.org', tmpHome);

    const config = TOML.parse(
      fs.readFileSync(path.join(tmpHome, '.codex', 'config.toml'), 'utf-8'),
    ) as Record<string, any>;
    expect(Object.keys(config.mcp_servers).sort()).toEqual(['riff-app-getriff-org', 'riff-my-server-com']);
  });

  it('creates ~/.codex/ directory if missing', () => {
    const codexDir = path.join(tmpHome, '.codex');
    expect(fs.existsSync(codexDir)).toBe(false);

    configureCodexCli('http://localhost:3100', tmpHome);

    expect(fs.existsSync(codexDir)).toBe(true);
  });
});

describe('cleanOldMcpEntries (JSON)', () => {
  it('removes stale spec-collab and riff entries', () => {
    const configPath = path.join(tmpHome, 'test-config.json');
    fs.writeFileSync(configPath, JSON.stringify({
      mcpServers: {
        'spec-collab': { command: 'old' },
        'riff': { command: 'npx', args: ['-y', 'getriff@1.0.0', 'proxy', 'https://app.getriff.org'] },
        'riff-my-server-com': { command: 'npx', args: ['-y', 'getriff@1.1.9', 'proxy', 'https://my-server.com'] },
        'riff-app-getriff-org': { command: 'keep' },
        'other-tool': { command: 'unrelated' },
      },
    }, null, 2));

    const removed = cleanOldMcpEntries(configPath, 'riff-app-getriff-org');
    expect(removed).toContain('spec-collab');
    expect(removed).toContain('riff'); // same server, older name
    expect(removed).not.toContain('riff-my-server-com');
    expect(removed).not.toContain('riff-app-getriff-org');

    const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    expect(config.mcpServers['riff-app-getriff-org']).toBeDefined();
    expect(config.mcpServers['other-tool']).toBeDefined();
    expect(config.mcpServers['riff-my-server-com']).toBeDefined();
    expect(config.mcpServers['spec-collab']).toBeUndefined();
  });
});

describe('cleanOldCodexMcpEntries (TOML)', () => {
  it('removes stale spec-collab and riff entries from TOML', () => {
    const configPath = path.join(tmpHome, 'config.toml');
    const config: Record<string, any> = {
      model: 'gpt-5.4',
      mcp_servers: {
        'spec-collab': { command: 'old' },
        'riff': { command: 'npx', args: ['-y', 'getriff@1.0.0', 'proxy', 'https://app.getriff.org'] },
        'riff-my-server-com': { command: 'npx', args: ['-y', 'getriff@1.1.9', 'proxy', 'https://my-server.com'] },
        'riff-app-getriff-org': { command: 'keep' },
      },
    };
    fs.writeFileSync(configPath, TOML.stringify(config as any));

    const removed = cleanOldCodexMcpEntries(configPath, 'riff-app-getriff-org');
    expect(removed).toContain('spec-collab');
    expect(removed).toContain('riff'); // same server, older name
    expect(removed).not.toContain('riff-my-server-com');

    const updated = TOML.parse(fs.readFileSync(configPath, 'utf-8')) as Record<string, any>;
    expect(updated.mcp_servers['riff-app-getriff-org']).toBeDefined();
    expect(updated.mcp_servers['spec-collab']).toBeUndefined();
    expect(updated.mcp_servers['riff-my-server-com']).toBeDefined();
    expect(updated.model).toBe('gpt-5.4');
  });
});

// parseArgs deleted in Phase 3 — flag parsing moved to login.ts (parseLoginArgs).
// Login flag tests live in test/bin/login.test.ts.

describe('detectInstalledAgents', () => {
  it('detects claude when .claude.json exists', () => {
    fs.writeFileSync(path.join(tmpHome, '.claude.json'), '{}');
    const result = detectInstalledAgents(tmpHome, noPathCheck);
    expect(result).toEqual(['claude']);
  });

  it('detects claude when .claude/ dir exists', () => {
    fs.mkdirSync(path.join(tmpHome, '.claude'));
    const result = detectInstalledAgents(tmpHome, noPathCheck);
    expect(result).toEqual(['claude']);
  });

  it('detects gemini when .gemini/ exists', () => {
    fs.mkdirSync(path.join(tmpHome, '.gemini'));
    const result = detectInstalledAgents(tmpHome, noPathCheck);
    expect(result).toEqual(['gemini']);
  });

  it('detects codex when .codex/ exists', () => {
    fs.mkdirSync(path.join(tmpHome, '.codex'));
    const result = detectInstalledAgents(tmpHome, noPathCheck);
    expect(result).toEqual(['codex']);
  });

  it('detects all three when all config dirs exist', () => {
    fs.writeFileSync(path.join(tmpHome, '.claude.json'), '{}');
    fs.mkdirSync(path.join(tmpHome, '.gemini'));
    fs.mkdirSync(path.join(tmpHome, '.codex'));
    const result = detectInstalledAgents(tmpHome, noPathCheck);
    expect(result).toEqual(['claude', 'gemini', 'codex']);
  });

  it('returns empty when nothing installed and no PATH match', () => {
    const result = detectInstalledAgents(tmpHome, noPathCheck);
    expect(result).toEqual([]);
  });

  it('falls back to PATH check when no config dirs', () => {
    // Use real commandExists — should find at least something on dev machines,
    // but the important thing is it doesn't crash
    const result = detectInstalledAgents(tmpHome, commandExists);
    expect(Array.isArray(result)).toBe(true);
  });
});

describe('resolveAgents', () => {
  it('returns explicit list when provided', () => {
    const result = resolveAgents(['gemini', 'codex']);
    expect(result).toEqual(['gemini', 'codex']);
  });

  it('auto-detects using homeDir with no PATH fallback', () => {
    fs.writeFileSync(path.join(tmpHome, '.claude.json'), '{}');
    fs.mkdirSync(path.join(tmpHome, '.gemini'));
    const result = resolveAgents(undefined, tmpHome, noPathCheck);
    expect(result).toContain('claude');
    expect(result).toContain('gemini');
    expect(result).not.toContain('codex');
  });
});

describe('mcpNameFromUrl', () => {
  it('returns "riff" for localhost', () => {
    expect(mcpNameFromUrl('http://localhost:3100')).toBe('riff');
    expect(mcpNameFromUrl('http://127.0.0.1:3100')).toBe('riff');
  });

  it('returns hostname-based name for remote URLs', () => {
    expect(mcpNameFromUrl('https://app.getriff.org')).toBe('riff-app-getriff-org');
  });
});

describe('configureClaudeCode', () => {
  it('writes config to custom homeDir', () => {
    const result = configureClaudeCode('http://localhost:3100', false, tmpHome);
    expect(result).toBe(true);

    const config = JSON.parse(
      fs.readFileSync(path.join(tmpHome, '.claude.json'), 'utf-8'),
    );
    expect(config.mcpServers.riff).toEqual({
      command: 'npx',
      args: ['-y', PINNED, 'proxy', 'http://localhost:3100', '--agent', 'claude-code'],
    });
  });

  describe('status line', () => {
    const settingsPath = () => path.join(tmpHome, '.claude', 'settings.json');
    const command = (file: string) =>
      `cat ${path.join(tmpHome, '.riff', 'keys', 'localhost', file)} 2>/dev/null || echo "riff: connecting..."`;
    const configureWith = (statusLine: unknown) => {
      fs.mkdirSync(path.dirname(settingsPath()), { recursive: true });
      fs.writeFileSync(settingsPath(), JSON.stringify({ statusLine }));
      configureClaudeCode('http://localhost:3100', false, tmpHome);
      return JSON.parse(fs.readFileSync(settingsPath(), 'utf-8')).statusLine;
    };

    it('moves the old default command to the new file', () => {
      expect(configureWith({ type: 'command', command: command('dm-status.txt'), padding: 0 }))
        .toEqual({ type: 'command', command: command('status-line.txt'), padding: 0 });
    });

    it('leaves a custom command alone', () => {
      const custom = { type: 'command', command: '~/my-statusline.sh' };
      expect(configureWith(custom)).toEqual(custom);
    });
  });
});

describe('isDirectExecution', () => {
  it('treats a symlinked npm bin path as direct execution', () => {
    const actualEntryPath = path.join(tmpHome, 'dist', 'bin', 'setup.js');
    const binDir = path.join(tmpHome, 'node_modules', '.bin');
    const symlinkPath = path.join(binDir, 'getriff');

    fs.mkdirSync(path.dirname(actualEntryPath), { recursive: true });
    fs.mkdirSync(binDir, { recursive: true });
    fs.writeFileSync(actualEntryPath, '// test entrypoint\n');
    fs.symlinkSync(actualEntryPath, symlinkPath);

    expect(isDirectExecution(symlinkPath, pathToFileURL(actualEntryPath).href)).toBe(true);
  });

  it('returns false when imported by a different executable', () => {
    const actualEntryPath = path.join(tmpHome, 'dist', 'bin', 'setup.js');
    const otherPath = path.join(tmpHome, 'node_modules', '.bin', 'vitest');

    fs.mkdirSync(path.dirname(actualEntryPath), { recursive: true });
    fs.mkdirSync(path.dirname(otherPath), { recursive: true });
    fs.writeFileSync(actualEntryPath, '// test entrypoint\n');
    fs.writeFileSync(otherPath, '// test runner\n');

    expect(isDirectExecution(otherPath, pathToFileURL(actualEntryPath).href)).toBe(false);
  });
});

describe('settings safety', () => {
  const server = 'https://example.com';
  const claude = () => configureClaudeCode(server, false, tmpHome);
  const gemini = () => configureGeminiCli(server, tmpHome);
  const codex = () => configureCodexCli(server, tmpHome);
  const desktop = () => configureClaudeDesktop(server, tmpHome);

  afterEach(() => vi.restoreAllMocks());

  const cases: [string, () => boolean][] = [
    ['.claude.json', claude],
    ['.claude/settings.json', claude],
    ['.gemini/settings.json', gemini],
    ['.codex/config.toml', codex],
  ];
  if (process.platform === 'darwin') {
    cases.push(['Library/Application Support/Claude/claude_desktop_config.json', desktop]);
  }

  for (const [relative, configure] of cases) {
    for (const failure of ['malformed', 'unreadable']) {
      it(`leaves ${failure} ${relative} untouched and names the file`, () => {
        const file = path.join(tmpHome, relative);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        const original = failure === 'malformed' ? '[private setting' :
          relative.endsWith('toml') ? 'keep = true' : '{"keep":true}';
        fs.writeFileSync(file, original);
        const error = vi.spyOn(console, 'error').mockImplementation(() => {});
        const read = vi.spyOn(fs, 'readFileSync');
        if (failure === 'unreadable') {
          read.mockImplementationOnce(() => { throw Object.assign(new Error(), { code: 'EACCES' }); });
        }
        expect(configure()).toBe(relative === '.claude/settings.json');
        read.mockRestore();
        expect(fs.readFileSync(file, 'utf8')).toBe(original);
        expect(error).toHaveBeenCalledWith(expect.stringContaining(file));
        expect(error.mock.calls.flat().join(' ')).toContain('not configured');
        expect(error.mock.calls.flat().join(' ')).not.toContain('private setting');
        if (relative === '.claude/settings.json') {
          expect(JSON.parse(fs.readFileSync(path.join(tmpHome, '.claude.json'), 'utf8')).mcpServers['riff-example-com']).toBeDefined();
        }
      });
    }
  }

  it('keeps login successful and configures the next agent after a settings error', async () => {
    vi.spyOn(os, 'homedir').mockReturnValue(tmpHome);
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const save = vi.spyOn(keystore, 'save').mockResolvedValue(undefined);
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(Response.json({ expires_in: 60, interval: 0 }))
      .mockResolvedValueOnce(Response.json({ access_token: 'fixture' }));
    const broken = path.join(tmpHome, '.claude.json');
    fs.writeFileSync(broken, '{');
    await expect(runLogin([server, '--device-flow', '--agent', 'claude,gemini'])).resolves.toBeUndefined();
    expect(save).toHaveBeenCalledOnce();
    expect(fs.readFileSync(broken, 'utf8')).toBe('{');
    expect(fs.existsSync(path.join(tmpHome, '.gemini/settings.json'))).toBe(true);
  });

  it('rejects unexpected shapes, invalid encoding and empty JSON', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const file = path.join(tmpHome, '.claude.json');
    for (const value of ['null', '[]', '{"mcpServers":[]}', Buffer.from([255])]) {
      fs.writeFileSync(file, value);
      expect(claude()).toBe(false);
      expect(fs.readFileSync(file)).toEqual(Buffer.from(value));
    }
  });

  it('refuses dangling links and atomically updates live targets during cleanup and setup', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const file = path.join(tmpHome, '.claude.json');
    const target = path.join(tmpHome, 'target');
    fs.symlinkSync(target, file);
    expect(claude()).toBe(false);
    expect(fs.existsSync(target)).toBe(false);
    const original = '{"mcpServers":{"spec-collab":{}}}';
    fs.writeFileSync(target, original);
    fs.chmodSync(target, 0o640);
    expect(cleanOldMcpEntries(file, 'riff')).toEqual(['spec-collab']);
    expect(claude()).toBe(true);
    expect(fs.readlinkSync(file)).toBe(target);
    expect(fs.statSync(target).mode & 0o777).toBe(0o640);
    expect(JSON.parse(fs.readFileSync(target, 'utf8')).mcpServers['riff-example-com']).toBeDefined();
  });

  it('accepts blank JSON settings', () => {
    for (const blank of ['', '  \n']) {
      fs.writeFileSync(path.join(tmpHome, '.claude.json'), blank);
      expect(claude()).toBe(true);
    }
  });

  it('preserves mode and comments on add and repeated login', () => {
    const file = path.join(tmpHome, '.codex/config.toml');
    fs.mkdirSync(path.dirname(file));
    const original = '# keep\nmodel = "example" # inline\n';
    fs.writeFileSync(file, original);
    fs.chmodSync(file, 0o640);
    expect(codex()).toBe(true);
    expect(codex()).toBe(true);
    expect(fs.statSync(file).mode & 0o777).toBe(0o640);
    expect(fs.readFileSync(file, 'utf8').startsWith(original)).toBe(true);
  });

  it('keeps stale entries and removes the temporary file if rename fails', () => {
    const file = path.join(tmpHome, '.codex/config.toml');
    fs.mkdirSync(path.dirname(file));
    const original = '[mcp_servers.spec-collab]\ncommand="old"\n';
    fs.writeFileSync(file, original);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(fs, 'renameSync').mockImplementation(() => { throw new Error(); });
    expect(cleanOldCodexMcpEntries(file, 'riff')).toEqual([]);
    expect(codex()).toBe(false);
    expect(fs.readFileSync(file, 'utf8')).toBe(original);
    expect(fs.readdirSync(path.dirname(file))).toEqual(['config.toml']);
  });
});
