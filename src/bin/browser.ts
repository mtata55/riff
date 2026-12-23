/**
 * Cross-platform browser opening for the desktop loopback OAuth flow.
 *
 * Detects headless environments and returns false rather than spawning
 * something that won't work — the caller falls back to the device
 * authorization grant (RFC 8628) where the user manually visits a URL on
 * any browser-equipped device.
 */

import { spawn } from 'node:child_process';
import os from 'node:os';

/** Heuristic check for headless environments. Returns true if we should
 *  *not* try to open a browser locally. */
export function isHeadless(): boolean {
  // Explicit override always wins.
  if (process.env.RIFF_FORCE_HEADLESS === '1') return true;
  if (process.env.RIFF_FORCE_DESKTOP === '1') return false;

  // SSH session — almost certainly remote.
  if (process.env.SSH_CONNECTION || process.env.SSH_CLIENT || process.env.SSH_TTY) return true;

  // Containers tend not to have browsers. Heuristic, not authoritative.
  if (process.env.CODESPACES || process.env.GITPOD_WORKSPACE_ID) return true;

  // Linux without DISPLAY/WAYLAND_DISPLAY is headless.
  if (process.platform === 'linux' && !process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) {
    return true;
  }

  // CI environments — Jenkins, GitHub Actions, GitLab CI, etc.
  if (process.env.CI === 'true' || process.env.CI === '1') return true;

  return false;
}

/**
 * Try to open a URL in the user's default browser. Returns true if the
 * spawn succeeded (which is not the same as the user actually completing
 * the flow — the loopback HTTP server is what waits for the result). Returns
 * false on headless environments or platforms we don't recognise.
 */
/**
 * Pure helper: the command + argv used to open `url` on `platform`, or null
 * if unsupported. Exported for tests.
 *
 * Windows: do NOT go through `cmd /c start` — cmd.exe treats `&` as a command
 * separator, so an OAuth URL like `/cli/authorize?redirect_uri=...&state=...`
 * was truncated at the first `&` and the server rejected it with
 * "redirect_uri and state required". rundll32's FileProtocolHandler takes
 * the URL as a plain argv entry with no shell parsing.
 */
export function browserCommand(platform: NodeJS.Platform, url: string): { cmd: string; args: string[] } | null {
  if (platform === 'darwin') return { cmd: 'open', args: [url] };
  if (platform === 'win32') return { cmd: 'rundll32', args: ['url.dll,FileProtocolHandler', url] };
  if (platform === 'linux') return { cmd: 'xdg-open', args: [url] };
  return null;
}

export function openUrl(url: string): boolean {
  if (isHeadless()) return false;

  const command = browserCommand(os.platform(), url);
  if (!command) return false;
  const { cmd, args } = command;

  try {
    const child = spawn(cmd, args, {
      detached: true,
      stdio: 'ignore',
    });
    child.on('error', () => { /* swallow — caller checks loopback timeout */ });
    child.unref();
    return true;
  } catch {
    return false;
  }
}
