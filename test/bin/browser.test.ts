import { describe, it, expect } from 'vitest';
import { browserCommand } from '../../src/bin/browser.js';

describe('browserCommand', () => {
  const url = 'https://app.getriff.org/cli/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A59445%2Fcb&state=abc_123';

  it('windows: passes the full URL (with &state=) as one argv entry, no cmd.exe', () => {
    const c = browserCommand('win32', url)!;
    expect(c.cmd).toBe('rundll32');
    expect(c.cmd).not.toBe('cmd');
    expect(c.args[c.args.length - 1]).toBe(url);
    expect(c.args.join(' ')).toContain('&state=abc_123');
  });

  it('mac and linux pass the URL through unchanged', () => {
    expect(browserCommand('darwin', url)).toEqual({ cmd: 'open', args: [url] });
    expect(browserCommand('linux', url)).toEqual({ cmd: 'xdg-open', args: [url] });
  });

  it('unknown platforms return null', () => {
    expect(browserCommand('aix', url)).toBeNull();
  });
});
