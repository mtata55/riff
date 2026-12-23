import { beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  LEGACY_STATUS_FILE, STATUS_FILE, recordClientVersion, updateNeeded, writeStatusLine,
} from '../../src/utils/status-file.js';

let dir: string;
beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'riff-status-')); });

describe('writeStatusLine', () => {
  it('writes both files, private to the user', () => {
    fs.writeFileSync(path.join(dir, LEGACY_STATUS_FILE), 'old', { mode: 0o644 });
    writeStatusLine(dir, 'riff: clear');
    for (const name of [STATUS_FILE, LEGACY_STATUS_FILE]) {
      expect(fs.readFileSync(path.join(dir, name), 'utf-8')).toBe('riff: clear');
      if (process.platform !== 'win32') {
        expect(fs.statSync(path.join(dir, name)).mode & 0o777).toBe(0o600);
      }
    }
  });
});

describe('updateNeeded', () => {
  it('compares this client with the latest release', () => {
    expect(updateNeeded(dir, '1.1.9', '1.1.10')).toBe(true);
    expect(updateNeeded(dir, '1.1.10', '1.1.10')).toBe(false);
  });

  it('goes quiet in an old session once a newer client has run', () => {
    recordClientVersion(dir, '1.1.12');
    expect(updateNeeded(dir, '1.1.12', '1.1.13')).toBe(true);
    recordClientVersion(dir, '1.1.13');
    recordClientVersion(dir, '1.1.12'); // an old session restarting doesn't lower it
    expect(updateNeeded(dir, '1.1.12', '1.1.13')).toBe(false);
    expect(updateNeeded(dir, '1.1.12', '1.1.14')).toBe(true);
  });
});
