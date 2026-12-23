// Files behind the status line. All of them live in the per-host keystore
// directory and are shared by every proxy running on this machine.
//
//   status-line.txt     what status line commands should read
//   dm-status.txt       same content, for commands set up before v1.1.12. Clients
//                       up to v1.1.11 write only this one, so it can carry their
//                       outdated update notices.
//   client-version.txt  newest client version that has run here
import fs from 'node:fs';
import path from 'node:path';

export const STATUS_FILE = 'status-line.txt';
export const LEGACY_STATUS_FILE = 'dm-status.txt';
const VERSION_FILE = 'client-version.txt';

export function semverCompare(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

// 0600: DM counts are private to this user, and writeFileSync alone would use
// the umask default or keep an existing file's looser mode.
function writePrivate(dir: string, name: string, content: string) {
  const file = path.join(dir, name);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, content, { mode: 0o600 });
  try { fs.chmodSync(file, 0o600); } catch { /* best-effort against umask */ }
}

export function writeStatusLine(dir: string, line: string) {
  writePrivate(dir, STATUS_FILE, line);
  writePrivate(dir, LEGACY_STATUS_FILE, line);
}

function newestClientVersion(dir: string): string | null {
  try {
    const v = fs.readFileSync(path.join(dir, VERSION_FILE), 'utf-8').trim();
    return /^\d+\.\d+\.\d+$/.test(v) ? v : null;
  } catch {
    return null;
  }
}

export function recordClientVersion(dir: string, version: string) {
  const newest = newestClientVersion(dir);
  if (!newest || semverCompare(newest, version) < 0) writePrivate(dir, VERSION_FILE, version);
}

/**
 * True when neither this client nor any other that has run on this machine is
 * at `latest`. A session left open across an upgrade must not keep telling the
 * user to upgrade.
 */
export function updateNeeded(dir: string, ownVersion: string, latest: string): boolean {
  const newest = newestClientVersion(dir);
  return semverCompare(ownVersion, latest) < 0 && (!newest || semverCompare(newest, latest) < 0);
}
