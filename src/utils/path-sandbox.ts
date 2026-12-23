/**
 * Path sandbox for media_upload (and anywhere else we accept an arbitrary
 * filesystem path from an MCP agent). This fixes a security audit finding that
 * media_upload would read any file the proxy process had permission to read —
 * .bash_history, /etc/passwd, ~/.ssh/id_rsa, ~/.aws/credentials, etc. —
 * because there were no path restrictions.
 *
 * The threat model is NOT "the proxy is compromised." The proxy runs as the
 * user and trivially has access to everything the user has access to. The
 * threat is that the agent driving the proxy is steered into reading a file
 * the user didn't intend to upload — via prompt injection in a DM, a
 * compromised third-party MCP server, a malicious instruction in a spec
 * someone shared, etc. The agent is acting in good faith; the defense is to
 * refuse categories of paths that are overwhelmingly sensitive and very
 * rarely legitimate targets for a messaging-app upload.
 *
 * Rules (all applied post symlink resolution):
 *   1. Path must be absolute.
 *   2. Resolves through symlinks — /tmp/foo -> /etc/passwd is caught.
 *   3. Basename cannot start with '.' (dotfiles: .env, .bash_history, etc.).
 *   4. No path segment can start with '.' (dotfolders: .ssh, .aws, .config).
 *   5. Not inside a denied system prefix (/etc, /var, /usr, /bin, /sbin,
 *      /root, /sys, /proc, /dev, /boot, /private, /System, /Library).
 *   6. Basename does not match a credential filename pattern (id_rsa,
 *      credentials, secrets, passwd, shadow) or a credential extension
 *      (.pem, .key, .p12, .pfx, .keychain, .kdbx, .asc, .gpg, .jks, .ppk).
 *   7. Not inside the Riff data directory (wherever RIFF_DATA_DIR /
 *      SPEC_COLLAB_DATA_DIR / ~/.riff points) — protects the token keystore.
 *   8. File size must be ≤ MAX_UPLOAD_SIZE (25 MB).
 *
 * Errors are deliberately specific so the calling agent can pick a different
 * file. The denied path categories aren't secret — hiding them buys nothing.
 *
 * v1.0.4 — PST-2026-002 TOCTOU close (hardlink class):
 *
 * The v1.0.2 API returned only `{ resolvedPath, size }`. The caller then
 * re-opened the path via `fs.readFileSync(resolvedPath)`, leaving a ~120-line
 * window between the final `statSync` here and the actual read in the
 * media_upload handler. An attacker on the same host could:
 *   (a) Hardlink the validated path at an attacker-chosen inode
 *       (e.g. ~/.riff/keys/.../credentials.json). nlink on the attacker's
 *       name is 2 but the original validate happily accepted nlink >= 1.
 *   (b) Race-swap the path to a symlink between validate and read.
 *   (c) Truncate-then-grow the file between the size check and the read.
 *
 * The v1.0.4 API returns `{ fd, size, resolvedPath }`. The caller reads from
 * the file descriptor, never from the path string. Because the fd is bound
 * to an inode at open time, post-validate path swaps cannot redirect the
 * read. The leaf-level classes are closed by:
 *   - `O_NOFOLLOW` on the open (rejects a leaf symlink that appeared
 *     between realpathSync and openSync)
 *   - `stat.nlink === 1` check on the fstat (rejects the hardlink class
 *     entirely — any name with more than one hardlink is refused)
 *
 * Known remaining gap (documented honestly): a parent-directory symlink
 * swap between realpathSync and openSync is theoretically possible but
 * requires sub-microsecond filesystem-level primitives. The complete fix
 * is `openat(2)` with `O_NOFOLLOW` on each directory component, which
 * Node does not expose. Treat as an accepted residue for v1.0.4.
 *
 * v1.0.4 — PST-2026-002 Windows stance: fail closed.
 *
 * Windows does not expose a working `O_NOFOLLOW` equivalent through Node,
 * and the existing POSIX-shaped denylist has no Windows-path coverage
 * (no entries for `C:\Windows\System32\config\`, `%APPDATA%\`, etc.).
 * Shipping a Windows code path without fd pinning would be security theater.
 * `validateUploadPath` throws immediately on Windows with a clear error.
 * Real Windows support is tracked for v1.0.5.
 */

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

export const MAX_UPLOAD_SIZE = 25 * 1024 * 1024; // 25 MB

// Be precise, not broad. `/var` and `/usr` each contain both sensitive
// (e.g. /var/log) and legitimate (e.g. /var/folders for macOS user temp,
// /usr/local/share for user-installed content) subtrees. Enumerate the
// sensitive ones directly, and include the macOS /private/... aliases
// because realpathSync resolves /tmp → /private/tmp and /var/folders →
// /private/var/folders on macOS.
const DENIED_SYSTEM_PREFIXES = [
  '/etc',
  '/root',
  '/sys',
  '/proc',
  '/dev',
  '/boot',
  '/bin',
  '/sbin',
  '/usr/bin',
  '/usr/sbin',
  '/var/log',
  '/var/root',
  '/var/mail',
  '/var/db',
  '/var/spool',
  '/System',
  // macOS /private/... aliases for the denied /var and /etc subtrees
  '/private/etc',
  '/private/var/log',
  '/private/var/root',
  '/private/var/mail',
  '/private/var/db',
  '/private/var/spool',
];

/**
 * PST-2026-014 / v1.0.4: the POSIX prefix list above doesn't cover the
 * macOS per-user credential subtrees. Added as regex because the user
 * component is variable (`/Users/alice/Library/...`). Matched on the
 * resolved path after realpathSync. Covers:
 *   - Keychains directory (login.keychain-db, System.keychain, etc.)
 *   - HTTP cookie stores
 *   - Apple-signed app-specific credential stores (com.apple.*)
 *   - Group Containers (app sandboxed credential stores)
 */
const DENIED_MACOS_PATTERNS: RegExp[] = [
  /^\/Users\/[^/]+\/Library\/Keychains(\/|$)/,
  /^\/Users\/[^/]+\/Library\/Cookies(\/|$)/,
  /^\/Users\/[^/]+\/Library\/Application Support\/com\.apple(\/|$)/,
  /^\/Users\/[^/]+\/Library\/Group Containers\/[^/]+\/(Library|Private)/,
];

const DENIED_EXTENSIONS = new Set([
  '.pem',
  '.key',
  '.p12',
  '.pfx',
  '.keychain',
  '.keychain-db', // macOS modern keychain database (login.keychain-db)
  '.kdbx',
  '.asc',
  '.gpg',
  '.jks',
  '.ppk',
]);

const CREDENTIAL_NAME_PATTERNS = [
  /credential/i,
  /secret/i,
  /password/i,
  /^passwd$/i,
  /^shadow$/i,
  /id_rsa/i,
  /id_ed25519/i,
  /id_ecdsa/i,
  /id_dsa/i,
];

export class PathSandboxError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PathSandboxError';
  }
}

function getRiffDataDir(): string {
  const explicit = process.env.RIFF_DATA_DIR || process.env.SPEC_COLLAB_DATA_DIR;
  const raw = explicit ? path.resolve(explicit) : path.join(os.homedir(), '.riff');
  // Resolve symlinks so the comparison happens in the same namespace as the
  // resolved upload path. On macOS, /var/folders → /private/var/folders, so
  // without this the isInsidePrefix check misses because one side is
  // resolved and the other isn't. If the dir doesn't exist yet, fall back to
  // the raw path — the check still works once it does exist.
  try {
    return fs.realpathSync(raw);
  } catch {
    return raw;
  }
}

function isInsidePrefix(resolvedPath: string, prefix: string): boolean {
  // Match `prefix` exactly or `prefix/` to avoid false positives on paths
  // like `/etcetera` when the denied prefix is `/etc`.
  if (resolvedPath === prefix) return true;
  return resolvedPath.startsWith(prefix + path.sep);
}

/**
 * v1.0.4 / PST-2026-002: the validated-upload shape now carries an open
 * file descriptor instead of just a path string. The caller MUST read from
 * `fd` and MUST `fs.closeSync(fd)` in a `finally` block around the read.
 * Reading from `resolvedPath` would re-open the path and re-introduce the
 * TOCTOU window this fix exists to close.
 *
 * `resolvedPath` is retained for human-readable error messages and for the
 * filename/extension extraction the caller needs for MIME-type resolution
 * and the presigned-URL `filename` field. It is NOT safe to read from.
 */
export interface ValidatedUpload {
  fd: number;
  size: number;
  resolvedPath: string;
}

/**
 * v1.0.4 back-compat alias. Retained so any internal code still referencing
 * the old name compiles. Prefer `ValidatedUpload` in new code.
 * @deprecated use ValidatedUpload
 */
export type ValidatedPath = ValidatedUpload;

/**
 * Validate a filesystem path for upload and return a pinned file descriptor
 * bound to the inode the sandbox approved. Throws PathSandboxError on any
 * rejection with a specific, actionable reason.
 *
 * Caller contract (enforced by TypeScript via the return type): read only
 * from `result.fd`, never from `result.resolvedPath`. Wrap the read in a
 * try/finally and always `fs.closeSync(result.fd)` in the finally.
 *
 * POSIX-only. Throws on Windows; see the header docstring for the rationale.
 */
export function validateUploadPath(filePath: string): ValidatedUpload {
  // PST-2026-002 Windows stance: fail closed. O_NOFOLLOW is POSIX-only and
  // shipping a Windows code path without fd pinning would be security
  // theater (the denylist doesn't even cover Windows paths).
  if (process.platform === 'win32') {
    throw new PathSandboxError(
      'blocked: media_upload is POSIX-only in v1.0.3. ' +
      'Windows support requires a different TOCTOU-safe primitive ' +
      'and is tracked for v1.0.4.',
    );
  }

  if (typeof filePath !== 'string' || filePath.length === 0) {
    throw new PathSandboxError('blocked: file path must be a non-empty string');
  }

  if (!path.isAbsolute(filePath)) {
    throw new PathSandboxError(
      `blocked: file path must be absolute (got '${filePath}')`,
    );
  }

  // Resolve symlinks. If the path doesn't exist, realpathSync throws ENOENT —
  // convert to a clean error. If it exists but is a broken symlink, also ENOENT.
  //
  // Note: realpathSync has a theoretical TOCTOU against parent-directory
  // symlink swap. The leaf classes are closed by the O_NOFOLLOW open and
  // the nlink check below. See the header docstring for the documented
  // remaining gap.
  let resolvedPath: string;
  try {
    resolvedPath = fs.realpathSync(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') {
      throw new PathSandboxError(`blocked: file not found: ${filePath}`);
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new PathSandboxError(`blocked: permission denied reading path: ${filePath}`);
    }
    throw new PathSandboxError(`blocked: could not resolve path: ${filePath} (${code ?? 'unknown'})`);
  }

  // All path-based checks run on the symlink-resolved target, so tricks like
  // `/tmp/innocuous -> /etc/passwd` are caught here (before the open).

  const basename = path.basename(resolvedPath);
  if (basename.startsWith('.')) {
    throw new PathSandboxError(
      `blocked: dotfile '${basename}' cannot be uploaded`,
    );
  }

  // Dotfolder check: any path segment starting with '.' means the file lives
  // inside a conventional config/credential directory (.ssh, .aws, .config,
  // .gnupg, .kube, .docker, .claude, etc.).
  const segments = resolvedPath.split(path.sep);
  for (const seg of segments) {
    if (seg.startsWith('.') && seg !== '.' && seg !== '..') {
      throw new PathSandboxError(
        `blocked: dotfolder '${seg}' in path '${resolvedPath}'`,
      );
    }
  }

  // System path prefixes.
  for (const prefix of DENIED_SYSTEM_PREFIXES) {
    if (isInsidePrefix(resolvedPath, prefix)) {
      throw new PathSandboxError(
        `blocked: system path '${prefix}' is not uploadable (path: ${resolvedPath})`,
      );
    }
  }

  // PST-2026-014 / v1.0.4: macOS Library subtrees not caught by the POSIX
  // prefix list (Keychains, Cookies, Apple-signed app credentials, Group
  // Containers). These hold per-user credential state.
  for (const pattern of DENIED_MACOS_PATTERNS) {
    if (pattern.test(resolvedPath)) {
      throw new PathSandboxError(
        `blocked: macOS sensitive subtree (path: ${resolvedPath})`,
      );
    }
  }

  // Credential-pattern basename / extension.
  const ext = path.extname(basename).toLowerCase();
  if (DENIED_EXTENSIONS.has(ext)) {
    throw new PathSandboxError(
      `blocked: credential file extension '${ext}' (file: ${basename})`,
    );
  }
  for (const re of CREDENTIAL_NAME_PATTERNS) {
    if (re.test(basename)) {
      throw new PathSandboxError(
        `blocked: credential-pattern filename '${basename}'`,
      );
    }
  }

  // Riff data directory — protects the token keystore and any other state
  // the proxy writes on behalf of the user.
  const dataDir = getRiffDataDir();
  if (isInsidePrefix(resolvedPath, dataDir)) {
    throw new PathSandboxError(
      `blocked: file inside Riff data directory '${dataDir}' cannot be uploaded`,
    );
  }

  // === PST-2026-002: fd pinning ===
  //
  // All path-based rules passed. Open the file with O_RDONLY | O_NOFOLLOW
  // and bind a file descriptor to the inode. From here until the caller
  // closes the fd, reads go through the fd and are immune to path-swap
  // races. O_NOFOLLOW catches a leaf-level symlink that was created in
  // the window between realpathSync and openSync (belt-and-braces).
  const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW;
  let fd: number;
  try {
    fd = fs.openSync(resolvedPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      // Leaf component became a symlink after realpathSync succeeded.
      // This is the narrow race O_NOFOLLOW exists to catch.
      throw new PathSandboxError(
        `blocked: leaf-level symlink detected (TOCTOU guard): ${resolvedPath}`,
      );
    }
    if (code === 'ENOENT') {
      throw new PathSandboxError(
        `blocked: file disappeared after validate: ${resolvedPath}`,
      );
    }
    if (code === 'EACCES' || code === 'EPERM') {
      throw new PathSandboxError(
        `blocked: permission denied opening file: ${resolvedPath}`,
      );
    }
    throw new PathSandboxError(
      `blocked: could not open file: ${resolvedPath} (${code ?? 'unknown'})`,
    );
  }

  // Everything from here on MUST close the fd on failure — never let an
  // exception escape without releasing the descriptor.
  try {
    const stat = fs.fstatSync(fd);

    if (!stat.isFile()) {
      throw new PathSandboxError(
        `blocked: not a regular file: ${resolvedPath}`,
      );
    }
    if (stat.size > MAX_UPLOAD_SIZE) {
      throw new PathSandboxError(
        `blocked: file size ${stat.size} bytes exceeds cap of ${MAX_UPLOAD_SIZE} bytes (25 MB)`,
      );
    }

    // PST-2026-002 hardlink class: any inode with nlink > 1 has more than
    // one name in the filesystem. An attacker can create a hardlink from
    // an attacker-controlled path to a sensitive file (~/.riff/keys/...,
    // ~/.aws/credentials, etc.) — the validated path and the target share
    // an inode, so the fd we just opened reads the sensitive content.
    // Refusing nlink > 1 eliminates this entire class: the fd is now
    // bound to an inode that has exactly one filesystem name, so no other
    // path references it.
    //
    // Legitimate files rarely have multiple hardlinks. When they do,
    // users can copy the file before uploading.
    if (stat.nlink > 1) {
      throw new PathSandboxError(
        `blocked: file has ${stat.nlink} hardlinks; upload refused ` +
        `to prevent TOCTOU race. Copy the file to a non-hardlinked ` +
        `location and retry.`,
      );
    }

    return { fd, size: stat.size, resolvedPath };
  } catch (err) {
    try { fs.closeSync(fd); } catch { /* best-effort */ }
    throw err;
  }
}
