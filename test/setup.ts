import fsSync from 'node:fs';
import path from 'node:path';
import os from 'node:os';

// Hermetic HOME so the keystore (~/.riff/keys) and contacts file never touch
// the developer's real credentials.
const tmpHome = path.join(os.tmpdir(), `getriff-test-${process.pid}-${Date.now()}`, 'home');
fsSync.mkdirSync(tmpHome, { recursive: true });
process.env.HOME = tmpHome;
