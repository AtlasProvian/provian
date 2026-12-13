/**
 * Put provian-se-sign (the Mac Secure Enclave signer) at ~/.provian/bin/provian-se-sign, so every
 * Provian client on this Mac — the SDK, the CLI, the MCP server, the observer — finds the same
 * signer. The source is the copy the hosted onboarding bundle embeds (covered by the release
 * signature the installer checked), else the copy the npm package ships. An existing copy with
 * the same bytes is left alone. Mac only; elsewhere, null.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { createHash } from 'crypto';

declare const __PROVIAN_SE_SIGN_B64__: string | undefined;

function embedded(): Buffer | null {
  return typeof __PROVIAN_SE_SIGN_B64__ !== 'undefined' && typeof __PROVIAN_SE_SIGN_B64__ === 'string' && __PROVIAN_SE_SIGN_B64__.length > 0
    ? Buffer.from(__PROVIAN_SE_SIGN_B64__, 'base64')
    : null;
}

function packaged(): Buffer | null {
  try { return fs.readFileSync(path.join(__dirname, '..', 'bin', 'helpers', 'darwin', 'provian-se-sign')); } catch { return null; }
}

const sha = (b: Buffer): string => createHash('sha256').update(b).digest('hex');

export function installSeSign(opts: { home?: string; platform?: NodeJS.Platform; source?: Buffer | null } = {}): string | null {
  if ((opts.platform ?? process.platform) !== 'darwin') return null;
  const bytes = opts.source !== undefined ? opts.source : embedded() ?? packaged();
  if (!bytes || bytes.length === 0) return null;
  const dir = path.join(opts.home ?? os.homedir(), '.provian', 'bin');
  const target = path.join(dir, 'provian-se-sign');
  try {
    const have = fs.readFileSync(target);
    if (sha(have) === sha(bytes)) { fs.chmodSync(target, 0o755); return target; }
  } catch { /* not there yet */ }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${target}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, bytes, { mode: 0o755 });
  fs.renameSync(tmp, target);
  return target;
}
