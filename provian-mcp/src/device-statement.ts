/**
 * Device statements for the local stdio server: the registered device's own hardware signs
 * `provian-device-statement-v1\n<canonicalJson(core)>` for one presentation binding.
 *
 * The same statement the agent SDK produces (`@provian/agent-sdk` device-statement.ts), for the
 * same device: `~/.provian/credentials` must name an agent device of THIS wallet with a hardware
 * key, and the key decides the scheme:
 *   - `secure_enclave_p256` (Mac): the device's signing key, or the statement-only key named by
 *     `PROVIAN_HARDWARE_KEY=secure_enclave_p256` + `PROVIAN_HARDWARE_KEY_ALIAS`; `provian-se-sign`
 *     signs sha256(message), raw 64-byte r||s, base64url.
 *   - `tpm_p256` (Windows, Linux): the TPM-resident key named by `PROVIAN_HARDWARE_KEY=tpm_p256` +
 *     `PROVIAN_HARDWARE_KEY_ALIAS`; raw r||s over sha256(message).
 *   - `tpm2_quote` (Linux cloud vTPM): `PROVIAN_HARDWARE_KEY=tpm2_quote`; a quote by the certified
 *     attestation key whose qualifying data is sha256(message).
 * Any other device (a bearer device, another wallet's, a human's) yields no statement. The session block is the observer's verdict for `PROVIAN_SESSION_ID` (read from
 * `~/.provian/session-content/`), never one the agent supplies.
 */
import * as fs from 'fs';
import * as path from 'path';
import { homedir } from 'os';
import { createHash } from 'crypto';
import { canonicalJson } from './core/disclosure-request';
import { spawnSync } from './quiet-child';
import { DEVICE_CREDS_PATH } from './device-credentials';
import { linuxTpmQuote, linuxTpmSign, TPM_KEY_ALIAS_RE, windowsTpmSign, type ProgramRunner } from './tpm-statement';

export const DEVICE_STATEMENT_TAG = 'provian-device-statement-v1';
const SESSION_COVERAGE_MAX_LAG_MS = 15 * 60 * 1000;

export interface DeviceStatementSession {
  readonly ref_sha256: string;
  readonly content: 'clean' | 'tainted' | 'unknown';
  readonly origins_seen: number;
  readonly origins_unwitnessed: number;
}

/** The signer seam: given the sha256 hex digest, return `provian-se-sign`'s stdout. */
export type SeSignRunner = (binary: string, args: string[]) => string;

/** The credentials file's KEY=value lines, or null when it is missing, a link, or readable by others. */
export function readEnvFile(file: string): Record<string, string> | null {
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile() || st.isSymbolicLink()) return null;
    if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) return null;
    const out: Record<string, string> = {};
    for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
      const line = raw.trim().replace(/^export /, '');
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq > 0) out[line.slice(0, eq).trim()] = line.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    }
    return out;
  } catch {
    return null;
  }
}

/** `provian-se-sign` on PATH or in ~/.provian/bin (where the installer and the agent SDK put it), or null. */
export function findSeSign(env: NodeJS.ProcessEnv, home: string): string | null {
  // PATH, then where the Provian installer and the agent SDK put it.
  for (const dir of [...(env.PATH ?? '').split(path.delimiter), path.join(home, '.provian', 'bin')]) {
    if (!dir) continue;
    const candidate = path.join(dir, 'provian-se-sign');
    try { fs.accessSync(candidate, fs.constants.X_OK); return candidate; } catch { /* next */ }
  }
  return null;
}

/** The observer's verdict for a session; `unknown` when it has none (or a clean one not current). */
export function readSessionContent(sessionId: string, opts: { dir?: string; nowMs?: number } = {}): DeviceStatementSession {
  const ref = createHash('sha256').update(sessionId, 'utf8').digest('hex');
  const unknown: DeviceStatementSession = { ref_sha256: ref, content: 'unknown', origins_seen: 0, origins_unwitnessed: 0 };
  let raw: Record<string, unknown>;
  try {
    raw = JSON.parse(fs.readFileSync(path.join(opts.dir ?? path.join(homedir(), '.provian', 'session-content'), `${ref}.json`), 'utf8')) as Record<string, unknown>;
  } catch {
    return unknown;
  }
  if (raw.v !== 1 || raw.ref_sha256 !== ref || !Array.isArray(raw.seen) || !Array.isArray(raw.unwitnessed)) return unknown;
  const count = (x: unknown): number => (typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 ? x : 0);
  const seen = raw.seen.filter((s) => typeof s === 'string').length + count(raw.overflow_seen);
  const unwitnessed = Math.min(seen, new Set(raw.unwitnessed.filter((s) => typeof s === 'string')).size + count(raw.overflow_unwitnessed));
  if (unwitnessed > 0) return { ref_sha256: ref, content: 'tainted', origins_seen: seen, origins_unwitnessed: unwitnessed };
  const observed = count(raw.observed_at_ms);
  const current = observed > 0 && (opts.nowMs ?? Date.now()) - observed <= SESSION_COVERAGE_MAX_LAG_MS;
  return { ref_sha256: ref, content: current ? 'clean' : 'unknown', origins_seen: seen, origins_unwitnessed: 0 };
}

export interface LocalDeviceStatementOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly credentialsPath?: string;
  readonly platform?: NodeJS.Platform;
  readonly seSignBinary?: string | null;
  readonly run?: SeSignRunner;
  /** Test seam: runs the TPM programs (PowerShell on Windows, tpm2-tools on Linux). */
  readonly runProgram?: ProgramRunner;
  readonly home?: string;
  readonly sessionContentDir?: string;
  readonly nowSeconds?: number;
}

/** Is there a hardware statement source for this wallet on this machine? */
export function hasLocalDeviceStatementSource(walletId: string, opts: LocalDeviceStatementOptions = {}): boolean {
  return sourceFor(walletId, opts) !== null;
}

type StatementSource =
  | { readonly scheme: 'secure_enclave_p256'; readonly deviceId: string; readonly alias: string; readonly binary: string }
  | { readonly scheme: 'tpm_p256'; readonly deviceId: string; readonly alias: string; readonly platform: 'win32' | 'linux' }
  | { readonly scheme: 'tpm2_quote'; readonly deviceId: string };

function sourceFor(walletId: string, opts: LocalDeviceStatementOptions): StatementSource | null {
  const env = opts.env ?? process.env;
  if ((env.PROVIAN_DEVICE_STATEMENT ?? '').trim().toLowerCase() === 'none') return null;
  const platform = opts.platform ?? process.platform;
  const v = readEnvFile(opts.credentialsPath ?? DEVICE_CREDS_PATH);
  if (!v || v.PROVIAN_OWNER_TYPE !== 'agent' || v.PROVIAN_AGENT_WALLET_ID !== walletId || !v.PROVIAN_DEVICE_ID) return null;
  const deviceId = v.PROVIAN_DEVICE_ID;
  const hardwareKey = (v.PROVIAN_HARDWARE_KEY ?? '').toLowerCase();
  const hardwareAlias = v.PROVIAN_HARDWARE_KEY_ALIAS ?? '';
  if (hardwareKey === 'tpm_p256') {
    if ((platform !== 'win32' && platform !== 'linux') || !TPM_KEY_ALIAS_RE.test(hardwareAlias)) return null;
    return { scheme: 'tpm_p256', deviceId, alias: hardwareAlias, platform };
  }
  if (hardwareKey === 'tpm2_quote') return platform === 'linux' ? { scheme: 'tpm2_quote', deviceId } : null;
  if (platform !== 'darwin') return null;
  // The device's signing key, or the statement-only Secure Enclave key a bearer device registered.
  const alias = (v.PROVIAN_SIGNING_METHOD ?? '').toLowerCase() === 'secure_enclave_p256' && v.PROVIAN_SIGNING_KEY_ALIAS
    ? v.PROVIAN_SIGNING_KEY_ALIAS
    : hardwareKey === 'secure_enclave_p256' && /^[A-Za-z0-9._-]{1,128}$/.test(hardwareAlias)
      ? hardwareAlias
      : null;
  if (!alias) return null;
  const binary = opts.seSignBinary !== undefined ? opts.seSignBinary : findSeSign(env, opts.home ?? homedir());
  if (!binary) return null;
  return { scheme: 'secure_enclave_p256', deviceId, alias, binary };
}

const defaultRun: SeSignRunner = (binary, args) => {
  const r = spawnSync(binary, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 });
  if (r.status !== 0 || typeof r.stdout !== 'string') throw new Error(`provian-se-sign exited ${String(r.status)}`);
  return r.stdout;
};

/**
 * Sign a statement for one binding with this machine's hardware device key, or null when this
 * wallet has no hardware source here. Throws when a source exists and does not sign.
 */
export function produceLocalDeviceStatement(walletId: string, binding: string, opts: LocalDeviceStatementOptions = {}): Record<string, unknown> | null {
  const src = sourceFor(walletId, opts);
  if (!src) return null;
  const env = opts.env ?? process.env;
  const sessionId = (env.PROVIAN_SESSION_ID ?? '').trim();
  const core: Record<string, unknown> = {
    v: 1,
    device_id: src.deviceId,
    scheme: src.scheme,
    binding_sha256: createHash('sha256').update(binding, 'utf8').digest('hex'),
    iat: opts.nowSeconds ?? Math.floor(Date.now() / 1000),
    ...(sessionId ? { session: readSessionContent(sessionId, { ...(opts.sessionContentDir ? { dir: opts.sessionContentDir } : {}) }) } : {}),
  };
  const message = `${DEVICE_STATEMENT_TAG}\n${canonicalJson(core)}`;
  const digest = createHash('sha256').update(message, 'utf8').digest('hex');
  if (src.scheme === 'tpm2_quote') {
    const q = linuxTpmQuote(digest, { ...(opts.runProgram ? { run: opts.runProgram } : {}) });
    if (!q) throw new Error('the TPM produced no quote');
    return { ...core, tpm: q };
  }
  if (src.scheme === 'tpm_p256') {
    const raw = src.platform === 'win32'
      ? windowsTpmSign(src.alias, digest, opts.runProgram)
      : linuxTpmSign(src.alias, digest, { ...(opts.runProgram ? { run: opts.runProgram } : {}), ...(opts.home ? { home: opts.home } : {}) });
    if (raw.length !== 64) throw new Error('the TPM returned no P-256 signature');
    return { ...core, signature: raw.toString('base64url') };
  }
  const out = (opts.run ?? defaultRun)(src.binary, ['--sign', '--key-alias', src.alias, '--hash', digest]);
  const parsed = JSON.parse(out) as { r?: unknown; s?: unknown };
  const hex64 = /^[0-9a-fA-F]{64}$/;
  if (typeof parsed.r !== 'string' || typeof parsed.s !== 'string' || !hex64.test(parsed.r) || !hex64.test(parsed.s)) {
    throw new Error('provian-se-sign returned malformed {r,s}');
  }
  return { ...core, signature: Buffer.concat([Buffer.from(parsed.r, 'hex'), Buffer.from(parsed.s, 'hex')]).toString('base64url') };
}
