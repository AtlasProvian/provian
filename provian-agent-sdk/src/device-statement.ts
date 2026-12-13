/**
 * Device statements — a fresh signature from the secure hardware of the device that witnesses this
 * agent's work, committed to one exact presentation binding.
 *
 * Message: `provian-device-statement-v1\n<canonicalJson(core)>`, where `core` is
 * `{ v: 1, device_id, scheme, binding_sha256, iat, session? }` (`binding_sha256` = sha256 hex of the
 * presentation binding string the presenter signed). The relay recomputes the binding, checks the
 * device is registered, active and the presenter's, and verifies the hardware signature before the
 * burn is consumed.
 *
 * Sources (one per device; none when the device key is not hardware):
 *   - `secure_enclave_p256` — the Mac Secure Enclave key the device registered (`provian-se-sign`
 *     against `PROVIAN_SIGNING_KEY_ALIAS`): ECDSA P-256 over sha256(message), raw 64-byte r||s,
 *     base64url. The relay states such a key `asserted` (no platform attestation), never `attested`.
 *   - `tpm2_quote` — the TPM attestation key the relay registered for the device
 *     (`PROVIAN_HARDWARE_KEY=tpm2_quote` in `~/.provian/credentials`): a quote whose qualifying data
 *     is sha256(message).
 *   - none — a bearer (HMAC) device, a device owned by someone else, or no device credentials: no
 *     statement; the presentation states `device.bound: false`.
 *
 * The `session` block comes from the observer's own session ledger (session-content.ts), never
 * from the agent: with no session context it is omitted and the relay reads `unknown`.
 */
import { createHash, randomUUID } from 'crypto';
import os from 'os';
import fs from 'fs';
import path from 'path';
import { canonicalJson, tpm2QuoteProvider, type HardwareWitnessProvider } from './hardware-witness';
import { execFileSync } from './quiet-child';
import { ProvianError } from './errors';
import { guardedFetcher } from './guarded-fetch';
import { getCredentialsPath, readCredentialsFile, type ProvianCredentials } from './scripts/credentials';
import { currentSessionId, readSessionContent, type DeviceStatementSession } from './session-content';

export const DEVICE_STATEMENT_TAG = 'provian-device-statement-v1';
/** The environment switch: `none` turns automatic device statements off for this process. */
export const DEVICE_STATEMENT_ENV = 'PROVIAN_DEVICE_STATEMENT';

export type DeviceStatementScheme = 'secure_enclave_p256' | 'tpm2_quote';

/** The signed core (the relay's `DeviceStatementCore`, member for member). */
export interface DeviceStatementCore {
  readonly v: 1;
  readonly device_id: string;
  readonly scheme: DeviceStatementScheme;
  readonly binding_sha256: string;
  readonly iat: number;
  readonly session?: DeviceStatementSession;
}

/** The wire statement: the core plus the scheme's proof. */
export interface DeviceStatement extends DeviceStatementCore {
  readonly signature?: string;
  readonly tpm?: { readonly quote: string; readonly signature: string; readonly ak_public: string };
}

/** The scheme proof a source produces over one message. */
export type DeviceStatementProof =
  | { readonly signature: string }
  | { readonly tpm: { readonly quote: string; readonly signature: string; readonly ak_public: string } };

/** A device's hardware key, able to sign statements. */
export interface DeviceStatementSource {
  readonly deviceId: string;
  readonly scheme: DeviceStatementScheme;
  /** Sign one statement message. Throws when the hardware does not sign. */
  sign(message: string): Promise<DeviceStatementProof>;
}

/** Thrown before any burn when a signed challenge requires a device-bound presentation and this
 *  agent has no hardware device statement source. Nothing was burned. */
export class DeviceBindingUnavailableError extends ProvianError {
  constructor(detail = 'this agent has no registered device with a hardware key') {
    super(`device_binding_unavailable: the requester requires a device-bound presentation and ${detail}; nothing was burned`, 'device_binding_unavailable');
    this.name = 'DeviceBindingUnavailableError';
  }
}

export function bindingSha256(binding: string): string {
  return createHash('sha256').update(binding, 'utf8').digest('hex');
}

export function deviceStatementCore(s: DeviceStatementCore): DeviceStatementCore {
  return {
    v: 1,
    device_id: s.device_id,
    scheme: s.scheme,
    binding_sha256: s.binding_sha256,
    iat: s.iat,
    ...(s.session ? { session: {
      ref_sha256: s.session.ref_sha256,
      content: s.session.content,
      origins_seen: s.session.origins_seen,
      origins_unwitnessed: s.session.origins_unwitnessed,
    } } : {}),
  };
}

/** The exact bytes the device signs (and whose sha256 is the TPM qualifying data). */
export function deviceStatementMessage(s: DeviceStatementCore): string {
  return `${DEVICE_STATEMENT_TAG}\n${canonicalJson(deviceStatementCore(s))}`;
}

/** Build and sign a statement for one presentation binding. */
export async function buildDeviceStatement(
  source: DeviceStatementSource,
  binding: string,
  opts: { session?: DeviceStatementSession | null; nowSeconds?: number } = {},
): Promise<DeviceStatement> {
  const core: DeviceStatementCore = {
    v: 1,
    device_id: source.deviceId,
    scheme: source.scheme,
    binding_sha256: bindingSha256(binding),
    iat: opts.nowSeconds ?? Math.floor(Date.now() / 1000),
    ...(opts.session ? { session: opts.session } : {}),
  };
  const proof = await source.sign(deviceStatementMessage(core));
  if ('signature' in proof) {
    if (source.scheme !== 'secure_enclave_p256' || Buffer.from(proof.signature, 'base64url').length !== 64) {
      throw new ProvianError('device statement signature is not a raw 64-byte P-256 signature', 'DEVICE_STATEMENT_SIGN_FAILED');
    }
    return { ...deviceStatementCore(core), signature: proof.signature };
  }
  if (source.scheme !== 'tpm2_quote') throw new ProvianError('device statement proof does not match its scheme', 'DEVICE_STATEMENT_SIGN_FAILED');
  return { ...deviceStatementCore(core), tpm: { quote: proof.tpm.quote, signature: proof.tpm.signature, ak_public: proof.tpm.ak_public } };
}

/** Locate `provian-se-sign` on PATH without starting a program. */
export function findSeSignBinary(env: NodeJS.ProcessEnv = process.env): string | null {
  for (const dir of (env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, 'provian-se-sign');
    try { fs.accessSync(candidate, fs.constants.X_OK); return candidate; } catch { /* next */ }
  }
  return null;
}

/** Raw r||s (base64url) from the `{ r, s }` hex JSON `provian-se-sign` prints. */
export function seSignOutputToRaw(output: string): string {
  let parsed: { r?: unknown; s?: unknown };
  try { parsed = JSON.parse(output) as { r?: unknown; s?: unknown }; } catch {
    throw new ProvianError('provian-se-sign output was not valid JSON', 'SECURE_ENCLAVE_SIGN_FAILED');
  }
  const hex64 = /^[0-9a-fA-F]{64}$/;
  if (typeof parsed.r !== 'string' || typeof parsed.s !== 'string' || !hex64.test(parsed.r) || !hex64.test(parsed.s)) {
    throw new ProvianError('provian-se-sign returned malformed {r,s}', 'SECURE_ENCLAVE_SIGN_FAILED');
  }
  return Buffer.concat([Buffer.from(parsed.r, 'hex'), Buffer.from(parsed.s, 'hex')]).toString('base64url');
}

/** The Mac Secure Enclave source: the registered device's key alias, signed through `provian-se-sign`. */
export function secureEnclaveStatementSource(opts: {
  deviceId: string;
  keyAlias: string;
  seSignBinary: string;
  /** Test seam: run the signer (default: the quiet-child execFileSync of the binary). */
  run?: (binary: string, args: string[]) => string;
}): DeviceStatementSource {
  const run = opts.run ?? ((binary: string, args: string[]) =>
    execFileSync(binary, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 }) as string);
  return {
    deviceId: opts.deviceId,
    scheme: 'secure_enclave_p256',
    async sign(message: string) {
      const digest = createHash('sha256').update(message, 'utf8').digest('hex');
      let out: string;
      try {
        out = run(opts.seSignBinary, ['--sign', '--key-alias', opts.keyAlias, '--hash', digest]);
      } catch (err) {
        throw new ProvianError(`provian-se-sign failed: ${(err as Error).message}`, 'SECURE_ENCLAVE_SIGN_FAILED');
      }
      return { signature: seSignOutputToRaw(out) };
    },
  };
}

/** The TPM source: a quote by the registered attestation key, qualifying data = sha256(message). */
export function tpmStatementSource(opts: { deviceId: string; quote?: HardwareWitnessProvider }): DeviceStatementSource {
  const quote = opts.quote ?? tpm2QuoteProvider();
  return {
    deviceId: opts.deviceId,
    scheme: 'tpm2_quote',
    async sign(message: string) {
      const nonce = createHash('sha256').update(message, 'utf8').digest('hex');
      const q = await quote(nonce);
      if (!q || q.scheme !== 'tpm2_quote' || !q.quote || !q.signature || !q.ak_public) {
        throw new ProvianError('the TPM produced no quote', 'TPM_QUOTE_FAILED');
      }
      return { tpm: { quote: q.quote, signature: q.signature, ak_public: q.ak_public } };
    },
  };
}

/** The device credentials a statement source is resolved from (the shared file, plus the
 *  `PROVIAN_HARDWARE_KEY=<scheme>` line that records a statement key the relay registered — a TPM
 *  attestation key, or a Secure Enclave key named by `PROVIAN_HARDWARE_KEY_ALIAS`). */
export type DeviceStatementCredentials = Partial<ProvianCredentials> & {
  hardwareKey?: 'tpm2_quote' | 'secure_enclave_p256';
  hardwareKeyAlias?: string;
};

/** Read `~/.provian/credentials` for statement resolution (same file, same 0600 rule). */
export function readDeviceStatementCredentials(filePath = getCredentialsPath()): DeviceStatementCredentials | null {
  const creds = readCredentialsFile(filePath);
  if (!creds) return null;
  let hardwareKey: DeviceStatementCredentials['hardwareKey'];
  let hardwareKeyAlias: string | undefined;
  try {
    for (const raw of fs.readFileSync(filePath, 'utf8').split(/\r?\n/)) {
      const m = /^\s*(?:export\s+)?PROVIAN_HARDWARE_KEY\s*=\s*["']?([A-Za-z0-9_]+)["']?\s*$/.exec(raw);
      if (m && m[1].toLowerCase() === 'tpm2_quote') hardwareKey = 'tpm2_quote';
      if (m && m[1].toLowerCase() === 'secure_enclave_p256') hardwareKey = 'secure_enclave_p256';
      const a = /^\s*(?:export\s+)?PROVIAN_HARDWARE_KEY_ALIAS\s*=\s*["']?([A-Za-z0-9._-]{1,128})["']?\s*$/.exec(raw);
      if (a) hardwareKeyAlias = a[1];
    }
  } catch {
    // the file was readable a moment ago; without the line there is no hardware key
  }
  if (hardwareKey === 'secure_enclave_p256' && !hardwareKeyAlias) hardwareKey = undefined;
  return { ...creds, ...(hardwareKey ? { hardwareKey } : {}), ...(hardwareKey === 'secure_enclave_p256' ? { hardwareKeyAlias } : {}) };
}

/**
 * The statement source for an agent wallet on this machine: its registered device's hardware key, or
 * null. A device belonging to anyone else, a bearer device, or `PROVIAN_DEVICE_STATEMENT=none` → null.
 */
export function resolveDeviceStatementSource(opts: {
  walletId: string;
  env?: NodeJS.ProcessEnv;
  readCredentials?: () => DeviceStatementCredentials | null;
  seSignBinary?: string | null;
  platform?: NodeJS.Platform;
  tpmQuote?: HardwareWitnessProvider;
}): DeviceStatementSource | null {
  const env = opts.env ?? process.env;
  if ((env[DEVICE_STATEMENT_ENV] ?? '').trim().toLowerCase() === 'none') return null;
  const creds = (opts.readCredentials ?? (() => readDeviceStatementCredentials()))();
  if (!creds || typeof creds.deviceId !== 'string' || creds.deviceId.length === 0) return null;
  // The relay accepts only a statement by the presenter's own device.
  if (creds.ownerType !== 'agent' || creds.agentWalletId !== opts.walletId) return null;
  if (creds.hardwareKey === 'tpm2_quote') {
    return tpmStatementSource({ deviceId: creds.deviceId, ...(opts.tpmQuote ? { quote: opts.tpmQuote } : {}) });
  }
  const keyAlias = creds.signingMethod === 'secure_enclave_p256' && creds.signingKeyAlias
    ? creds.signingKeyAlias
    : creds.hardwareKey === 'secure_enclave_p256' ? creds.hardwareKeyAlias : undefined;
  if (keyAlias) {
    if ((opts.platform ?? process.platform) !== 'darwin') return null;
    const binary = opts.seSignBinary !== undefined ? opts.seSignBinary : findSeSignBinary(env);
    if (!binary) return null;
    return secureEnclaveStatementSource({ deviceId: creds.deviceId, keyAlias, seSignBinary: binary });
  }
  return null;
}

/**
 * The statement to attach to one presentation, or null when there is no source. With
 * `required`, a source that cannot sign throws (the caller refuses rather than present unbound);
 * otherwise a signing failure presents without a statement.
 */
export async function deviceStatementFor(
  source: DeviceStatementSource | null,
  binding: string,
  opts: { required?: boolean; sessionId?: string | null; sessionContentDir?: string; nowSeconds?: number; env?: NodeJS.ProcessEnv } = {},
): Promise<DeviceStatement | null> {
  if (!source) {
    if (opts.required) throw new DeviceBindingUnavailableError();
    return null;
  }
  const sessionId = currentSessionId(opts.sessionId, opts.env);
  const session = sessionId ? readSessionContent(sessionId, { ...(opts.sessionContentDir ? { dir: opts.sessionContentDir } : {}) }) : null;
  try {
    return await buildDeviceStatement(source, binding, { session, ...(opts.nowSeconds !== undefined ? { nowSeconds: opts.nowSeconds } : {}) });
  } catch (err) {
    if (opts.required) throw new DeviceBindingUnavailableError(`its device hardware did not sign (${(err as Error).message})`);
    return null;
  }
}

// =============================================================================
// Registering a TPM attestation key for this device (once)
// =============================================================================

/** The tag of the nonce a TPM quote registering a device's attestation key carries. */
export const HARDWARE_KEY_REGISTRATION_TAG = 'provian-device-hardware-key-v1';

/** sha256(`provian-device-hardware-key-v1\n<device_id>`) as hex — the quote's qualifying data. */
export function hardwareKeyRegistrationNonceHex(deviceId: string): string {
  return createHash('sha256').update(`${HARDWARE_KEY_REGISTRATION_TAG}\n${deviceId}`, 'utf8').digest('hex');
}

export interface RegisterTpmHardwareKeyOptions {
  readonly credentialsPath?: string;
  /** Test seam: the TPM quote provider (defaults to the tpm2-tools provider). */
  readonly quote?: HardwareWitnessProvider;
  /** Test seam: fetch. */
  readonly fetchImpl?: typeof fetch;
}

/**
 * Register this device's TPM attestation key with the relay (`POST /v1/devices/me/hardware-key`,
 * device auth), then record `PROVIAN_HARDWARE_KEY=tpm2_quote` in the credentials file so device
 * statements are signed by it. The relay accepts one key per device, for good: a key already
 * registered is reported, never replaced.
 */
export async function registerTpmHardwareKey(opts: RegisterTpmHardwareKeyOptions = {}): Promise<{ registered: boolean; ak_spki_sha256: string | null; reason?: string }> {
  const filePath = opts.credentialsPath ?? getCredentialsPath();
  const creds = readDeviceStatementCredentials(filePath);
  if (!creds || !creds.deviceId || !creds.deviceKey || !creds.deviceSecret || !creds.relayUrl) {
    throw new ProvianError('no registered device on this machine (run provian setup first)', 'DEVICE_NOT_REGISTERED');
  }
  const provider = opts.quote ?? tpm2QuoteProvider();
  const q = await provider(hardwareKeyRegistrationNonceHex(creds.deviceId));
  if (!q || q.scheme !== 'tpm2_quote' || !q.quote || !q.signature || !q.ak_public || !Array.isArray(q.ak_cert_chain) || q.ak_cert_chain.length === 0) {
    throw new ProvianError('this machine has no usable TPM attestation key (tpm2-tools and an AK certificate are required)', 'TPM_UNAVAILABLE');
  }
  const doFetch = opts.fetchImpl ?? guardedFetcher();
  const res = await doFetch(`${creds.relayUrl.replace(/\/+$/, '')}/v1/devices/me/hardware-key`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `DeviceKey ${creds.deviceKey}:${creds.deviceSecret}` },
    body: JSON.stringify({ scheme: 'tpm2_quote', quote: q.quote, signature: q.signature, ak_public: q.ak_public, ak_cert_chain: q.ak_cert_chain }),
  });
  const body = (await res.json().catch(() => ({}))) as { hardware_key?: { ak_spki_sha256?: string }; error?: string; reason?: string };
  if (res.status === 201) {
    appendHardwareKeyMarker(filePath);
    return { registered: true, ak_spki_sha256: body.hardware_key?.ak_spki_sha256 ?? null };
  }
  return { registered: false, ak_spki_sha256: null, reason: body.reason ?? body.error ?? `http_${res.status}` };
}

/** Append the marker line(s) once (the credentials file keeps its 0600 mode). */
export function appendHardwareKeyMarker(
  filePath: string,
  scheme: 'tpm2_quote' | 'secure_enclave_p256' = 'tpm2_quote',
  keyAlias?: string,
): void {
  const text = fs.readFileSync(filePath, 'utf8');
  if (/^\s*(?:export\s+)?PROVIAN_HARDWARE_KEY\s*=/m.test(text)) return;
  const lines = [`PROVIAN_HARDWARE_KEY=${scheme}`, ...(scheme === 'secure_enclave_p256' && keyAlias ? [`PROVIAN_HARDWARE_KEY_ALIAS=${keyAlias}`] : [])];
  fs.appendFileSync(filePath, `${text.endsWith('\n') ? '' : '\n'}${lines.join('\n')}\n`, { mode: 0o600 });
}

export interface RegisterSecureEnclaveHardwareKeyOptions {
  readonly credentialsPath?: string;
  /** The provian-se-sign binary (defaults to PATH, then ~/.provian/bin). */
  readonly seSignBinary?: string;
  /** Test seam: run the signer. */
  readonly run?: (binary: string, args: string[]) => string;
  /** Test seam: the key alias (defaults to a fresh `provian-statement-<uuid>`). */
  readonly keyAlias?: string;
  /** Test seam: fetch. */
  readonly fetchImpl?: typeof fetch;
}

/**
 * Give a bearer device a Secure Enclave key for device statements (Mac only): create a key that
 * signs without a prompt, prove it over the registration nonce at `POST /v1/devices/me/hardware-key`,
 * then record it in the credentials file. The device keeps authenticating as before; the key signs
 * only device statements, at presentation time. One key per device, for good.
 */
export async function registerSecureEnclaveHardwareKey(
  opts: RegisterSecureEnclaveHardwareKeyOptions = {},
): Promise<{ registered: boolean; reason?: string }> {
  const filePath = opts.credentialsPath ?? getCredentialsPath();
  const creds = readDeviceStatementCredentials(filePath);
  if (!creds || !creds.deviceId || !creds.deviceKey || !creds.deviceSecret || !creds.relayUrl) {
    throw new ProvianError('no registered device on this machine (run provian setup first)', 'DEVICE_NOT_REGISTERED');
  }
  if (creds.hardwareKey || creds.signingMethod === 'secure_enclave_p256') return { registered: false, reason: 'hardware_key_already_registered' };
  const binary = opts.seSignBinary ?? findSeSignBinary() ?? (() => {
    const fallback = path.join(os.homedir(), '.provian', 'bin', 'provian-se-sign');
    try { fs.accessSync(fallback, fs.constants.X_OK); return fallback; } catch { return null; }
  })();
  if (!binary) throw new ProvianError('provian-se-sign is not installed on this Mac', 'SECURE_ENCLAVE_UNAVAILABLE');
  const run = opts.run ?? ((b: string, args: string[]) =>
    execFileSync(b, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 }) as string);
  const keyAlias = opts.keyAlias ?? `provian-statement-${randomUUID()}`;
  let pub: string;
  try {
    const g = JSON.parse(run(binary, ['--generate', '--key-alias', keyAlias, '--no-user-presence'])) as { publicKeyX?: string; publicKeyY?: string };
    if (!g.publicKeyX || !g.publicKeyY || !/^[0-9a-fA-F]{64}$/.test(g.publicKeyX) || !/^[0-9a-fA-F]{64}$/.test(g.publicKeyY)) throw new Error('incomplete key');
    pub = `04${g.publicKeyX}${g.publicKeyY}`.toLowerCase();
  } catch (err) {
    throw new ProvianError(`Secure Enclave key generation failed: ${(err as Error).message}`, 'SECURE_ENCLAVE_UNAVAILABLE');
  }
  const signature = await secureEnclaveStatementSource({ deviceId: creds.deviceId, keyAlias, seSignBinary: binary, run })
    .sign(`${HARDWARE_KEY_REGISTRATION_TAG}\n${creds.deviceId}`);
  const doFetch = opts.fetchImpl ?? guardedFetcher();
  const res = await doFetch(`${creds.relayUrl.replace(/\/+$/, '')}/v1/devices/me/hardware-key`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `DeviceKey ${creds.deviceKey}:${creds.deviceSecret}` },
    body: JSON.stringify({ scheme: 'secure_enclave_p256', public_key: pub, signature: (signature as { signature: string }).signature }),
  });
  const body = (await res.json().catch(() => ({}))) as { error?: string; reason?: string };
  if (res.status === 201) {
    appendHardwareKeyMarker(filePath, 'secure_enclave_p256', keyAlias);
    return { registered: true };
  }
  return { registered: false, reason: body.reason ?? body.error ?? `http_${res.status}` };
}
