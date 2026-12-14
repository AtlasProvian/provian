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
import { installSeSign } from './se-sign-install';
import { newTpmKeyAlias, sha256Hex, tpmKeyBackendFor, TPM_KEY_ALIAS_RE, type TpmKeyBackend } from './tpm-key';

export const DEVICE_STATEMENT_TAG = 'provian-device-statement-v1';
/** The environment switch: `none` turns automatic device statements off for this process. */
export const DEVICE_STATEMENT_ENV = 'PROVIAN_DEVICE_STATEMENT';

export type DeviceStatementScheme = 'secure_enclave_p256' | 'tpm2_quote' | 'tpm_p256';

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

/** Where a {@link DeviceBindingUnavailableError} stopped a presentation. */
export interface DeviceBindingRefusal {
  /** True (the default) when the challenge required a device-bound presentation; false when the
   *  device has the hardware, so its every presentation carries a statement. */
  readonly requiredByRequester?: boolean;
  /** `before_burn` (the default): nothing was burned. `before_present`: the burn (already made by
   *  the caller) was not presented and is not consumed. */
  readonly stage?: 'before_burn' | 'before_present';
}

/**
 * Thrown when a presentation would go out without the device statement it must carry: a signed
 * challenge requires device binding and this agent has no hardware statement source, or this device
 * has the hardware (a registered statement key, a usable Secure Enclave or TPM) and its statement
 * could not be produced. Thrown before any burn on the respond path; nothing unbound is presented.
 */
export class DeviceBindingUnavailableError extends ProvianError {
  readonly requiredByRequester: boolean;
  constructor(detail = 'this agent has no registered device with a hardware key', refusal: DeviceBindingRefusal = {}) {
    const required = refusal.requiredByRequester !== false;
    const lead = required
      ? 'the requester requires a device-bound presentation and'
      : 'this device has secure hardware, so its presentations carry a device statement, and';
    const tail = refusal.stage === 'before_present' ? 'nothing was presented and the burn was not consumed' : 'nothing was burned';
    super(`device_binding_unavailable: ${lead} ${detail}; ${tail}`, 'device_binding_unavailable');
    this.name = 'DeviceBindingUnavailableError';
    this.requiredByRequester = required;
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
    if ((source.scheme !== 'secure_enclave_p256' && source.scheme !== 'tpm_p256') || Buffer.from(proof.signature, 'base64url').length !== 64) {
      throw new ProvianError('device statement signature is not a raw 64-byte P-256 signature', 'DEVICE_STATEMENT_SIGN_FAILED');
    }
    return { ...deviceStatementCore(core), signature: proof.signature };
  }
  if (source.scheme !== 'tpm2_quote') throw new ProvianError('device statement proof does not match its scheme', 'DEVICE_STATEMENT_SIGN_FAILED');
  return { ...deviceStatementCore(core), tpm: { quote: proof.tpm.quote, signature: proof.tpm.signature, ak_public: proof.tpm.ak_public } };
}

/** Locate `provian-se-sign` on PATH without starting a program. */
export function findSeSignBinary(env: NodeJS.ProcessEnv = process.env, home: string = os.homedir()): string | null {
  const dirs = [
    ...(env.PATH ?? '').split(path.delimiter),
    // Where the installer puts it, and the copy this package ships for Macs.
    path.join(home, '.provian', 'bin'),
    path.join(__dirname, '..', 'bin', 'helpers', 'darwin'),
  ];
  for (const dir of dirs) {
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
/** A TPM-resident P-256 key (`tpm_p256`): raw r||s over sha256(message), stated asserted. */
export function tpmKeyStatementSource(opts: { deviceId: string; keyAlias: string; backend: TpmKeyBackend }): DeviceStatementSource {
  return {
    deviceId: opts.deviceId,
    scheme: 'tpm_p256',
    async sign(message: string) {
      const raw = opts.backend.signDigest(opts.keyAlias, sha256Hex(message));
      if (raw.length !== 64) throw new ProvianError('the TPM returned no P-256 signature', 'TPM_SIGN_FAILED');
      return { signature: raw.toString('base64url') };
    },
  };
}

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
  hardwareKey?: 'tpm2_quote' | 'secure_enclave_p256' | 'tpm_p256';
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
      if (m && m[1].toLowerCase() === 'tpm_p256') hardwareKey = 'tpm_p256';
      const a = /^\s*(?:export\s+)?PROVIAN_HARDWARE_KEY_ALIAS\s*=\s*["']?([A-Za-z0-9._-]{1,128})["']?\s*$/.exec(raw);
      if (a) hardwareKeyAlias = a[1];
    }
  } catch {
    // the file was readable a moment ago; without the line there is no hardware key
  }
  // A key the device holds by alias (a Secure Enclave key, a TPM-resident key) is no key without it.
  const byAlias = hardwareKey === 'secure_enclave_p256' || hardwareKey === 'tpm_p256';
  if (byAlias && !hardwareKeyAlias) hardwareKey = undefined;
  return { ...creds, ...(hardwareKey ? { hardwareKey } : {}), ...(hardwareKey && byAlias ? { hardwareKeyAlias } : {}) };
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
  /** Test seam: the TPM-resident key backend (defaults to this platform's). */
  tpmKey?: TpmKeyBackend | null;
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
  if (creds.hardwareKey === 'tpm_p256') {
    const backend = opts.tpmKey !== undefined ? opts.tpmKey : tpmKeyBackendFor(opts.platform ?? process.platform);
    if (!backend || !creds.hardwareKeyAlias || !TPM_KEY_ALIAS_RE.test(creds.hardwareKeyAlias)) return null;
    return tpmKeyStatementSource({ deviceId: creds.deviceId, keyAlias: creds.hardwareKeyAlias, backend });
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
 * The statement to attach to one presentation, or null when there is no source (a device without
 * the hardware presents unbound, unless `required`). A source that cannot sign ALWAYS throws
 * {@link DeviceBindingUnavailableError}: a device with the hardware never presents unbound.
 */
export async function deviceStatementFor(
  source: DeviceStatementSource | null,
  binding: string,
  opts: {
    required?: boolean; sessionId?: string | null; sessionContentDir?: string; nowSeconds?: number; env?: NodeJS.ProcessEnv;
    stage?: DeviceBindingRefusal['stage'];
  } = {},
): Promise<DeviceStatement | null> {
  if (!source) {
    if (opts.required) throw new DeviceBindingUnavailableError(undefined, { ...(opts.stage ? { stage: opts.stage } : {}) });
    return null;
  }
  const sessionId = currentSessionId(opts.sessionId, opts.env);
  const session = sessionId ? readSessionContent(sessionId, { ...(opts.sessionContentDir ? { dir: opts.sessionContentDir } : {}) }) : null;
  try {
    return await buildDeviceStatement(source, binding, { session, ...(opts.nowSeconds !== undefined ? { nowSeconds: opts.nowSeconds } : {}) });
  } catch (err) {
    throw new DeviceBindingUnavailableError(`its device hardware did not sign (${(err as Error).message})`, {
      requiredByRequester: opts.required === true,
      ...(opts.stage ? { stage: opts.stage } : {}),
    });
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
  scheme: 'tpm2_quote' | 'secure_enclave_p256' | 'tpm_p256' = 'tpm2_quote',
  keyAlias?: string,
): void {
  const text = fs.readFileSync(filePath, 'utf8');
  if (/^\s*(?:export\s+)?PROVIAN_HARDWARE_KEY\s*=/m.test(text)) return;
  const lines = [`PROVIAN_HARDWARE_KEY=${scheme}`, ...(scheme !== 'tpm2_quote' && keyAlias ? [`PROVIAN_HARDWARE_KEY_ALIAS=${keyAlias}`] : [])];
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

// =============================================================================
// A TPM-resident statement key (Windows, Linux), and choosing one automatically
// =============================================================================

export interface RegisterTpmKeyOptions {
  readonly credentialsPath?: string;
  /** Test seam: the TPM key backend (defaults to this platform's). */
  readonly backend?: TpmKeyBackend;
  readonly keyAlias?: string;
  readonly fetchImpl?: typeof fetch;
  readonly platform?: NodeJS.Platform;
}

/**
 * Give a bearer device a non-exportable P-256 key inside its TPM for device statements
 * (`tpm_p256`, stated asserted): create it, prove it over the registration nonce at
 * `POST /v1/devices/me/hardware-key`, then record it in the credentials file. One key per device.
 */
export async function registerTpmP256HardwareKey(opts: RegisterTpmKeyOptions = {}): Promise<{ registered: boolean; reason?: string }> {
  const filePath = opts.credentialsPath ?? getCredentialsPath();
  const creds = readDeviceStatementCredentials(filePath);
  if (!creds || !creds.deviceId || !creds.deviceKey || !creds.deviceSecret || !creds.relayUrl) {
    throw new ProvianError('no registered device on this machine (run provian setup first)', 'DEVICE_NOT_REGISTERED');
  }
  if (creds.hardwareKey || creds.signingMethod === 'secure_enclave_p256') return { registered: false, reason: 'hardware_key_already_registered' };
  const backend = opts.backend ?? tpmKeyBackendFor(opts.platform ?? process.platform);
  if (!backend) throw new ProvianError('this platform has no TPM key provider', 'TPM_UNAVAILABLE');
  const keyAlias = opts.keyAlias ?? newTpmKeyAlias();
  let pub: string;
  let signature: string;
  try {
    pub = backend.create(keyAlias);
    signature = backend.signDigest(keyAlias, sha256Hex(`${HARDWARE_KEY_REGISTRATION_TAG}\n${creds.deviceId}`)).toString('base64url');
  } catch (err) {
    throw new ProvianError(`the TPM did not create a key: ${(err as Error).message}`, 'TPM_UNAVAILABLE');
  }
  const doFetch = opts.fetchImpl ?? guardedFetcher();
  const res = await doFetch(`${creds.relayUrl.replace(/\/+$/, '')}/v1/devices/me/hardware-key`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `DeviceKey ${creds.deviceKey}:${creds.deviceSecret}` },
    body: JSON.stringify({ scheme: 'tpm_p256', public_key: pub, signature }),
  });
  const body = (await res.json().catch(() => ({}))) as { error?: string; reason?: string };
  if (res.status === 201) {
    appendHardwareKeyMarker(filePath, 'tpm_p256', keyAlias);
    return { registered: true };
  }
  return { registered: false, reason: body.reason ?? body.error ?? `http_${res.status}` };
}

export type EnsureDeviceStatementKeyResult =
  | { readonly status: 'present' | 'not_agent' | 'no_device'; readonly scheme?: DeviceStatementScheme }
  | { readonly status: 'registered'; readonly scheme: DeviceStatementScheme }
  | {
    readonly status: 'unavailable';
    readonly reason: string;
    /**
     * True when the machine HAS usable hardware (a hardware key was made, or the hardware answered)
     * but the key could not be registered or recorded: presentations from it are refused until it
     * is. False or absent when there is no usable hardware (no Secure Enclave signer, no TPM, no
     * TPM tools or access, or statements turned off): presentations go out unbound.
     */
    readonly hardware?: boolean;
  };

/** The hardware itself is missing or unusable (as opposed to a key that was made and not registered). */
const NO_HARDWARE_CODES: ReadonlySet<string> = new Set(['SECURE_ENCLAVE_UNAVAILABLE', 'TPM_UNAVAILABLE', 'DEVICE_NOT_REGISTERED']);

export interface EnsureDeviceStatementKeyOptions {
  readonly credentialsPath?: string;
  /** Only this agent wallet's device: a device registered to anyone else is left alone. */
  readonly walletId?: string;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
  /** Test seams. */
  readonly registerSecureEnclave?: () => Promise<{ registered: boolean; reason?: string }>;
  readonly registerTpmQuote?: () => Promise<{ registered: boolean; reason?: string }>;
  readonly registerTpmKey?: () => Promise<{ registered: boolean; reason?: string }>;
  readonly seSignBinary?: string | null;
}

/**
 * Make sure this agent device has a hardware statement key, registering the strongest the machine
 * has: a Mac's Secure Enclave; on Linux an attested TPM quote key (a cloud vTPM with an AK
 * certificate), else a TPM-resident key; on Windows a TPM-resident key. A device that already has
 * one is left as it is. Never throws: a machine without usable hardware reports why.
 */
export async function ensureDeviceStatementKey(opts: EnsureDeviceStatementKeyOptions = {}): Promise<EnsureDeviceStatementKeyResult> {
  const env = opts.env ?? process.env;
  if ((env[DEVICE_STATEMENT_ENV] ?? '').trim().toLowerCase() === 'none') return { status: 'unavailable', reason: 'turned off', hardware: false };
  const filePath = opts.credentialsPath ?? getCredentialsPath();
  const creds = readDeviceStatementCredentials(filePath);
  if (!creds || !creds.deviceId) return { status: 'no_device' };
  if (creds.ownerType !== 'agent') return { status: 'not_agent' };
  if (opts.walletId !== undefined && creds.agentWalletId !== opts.walletId) return { status: 'not_agent' };
  if (creds.signingMethod === 'secure_enclave_p256') return { status: 'present', scheme: 'secure_enclave_p256' };
  if (creds.hardwareKey) return { status: 'present', scheme: creds.hardwareKey };
  const platform = opts.platform ?? process.platform;
  const reasons: string[] = [];
  // Whether any attempt got as far as the hardware making a key (the relay then refused it, or the
  // call failed): the machine has usable hardware, and presenting unbound from it is refused.
  let hardware = false;
  const attempt = async (scheme: DeviceStatementScheme, fn: () => Promise<{ registered: boolean; reason?: string }>): Promise<EnsureDeviceStatementKeyResult | null> => {
    try {
      const r = await fn();
      if (r.registered) return { status: 'registered', scheme };
      if (r.reason === 'hardware_key_already_registered') {
        const now = readDeviceStatementCredentials(filePath);
        return { status: 'present', ...(now?.hardwareKey ? { scheme: now.hardwareKey } : {}) };
      }
      hardware = true;
      reasons.push(`${scheme}: ${r.reason ?? 'refused'}`);
    } catch (err) {
      const code = err instanceof ProvianError ? err.code : undefined;
      if (code === undefined || !NO_HARDWARE_CODES.has(code)) hardware = true;
      reasons.push(`${scheme}: ${(err as Error).message}`);
    }
    return null;
  };
  if (platform === 'darwin') {
    // The signer ships with Provian (installer bundle, npm package): put it in place if it is not.
    let binary = opts.seSignBinary !== undefined ? opts.seSignBinary : findSeSignBinary(env);
    if (!binary && opts.seSignBinary === undefined) {
      try { binary = installSeSign(); } catch { binary = null; }
    }
    if (!binary && !opts.registerSecureEnclave) return { status: 'unavailable', reason: 'provian-se-sign is not installed', hardware: false };
    const r = await attempt('secure_enclave_p256', opts.registerSecureEnclave ?? (() => registerSecureEnclaveHardwareKey({ credentialsPath: filePath, ...(binary ? { seSignBinary: binary } : {}) })));
    if (r) return r;
  } else if (platform === 'linux' || platform === 'win32') {
    if (platform === 'linux') {
      const q = await attempt('tpm2_quote', opts.registerTpmQuote ?? (() => registerTpmHardwareKey({ credentialsPath: filePath })));
      if (q) return q;
    }
    const k = await attempt('tpm_p256', opts.registerTpmKey ?? (() => registerTpmP256HardwareKey({ credentialsPath: filePath, platform })));
    if (k) return k;
  } else {
    reasons.push(`no hardware key provider on ${platform}`);
  }
  return { status: 'unavailable', reason: reasons.join('; '), hardware };
}
