/**
 * Giving this machine's registered agent device a hardware statement key, from the local stdio
 * server — the same provisioning the agent SDK, agent registration and the observer do, so a
 * presentation made through the local MCP is device-bound on every machine that has the hardware.
 *
 * The strongest key the machine has, made once and registered at `POST /v1/devices/me/hardware-key`
 * (device auth), then recorded in `~/.provian/credentials` (`PROVIAN_HARDWARE_KEY=<scheme>` and, for
 * a key held by alias, `PROVIAN_HARDWARE_KEY_ALIAS`):
 *   - Mac: a Secure Enclave key made by `provian-se-sign` (signs without a prompt), `secure_enclave_p256`;
 *   - Linux: the cloud vTPM's certified attestation key (`tpm2_quote`), else a non-exportable P-256 key
 *     inside the TPM (`tpm_p256`, tpm2-tools, wrapped blobs in `~/.provian/tpm-keys/<alias>/`);
 *   - Windows: a non-exportable P-256 key in the Microsoft Platform Crypto Provider (`tpm_p256`).
 * The key proves itself over sha256(`provian-device-hardware-key-v1\n<device_id>`). One key per
 * device: a device that already has one is left as it is.
 *
 * The result says whether the machine HAS usable hardware. When the hardware made a key the relay
 * did not take (or could not be reached), `hardware` is true and the caller refuses to present
 * rather than present unbound. When there is no Secure Enclave signer, no TPM, no TPM tools or no
 * access to the TPM, `hardware` is false and presentations go out unbound.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createHash, createPublicKey, randomUUID, X509Certificate } from 'crypto';
import { p256 } from '@noble/curves/p256';
import { guardedFetcher } from './core/guarded-fetch';
import { DEVICE_CREDS_PATH } from './device-credentials';
import { findSeSign, readEnvFile, type SeSignRunner } from './device-statement';
import { defaultProgramRunner, linuxTpmQuote, linuxTpmSign, TPM_KEY_ALIAS_RE, windowsTpmSign, type ProgramRunner } from './tpm-statement';
import { spawnSync } from './quiet-child';

export const HARDWARE_KEY_REGISTRATION_TAG = 'provian-device-hardware-key-v1';
const DEFAULT_RELAY_URL = 'https://api.provian.ai';
const REGISTER_TIMEOUT_MS = 20_000;

export type LocalDeviceKeyScheme = 'secure_enclave_p256' | 'tpm2_quote' | 'tpm_p256';

export type EnsureLocalDeviceKeyResult =
  | { readonly status: 'present' | 'not_agent' | 'no_device'; readonly scheme?: LocalDeviceKeyScheme }
  | { readonly status: 'registered'; readonly scheme: LocalDeviceKeyScheme }
  | { readonly status: 'unavailable'; readonly reason: string; readonly hardware: boolean };

export interface EnsureLocalDeviceKeyOptions {
  readonly env?: NodeJS.ProcessEnv;
  readonly credentialsPath?: string;
  readonly platform?: NodeJS.Platform;
  readonly home?: string;
  /** The relay to register with when the credentials file names none. */
  readonly relayUrl?: string;
  /** Test seams. */
  readonly fetchImpl?: typeof globalThis.fetch;
  readonly seSignBinary?: string | null;
  readonly runSeSign?: SeSignRunner;
  readonly runProgram?: ProgramRunner;
  readonly keyAlias?: string;
  readonly devDir?: string;
}

/** The hardware itself is missing or unusable here: nothing was made. */
class NoHardwareError extends Error {}

const HEX64 = /^[0-9a-fA-F]{64}$/;
const sha256Hex = (message: string): string => createHash('sha256').update(message, 'utf8').digest('hex');

interface DeviceCreds {
  readonly path: string;
  readonly deviceId: string;
  readonly deviceKey: string;
  readonly deviceSecret: string;
  readonly relayUrl: string;
}

/**
 * Make sure this agent wallet's device on this machine has a hardware statement key, registering the
 * strongest the machine has. Never throws: a machine without usable hardware reports why.
 */
export async function ensureLocalDeviceStatementKey(walletId: string, opts: EnsureLocalDeviceKeyOptions = {}): Promise<EnsureLocalDeviceKeyResult> {
  const env = opts.env ?? process.env;
  if ((env.PROVIAN_DEVICE_STATEMENT ?? '').trim().toLowerCase() === 'none') return { status: 'unavailable', reason: 'turned off', hardware: false };
  const file = opts.credentialsPath ?? DEVICE_CREDS_PATH;
  const v = readEnvFile(file);
  if (!v || !v.PROVIAN_DEVICE_ID) return { status: 'no_device' };
  if (v.PROVIAN_OWNER_TYPE !== 'agent' || v.PROVIAN_AGENT_WALLET_ID !== walletId) return { status: 'not_agent' };
  if ((v.PROVIAN_SIGNING_METHOD ?? '').toLowerCase() === 'secure_enclave_p256' && v.PROVIAN_SIGNING_KEY_ALIAS) {
    return { status: 'present', scheme: 'secure_enclave_p256' };
  }
  const recorded = (v.PROVIAN_HARDWARE_KEY ?? '').toLowerCase();
  const alias = v.PROVIAN_HARDWARE_KEY_ALIAS ?? '';
  if (
    recorded === 'tpm2_quote'
    || (recorded === 'secure_enclave_p256' && /^[A-Za-z0-9._-]{1,128}$/.test(alias))
    || (recorded === 'tpm_p256' && TPM_KEY_ALIAS_RE.test(alias))
  ) {
    return { status: 'present', scheme: recorded };
  }
  if (!v.PROVIAN_DEVICE_KEY || !v.PROVIAN_DEVICE_SECRET) {
    return { status: 'unavailable', reason: 'the device credentials carry no device key to register a hardware key with', hardware: false };
  }
  const creds: DeviceCreds = {
    path: file,
    deviceId: v.PROVIAN_DEVICE_ID,
    deviceKey: v.PROVIAN_DEVICE_KEY,
    deviceSecret: v.PROVIAN_DEVICE_SECRET,
    relayUrl: (v.PROVIAN_RELAY_URL || opts.relayUrl || DEFAULT_RELAY_URL).replace(/\/+$/, ''),
  };
  const platform = opts.platform ?? process.platform;
  const reasons: string[] = [];
  let hardware = false;
  const attempt = async (scheme: LocalDeviceKeyScheme, fn: () => Promise<{ registered: boolean; reason?: string }>): Promise<EnsureLocalDeviceKeyResult | null> => {
    try {
      const r = await fn();
      if (r.registered) return { status: 'registered', scheme };
      hardware = true;
      reasons.push(`${scheme}: ${r.reason ?? 'refused'}`);
    } catch (err) {
      if (!(err instanceof NoHardwareError)) hardware = true;
      reasons.push(`${scheme}: ${(err as Error).message}`);
    }
    return null;
  };
  if (platform === 'darwin') {
    const binary = opts.seSignBinary !== undefined ? opts.seSignBinary : findSeSign(env, opts.home ?? os.homedir());
    if (!binary) return { status: 'unavailable', reason: 'provian-se-sign is not installed', hardware: false };
    const r = await attempt('secure_enclave_p256', () => registerSecureEnclaveKey(creds, binary, opts));
    if (r) return r;
  } else if (platform === 'linux') {
    const q = await attempt('tpm2_quote', () => registerLinuxQuoteKey(creds, opts));
    if (q) return q;
    const k = await attempt('tpm_p256', () => registerTpmKey(creds, 'linux', opts));
    if (k) return k;
  } else if (platform === 'win32') {
    const k = await attempt('tpm_p256', () => registerTpmKey(creds, 'win32', opts));
    if (k) return k;
  } else {
    reasons.push(`no hardware key provider on ${platform}`);
  }
  return { status: 'unavailable', reason: reasons.join('; '), hardware };
}

async function postHardwareKey(creds: DeviceCreds, body: Record<string, unknown>, opts: EnsureLocalDeviceKeyOptions): Promise<{ registered: boolean; reason?: string }> {
  const f = guardedFetcher(opts.fetchImpl);
  const res = await f(`${creds.relayUrl}/v1/devices/me/hardware-key`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', Authorization: `DeviceKey ${creds.deviceKey}:${creds.deviceSecret}` },
    body: JSON.stringify(body),
    redirect: 'manual',
    signal: AbortSignal.timeout(REGISTER_TIMEOUT_MS),
  });
  const parsed = (await res.json().catch(() => ({}))) as { error?: unknown; reason?: unknown };
  if (res.status === 201) return { registered: true };
  const reason = typeof parsed.reason === 'string' ? parsed.reason : typeof parsed.error === 'string' ? parsed.error : `http_${res.status}`;
  return { registered: false, reason };
}

/** Record the marker line(s), replacing any stale hardware-key lines (credentials file keeps 0600 mode). */
function recordHardwareKey(file: string, scheme: LocalDeviceKeyScheme, alias?: string): void {
  const existing = fs.readFileSync(file, 'utf8')
    .split(/\r?\n/)
    .filter((line) => !/^\s*(?:export\s+)?PROVIAN_HARDWARE_KEY(?:_ALIAS)?\s*=/.test(line));
  while (existing.length > 0 && existing[existing.length - 1] === '') existing.pop();
  existing.push(`PROVIAN_HARDWARE_KEY=${scheme}`);
  if (scheme !== 'tpm2_quote' && alias) existing.push(`PROVIAN_HARDWARE_KEY_ALIAS=${alias}`);
  fs.writeFileSync(file, `${existing.join('\n')}\n`, { mode: 0o600 });
}

// ─── Mac: Secure Enclave ─────────────────────────────────────────────────────

const defaultSeRun: SeSignRunner = (binary, args) => {
  const r = spawnSync(binary, args, { encoding: 'utf-8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 });
  if (r.status !== 0 || typeof r.stdout !== 'string') throw new Error(`provian-se-sign exited ${String(r.status)}`);
  return r.stdout;
};

async function registerSecureEnclaveKey(creds: DeviceCreds, binary: string, opts: EnsureLocalDeviceKeyOptions): Promise<{ registered: boolean; reason?: string }> {
  const run = opts.runSeSign ?? defaultSeRun;
  const alias = opts.keyAlias ?? `provian-statement-${randomUUID()}`;
  let publicKey: string;
  try {
    const g = JSON.parse(run(binary, ['--generate', '--key-alias', alias, '--no-user-presence'])) as { publicKeyX?: unknown; publicKeyY?: unknown };
    if (typeof g.publicKeyX !== 'string' || typeof g.publicKeyY !== 'string' || !HEX64.test(g.publicKeyX) || !HEX64.test(g.publicKeyY)) throw new Error('incomplete key');
    publicKey = `04${g.publicKeyX}${g.publicKeyY}`.toLowerCase();
  } catch (err) {
    throw new NoHardwareError(`Secure Enclave key generation failed: ${(err as Error).message}`);
  }
  const out = JSON.parse(run(binary, ['--sign', '--key-alias', alias, '--hash', sha256Hex(`${HARDWARE_KEY_REGISTRATION_TAG}\n${creds.deviceId}`)])) as { r?: unknown; s?: unknown };
  if (typeof out.r !== 'string' || typeof out.s !== 'string' || !HEX64.test(out.r) || !HEX64.test(out.s)) throw new Error('provian-se-sign returned malformed {r,s}');
  const signature = Buffer.concat([Buffer.from(out.r, 'hex'), Buffer.from(out.s, 'hex')]).toString('base64url');
  const r = await postHardwareKey(creds, { scheme: 'secure_enclave_p256', public_key: publicKey, signature }, opts);
  if (r.registered) recordHardwareKey(creds.path, 'secure_enclave_p256', alias);
  return r;
}

// ─── TPM-resident P-256 key (Windows, Linux) ─────────────────────────────────

const PCP = 'Microsoft Platform Crypto Provider';
const PRIMARY_ARGS = ['-C', 'o', '-g', 'sha256', '-G', 'ecc256'];
const KEY_ATTRS = 'fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign';

/** The two digests a new Windows key signs so its public key can be recovered (the provider will not export it). */
export function windowsKeyProbeDigests(alias: string): [string, string] {
  return [sha256Hex(`provian-tpm-key-public-1\n${alias}`), sha256Hex(`provian-tpm-key-public-2\n${alias}`)];
}

/** The one public key (uncompressed hex) that made both probe signatures, or a throw. */
export function recoverP256PublicKey(probes: ReadonlyArray<{ digestHex: string; signature: Buffer }>): string {
  if (probes.length !== 2) throw new Error('two probe signatures are required');
  const [first, second] = probes;
  const found = new Set<string>();
  for (let bit = 0; bit < 4; bit++) {
    let pub: string;
    try {
      pub = p256.Signature.fromCompact(first.signature.toString('hex')).addRecoveryBit(bit).recoverPublicKey(first.digestHex).toHex(false);
    } catch { continue; }
    const pubBytes = Buffer.from(pub, 'hex');
    const ok = (p: { digestHex: string; signature: Buffer }): boolean =>
      p256.verify(new Uint8Array(p.signature), new Uint8Array(Buffer.from(p.digestHex, 'hex')), new Uint8Array(pubBytes), { lowS: false, prehash: false });
    if (ok(first) && ok(second)) found.add(pub);
  }
  if (found.size !== 1) throw new Error('the TPM key\'s public key could not be determined');
  return [...found][0];
}

function windowsCreateKey(alias: string, run: ProgramRunner): string {
  const digests = windowsKeyProbeDigests(alias);
  const sign = (digestHex: string): string => `$h=[byte[]]::new(32)
for ($i=0; $i -lt 32; $i++) { $h[$i]=[Convert]::ToByte('${digestHex}'.Substring($i*2,2),16) }
($e.SignHash($h) | ForEach-Object { $_.ToString('x2') }) -join ''`;
  const script = `$ErrorActionPreference='Stop'
$prov=New-Object System.Security.Cryptography.CngProvider('${PCP}')
$p=New-Object System.Security.Cryptography.CngKeyCreationParameters
$p.Provider=$prov
$p.ExportPolicy=[System.Security.Cryptography.CngExportPolicies]::None
$p.KeyUsage=[System.Security.Cryptography.CngKeyUsages]::Signing
$k=[System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, '${alias}', $p)
if ($k.Provider.Provider -ne '${PCP}') { $k.Delete(); throw 'key is not in the TPM' }
$e=New-Object System.Security.Cryptography.ECDsaCng($k)
${sign(digests[0])}
${sign(digests[1])}`;
  const exe = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const out = run(exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], { timeoutMs: 60_000 })
    .toString('utf8');
  const sigs = out.trim().split(/\r?\n/).map((l) => l.trim());
  if (sigs.length !== 2 || !sigs.every((h) => /^[0-9a-f]{128}$/.test(h))) throw new Error('the TPM returned no P-256 signature');
  return recoverP256PublicKey([
    { digestHex: digests[0], signature: Buffer.from(sigs[0], 'hex') },
    { digestHex: digests[1], signature: Buffer.from(sigs[1], 'hex') },
  ]);
}

/** Why this Linux user cannot use the TPM, or null when it can open it. */
export function linuxTpmAccessProblem(devDir = '/dev'): string | null {
  const candidates = ['tpmrm0', 'tpm0'].map((n) => path.join(devDir, n)).filter((p) => fs.existsSync(p));
  if (candidates.length === 0) return 'this machine has no TPM';
  for (const p of candidates) {
    try { fs.accessSync(p, fs.constants.R_OK | fs.constants.W_OK); return null; } catch { /* next */ }
  }
  return `the TPM (${candidates[0]}) cannot be opened by this user: add the user to the tss group`;
}

function linuxCreateKey(alias: string, home: string, run: ProgramRunner, devDir?: string): string {
  const problem = linuxTpmAccessProblem(devDir);
  if (problem) throw new Error(problem);
  const root = path.join(home, '.provian', 'tpm-keys');
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const dir = path.join(root, alias);
  fs.mkdirSync(dir, { mode: 0o700 });
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpmkey-'));
  const tpm = (n: string, args: string[]): Buffer => {
    try { return run(n, args, { cwd: work }); } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT' || /exited null/.test((err as Error).message)) throw new Error('tpm2-tools is not installed (the tpm2-tools package)');
      throw err;
    }
  };
  try {
    tpm('tpm2_createprimary', [...PRIMARY_ARGS, '-c', path.join(work, 'primary.ctx')]);
    tpm('tpm2_create', ['-C', path.join(work, 'primary.ctx'), '-G', 'ecc256:ecdsa-sha256', '-a', KEY_ATTRS, '-u', path.join(dir, 'key.pub'), '-r', path.join(dir, 'key.priv')]);
    tpm('tpm2_load', ['-C', path.join(work, 'primary.ctx'), '-u', path.join(dir, 'key.pub'), '-r', path.join(dir, 'key.priv'), '-c', path.join(work, 'key.ctx')]);
    const pem = path.join(work, 'key.pem');
    tpm('tpm2_readpublic', ['-c', path.join(work, 'key.ctx'), '-f', 'pem', '-o', pem]);
    const jwk = createPublicKey(fs.readFileSync(pem)).export({ format: 'jwk' }) as { crv?: string; x?: string; y?: string };
    if (jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error('the TPM key is not P-256');
    return `04${Buffer.from(jwk.x, 'base64url').toString('hex')}${Buffer.from(jwk.y, 'base64url').toString('hex')}`;
  } catch (err) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw err;
  } finally {
    try { run('tpm2_flushcontext', ['-t'], { cwd: work }); } catch { /* best effort: free transient handles */ }
    fs.rmSync(work, { recursive: true, force: true });
  }
}

async function registerTpmKey(creds: DeviceCreds, platform: 'linux' | 'win32', opts: EnsureLocalDeviceKeyOptions): Promise<{ registered: boolean; reason?: string }> {
  const run = opts.runProgram ?? defaultProgramRunner;
  const home = opts.home ?? os.homedir();
  const alias = opts.keyAlias ?? `provian-statement-${randomUUID()}`;
  if (!TPM_KEY_ALIAS_RE.test(alias)) throw new Error('invalid TPM key alias');
  const nonce = sha256Hex(`${HARDWARE_KEY_REGISTRATION_TAG}\n${creds.deviceId}`);
  let publicKey: string;
  let signature: string;
  try {
    publicKey = platform === 'win32' ? windowsCreateKey(alias, run) : linuxCreateKey(alias, home, run, opts.devDir);
    const raw = platform === 'win32' ? windowsTpmSign(alias, nonce, run) : linuxTpmSign(alias, nonce, { home, run });
    if (raw.length !== 64) throw new Error('the TPM returned no P-256 signature');
    signature = raw.toString('base64url');
  } catch (err) {
    throw new NoHardwareError(`the TPM did not create a key: ${(err as Error).message}`);
  }
  const r = await postHardwareKey(creds, { scheme: 'tpm_p256', public_key: publicKey, signature }, opts);
  if (r.registered) recordHardwareKey(creds.path, 'tpm_p256', alias);
  return r;
}

// ─── Linux cloud vTPM: the certified attestation key ─────────────────────────

function derToPem(der: Buffer): string {
  const b64 = der.toString('base64').match(/.{1,64}/g)?.join('\n') ?? '';
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----`;
}

/** The certified attestation key's certificate from NV, as PEM, or null. */
function readAkCertificate(run: ProgramRunner): string | null {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpm-'));
  try {
    const crt = path.join(dir, 'ak.crt');
    run('tpm2_nvread', ['0x1c10000', '-o', crt], { cwd: dir, timeoutMs: 20_000 });
    const der = fs.readFileSync(crt);
    const pem = der.subarray(0, 10).toString('utf8').includes('BEGIN') ? der.toString('utf8') : derToPem(der);
    new X509Certificate(pem);
    return pem;
  } catch {
    return null;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** The leaf's issuer from its AIA address, fetched through the egress guard (the address comes from the host). */
async function fetchAiaIssuer(leafPem: string, opts: EnsureLocalDeviceKeyOptions): Promise<string | null> {
  try {
    const cert = new X509Certificate(leafPem);
    const uri = cert.infoAccess?.match(/CA Issuers - URI:(\S+)/)?.[1];
    if (!uri) return null;
    const res = await guardedFetcher(opts.fetchImpl)(uri, { signal: AbortSignal.timeout(5_000), redirect: 'manual' });
    if (!res.ok) return null;
    const body = Buffer.from(await res.arrayBuffer());
    const pem = body.subarray(0, 10).toString('utf8').includes('BEGIN') ? body.toString('utf8') : derToPem(body);
    return cert.checkIssued(new X509Certificate(pem)) ? pem : null;
  } catch {
    return null;
  }
}

async function registerLinuxQuoteKey(creds: DeviceCreds, opts: EnsureLocalDeviceKeyOptions): Promise<{ registered: boolean; reason?: string }> {
  const run = opts.runProgram ?? defaultProgramRunner;
  let q: { quote: string; signature: string; ak_public: string } | null;
  let leaf: string | null;
  try {
    q = linuxTpmQuote(sha256Hex(`${HARDWARE_KEY_REGISTRATION_TAG}\n${creds.deviceId}`), { run });
    leaf = q ? readAkCertificate(run) : null;
  } catch (err) {
    throw new NoHardwareError(`no certified attestation key: ${(err as Error).message}`);
  }
  if (!q || !leaf) throw new NoHardwareError('this machine has no certified TPM attestation key');
  const issuer = await fetchAiaIssuer(leaf, opts);
  const r = await postHardwareKey(creds, { scheme: 'tpm2_quote', quote: q.quote, signature: q.signature, ak_public: q.ak_public, ak_cert_chain: [leaf, ...(issuer ? [issuer] : [])] }, opts);
  if (r.registered) recordHardwareKey(creds.path, 'tpm2_quote');
  return r;
}
