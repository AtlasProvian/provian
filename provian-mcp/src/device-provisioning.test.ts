/**
 * The local stdio server gives this wallet's registered device a hardware statement key when it has
 * none — the agent SDK's provisioning, carried here. The Secure Enclave and the TPM are stood in for
 * by a software P-256 key behind the signer and program-runner seams; each registration signature is
 * verified as the relay verifies it. Every registering case has the input that flips it beside it.
 */
import { createHash } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { p256 } from '@noble/curves/p256';
import { describe, expect, it, vi } from 'vitest';
import { ensureLocalDeviceStatementKey, HARDWARE_KEY_REGISTRATION_TAG, linuxTpmAccessProblem } from './device-provisioning';
import { hasLocalDeviceStatementSource } from './device-statement';
import type { ProgramRunner } from './tpm-statement';

vi.mock('node:dns/promises', () => ({ lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]) }));

const WALLET = 'wallet_aw_1';
const DEVICE = `dev_${'d'.repeat(64)}`;
const BASE = {
  PROVIAN_OWNER_TYPE: 'agent', PROVIAN_AGENT_WALLET_ID: WALLET, PROVIAN_DEVICE_ID: DEVICE, PROVIAN_SIGNING_METHOD: 'bearer',
  PROVIAN_DEVICE_KEY: `pdk_${'a'.repeat(32)}`, PROVIAN_DEVICE_SECRET: `pds_${'b'.repeat(64)}`, PROVIAN_RELAY_URL: 'https://relay.test',
};
const ALIAS = 'provian-statement-0b6f2a52-7d0e-4d3c-9b8e-6a1f2e3d4c5b';
const NONCE = createHash('sha256').update(`${HARDWARE_KEY_REGISTRATION_TAG}\n${DEVICE}`, 'utf8').digest();

function credsFile(lines: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-mcp-prov-'));
  const file = path.join(dir, 'credentials');
  fs.writeFileSync(file, Object.entries(lines).map(([k, v]) => `${k}=${v}`).join('\n') + '\n', { mode: 0o600 });
  return file;
}

/** A software stand-in for the hardware: a P-256 key that signs raw digests. */
function softKey() {
  const priv = p256.utils.randomPrivateKey();
  const pub = Buffer.from(p256.getPublicKey(priv, false)).toString('hex');
  const signHex = (digestHex: string): string => p256.sign(digestHex, priv, { prehash: false, lowS: false }).toCompactHex();
  return { pub, signHex };
}

/** The relay: records each hardware-key registration and answers with `status`. */
function relay(status: number, body: unknown = {}) {
  const posts: Array<{ url: string; auth: string | null; body: Record<string, unknown> }> = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    posts.push({ url: String(url), auth: new Headers(init?.headers).get('authorization'), body: JSON.parse(String(init?.body)) as Record<string, unknown> });
    return new Response(JSON.stringify(body), { status });
  }) as unknown as typeof fetch;
  return { posts, fetchImpl };
}

const verifies = (pubHex: string, sigB64url: string): boolean =>
  p256.verify(new Uint8Array(Buffer.from(sigB64url, 'base64url')), new Uint8Array(NONCE), new Uint8Array(Buffer.from(pubHex, 'hex')), { prehash: false, lowS: false });

describe('Mac: a Secure Enclave key', () => {
  function seRunner(key = softKey(), fail?: 'generate') {
    const calls: string[][] = [];
    const run = (_b: string, args: string[]): string => {
      calls.push(args);
      if (args[0] === '--generate') {
        if (fail === 'generate') throw new Error('no Secure Enclave');
        return JSON.stringify({ publicKeyX: key.pub.slice(2, 66), publicKeyY: key.pub.slice(66) });
      }
      const sig = key.signHex(args[args.indexOf('--hash') + 1]);
      return JSON.stringify({ r: sig.slice(0, 64), s: sig.slice(64) });
    };
    return { run, calls, key };
  }

  it('makes a prompt-free key, proves it over the registration nonce, registers it and records it', async () => {
    const file = credsFile(BASE);
    const se = seRunner();
    const r = relay(201, { hardware_key: {} });
    const out = await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: file, platform: 'darwin', seSignBinary: '/bin/se', runSeSign: se.run, fetchImpl: r.fetchImpl, keyAlias: ALIAS });
    expect(out).toEqual({ status: 'registered', scheme: 'secure_enclave_p256' });
    expect(se.calls[0]).toEqual(['--generate', '--key-alias', ALIAS, '--no-user-presence']);
    expect(r.posts).toHaveLength(1);
    expect(r.posts[0].url).toBe('https://relay.test/v1/devices/me/hardware-key');
    expect(r.posts[0].auth).toBe(`DeviceKey ${BASE.PROVIAN_DEVICE_KEY}:${BASE.PROVIAN_DEVICE_SECRET}`);
    expect(r.posts[0].body).toMatchObject({ scheme: 'secure_enclave_p256', public_key: se.key.pub });
    expect(verifies(se.key.pub, String(r.posts[0].body.signature))).toBe(true);
    expect(fs.readFileSync(file, 'utf8')).toContain(`PROVIAN_HARDWARE_KEY=secure_enclave_p256\nPROVIAN_HARDWARE_KEY_ALIAS=${ALIAS}\n`);
    // Every later presentation on this machine now finds the key.
    expect(hasLocalDeviceStatementSource(WALLET, { env: {}, credentialsPath: file, platform: 'darwin', seSignBinary: '/bin/se' })).toBe(true);
    // And a second call leaves it as it is.
    const again = await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: file, platform: 'darwin', seSignBinary: '/bin/se', runSeSign: se.run, fetchImpl: r.fetchImpl });
    expect(again).toEqual({ status: 'present', scheme: 'secure_enclave_p256' });
    expect(r.posts).toHaveLength(1);
  });

  it('RED: the relay refuses the key → hardware true (presentations refused), nothing recorded', async () => {
    const file = credsFile(BASE);
    const r = relay(503, { error: 'unavailable' });
    const out = await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: file, platform: 'darwin', seSignBinary: '/bin/se', runSeSign: seRunner().run, fetchImpl: r.fetchImpl, keyAlias: ALIAS });
    expect(out).toMatchObject({ status: 'unavailable', hardware: true });
    expect(fs.readFileSync(file, 'utf8')).not.toContain('PROVIAN_HARDWARE_KEY');
    expect(hasLocalDeviceStatementSource(WALLET, { env: {}, credentialsPath: file, platform: 'darwin', seSignBinary: '/bin/se' })).toBe(false);
  });

  it('RED: no signer installed, or a Mac without a usable Secure Enclave → no hardware (unbound), nothing sent', async () => {
    const r = relay(201);
    expect(await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: credsFile(BASE), platform: 'darwin', seSignBinary: null, fetchImpl: r.fetchImpl }))
      .toEqual({ status: 'unavailable', reason: 'provian-se-sign is not installed', hardware: false });
    expect(await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: credsFile(BASE), platform: 'darwin', seSignBinary: '/bin/se', runSeSign: seRunner(undefined, 'generate').run, fetchImpl: r.fetchImpl }))
      .toMatchObject({ status: 'unavailable', hardware: false });
    expect(r.posts).toHaveLength(0);
  });

  it('RED: another wallet\'s device, a human device, no device, or the opt-out registers nothing', async () => {
    const r = relay(201);
    const opts = { platform: 'darwin' as const, seSignBinary: '/bin/se', runSeSign: seRunner().run, fetchImpl: r.fetchImpl };
    expect((await ensureLocalDeviceStatementKey('wallet_aw_2', { ...opts, env: {}, credentialsPath: credsFile(BASE) })).status).toBe('not_agent');
    expect((await ensureLocalDeviceStatementKey(WALLET, { ...opts, env: {}, credentialsPath: credsFile({ ...BASE, PROVIAN_OWNER_TYPE: 'human' }) })).status).toBe('not_agent');
    expect((await ensureLocalDeviceStatementKey(WALLET, { ...opts, env: {}, credentialsPath: path.join(os.tmpdir(), 'no-such-provian-creds') })).status).toBe('no_device');
    expect(await ensureLocalDeviceStatementKey(WALLET, { ...opts, env: { PROVIAN_DEVICE_STATEMENT: 'none' }, credentialsPath: credsFile(BASE) })).toMatchObject({ status: 'unavailable', hardware: false });
    expect(r.posts).toHaveLength(0);
  });
});

describe('Windows: a key inside the TPM', () => {
  /** PowerShell stand-in: signs every digest the encoded script names with the software key. */
  function powershell(key = softKey(), fail = false): ProgramRunner {
    return (_file, args) => {
      if (fail) throw new Error('powershell.exe exited 1');
      const script = Buffer.from(args[args.indexOf('-EncodedCommand') + 1], 'base64').toString('utf16le');
      const digests = [...script.matchAll(/'([0-9a-f]{64})'\.Substring/g)].map((m) => m[1]);
      return Buffer.from(digests.map((d) => key.signHex(d)).join('\r\n'), 'utf8');
    };
  }

  it('creates a non-exportable key, recovers its public key, proves it and registers tpm_p256', async () => {
    const key = softKey();
    const file = credsFile(BASE);
    const r = relay(201);
    const out = await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: file, platform: 'win32', runProgram: powershell(key), fetchImpl: r.fetchImpl, keyAlias: ALIAS });
    expect(out).toEqual({ status: 'registered', scheme: 'tpm_p256' });
    expect(r.posts[0].body).toMatchObject({ scheme: 'tpm_p256', public_key: key.pub });
    expect(verifies(key.pub, String(r.posts[0].body.signature))).toBe(true);
    expect(fs.readFileSync(file, 'utf8')).toContain(`PROVIAN_HARDWARE_KEY=tpm_p256\nPROVIAN_HARDWARE_KEY_ALIAS=${ALIAS}\n`);
    expect(hasLocalDeviceStatementSource(WALLET, { env: {}, credentialsPath: file, platform: 'win32' })).toBe(true);
  });

  it('RED: PROVIAN_HARDWARE_KEY without valid PROVIAN_HARDWARE_KEY_ALIAS is NOT treated as present and is replaced cleanly (L-6)', async () => {
    const key = softKey();
    const file = credsFile({ ...BASE, PROVIAN_HARDWARE_KEY: 'tpm_p256' });
    const r = relay(201);
    const out = await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: file, platform: 'win32', runProgram: powershell(key), fetchImpl: r.fetchImpl, keyAlias: ALIAS });
    expect(out).toEqual({ status: 'registered', scheme: 'tpm_p256' });
    const written = fs.readFileSync(file, 'utf8');
    expect(written.match(/PROVIAN_HARDWARE_KEY=/g)).toHaveLength(1);
    expect(written).toContain(`PROVIAN_HARDWARE_KEY=tpm_p256\nPROVIAN_HARDWARE_KEY_ALIAS=${ALIAS}\n`);
    expect(hasLocalDeviceStatementSource(WALLET, { env: {}, credentialsPath: file, platform: 'win32' })).toBe(true);
  });

  it('RED: no TPM (the provider fails) → no hardware, nothing sent', async () => {
    const r = relay(201);
    expect(await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: credsFile(BASE), platform: 'win32', runProgram: powershell(undefined, true), fetchImpl: r.fetchImpl, keyAlias: ALIAS }))
      .toMatchObject({ status: 'unavailable', hardware: false });
    expect(r.posts).toHaveLength(0);
  });
});

describe('Linux', () => {
  it('RED: a machine with no TPM device and no certified key → no hardware, nothing sent', async () => {
    const devDir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-dev-'));
    expect(linuxTpmAccessProblem(devDir)).toBe('this machine has no TPM');
    const r = relay(201);
    const run: ProgramRunner = () => { throw new Error('tpm2_nvread exited 1'); };
    const out = await ensureLocalDeviceStatementKey(WALLET, { env: {}, credentialsPath: credsFile(BASE), platform: 'linux', runProgram: run, devDir, fetchImpl: r.fetchImpl, keyAlias: ALIAS });
    expect(out).toMatchObject({ status: 'unavailable', hardware: false });
    expect(r.posts).toHaveLength(0);
  });
});
