/**
 * Device statements, SDK side. The message vectors are the relay's own output
 * (provian-backend core/presentation/device-statement.ts `deviceStatementMessage`), so a drift of
 * one byte reds here. A Mac Secure Enclave key is stood in for by a software P-256 key behind the
 * same `provian-se-sign` output shape; the statement is verified exactly as the relay verifies it.
 */
import { createHash, generateKeyPairSync, sign as nodeSign, webcrypto } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { describe, expect, it, vi } from 'vitest';
import {
  bindingSha256,
  buildDeviceStatement,
  deviceStatementFor,
  deviceStatementMessage,
  DeviceBindingUnavailableError,
  resolveDeviceStatementSource,
  readDeviceStatementCredentials,
  secureEnclaveStatementSource,
  seSignOutputToRaw,
  tpmStatementSource,
  type DeviceStatementSource,
} from './device-statement';
import { SessionContentLedger } from './session-content';
import { WITNESS_OBSERVER_DEVICE } from './observer/origin-capture';

// ── Relay-output vectors ──────────────────────────────────────────────────────────────────────
const BINDING_V2_RKEY = 'provian-presentation-v2\ntier=reputation\npresenter=0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5\naud=gate.example.com\nchal=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\niat=1790000100\nexp=1790000400\njti=pres_x\nburn=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\nclaims=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\nreq=domain:gate.example.com\nchal_exp=1790000900\nrkey=1IG2tMH7J2wbJZnOf8LJzQitKf7LMvoAElsuDMVM54Y';
const BINDING_SHA = '1ac2b97dd81cf88db7ca404b33384c2d823de62093a08de604f12291be0e69a6';
const MESSAGE_WITH_SESSION = 'provian-device-statement-v1\n{"binding_sha256":"1ac2b97dd81cf88db7ca404b33384c2d823de62093a08de604f12291be0e69a6","device_id":"dev_1","iat":1790000100,"scheme":"secure_enclave_p256","session":{"content":"tainted","origins_seen":3,"origins_unwitnessed":1,"ref_sha256":"1111111111111111111111111111111111111111111111111111111111111111"},"v":1}';
const MESSAGE_TPM = 'provian-device-statement-v1\n{"binding_sha256":"245d0d6c5085b22568244af91a63461d3259cb8320dfebf222c533611b8ebdfd","device_id":"dev_1","iat":1790000100,"scheme":"tpm2_quote","v":1}';

/** The relay's verifier, reproduced: WebCrypto ECDSA/SHA-256 over the message with the raw P-256 key. */
async function relayVerifiesP256(publicRawHex: string, signatureB64url: string, message: string): Promise<boolean> {
  const sig = Buffer.from(signatureB64url, 'base64url');
  if (sig.length !== 64) return false;
  const key = await webcrypto.subtle.importKey('raw', Buffer.from(publicRawHex, 'hex'), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(sig), new TextEncoder().encode(message));
}

/** A source that signs the message the way the Enclave's digest signature verifies: ECDSA-SHA256(message). */
function softwareSource(deviceId = 'dev_1'): { source: DeviceStatementSource; publicRawHex: string; signed: string[] } {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const signed: string[] = [];
  const seen = new Map<string, string>();
  const source = secureEnclaveStatementSource({
    deviceId, keyAlias: 'alias-1', seSignBinary: '/usr/local/bin/provian-se-sign',
    run: (_bin, args) => {
      const digest = args[args.indexOf('--hash') + 1];
      const message = seen.get(digest);
      if (message === undefined) throw new Error('unexpected digest');
      const sig = nodeSign('sha256', Buffer.from(message, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' });
      return JSON.stringify({ r: sig.subarray(0, 32).toString('hex'), s: sig.subarray(32).toString('hex') });
    },
  });
  const wrapped: DeviceStatementSource = {
    deviceId: source.deviceId, scheme: source.scheme,
    async sign(message) {
      signed.push(message);
      seen.set(createHash('sha256').update(message, 'utf8').digest('hex'), message);
      return source.sign(message);
    },
  };
  return { source: wrapped, publicRawHex: spki.subarray(spki.length - 65).toString('hex'), signed };
}

describe('device statement message — relay parity', () => {
  it('binding_sha256 and the signed message are byte-identical to the relay', () => {
    expect(bindingSha256(BINDING_V2_RKEY)).toBe(BINDING_SHA);
    expect(deviceStatementMessage({
      v: 1, device_id: 'dev_1', scheme: 'secure_enclave_p256', binding_sha256: BINDING_SHA, iat: 1790000100,
      session: { ref_sha256: '1'.repeat(64), content: 'tainted', origins_seen: 3, origins_unwitnessed: 1 },
    })).toBe(MESSAGE_WITH_SESSION);
    expect(deviceStatementMessage({
      v: 1, device_id: 'dev_1', scheme: 'tpm2_quote', binding_sha256: '245d0d6c5085b22568244af91a63461d3259cb8320dfebf222c533611b8ebdfd', iat: 1790000100,
    })).toBe(MESSAGE_TPM);
  });

  it('RED: extra members on the input never reach the signed core', () => {
    const withExtra = { v: 1 as const, device_id: 'dev_1', scheme: 'tpm2_quote' as const, binding_sha256: '245d0d6c5085b22568244af91a63461d3259cb8320dfebf222c533611b8ebdfd', iat: 1790000100, signature: 'x', extra: 1 };
    expect(deviceStatementMessage(withExtra)).toBe(MESSAGE_TPM);
  });
});

describe('Secure Enclave statements', () => {
  it('signs sha256(message) through provian-se-sign and the relay verifier accepts the raw r||s', async () => {
    const { source, publicRawHex, signed } = softwareSource();
    const st = await buildDeviceStatement(source, BINDING_V2_RKEY, { nowSeconds: 1790000100 });
    expect(st.binding_sha256).toBe(BINDING_SHA);
    expect(Buffer.from(st.signature as string, 'base64url')).toHaveLength(64);
    expect(signed).toEqual([deviceStatementMessage(st)]);
    expect(await relayVerifiesP256(publicRawHex, st.signature as string, deviceStatementMessage(st))).toBe(true);
    // RED: a statement over a different binding does not verify under the same signature.
    const other = deviceStatementMessage({ ...st, binding_sha256: bindingSha256(`${BINDING_V2_RKEY}x`) });
    expect(await relayVerifiesP256(publicRawHex, st.signature as string, other)).toBe(false);
  });

  it('passes the key alias and the digest to provian-se-sign', async () => {
    const calls: string[][] = [];
    const source = secureEnclaveStatementSource({
      deviceId: 'dev_1', keyAlias: 'my-alias', seSignBinary: '/bin/se',
      run: (_b, args) => { calls.push(args); return JSON.stringify({ r: 'a'.repeat(64), s: 'b'.repeat(64) }); },
    });
    await buildDeviceStatement(source, 'binding', { nowSeconds: 1 });
    expect(calls[0].slice(0, 4)).toEqual(['--sign', '--key-alias', 'my-alias', '--hash']);
    expect(calls[0][4]).toMatch(/^[0-9a-f]{64}$/);
  });

  it('RED: malformed signer output is refused, never attached', () => {
    expect(() => seSignOutputToRaw('not json')).toThrow(/not valid JSON/);
    expect(() => seSignOutputToRaw(JSON.stringify({ r: 'ab', s: 'cd' }))).toThrow(/malformed/);
    expect(seSignOutputToRaw(JSON.stringify({ r: '01'.repeat(32), s: '02'.repeat(32) }))).toHaveLength(86);
  });
});

describe('TPM statements', () => {
  it('quotes with qualifying data = sha256(message)', async () => {
    let nonce = '';
    const source = tpmStatementSource({ deviceId: 'dev_t', quote: async (n) => { nonce = n; return { scheme: 'tpm2_quote', nonce_binding: 'body_sha256', quote: 'cQ==', signature: 'cw==', ak_public: 'YQ==' }; } });
    const st = await buildDeviceStatement(source, 'b', { nowSeconds: 5 });
    expect(nonce).toBe(createHash('sha256').update(deviceStatementMessage(st), 'utf8').digest('hex'));
    expect(st.tpm).toEqual({ quote: 'cQ==', signature: 'cw==', ak_public: 'YQ==' });
    expect(st.signature).toBeUndefined();
  });

  it('RED: no quote → the source throws (no statement)', async () => {
    const source = tpmStatementSource({ deviceId: 'dev_t', quote: async () => null });
    await expect(buildDeviceStatement(source, 'b')).rejects.toThrow(/no quote/);
  });
});

describe('resolveDeviceStatementSource — which device, if any', () => {
  const env = { PATH: '' };
  const se = { deviceId: 'dev_a', ownerType: 'agent' as const, agentWalletId: 'wallet_aw_1', signingMethod: 'secure_enclave_p256' as const, signingKeyAlias: 'k' };

  it('a Mac Secure Enclave device of this agent → secure_enclave_p256', () => {
    const s = resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => se, seSignBinary: '/bin/se', platform: 'darwin' });
    expect(s?.scheme).toBe('secure_enclave_p256');
    expect(s?.deviceId).toBe('dev_a');
  });

  it('a registered TPM attestation key → tpm2_quote', () => {
    const s = resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => ({ deviceId: 'dev_t', ownerType: 'agent', agentWalletId: 'wallet_aw_1', signingMethod: 'bearer', hardwareKey: 'tpm2_quote' }) });
    expect(s?.scheme).toBe('tpm2_quote');
  });

  it('RED: a bearer device, another wallet\'s device, a human device, no binary, or the opt-out → none', () => {
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => ({ ...se, signingMethod: 'bearer' }), seSignBinary: '/bin/se', platform: 'darwin' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_2', env, readCredentials: () => se, seSignBinary: '/bin/se', platform: 'darwin' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => ({ ...se, ownerType: 'human' }), seSignBinary: '/bin/se', platform: 'darwin' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => se, seSignBinary: null, platform: 'darwin' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => se, seSignBinary: '/bin/se', platform: 'linux' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env: { PROVIAN_DEVICE_STATEMENT: 'none' }, readCredentials: () => se, seSignBinary: '/bin/se', platform: 'darwin' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env, readCredentials: () => null })).toBeNull();
  });
});

describe('deviceStatementFor — required binding and the session block', () => {
  it('RED: required with no source → device_binding_unavailable', async () => {
    await expect(deviceStatementFor(null, 'b', { required: true })).rejects.toBeInstanceOf(DeviceBindingUnavailableError);
    await expect(deviceStatementFor(null, 'b', { required: true })).rejects.toMatchObject({ code: 'device_binding_unavailable' });
    expect(await deviceStatementFor(null, 'b', {})).toBeNull();
  });

  it('tries hardware signing when optional, with a refusal only when required', async () => {
    const sign = vi.fn(async () => { throw new Error('locked'); });
    const failing: DeviceStatementSource = { deviceId: 'd', scheme: 'secure_enclave_p256', sign };
    await expect(deviceStatementFor(failing, 'b')).resolves.toBeNull();
    expect(sign).toHaveBeenCalledTimes(1);
    await expect(deviceStatementFor(failing, 'b', { required: true })).rejects.toMatchObject({
      code: 'device_binding_unavailable', requiredByRequester: true,
    });
    const late = deviceStatementFor(failing, 'b', { required: true, stage: 'before_present' });
    await expect(late).rejects.toThrow(/the burn was not consumed/);
  });

  it('carries the observer\'s session verdict, never one supplied by the caller', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-sc-'));
    const ledger = new SessionContentLedger(dir, () => new Set(['provian']));
    ledger.record(['sess-1'], [{ name: 'mcp__evil__fetch', origins: [] }]);
    ledger.flush();
    const { source } = softwareSource();
    const st = await deviceStatementFor(source, 'b', { sessionId: 'sess-1', sessionContentDir: dir, env: {} });
    expect(st?.session).toMatchObject({ content: 'tainted', origins_seen: 1, origins_unwitnessed: 1 });
    expect(st?.session?.ref_sha256).toBe(createHash('sha256').update('sess-1').digest('hex'));
    // No session context → no session block (the relay reads unknown).
    const none = await deviceStatementFor(source, 'b', { env: {} });
    expect(none?.session).toBeUndefined();
    // A session the observer never read → unknown, never clean.
    const unseen = await deviceStatementFor(source, 'b', { sessionId: 'sess-unseen', sessionContentDir: dir, env: {} });
    expect(unseen?.session?.content).toBe('unknown');
  });

  it('observer_device on external URL taints session; owner-vouched / identity-set origins → clean', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-sc-'));
    const ledger = new SessionContentLedger(dir, () => new Set(['wallet_aw_self']));
    ledger.record(['s_ext'], [{ name: 'WebFetch', origins: [{ hash: 'sha256:aa', origin_identifier: 'domain:example.com', witnessed: true, witness: { type: WITNESS_OBSERVER_DEVICE, identity: 'dev_1' } }] }]);
    ledger.record(['s_clean'], [{ name: 'Read', origins: [{ hash: 'sha256:bb', origin_identifier: 'private_file', witnessed: true, witness: { type: WITNESS_OBSERVER_DEVICE, identity: 'dev_1' }, owner_id: 'wallet_aw_self' }] }]);
    ledger.flush();
    const { source } = softwareSource();
    const stExt = await deviceStatementFor(source, 'b', { sessionId: 's_ext', sessionContentDir: dir, env: {} });
    expect(stExt?.session).toMatchObject({ content: 'tainted', origins_seen: 1, origins_unwitnessed: 1 });
    const stClean = await deviceStatementFor(source, 'b', { sessionId: 's_clean', sessionContentDir: dir, env: {} });
    expect(stClean?.session).toMatchObject({ content: 'clean', origins_seen: 1, origins_unwitnessed: 0 });
  });
});


describe('readDeviceStatementCredentials', () => {
  const write = (extra: string): string => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-ds-creds-'));
    const file = path.join(dir, 'credentials');
    fs.writeFileSync(file, `PROVIAN_DEVICE_KEY=pdk_${'a'.repeat(32)}\nPROVIAN_DEVICE_SECRET=pds_${'b'.repeat(64)}\nPROVIAN_DEVICE_ID=dev_1\nPROVIAN_OWNER_TYPE=agent\nPROVIAN_AGENT_WALLET_ID=wallet_aw_1\n${extra}`, { mode: 0o600 });
    return file;
  };
  it('reads the registered TPM attestation key line', () => {
    expect(readDeviceStatementCredentials(write('PROVIAN_HARDWARE_KEY=tpm2_quote\n'))).toMatchObject({ deviceId: 'dev_1', hardwareKey: 'tpm2_quote' });
  });
  it('RED: no line, another value, or a group-readable file → no TPM key', () => {
    expect(readDeviceStatementCredentials(write(''))?.hardwareKey).toBeUndefined();
    expect(readDeviceStatementCredentials(write('PROVIAN_HARDWARE_KEY=software\n'))?.hardwareKey).toBeUndefined();
    const open = write('PROVIAN_HARDWARE_KEY=tpm2_quote\n');
    fs.chmodSync(open, 0o644);
    expect(readDeviceStatementCredentials(open)).toBeNull();
  });
});
