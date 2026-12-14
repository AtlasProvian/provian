/**
 * Automatic device binding: the TPM-resident statement key (`tpm_p256`), choosing the strongest key a
 * machine has, and putting the Mac signer in place. A TPM is stood in for by a software P-256 key
 * behind the same backend seam; every signature is verified as the relay verifies it (WebCrypto
 * ECDSA/SHA-256 over the message with the raw public key).
 */
import { createHash, generateKeyPairSync, sign as nodeSign, webcrypto, type KeyObject } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  buildDeviceStatement,
  deviceStatementMessage,
  ensureDeviceStatementKey,
  HARDWARE_KEY_REGISTRATION_TAG,
  readDeviceStatementCredentials,
  registerTpmP256HardwareKey,
  resolveDeviceStatementSource,
} from './device-statement';
import { linuxTpmAccessProblem, newTpmKeyAlias, recoverP256PublicKey, TPM_KEY_ALIAS_RE, tpmtEcdsaToRaw, windowsKeyProbeDigests, type TpmKeyBackend } from './tpm-key';
import { installSeSign } from './se-sign-install';
import { ProvianError } from './errors';

async function relayVerifiesP256(publicRawHex: string, signatureB64url: string, message: string): Promise<boolean> {
  const sig = Buffer.from(signatureB64url, 'base64url');
  if (sig.length !== 64) return false;
  const key = await webcrypto.subtle.importKey('raw', Buffer.from(publicRawHex, 'hex'), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(sig), new TextEncoder().encode(message));
}

/** A TPM stand-in: one P-256 key per alias; signDigest signs the 32-byte digest it is given (prehashed). */
function softwareTpm(): TpmKeyBackend & { keys: Map<string, { priv: KeyObject; pub: string }>; digests: string[] } {
  const keys = new Map<string, { priv: KeyObject; pub: string }>();
  const digests: string[] = [];
  return {
    keys,
    digests,
    create(alias) {
      const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const spki = publicKey.export({ format: 'der', type: 'spki' });
      const pub = spki.subarray(spki.length - 65).toString('hex');
      keys.set(alias, { priv: privateKey, pub });
      return pub;
    },
    signDigest(alias, digestHex) {
      digests.push(digestHex);
      const k = keys.get(alias);
      if (!k) throw new Error('no key');
      return signPrehashed(k.priv, digestHex);
    },
  };
}

/** Sign a sha256 digest as a TPM does: the message whose sha256 it is is not known, only the digest. */
function signPrehashed(priv: KeyObject, digestHex: string): Buffer {
  // A digest-only ECDSA signature verifies as ECDSA-SHA256 over the original message. Node has no
  // raw "sign this digest" for EC, so the stand-in keeps the messages it was asked about.
  const message = PREIMAGES.get(digestHex);
  if (message === undefined) throw new Error('unexpected digest');
  return nodeSign('sha256', Buffer.from(message, 'utf8'), { key: priv, dsaEncoding: 'ieee-p1363' });
}
const PREIMAGES = new Map<string, string>();
const remember = (message: string): void => { PREIMAGES.set(createHash('sha256').update(message, 'utf8').digest('hex'), message); };

let dir: string;
let file: string;
const BASE = 'PROVIAN_DEVICE_KEY=dk_1\nPROVIAN_DEVICE_SECRET=ds_1\nPROVIAN_RELAY_URL=https://relay.test\nPROVIAN_DEVICE_ID=dev_1\nPROVIAN_OWNER_TYPE=agent\nPROVIAN_AGENT_WALLET_ID=wallet_aw_1\n';
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-tpmkey-test-'));
  file = path.join(dir, 'credentials');
  fs.writeFileSync(file, BASE, { mode: 0o600 });
});

describe('tpmtEcdsaToRaw — the signature tpm2_sign writes', () => {
  const tpmt = (r: Buffer, s: Buffer, sigAlg = 0x0018): Buffer => {
    const head = Buffer.alloc(4); head.writeUInt16BE(sigAlg, 0); head.writeUInt16BE(0x000b, 2);
    const len = (b: Buffer): Buffer => { const l = Buffer.alloc(2); l.writeUInt16BE(b.length, 0); return l; };
    return Buffer.concat([head, len(r), r, len(s), s]);
  };

  it('reads r and s, left-padding a short component to 32 bytes', () => {
    const r = Buffer.alloc(31, 0x11);
    const s = Buffer.alloc(32, 0x22);
    const raw = tpmtEcdsaToRaw(tpmt(r, s));
    expect(raw).toHaveLength(64);
    expect(raw.subarray(0, 32)).toEqual(Buffer.concat([Buffer.alloc(1), r]));
    expect(raw.subarray(32)).toEqual(s);
  });

  it('RED: a non-ECDSA signature, an oversized component, or a truncated one is refused', () => {
    expect(() => tpmtEcdsaToRaw(tpmt(Buffer.alloc(32, 1), Buffer.alloc(32, 2), 0x0014))).toThrow(/not an ECDSA/);
    expect(() => tpmtEcdsaToRaw(tpmt(Buffer.alloc(33, 1), Buffer.alloc(32, 2)))).toThrow(/malformed/);
    expect(() => tpmtEcdsaToRaw(tpmt(Buffer.alloc(32, 1), Buffer.alloc(32, 2)).subarray(0, 50))).toThrow(/malformed/);
  });
});

describe('linuxTpmAccessProblem', () => {
  it('names a missing TPM and an unopenable one; a usable device is no problem', () => {
    const dev = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-dev-'));
    expect(linuxTpmAccessProblem(dev)).toBe('this machine has no TPM');
    const node = path.join(dev, 'tpmrm0');
    fs.writeFileSync(node, '', { mode: 0o600 });
    expect(linuxTpmAccessProblem(dev)).toBeNull();
    if (process.getuid?.() !== 0) {
      fs.chmodSync(node, 0o000);
      expect(linuxTpmAccessProblem(dev)).toMatch(/tss group/);
    }
  });
});

describe('registerTpmP256HardwareKey', () => {
  it('creates the key in the TPM, proves it over the registration nonce, and records it once', async () => {
    const tpm = softwareTpm();
    const alias = newTpmKeyAlias();
    expect(alias).toMatch(TPM_KEY_ALIAS_RE);
    remember(`${HARDWARE_KEY_REGISTRATION_TAG}\ndev_1`);
    let sent: { url: string; body: { scheme: string; public_key: string; signature: string }; auth: string } | null = null;
    const fetchImpl = (async (url: string, init: { body: string; headers: Record<string, string> }) => {
      sent = { url, body: JSON.parse(init.body), auth: init.headers.Authorization };
      return { status: 201, json: async () => ({ hardware_key: { scheme: 'tpm_p256' } }) };
    }) as unknown as typeof fetch;
    expect(await registerTpmP256HardwareKey({ credentialsPath: file, backend: tpm, keyAlias: alias, fetchImpl })).toEqual({ registered: true });
    expect(sent!.url).toBe('https://relay.test/v1/devices/me/hardware-key');
    expect(sent!.auth).toBe('DeviceKey dk_1:ds_1');
    expect(sent!.body.scheme).toBe('tpm_p256');
    expect(sent!.body.public_key).toBe(tpm.keys.get(alias)!.pub);
    expect(await relayVerifiesP256(sent!.body.public_key, sent!.body.signature, `${HARDWARE_KEY_REGISTRATION_TAG}\ndev_1`)).toBe(true);
    // RED: the same proof does not verify for another device.
    expect(await relayVerifiesP256(sent!.body.public_key, sent!.body.signature, `${HARDWARE_KEY_REGISTRATION_TAG}\ndev_2`)).toBe(false);
    const creds = readDeviceStatementCredentials(file);
    expect(creds?.hardwareKey).toBe('tpm_p256');
    expect(creds?.hardwareKeyAlias).toBe(alias);

    // The statement source is then this TPM key, and its statement verifies as the relay verifies it.
    const source = resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env: {}, readCredentials: () => creds, tpmKey: tpm, platform: 'linux' });
    expect(source?.scheme).toBe('tpm_p256');
    const probe = { v: 1 as const, device_id: 'dev_1', scheme: 'tpm_p256' as const, binding_sha256: createHash('sha256').update('binding', 'utf8').digest('hex'), iat: 7 };
    remember(deviceStatementMessage(probe));
    const st = await buildDeviceStatement(source!, 'binding', { nowSeconds: 7 });
    expect(st.scheme).toBe('tpm_p256');
    expect(await relayVerifiesP256(tpm.keys.get(alias)!.pub, st.signature as string, deviceStatementMessage(st))).toBe(true);
  });

  it('RED: a TPM key line without its alias is no key', () => {
    fs.appendFileSync(file, 'PROVIAN_HARDWARE_KEY=tpm_p256\n');
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBeUndefined();
    fs.appendFileSync(file, `PROVIAN_HARDWARE_KEY_ALIAS=${newTpmKeyAlias()}\n`);
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBe('tpm_p256');
  });

  it('RED: a relay refusal never writes the marker; a TPM that cannot make a key sends nothing', async () => {
    const tpm = softwareTpm();
    remember(`${HARDWARE_KEY_REGISTRATION_TAG}\ndev_1`);
    const refuse = (async () => ({ status: 409, json: async () => ({ error: 'hardware_key_already_registered' }) })) as unknown as typeof fetch;
    expect(await registerTpmP256HardwareKey({ credentialsPath: file, backend: tpm, fetchImpl: refuse })).toEqual({ registered: false, reason: 'hardware_key_already_registered' });
    expect(readDeviceStatementCredentials(file)?.hardwareKey).toBeUndefined();

    let called = false;
    const fetchImpl = (async () => { called = true; return { status: 201, json: async () => ({}) }; }) as unknown as typeof fetch;
    const broken: TpmKeyBackend = { create: () => { throw new Error('TPM busy'); }, signDigest: () => Buffer.alloc(64) };
    await expect(registerTpmP256HardwareKey({ credentialsPath: file, backend: broken, fetchImpl })).rejects.toMatchObject({ code: 'TPM_UNAVAILABLE' });
    expect(called).toBe(false);
  });

  it('RED: a recorded TPM key with a malformed alias, or on a platform with no TPM provider, is no source', () => {
    const creds = { deviceId: 'dev_1', ownerType: 'agent' as const, agentWalletId: 'wallet_aw_1', signingMethod: 'bearer' as const, hardwareKey: 'tpm_p256' as const };
    const tpm = softwareTpm();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env: {}, readCredentials: () => ({ ...creds, hardwareKeyAlias: '../../etc' }), tpmKey: tpm })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env: {}, readCredentials: () => ({ ...creds, hardwareKeyAlias: newTpmKeyAlias() }), platform: 'darwin' })).toBeNull();
    expect(resolveDeviceStatementSource({ walletId: 'wallet_aw_1', env: {}, readCredentials: () => ({ ...creds, hardwareKeyAlias: newTpmKeyAlias() }), tpmKey: tpm })).not.toBeNull();
  });
});

describe('ensureDeviceStatementKey — the strongest key the machine has, automatically', () => {
  type Call = 'se' | 'quote' | 'key';
  const seams = (outcomes: Partial<Record<Call, { registered: boolean; reason?: string } | Error>>) => {
    const calls: Call[] = [];
    const seam = (c: Call) => async () => {
      calls.push(c);
      const o = outcomes[c] ?? { registered: false, reason: 'refused' };
      if (o instanceof Error) throw o;
      return o;
    };
    return { calls, opts: { registerSecureEnclave: seam('se'), registerTpmQuote: seam('quote'), registerTpmKey: seam('key') } };
  };
  const env = {};

  it('a Mac registers its Secure Enclave key, and nothing else', async () => {
    const { calls, opts } = seams({ se: { registered: true } });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'darwin', env, seSignBinary: '/bin/se', ...opts })).toEqual({ status: 'registered', scheme: 'secure_enclave_p256' });
    expect(calls).toEqual(['se']);
  });

  it('Linux tries the attested quote key first, and falls to a TPM-resident key when there is none', async () => {
    const quoteFails = seams({ quote: new Error('no certified attestation key'), key: { registered: true } });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'linux', env, ...quoteFails.opts })).toEqual({ status: 'registered', scheme: 'tpm_p256' });
    expect(quoteFails.calls).toEqual(['quote', 'key']);
    const quoteWorks = seams({ quote: { registered: true } });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'linux', env, ...quoteWorks.opts })).toEqual({ status: 'registered', scheme: 'tpm2_quote' });
    expect(quoteWorks.calls).toEqual(['quote']);
  });

  it('Windows registers a TPM-resident key', async () => {
    const { calls, opts } = seams({ key: { registered: true } });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env, ...opts })).toEqual({ status: 'registered', scheme: 'tpm_p256' });
    expect(calls).toEqual(['key']);
  });

  it('a device that already has a key is left as it is', async () => {
    fs.appendFileSync(file, `PROVIAN_HARDWARE_KEY=tpm_p256\nPROVIAN_HARDWARE_KEY_ALIAS=${newTpmKeyAlias()}\n`);
    const { calls, opts } = seams({});
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env, ...opts })).toEqual({ status: 'present', scheme: 'tpm_p256' });
    expect(calls).toEqual([]);
  });

  it('a key another process registered in the meantime counts as present', async () => {
    const { opts } = seams({ key: { registered: false, reason: 'hardware_key_already_registered' } });
    expect((await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env, ...opts })).status).toBe('present');
  });

  it('RED: a human device, another agent\'s device, the opt-out, or no device registers nothing', async () => {
    const { calls, opts } = seams({ key: { registered: true } });
    fs.writeFileSync(file, BASE.replace('PROVIAN_OWNER_TYPE=agent', 'PROVIAN_OWNER_TYPE=human'), { mode: 0o600 });
    expect((await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env, ...opts })).status).toBe('not_agent');
    fs.writeFileSync(file, BASE, { mode: 0o600 });
    expect((await ensureDeviceStatementKey({ credentialsPath: file, walletId: 'wallet_aw_2', platform: 'win32', env, ...opts })).status).toBe('not_agent');
    expect((await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env: { PROVIAN_DEVICE_STATEMENT: 'none' }, ...opts })).status).toBe('unavailable');
    expect((await ensureDeviceStatementKey({ credentialsPath: path.join(dir, 'missing'), platform: 'win32', env, ...opts })).status).toBe('no_device');
    expect(calls).toEqual([]);
    // Control: the same seams on this agent's own device do register.
    expect((await ensureDeviceStatementKey({ credentialsPath: file, walletId: 'wallet_aw_1', platform: 'win32', env, ...opts })).status).toBe('registered');
  });

  it('RED: when every path fails the result says why, and nothing is claimed', async () => {
    const { opts } = seams({ quote: new ProvianError('no certified attestation key', 'TPM_UNAVAILABLE'), key: new ProvianError('tpm2-tools is not installed', 'TPM_UNAVAILABLE') });
    const r = await ensureDeviceStatementKey({ credentialsPath: file, platform: 'linux', env, ...opts });
    expect(r).toEqual({ status: 'unavailable', reason: 'tpm2_quote: no certified attestation key; tpm_p256: tpm2-tools is not installed', hardware: false });
    const mac = await ensureDeviceStatementKey({ credentialsPath: file, platform: 'darwin', env, seSignBinary: null });
    expect(mac).toEqual({ status: 'unavailable', reason: 'provian-se-sign is not installed', hardware: false });
  });

  it('hardware that made a key the relay did not take is reported as hardware (presentations from it are refused, never unbound)', async () => {
    // The TPM made the key; the relay refused or could not be reached.
    const refused = seams({ key: { registered: false, reason: 'http_503' } });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env, ...refused.opts }))
      .toEqual({ status: 'unavailable', reason: 'tpm_p256: http_503', hardware: true });
    const offline = seams({ se: new Error('fetch failed') });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'darwin', env, seSignBinary: '/bin/se', ...offline.opts }))
      .toMatchObject({ status: 'unavailable', hardware: true });
    // RED control: the hardware itself missing (the provider's own code) is no hardware.
    const missing = seams({ key: new ProvianError('the TPM did not create a key: no TPM', 'TPM_UNAVAILABLE') });
    expect(await ensureDeviceStatementKey({ credentialsPath: file, platform: 'win32', env, ...missing.opts }))
      .toMatchObject({ status: 'unavailable', hardware: false });
  });
});

describe('installSeSign — the Mac signer every client finds', () => {
  it('writes ~/.provian/bin/provian-se-sign executable, keeps identical bytes, and replaces changed ones', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-home-'));
    const target = installSeSign({ home, platform: 'darwin', source: Buffer.from('signer-v1') });
    expect(target).toBe(path.join(home, '.provian', 'bin', 'provian-se-sign'));
    expect(fs.readFileSync(target!, 'utf8')).toBe('signer-v1');
    expect(fs.statSync(target!).mode & 0o777).toBe(0o755);
    expect(installSeSign({ home, platform: 'darwin', source: Buffer.from('signer-v1') })).toBe(target);
    installSeSign({ home, platform: 'darwin', source: Buffer.from('signer-v2') });
    expect(fs.readFileSync(target!, 'utf8')).toBe('signer-v2');
  });

  it('RED: not a Mac, or nothing to install → nothing written', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-home-'));
    expect(installSeSign({ home, platform: 'linux', source: Buffer.from('x') })).toBeNull();
    expect(installSeSign({ home, platform: 'darwin', source: null })).toBeNull();
    expect(installSeSign({ home, platform: 'darwin', source: Buffer.alloc(0) })).toBeNull();
    expect(fs.existsSync(path.join(home, '.provian'))).toBe(false);
  });
});

describe('recoverP256PublicKey — the Windows TPM key\'s public half, from two signatures', () => {
  it('recovers exactly the key that signed both probe digests (high-S signatures too)', async () => {
    const { p256 } = await import('@noble/curves/p256');
    for (let i = 0; i < 8; i++) {
      const priv = p256.utils.randomPrivateKey();
      const pub = Buffer.from(p256.getPublicKey(priv, false)).toString('hex');
      const [d1, d2] = windowsKeyProbeDigests(newTpmKeyAlias());
      const sign = (d: string, high: boolean): Buffer => {
        const sig = p256.sign(Buffer.from(d, 'hex'), priv, { prehash: false, lowS: true });
        // Windows does not normalize s; the high-S twin must recover the same key.
        const s = high ? p256.CURVE.n - sig.s : sig.s;
        return Buffer.from(new p256.Signature(sig.r, s).toCompactRawBytes());
      };
      expect(recoverP256PublicKey([{ digestHex: d1, signature: sign(d1, i % 2 === 1) }, { digestHex: d2, signature: sign(d2, i % 3 === 0) }])).toBe(pub);
    }
  });

  it('RED: a tampered signature, or two keys\' signatures, determine no key', async () => {
    const { p256 } = await import('@noble/curves/p256');
    const a = p256.utils.randomPrivateKey();
    const b = p256.utils.randomPrivateKey();
    const [d1, d2] = windowsKeyProbeDigests(newTpmKeyAlias());
    const sig = (d: string, k: Uint8Array) => Buffer.from(p256.sign(Buffer.from(d, 'hex'), k, { prehash: false }).toCompactRawBytes());
    expect(() => recoverP256PublicKey([{ digestHex: d1, signature: sig(d1, a) }, { digestHex: d2, signature: sig(d2, b) }])).toThrow(/could not be determined/);
    const t = sig(d2, a); t[40] ^= 1;
    expect(() => recoverP256PublicKey([{ digestHex: d1, signature: sig(d1, a) }, { digestHex: d2, signature: t }])).toThrow(/could not be determined/);
    expect(() => recoverP256PublicKey([{ digestHex: d1, signature: sig(d1, a) }])).toThrow(/two probe/);
  });
});
