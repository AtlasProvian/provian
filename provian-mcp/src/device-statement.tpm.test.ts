/**
 * The local stdio server signs device statements with the device's TPM too: a TPM-resident key on
 * Windows and Linux (`tpm_p256`) and the attested quote key on a Linux cloud vTPM (`tpm2_quote`).
 * The TPM is stood in for by a software P-256 key behind the program-runner seam, and each signature
 * is verified as the relay verifies it (WebCrypto ECDSA/SHA-256 over the message, raw public key).
 */
import { createHash, generateKeyPairSync, sign as nodeSign, webcrypto, type KeyObject } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, expect, it } from 'vitest';
import { hasLocalDeviceStatementSource, produceLocalDeviceStatement } from './device-statement';
import { parseRsaAkTemplate, tpmtEcdsaToRaw, type ProgramRunner } from './tpm-statement';

const ALIAS = 'provian-statement-0b6f2a52-7d0e-4d3c-9b8e-6a1f2e3d4c5b';
const TPM_AGENT = { PROVIAN_OWNER_TYPE: 'agent', PROVIAN_AGENT_WALLET_ID: 'wallet_aw_1', PROVIAN_DEVICE_ID: 'dev_1', PROVIAN_SIGNING_METHOD: 'bearer', PROVIAN_HARDWARE_KEY: 'tpm_p256', PROVIAN_HARDWARE_KEY_ALIAS: ALIAS };

function creds(lines: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-mcp-tpm-'));
  const file = path.join(dir, 'credentials');
  fs.writeFileSync(file, Object.entries(lines).map(([k, v]) => `${k}=${v}`).join('\n'), { mode: 0o600 });
  return file;
}

function key(): { priv: KeyObject; pubHex: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return { priv: privateKey, pubHex: spki.subarray(spki.length - 65).toString('hex') };
}

async function relayVerifies(pubHex: string, sigB64url: string, message: string): Promise<boolean> {
  const sig = Buffer.from(sigB64url, 'base64url');
  if (sig.length !== 64) return false;
  const k = await webcrypto.subtle.importKey('raw', Buffer.from(pubHex, 'hex'), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, new Uint8Array(sig), new TextEncoder().encode(message));
}

const messageFor = (st: Record<string, unknown>): string => {
  const { signature: _s, tpm: _t, ...core } = st;
  void _s; void _t;
  const sorted = Object.fromEntries(Object.keys(core).sort().map((k) => [k, core[k]]));
  return `provian-device-statement-v1\n${JSON.stringify(sorted)}`;
};

/** A TPM stand-in that signs only digests of messages it was told about (a TPM sees only the digest). */
function prehashSigner(priv: KeyObject, binding: string, nowSeconds: number) {
  const core = {
    binding_sha256: createHash('sha256').update(binding, 'utf8').digest('hex'), device_id: 'dev_1', iat: nowSeconds, scheme: 'tpm_p256', v: 1,
  };
  const message = `provian-device-statement-v1\n${JSON.stringify(core)}`;
  const digest = createHash('sha256').update(message, 'utf8').digest('hex');
  return (digestHex: string): Buffer => {
    if (digestHex !== digest) throw new Error('unexpected digest');
    return nodeSign('sha256', Buffer.from(message, 'utf8'), { key: priv, dsaEncoding: 'ieee-p1363' });
  };
}

describe('tpm_p256 statements from the stdio server', () => {
  it('Windows: the Platform Crypto Provider key named by the alias signs; the relay verifier accepts it', async () => {
    const k = key();
    const sign = prehashSigner(k.priv, 'the binding', 1790000100);
    const scripts: string[] = [];
    const run: ProgramRunner = (file, args) => {
      expect(path.basename(file)).toBe('powershell.exe');
      expect(args.slice(0, 5)).toEqual(['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand']);
      const script = Buffer.from(args[5], 'base64').toString('utf16le');
      scripts.push(script);
      const digest = /'([0-9a-f]{64})'\.Substring/.exec(script)![1];
      return Buffer.from(sign(digest).toString('hex'));
    };
    const st = produceLocalDeviceStatement('wallet_aw_1', 'the binding', { env: {}, credentialsPath: creds(TPM_AGENT), platform: 'win32', runProgram: run, nowSeconds: 1790000100 });
    expect(st).toMatchObject({ v: 1, device_id: 'dev_1', scheme: 'tpm_p256', iat: 1790000100 });
    expect(scripts[0]).toContain(`CngKey]::Open('${ALIAS}'`);
    expect(scripts[0]).toContain("-ne 'Microsoft Platform Crypto Provider'");
    expect(await relayVerifies(k.pubHex, st!.signature as string, messageFor(st!))).toBe(true);
    // RED: the same signature does not verify for another binding.
    expect(await relayVerifies(k.pubHex, st!.signature as string, messageFor({ ...st!, binding_sha256: '0'.repeat(64) }))).toBe(false);
  });

  it('Linux: tpm2-tools load the wrapped key from ~/.provian/tpm-keys/<alias> and sign the digest', async () => {
    const k = key();
    const sign = prehashSigner(k.priv, 'b2', 1790000200);
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-mcp-home-'));
    const programs: string[] = [];
    const run: ProgramRunner = (file, args) => {
      programs.push(file);
      if (file === 'tpm2_load') expect(args).toContain(path.join(home, '.provian', 'tpm-keys', ALIAS, 'key.pub'));
      if (file === 'tpm2_sign') {
        const raw = sign(fs.readFileSync(args[args.length - 1]).toString('hex'));
        const head = Buffer.from([0x00, 0x18, 0x00, 0x0b]);
        const part = (b: Buffer) => Buffer.concat([Buffer.from([0x00, b.length]), b]);
        fs.writeFileSync(args[args.indexOf('-o') + 1], Buffer.concat([head, part(raw.subarray(0, 32)), part(raw.subarray(32))]));
      }
      return Buffer.alloc(0);
    };
    const st = produceLocalDeviceStatement('wallet_aw_1', 'b2', { env: {}, credentialsPath: creds(TPM_AGENT), platform: 'linux', runProgram: run, home, nowSeconds: 1790000200 });
    expect(programs).toEqual(['tpm2_createprimary', 'tpm2_load', 'tpm2_sign', 'tpm2_flushcontext']);
    expect(st?.scheme).toBe('tpm_p256');
    expect(await relayVerifies(k.pubHex, st!.signature as string, messageFor(st!))).toBe(true);
  });

  it('RED: a malformed alias, a Mac, another wallet, or a TPM that does not sign → no statement', () => {
    const base = { env: {} };
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, platform: 'win32', credentialsPath: creds(TPM_AGENT) })).toBe(true);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, platform: 'win32', credentialsPath: creds({ ...TPM_AGENT, PROVIAN_HARDWARE_KEY_ALIAS: "x'; Remove-Item" }) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, platform: 'darwin', credentialsPath: creds(TPM_AGENT) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_2', { ...base, platform: 'linux', credentialsPath: creds(TPM_AGENT) })).toBe(false);
    expect(() => produceLocalDeviceStatement('wallet_aw_1', 'b', { ...base, platform: 'win32', credentialsPath: creds(TPM_AGENT), runProgram: () => Buffer.from('nope') })).toThrow(/no P-256 signature/);
  });
});

describe('tpm2_quote statements from the stdio server', () => {
  it('a Linux device with a registered quote key is a source; RED: not on Windows or a Mac', () => {
    const q = { ...TPM_AGENT, PROVIAN_HARDWARE_KEY: 'tpm2_quote', PROVIAN_HARDWARE_KEY_ALIAS: '' };
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { env: {}, platform: 'linux', credentialsPath: creds(q) })).toBe(true);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { env: {}, platform: 'win32', credentialsPath: creds(q) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { env: {}, platform: 'darwin', credentialsPath: creds(q) })).toBe(false);
  });

  it('RED: a TPM whose attestation-key template is not the certified RSA key quotes nothing (throws, never attached)', () => {
    const q = { ...TPM_AGENT, PROVIAN_HARDWARE_KEY: 'tpm2_quote' };
    const run: ProgramRunner = (file, args) => {
      if (file === 'tpm2_nvread') fs.writeFileSync(args[args.indexOf('-o') + 1], Buffer.from([0x00, 0x23, 0x00, 0x0b]));
      return Buffer.alloc(0);
    };
    expect(() => produceLocalDeviceStatement('wallet_aw_1', 'b', { env: {}, platform: 'linux', credentialsPath: creds(q), runProgram: run })).toThrow(/no quote/);
    expect(parseRsaAkTemplate(Buffer.from([0x00, 0x23, 0x00, 0x0b]))).toBeNull();
  });
});

describe('finding provian-se-sign', () => {
  it('finds the signer where the installer puts it (~/.provian/bin); RED: not when it is not executable', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-mcp-home-'));
    const se = { PROVIAN_OWNER_TYPE: 'agent', PROVIAN_AGENT_WALLET_ID: 'wallet_aw_1', PROVIAN_DEVICE_ID: 'dev_1', PROVIAN_SIGNING_METHOD: 'bearer', PROVIAN_HARDWARE_KEY: 'secure_enclave_p256', PROVIAN_HARDWARE_KEY_ALIAS: 'provian-statement-1' };
    const bin = path.join(home, '.provian', 'bin');
    fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, 'provian-se-sign'), '', { mode: 0o644 });
    const opts = { env: { PATH: '' }, platform: 'darwin' as const, credentialsPath: creds(se), home };
    expect(hasLocalDeviceStatementSource('wallet_aw_1', opts)).toBe(false);
    fs.chmodSync(path.join(bin, 'provian-se-sign'), 0o755);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', opts)).toBe(true);
  });
});

describe('tpmtEcdsaToRaw', () => {
  it('RED: refuses a non-ECDSA signature', () => {
    expect(() => tpmtEcdsaToRaw(Buffer.from([0x00, 0x14, 0x00, 0x0b, 0x00, 0x01, 0x01, 0x00, 0x01, 0x01]))).toThrow(/not an ECDSA/);
  });
});
