import { createHash } from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, expect, it } from 'vitest';
import { hasLocalDeviceStatementSource, produceLocalDeviceStatement, readSessionContent } from './device-statement';

/** Relay output (core/presentation/device-statement.ts deviceStatementMessage) for this core. */
const RELAY_MESSAGE = 'provian-device-statement-v1\n{"binding_sha256":"245d0d6c5085b22568244af91a63461d3259cb8320dfebf222c533611b8ebdfd","device_id":"dev_1","iat":1790000100,"scheme":"tpm2_quote","v":1}';

function creds(lines: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-mcp-ds-'));
  const file = path.join(dir, 'credentials');
  fs.writeFileSync(file, Object.entries(lines).map(([k, v]) => `${k}=${v}`).join('\n'), { mode: 0o600 });
  return file;
}
const AGENT_SE = { PROVIAN_OWNER_TYPE: 'agent', PROVIAN_AGENT_WALLET_ID: 'wallet_aw_1', PROVIAN_DEVICE_ID: 'dev_1', PROVIAN_SIGNING_METHOD: 'secure_enclave_p256', PROVIAN_SIGNING_KEY_ALIAS: 'alias' };

describe('local device statements (stdio)', () => {
  it('passes sha256 of the relay-format message to provian-se-sign and assembles raw r||s', () => {
    const digests: string[] = [];
    const st = produceLocalDeviceStatement('wallet_aw_1', 'the binding', {
      env: {}, credentialsPath: creds(AGENT_SE), platform: 'darwin', seSignBinary: '/bin/se', nowSeconds: 1790000100,
      run: (_b, args) => { digests.push(args[args.indexOf('--hash') + 1]); expect(args.slice(0, 3)).toEqual(['--sign', '--key-alias', 'alias']); return JSON.stringify({ r: '01'.repeat(32), s: '02'.repeat(32) }); },
    });
    // The relay's message for this core: canonical JSON, keys sorted, no session without PROVIAN_SESSION_ID.
    const message = `provian-device-statement-v1\n{"binding_sha256":"${createHash('sha256').update('the binding').digest('hex')}","device_id":"dev_1","iat":1790000100,"scheme":"secure_enclave_p256","v":1}`;
    expect(digests).toEqual([createHash('sha256').update(message).digest('hex')]);
    expect(st).toMatchObject({ v: 1, device_id: 'dev_1', scheme: 'secure_enclave_p256', iat: 1790000100, signature: Buffer.concat([Buffer.alloc(32, 1), Buffer.alloc(32, 2)]).toString('base64url') });
    expect(st && 'session' in st).toBe(false);
    // The same shape as the relay vector (message prefix + canonical member order).
    expect(RELAY_MESSAGE.split('\n')[1].startsWith('{"binding_sha256":')).toBe(true);
  });

  it('RED: no statement for a bearer device, another wallet, a human device, a non-Mac, or the opt-out', () => {
    const base = { env: {}, platform: 'darwin' as const, seSignBinary: '/bin/se' };
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, credentialsPath: creds(AGENT_SE) })).toBe(true);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, credentialsPath: creds({ ...AGENT_SE, PROVIAN_SIGNING_METHOD: 'bearer' }) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_2', { ...base, credentialsPath: creds(AGENT_SE) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, credentialsPath: creds({ ...AGENT_SE, PROVIAN_OWNER_TYPE: 'human' }) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, platform: 'linux', credentialsPath: creds(AGENT_SE) })).toBe(false);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, env: { PROVIAN_DEVICE_STATEMENT: 'none' }, credentialsPath: creds(AGENT_SE) })).toBe(false);
    expect(produceLocalDeviceStatement('wallet_aw_2', 'b', { ...base, credentialsPath: creds(AGENT_SE) })).toBeNull();
  });

  it('a bearer device with a statement-only Secure Enclave key signs with that key; RED: the marker without an alias names none', () => {
    const base = { env: {}, platform: 'darwin' as const, seSignBinary: '/bin/se' };
    const bearer = { ...AGENT_SE, PROVIAN_SIGNING_METHOD: 'bearer', PROVIAN_SIGNING_KEY_ALIAS: '' };
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, credentialsPath: creds({ ...bearer, PROVIAN_HARDWARE_KEY: 'secure_enclave_p256', PROVIAN_HARDWARE_KEY_ALIAS: 'provian-statement-1' }) })).toBe(true);
    expect(hasLocalDeviceStatementSource('wallet_aw_1', { ...base, credentialsPath: creds({ ...bearer, PROVIAN_HARDWARE_KEY: 'secure_enclave_p256' }) })).toBe(false);
  });

  it('RED: malformed signer output throws (never attached)', () => {
    expect(() => produceLocalDeviceStatement('wallet_aw_1', 'b', { env: {}, platform: 'darwin', seSignBinary: '/bin/se', credentialsPath: creds(AGENT_SE), run: () => '{"r":"ab","s":"cd"}' })).toThrow(/malformed/);
  });

  it('the session block is the observer verdict; unseen → unknown, never clean', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'provian-mcp-sc-'));
    expect(readSessionContent('s', { dir }).content).toBe('unknown');
    const ref = createHash('sha256').update('s').digest('hex');
    fs.writeFileSync(path.join(dir, `${ref}.json`), JSON.stringify({ v: 1, ref_sha256: ref, seen: ['a', 'b'], unwitnessed: ['b'], overflow_seen: 0, overflow_unwitnessed: 0, observed_at_ms: 1 }));
    expect(readSessionContent('s', { dir, nowMs: 2 })).toEqual({ ref_sha256: ref, content: 'tainted', origins_seen: 2, origins_unwitnessed: 1 });
    fs.writeFileSync(path.join(dir, `${ref}.json`), JSON.stringify({ v: 1, ref_sha256: ref, seen: ['a'], unwitnessed: [], overflow_seen: 0, overflow_unwitnessed: 0, observed_at_ms: 1 }));
    expect(readSessionContent('s', { dir, nowMs: 2 }).content).toBe('clean');
    expect(readSessionContent('s', { dir, nowMs: 1 + 15 * 60 * 1000 + 1 }).content).toBe('unknown');
  });
});
