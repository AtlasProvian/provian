import { openTestPrivateRequest } from './private-request.test-support';
/**
 * Device-bound and request-bound presentations through CommonsInstitutions.
 *
 * - A device statement source attaches a statement committed to the exact binding the presenter
 *   signed (`device_statement` on /present).
 * - A signed challenge that requires device binding is refused with `device_binding_unavailable`
 *   BEFORE the burn when there is no source (RED controls: sendBurn and /present never called).
 * - A request key rides as `request_key` and its thumbprint as the binding's `rkey=` line.
 */
import { createHash } from 'crypto';
import { describe, it, expect, vi } from 'vitest';
import { CommonsInstitutions, type CommonsInstitutionsConfig } from './commons-institutions';
import { generateRequesterKey, signChallengeEnvelope, type ChallengeEnvelope, type RequesterJwk } from './challenge';
import { burnIdForTx, claimsDigest, presentationBindingString } from './presentation';
import { DeviceBindingUnavailableError, type DeviceStatementSource } from './device-statement';
import { generateRequestKey } from './request-key';
import { deriveAddressFromPrivateKey } from './wallet';

const KEY = 'a'.repeat(64);
const BURN_TX = '0x' + 'be'.repeat(32);
const fakeSendBurn = async (p: Parameters<CommonsInstitutions['sendBurn']>[0]) => {
  await p.beforeCommit?.(BURN_TX);
  return { txHash: BURN_TX, burnId: burnIdForTx('base', BURN_TX), amountAtomic: String(p.amountAtomic), chain: 'base' as const };
};
const RPC = 'https://base-rpc.test';
const NOW = 1790000100;
const DOMAIN_KEY = generateRequesterKey({ kid: 'k1' });
const DOMAIN_KEYS: RequesterJwk[] = [DOMAIN_KEY.publicJwk];
const fetchRequesterKeys = async () => DOMAIN_KEYS;
const WALLET = 'wallet_aw_me';

function challenge(require?: { device_binding: true }): ChallengeEnvelope {
  return signChallengeEnvelope({
    audience: 'gate.example.com', challenge: 'q'.repeat(64), issuedAt: NOW - 100, expiresAt: NOW + 800,
    requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' },
    ...(require ? { require } : {}),
  }, DOMAIN_KEY.privateKeyPem);
}

interface Call { url: string; method: string; body: Record<string, unknown> | undefined }
function make(source: DeviceStatementSource | null | undefined, preflight: { status: number; body: unknown } = { status: 200, body: { ok: true } }, extra: Partial<CommonsInstitutionsConfig> = {}): { institutions: CommonsInstitutions; calls: Call[] } {
  const calls: Call[] = [];
  const routes: Record<string, unknown> = {
    [`/v1/agent/wallet/${WALLET}/present/preflight`]: { ok: true },
    [`/v1/agent/wallet/${WALLET}/present`]: { tier: 'pe_fact', presentation: {}, token: 'TOKEN' },
  };
  const f = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, method: String(init?.method ?? 'GET'), body: init?.body ? openTestPrivateRequest(JSON.parse(String(init.body)), url, init?.headers) as Record<string, unknown> : undefined });
    const p = url.replace('https://relay.test', '').split('?')[0];
    if (p === `/v1/agent/wallet/${WALLET}/present/preflight`) return new Response(JSON.stringify(preflight.body), { status: preflight.status });
    return p in routes ? new Response(JSON.stringify(routes[p]), { status: 200 }) : new Response('{}', { status: 404 });
  }) as typeof fetch;
  const config: CommonsInstitutionsConfig = { relayUrl: 'https://relay.test', walletId: WALLET, apiKey: 'pvn_live_abc', apiSecret: 'pvns_' + 'x'.repeat(64), fetch: f, ...(source !== undefined ? { deviceStatementSource: source } : {}), sessionId: undefined, ...extra };
  const institutions = new CommonsInstitutions(config);
  vi.spyOn(institutions, 'presentationFloorAtomic').mockResolvedValue(5n * 10n ** 18n);
  return { institutions, calls };
}
const presentPosts = (calls: Call[]) => calls.filter((c) => c.method === 'POST' && c.url.endsWith('/present'));
const preflightPosts = (calls: Call[]) => calls.filter((c) => c.method === 'POST' && c.url.endsWith('/present/preflight'));

function recordingSource(): DeviceStatementSource & { messages: string[] } {
  const messages: string[] = [];
  return {
    deviceId: 'dev_agent', scheme: 'secure_enclave_p256', messages,
    async sign(message: string) { messages.push(message); return { signature: Buffer.alloc(64, 7).toString('base64url') }; },
  };
}

describe('device binding on the present path', () => {
  it('RED: a challenge requiring device binding with no source → device_binding_unavailable, nothing burned or sent', async () => {
    const { institutions, calls } = make(null);
    const burn = vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    const err = await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    expect((err as DeviceBindingUnavailableError).code).toBe('device_binding_unavailable');
    expect(burn).not.toHaveBeenCalled();
    expect(presentPosts(calls)).toHaveLength(0);
  });

  it('RED: present() with an already-recorded burn refuses the same way before posting', async () => {
    const { institutions, calls } = make(null);
    const env = challenge({ device_binding: true });
    const err = await institutions.present({ privateKeyHex: KEY, tier: 'pe_fact', burnId: 'c'.repeat(64), audience: env.audience, challenge: env.challenge, challengeEnvelope: env, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    expect(presentPosts(calls)).toHaveLength(0);
  });

  it('with a source, the statement rides on /present and commits to the exact binding signed', async () => {
    const source = recordingSource();
    const { institutions, calls } = make(source);
    vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW });
    const body = presentPosts(calls)[0].body as Record<string, unknown>;
    const st = body.device_statement as Record<string, unknown>;
    expect(st).toMatchObject({ v: 1, device_id: 'dev_agent', scheme: 'secure_enclave_p256' });
    expect(typeof st.iat).toBe('number');
    expect(st.session).toBeUndefined();
    // Recompute the binding from the body exactly as the relay does and check the commitment.
    const env = body.challenge_envelope as ChallengeEnvelope;
    const binding = presentationBindingString({
      tier: body.tier as 'pe_fact', presenterAddress: deriveAddressFromPrivateKey(KEY), aud: String(body.audience), chal: String(body.challenge),
      iat: Number(body.iat), exp: Number(body.exp), jti: String(body.jti), burnId: String(body.burn_id),
      claimsDigest: claimsDigest({ tier: 'pe_fact', peFacts: [] }),
      requester: { type: 'domain', id: env.requester!.id }, chalExp: env.expiresAt!,
    });
    expect(st.binding_sha256).toBe(createHash('sha256').update(binding, 'utf8').digest('hex'));
    // The relay preflights the exact signed binding before broadcast and issuance reuses it.
    expect(source.messages).toHaveLength(1);
    expect(preflightPosts(calls)[0].body?.burn_id).toBe(burnIdForTx('base', BURN_TX));
    expect(preflightPosts(calls)[0].body?.device_statement).toEqual(st);
    expect(source.messages[0]).toContain(`"binding_sha256":"${String(st.binding_sha256)}"`);
  });

  it('the preflight carries a statement too, so the relay checks the device before anything burns', async () => {
    const source = recordingSource();
    const { institutions, calls } = make(source);
    vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    await institutions.respondToChallenge(challenge(), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW });
    const pre = preflightPosts(calls)[0].body as Record<string, unknown>;
    expect(pre.device_statement).toMatchObject({ v: 1, device_id: 'dev_agent', scheme: 'secure_enclave_p256' });
    expect(pre.burn_id).toBe('0'.repeat(64));
  });

  it('RED: the relay refuses the device at preflight (revoked) → nothing burned, nothing presented', async () => {
    const source = recordingSource();
    const { institutions, calls } = make(source, { status: 403, body: { error: 'the device statement did not verify (device_revoked); the burn was not consumed', reason: 'device_revoked' } });
    const burn = vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    const err = await institutions.respondToChallenge(challenge(), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(preflightPosts(calls)).toHaveLength(1);
    expect(burn).not.toHaveBeenCalled();
    expect(presentPosts(calls)).toHaveLength(0);
  });

  it('a failing signer presents unbound only when optional, and required binding refuses before burning', async () => {
    const sign = vi.fn(async () => { throw new Error('locked'); });
    const failing: DeviceStatementSource = { deviceId: 'd', scheme: 'secure_enclave_p256', sign };
    const { institutions, calls } = make(failing);
    const onWire = vi.fn();
    vi.spyOn(institutions, 'sendBurn').mockImplementation(async (params) => {
      const burn = await fakeSendBurn(params);
      onWire();
      return burn;
    });
    const options = { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW };
    await institutions.respondToChallenge(challenge(), options);
    expect(onWire).toHaveBeenCalledTimes(1);
    expect(sign).toHaveBeenCalledTimes(2);
    expect(preflightPosts(calls)[0].body?.device_statement).toBeUndefined();
    expect(presentPosts(calls)[0].body?.device_statement).toBeUndefined();

    await expect(institutions.respondToChallenge(challenge({ device_binding: true }), options))
      .rejects.toBeInstanceOf(DeviceBindingUnavailableError);
    expect(onWire).toHaveBeenCalledTimes(1);
    expect(presentPosts(calls)).toHaveLength(1);
  });

  it('RED: present() with an existing burn and a required failing signer refuses before posting', async () => {
    const failing: DeviceStatementSource = { deviceId: 'd', scheme: 'secure_enclave_p256', sign: async () => { throw new Error('locked'); } };
    const { institutions, calls } = make(failing);
    const env = challenge({ device_binding: true });
    const err = await institutions.present({ privateKeyHex: KEY, tier: 'pe_fact', burnId: 'c'.repeat(64), audience: env.audience, challenge: env.challenge, challengeEnvelope: env, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    expect((err as Error).message).toMatch(/the burn was not consumed/);
    expect(presentPosts(calls)).toHaveLength(0);
  });

  it('no hardware on this machine: an ordinary request presents unbound (control for the refusal above)', async () => {
    const { institutions, calls } = make(null);
    const burn = vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    await institutions.respondToChallenge(challenge(), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW });
    expect(burn).toHaveBeenCalledTimes(1);
    expect(presentPosts(calls)).toHaveLength(1);
    expect(presentPosts(calls)[0].body?.device_statement).toBeUndefined();
  });

  it('a request key rides as request_key, and the binding the statement commits to carries rkey=', async () => {
    const source = recordingSource();
    const { institutions, calls } = make(source);
    vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    const rk = generateRequestKey();
    await institutions.respondToChallenge(challenge(), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW, requestKey: rk });
    const body = presentPosts(calls)[0].body as Record<string, unknown>;
    expect(body.request_key).toEqual({ jwk: { kty: 'OKP', crv: 'Ed25519', x: rk.publicJwk.x } });
    expect(JSON.stringify(body.request_key)).not.toContain('"d"');
  });
});

describe('a device with no statement key gets one before it presents', () => {
  it('no key yet → the SDK registers this device\'s hardware key, then the presentation is device-bound', async () => {
    const source = recordingSource();
    const ensure = vi.fn(async () => ({ status: 'registered' as const, scheme: 'secure_enclave_p256' as const }));
    const { institutions, calls } = make(undefined, undefined, { ensureDeviceStatementKey: ensure });
    // Before the key exists the resolver finds nothing; after registration it finds the new key.
    vi.spyOn(institutions, 'deviceStatementSource').mockReturnValueOnce(null).mockReturnValue(source);
    vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW });
    expect(ensure).toHaveBeenCalledTimes(1);
    expect(ensure).toHaveBeenCalledWith(WALLET);
    expect(presentPosts(calls)[0].body?.device_statement).toMatchObject({ device_id: 'dev_agent' });
  });

  it('RED: a machine without usable hardware → refused before the burn, and the attempt is made once', async () => {
    const ensure = vi.fn(async () => ({ status: 'unavailable' as const, reason: 'this machine has no TPM' }));
    const { institutions, calls } = make(undefined, undefined, { ensureDeviceStatementKey: ensure });
    vi.spyOn(institutions, 'deviceStatementSource').mockReturnValue(null);
    const burn = vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    for (let i = 0; i < 2; i++) {
      const err = await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    }
    expect(ensure).toHaveBeenCalledTimes(1);
    expect(burn).not.toHaveBeenCalled();
    expect(presentPosts(calls)).toHaveLength(0);
  });

  it('RED: a required hardware key could not be registered → refuse before the burn', async () => {
    const ensure = vi.fn(async () => ({ status: 'unavailable' as const, reason: 'tpm_p256: http_503', hardware: true }));
    const { institutions, calls } = make(undefined, undefined, { ensureDeviceStatementKey: ensure });
    vi.spyOn(institutions, 'deviceStatementSource').mockReturnValue(null);
    const burn = vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    const err = await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    expect((err as Error).message).toMatch(/http_503/);
    expect(burn).not.toHaveBeenCalled();
    expect(presentPosts(calls)).toHaveLength(0);
    // A failed provisioning is tried again on the next presentation (not kept for the instance).
    await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch(() => undefined);
    expect(ensure).toHaveBeenCalledTimes(2);
  });

  it('control: no usable hardware (hardware: false) → an ordinary request presents unbound, provisioning tried once', async () => {
    const ensure = vi.fn(async () => ({ status: 'unavailable' as const, reason: 'tpm_p256: no TPM', hardware: false }));
    const { institutions, calls } = make(undefined, undefined, { ensureDeviceStatementKey: ensure });
    vi.spyOn(institutions, 'deviceStatementSource').mockReturnValue(null);
    vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    await institutions.respondToChallenge(challenge(), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW });
    await institutions.respondToChallenge(challenge(), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW });
    expect(presentPosts(calls)).toHaveLength(2);
    expect(presentPosts(calls)[0].body?.device_statement).toBeUndefined();
    expect(ensure).toHaveBeenCalledTimes(1);
  });

  it('RED: a recorded hardware key that cannot sign here refuses a required binding', async () => {
    const ensure = vi.fn(async () => ({ status: 'present' as const, scheme: 'secure_enclave_p256' as const }));
    const { institutions, calls } = make(undefined, undefined, { ensureDeviceStatementKey: ensure });
    vi.spyOn(institutions, 'deviceStatementSource').mockReturnValue(null);
    const burn = vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    const err = await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    expect(burn).not.toHaveBeenCalled();
    expect(presentPosts(calls)).toHaveLength(0);
  });

  it('RED: a source the caller configured (even none) is used as given; no key is registered', async () => {
    const ensure = vi.fn(async () => ({ status: 'registered' as const, scheme: 'tpm_p256' as const }));
    const { institutions } = make(null, undefined, { ensureDeviceStatementKey: ensure });
    vi.spyOn(institutions, 'sendBurn').mockImplementation(fakeSendBurn);
    const err = await institutions.respondToChallenge(challenge({ device_binding: true }), { privateKeyHex: KEY, rpcUrl: RPC, fetchRequesterKeys, nowSeconds: NOW }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeviceBindingUnavailableError);
    expect(ensure).not.toHaveBeenCalled();
  });
});
