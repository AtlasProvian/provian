/**
 * The SDK verifier reads the gate facts a presentation states exactly as the relay verifier does:
 * device binding, session content, the bound request key, the standing handle. On pe_fact they sit
 * outside Provian's co-sign, so they must equal the co-signed ones (`gate_facts_mismatch`).
 */
import crypto from 'crypto';
import { keccak256, encodePacked } from 'viem';
import { describe, expect, it } from 'vitest';
import { buildAgentPresentationRequest } from './presentation';
import { deriveAgentIdentityFromPrivateKey } from './wallet';
import { issuePresentationChallenge, verifyPresentationToken, PRESENTATION_ISSUER, PRESENTATION_PEFACT_TYP, type Presentation, type PresentationJwk } from './presentation-verify';
import { createMemorySeenStore, parseChallengeEnvelope, type ChallengeEnvelope } from './challenge';
import { generateRequestKey } from './request-key';

const AGENT_KEY = 'c'.repeat(64);
const { address: ADDR } = deriveAgentIdentityFromPrivateKey(AGENT_KEY);
const AUD = 'gate-requester-1';
const NOW = 1_800_000_000;
const HASH = '0x' + 'ab'.repeat(32);

const { privateKey: COSIGN_KEY, publicKey: COSIGN_PUB } = crypto.generateKeyPairSync('ed25519');
const JWKS: PresentationJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: (COSIGN_PUB.export({ format: 'jwk' }) as { x: string }).x, kid: 'k' }];
function cosign(payload: unknown): string {
  const h = Buffer.from(JSON.stringify({ alg: 'EdDSA', typ: PRESENTATION_PEFACT_TYP, kid: 'k' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.${crypto.sign(null, Buffer.from(`${h}.${p}`), COSIGN_KEY).toString('base64url')}`;
}

const BOUND = { bound: true, scheme: 'secure_enclave_p256', non_exportability: 'asserted', continuity_days: 12, witnessed_share_bps: 7500, bound_via: 'registration', device_ref: 'dref' } as const;
const RK = generateRequestKey();

type Facts = Record<string, unknown>;
function build(opts: { payloadFacts?: Facts; cosignFacts?: Facts; bindKey?: boolean; env?: ChallengeEnvelope } = {}): { presentation: Presentation; challenge: string } {
  const challenge = opts.env?.challenge ?? issuePresentationChallenge({ audience: AUD }).challenge;
  const aud = opts.env?.audience ?? AUD;
  const v2 = opts.env ? { v: 2, requester: { type: 'domain', id: aud }, chal_exp: opts.env.expiresAt } : { v: 1 };
  const claims = [{ pe_id: 'pe_1', envelope_hash: HASH }];
  const { body } = buildAgentPresentationRequest({
    privateKeyHex: AGENT_KEY, tier: 'pe_fact', burnId: 'b'.repeat(64), audience: aud, challenge, nowSeconds: NOW,
    ...(opts.env ? { challengeEnvelope: opts.env } : {}),
    peFacts: claims.map((c) => ({ peId: c.pe_id, envelopeHash: c.envelope_hash })),
    ...(opts.bindKey === false ? {} : { requestKey: { publicJwk: RK.publicJwk, thumbprint: RK.thumbprint } }),
  });
  const facts: Facts = { device: BOUND, session_content: 'clean', request_key_thumbprint: RK.thumbprint, standing_handle: 'handle-1' };
  const payloadFacts = opts.payloadFacts ?? facts;
  const cosignFacts = opts.cosignFacts ?? facts;
  const jws = cosign({
    iss: PRESENTATION_ISSUER, ctx: 'pe_fact_cosign', presenter_address: ADDR.toLowerCase(), burn_id: body.burn_id,
    pe_facts: claims, jti: body.jti, iat: body.iat, exp: body.exp, ...v2, ...cosignFacts,
  });
  const presentation = {
    tier: 'pe_fact',
    payload: {
      tier: 'pe_fact', iss: ADDR.toLowerCase(), sub: 'w', presenter_address: ADDR.toLowerCase(), aud, chal: challenge, ...v2,
      iat: body.iat, exp: body.exp, jti: body.jti, burn_id: body.burn_id, presenter_pop: body.pop, pe_facts: claims, ...payloadFacts,
    },
    provian_jws: jws,
    proofs: [{ pe_id: 'pe_1', envelope_hash: HASH, anchored: true, anchor: { batch_id: '0x' + '11'.repeat(32) }, leaf: { leaf_value: keccak256(encodePacked(['bytes1', 'bytes32'], ['0x00', HASH as `0x${string}`])) }, merkle_proof: ['0x' + '22'.repeat(32)] }],
  } as unknown as Presentation;
  return { presentation, challenge };
}
const verify = (p: Presentation, challenge: string, extra: Record<string, unknown> = {}) =>
  verifyPresentationToken(p, { expectedAudience: AUD, expectedChallenge: challenge, jwks: JWKS, nowSeconds: NOW + 10, requireOnchain: false, seenStore: createMemorySeenStore(), ...extra });

describe('gate facts in the SDK verifier', () => {
  it('a bound, request-keyed presentation verifies and exposes its facts', async () => {
    const { presentation, challenge } = build();
    const r = await verify(presentation, challenge, { requireDeviceBinding: true, expectedRequestKeyThumbprint: RK.thumbprint });
    expect(r.valid).toBe(true);
    if (!r.valid) return;
    expect(r.device).toEqual(BOUND);
    expect(r.sessionContent).toBe('clean');
    expect(r.requestKeyThumbprint).toBe(RK.thumbprint);
    expect(r.standingHandle).toBe('handle-1');
  });

  it('RED: payload facts that differ from the co-signed ones → gate_facts_mismatch', async () => {
    const { presentation, challenge } = build({ payloadFacts: { device: BOUND, session_content: 'clean', request_key_thumbprint: RK.thumbprint, standing_handle: 'handle-1' }, cosignFacts: { device: { bound: false }, session_content: 'unknown', request_key_thumbprint: RK.thumbprint, standing_handle: 'handle-1' } });
    expect(await verify(presentation, challenge)).toEqual({ valid: false, reason: 'gate_facts_mismatch' });
  });

  it('RED: requireDeviceBinding with an unbound presentation → device_binding_required', async () => {
    const facts = { device: { bound: false }, session_content: 'unknown', request_key_thumbprint: RK.thumbprint };
    const { presentation, challenge } = build({ payloadFacts: facts, cosignFacts: facts });
    expect(await verify(presentation, challenge, { requireDeviceBinding: true })).toEqual({ valid: false, reason: 'device_binding_required' });
    expect((await verify(presentation, challenge)).valid).toBe(true);
  });

  it('a signed challenge can require device binding; an unsigned one cannot (RED)', () => {
    const requester = { domain: 'gate.example.com', kid: 'g', privateKeyPem: (crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }) as string) };
    const env = issuePresentationChallenge({ requester, requireDeviceBinding: true, nowSeconds: NOW });
    expect(parseChallengeEnvelope(env)?.require).toEqual({ device_binding: true });
    expect(() => issuePresentationChallenge({ audience: AUD, requireDeviceBinding: true })).toThrow(/signed challenge/);
  });

  it('RED: verifying against a challenge that required binding requires it (no explicit option)', async () => {
    const requester = { domain: 'gate.example.com', kid: 'g', privateKeyPem: (crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }) as string) };
    const unbound = { device: { bound: false }, session_content: 'unknown', request_key_thumbprint: RK.thumbprint };
    const opts = { jwks: JWKS, nowSeconds: NOW + 10, requireOnchain: false };
    const requiring = issuePresentationChallenge({ requester, requireDeviceBinding: true, nowSeconds: NOW });
    const a = build({ env: requiring, payloadFacts: unbound, cosignFacts: unbound });
    expect(await verifyPresentationToken(a.presentation, { ...opts, challenge: requiring, seenStore: createMemorySeenStore() })).toEqual({ valid: false, reason: 'device_binding_required' });
    const b = build({ env: requiring });
    expect((await verifyPresentationToken(b.presentation, { ...opts, challenge: requiring, seenStore: createMemorySeenStore() })).valid).toBe(true);
    const plain = issuePresentationChallenge({ requester, nowSeconds: NOW });
    const c = build({ env: plain, payloadFacts: unbound, cosignFacts: unbound });
    expect((await verifyPresentationToken(c.presentation, { ...opts, challenge: plain, seenStore: createMemorySeenStore() })).valid).toBe(true);
  });

  it('RED: a different request key → request_key_mismatch', async () => {
    const { presentation, challenge } = build();
    expect(await verify(presentation, challenge, { expectedRequestKeyThumbprint: generateRequestKey().thumbprint })).toEqual({ valid: false, reason: 'request_key_mismatch' });
  });

  it('RED: a thumbprint the presenter did not sign into the binding → bad_presenter_pop', async () => {
    const facts = { device: { bound: false }, session_content: 'unknown', request_key_thumbprint: RK.thumbprint };
    const { presentation, challenge } = build({ bindKey: false, payloadFacts: facts, cosignFacts: facts });
    expect(await verify(presentation, challenge)).toEqual({ valid: false, reason: 'bad_presenter_pop' });
  });

  it('RED: malformed facts are refused', async () => {
    for (const bad of [
      { device: { bound: true } },
      { device: { bound: false, scheme: 'tpm2_quote' } },
      { device: { ...BOUND, witnessed_share_bps: 10_001 } },
      { session_content: 'mostly_clean' },
      { request_key_thumbprint: 'short' },
    ]) {
      const facts = { device: { bound: false }, session_content: 'unknown', request_key_thumbprint: RK.thumbprint, ...bad };
      const { presentation, challenge } = build({ payloadFacts: facts, cosignFacts: facts });
      expect(await verify(presentation, challenge)).toEqual({ valid: false, reason: 'malformed' });
    }
  });

  it('a presentation issued before gate facts verifies with null facts', async () => {
    const { presentation, challenge } = build({ bindKey: false, payloadFacts: {}, cosignFacts: {} });
    const r = await verify(presentation, challenge);
    expect(r.valid).toBe(true);
    if (r.valid) expect([r.device, r.sessionContent, r.requestKeyThumbprint, r.standingHandle]).toEqual([null, null, null, null]);
  });
});
