/**
 * Delivery to a challenge's return address, for the web app: the relay sends only the caller's own
 * presentation for exactly that signed challenge, under its outbound guards.
 */
import crypto from 'crypto';
import { describe, it, expect } from '@jest/globals';
import type { Firestore } from 'firebase-admin/firestore';
import { deliverToReturnAddress, type ReturnDeliveryDeps } from './return-delivery';
import { challengeSigningString, type RequesterJwk } from './challenge';
import { COMMONS_PRESENTATIONS_COLLECTION, encodePresentationToken, type Presentation } from './types';

const SEED = Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex');
const KEY = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), SEED]), format: 'der', type: 'pkcs8' });
const KEYS: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg', kid: 'k1' }];
const NOW = 1790000100;
const CHAL = 'c'.repeat(64);
const BURN = 'b'.repeat(64);

function envelope(ret = 'https://gate.example.com/gates/onboarding/decide') {
  const fields = { audience: 'gate.example.com', challenge: CHAL, issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain' as const, id: 'gate.example.com', kid: 'k1' }, return: ret };
  const sig = crypto.sign(null, Buffer.from(challengeSigningString(fields), 'utf8'), KEY).toString('base64url');
  return { v: 1, ...fields, sig };
}
const token = (over: Record<string, unknown> = {}) => encodePresentationToken({ tier: 'reputation',
  payload: { jti: 'pres_1', burn_id: BURN, chal: CHAL, aud: 'gate.example.com', ...over } } as unknown as Presentation);

function fakeDb(row: Record<string, unknown> | null): Firestore {
  return { collection: (name: string) => ({ doc: (id: string) => ({ get: async () => {
    const hit = name === COMMONS_PRESENTATIONS_COLLECTION && id === BURN && row !== null;
    return { exists: hit, data: () => row };
  } }) }) } as unknown as Firestore;
}
const ROW = { wallet_id: 'w_me', presentation_id: 'pres_1', challenge_sha256: crypto.createHash('sha256').update(CHAL).digest('hex'), requester_type: 'domain', requester_id: 'gate.example.com' };

function deps(row: Record<string, unknown> | null, sent: { url: string; ip: string; body: string }[], over: Partial<ReturnDeliveryDeps> = {}): ReturnDeliveryDeps {
  return {
    db: fakeDb(row), fetchRequesterKeys: async () => KEYS, nowSeconds: () => NOW,
    resolveHostname: async () => ['93.184.216.34'],
    post: async (url, ip, body) => { sent.push({ url, ip, body }); return { status: 200, body: Buffer.from(JSON.stringify({ decision: 'allow' })) }; },
    ...over,
  };
}

describe('deliverToReturnAddress', () => {
  it('sends the caller\'s own token to the signed return address and returns the gate answer', async () => {
    const sent: { url: string; ip: string; body: string }[] = [];
    const r = await deliverToReturnAddress(deps(ROW, sent), 'w_me', { token: token(), challenge_envelope: envelope() });
    expect(r).toEqual({ ok: true, delivered: true, status: 200, answer: { decision: 'allow' } });
    expect(sent).toEqual([{ url: 'https://gate.example.com/gates/onboarding/decide', ip: '93.184.216.34', body: JSON.stringify({ token: token() }) }]);
  });

  it('RED: another wallet\'s presentation is refused, nothing sent', async () => {
    const sent: { url: string; ip: string; body: string }[] = [];
    expect(await deliverToReturnAddress(deps(ROW, sent), 'w_other', { token: token(), challenge_envelope: envelope() })).toMatchObject({ ok: false, httpStatus: 403 });
    expect(await deliverToReturnAddress(deps(null, sent), 'w_me', { token: token(), challenge_envelope: envelope() })).toMatchObject({ ok: false, httpStatus: 403 });
    expect(sent).toHaveLength(0);
  });

  it('RED: a token for another challenge, a forged return address, or no return address sends nothing', async () => {
    const sent: { url: string; ip: string; body: string }[] = [];
    const d = deps(ROW, sent);
    expect(await deliverToReturnAddress(d, 'w_me', { token: token({ chal: 'd'.repeat(64) }), challenge_envelope: envelope() })).toMatchObject({ ok: false, error: 'token_not_for_this_challenge' });
    const forged = { ...envelope(), return: 'https://gate.example.com/attacker' };
    expect(await deliverToReturnAddress(d, 'w_me', { token: token(), challenge_envelope: forged })).toMatchObject({ ok: false, error: 'challenge_not_verified' });
    const offHost = { ...envelope(), return: 'https://evil.example.com/x' };
    expect(await deliverToReturnAddress(d, 'w_me', { token: token(), challenge_envelope: offHost })).toMatchObject({ ok: false, error: 'no_return_address' });
    const { return: _r, ...none } = envelope();
    expect(await deliverToReturnAddress(d, 'w_me', { token: token(), challenge_envelope: none })).toMatchObject({ ok: false, error: 'no_return_address' });
    expect(sent).toHaveLength(0);
  });

  it('RED: a return host resolving to a private address is not contacted', async () => {
    const sent: { url: string; ip: string; body: string }[] = [];
    const r = await deliverToReturnAddress(deps(ROW, sent, { resolveHostname: async () => ['93.184.216.34', '10.1.2.3'] }), 'w_me', { token: token(), challenge_envelope: envelope() });
    expect(r).toEqual({ ok: true, delivered: false, error: 'return_host_private' });
    expect(sent).toHaveLength(0);
  });

  it('a 403 with a body is the gate answering; a 502 or a redirect is not delivered', async () => {
    const at = (status: number, body: string) => deps(ROW, [], { post: async () => ({ status, body: Buffer.from(body) }) });
    expect(await deliverToReturnAddress(at(403, '{"decision":"block"}'), 'w_me', { token: token(), challenge_envelope: envelope() })).toMatchObject({ delivered: true, status: 403 });
    expect(await deliverToReturnAddress(at(502, ''), 'w_me', { token: token(), challenge_envelope: envelope() })).toMatchObject({ delivered: false, error: 'http_502' });
    expect(await deliverToReturnAddress(at(302, ''), 'w_me', { token: token(), challenge_envelope: envelope() })).toMatchObject({ delivered: false, error: 'http_302' });
  });
});
