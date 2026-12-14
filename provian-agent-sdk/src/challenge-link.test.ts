/**
 * The challenge link and the token's return to the gate: round trip, refusals, and delivery
 * through an injected fetch (no network).
 */
import crypto from 'crypto';
import { describe, it, expect } from 'vitest';
import {
  challengeLink, parseChallengeLink, parseChallengeInput, challengeReturnUrl, readDeliveredPresentation, deliverPresentation,
  CHALLENGE_LINK_PREFIX,
} from './challenge-link';
import { generateRequesterKey, type ChallengeEnvelope } from './challenge';
import { issuePresentationChallenge, parseChallengePayload } from './presentation-verify';

const key = generateRequesterKey({ kid: 'k1' });
const requester = { domain: 'gate.example.com', kid: key.kid, privateKeyPem: key.privateKeyPem };
const env = issuePresentationChallenge({
  requester, returnUrl: 'https://gate.example.com/gates/onboarding/decide', nowSeconds: 1790000000,
  predicates: [{ field: 'continuity.active_days', op: 'gte', threshold: 30 }],
});
const publicIp = async () => ['93.184.216.34'];

describe('challenge link', () => {
  it('round-trips an envelope through the provian.ai link, and both forms parse', () => {
    const link = challengeLink(env);
    expect(link.startsWith(CHALLENGE_LINK_PREFIX)).toBe(true);
    expect(parseChallengeLink(link)).toEqual(env);
    expect(parseChallengeInput(link)).toEqual(env);
    expect(parseChallengeInput(JSON.stringify(env))).toEqual(env);
    expect(parseChallengePayload(link)).toEqual(env);
  });

  it('RED: another host, path, query, fragment key or a corrupt payload is refused', () => {
    const encoded = challengeLink(env).slice(CHALLENGE_LINK_PREFIX.length);
    for (const bad of [
      `https://evil.example.com/present#c=${encoded}`, `https://provian.ai/presentx#c=${encoded}`,
      `https://provian.ai/present?x=1#c=${encoded}`, `https://provian.ai/present#d=${encoded}`,
      `https://provian.ai/present#c=${encoded}&k=1`, `https://provian.ai/present#c=${encoded}!`,
      `${CHALLENGE_LINK_PREFIX}${Buffer.from('not json').toString('base64url')}`, `${CHALLENGE_LINK_PREFIX}${'A'.repeat(5000)}`,
    ]) expect(parseChallengeLink(bad)).toBeNull();
  });

  it('issuing refuses a return address off the requester domain, or without a signing key', () => {
    expect(() => issuePresentationChallenge({ requester, returnUrl: 'https://evil.example.com/x' })).toThrow(/returnUrl/);
    expect(() => issuePresentationChallenge({ audience: 'x', returnUrl: 'https://gate.example.com/x' })).toThrow(/signed domain/);
    expect(challengeReturnUrl(env)).toBe('https://gate.example.com/gates/onboarding/decide');
    expect(challengeReturnUrl(issuePresentationChallenge({ requester }))).toBeNull();
  });
});

describe('delivery', () => {
  it('POSTs {token} to the return address and reads back the gate answer', async () => {
    const seen: { url: string; body: string; method: string }[] = [];
    const fetchFn = (async (url: string, init: RequestInit) => {
      seen.push({ url: String(url), body: String(init.body), method: String(init.method) });
      return new Response(JSON.stringify({ decision: 'allow' }), { status: 200, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;
    const r = await deliverPresentation(env, 'tok_abc', { fetchFn, resolveHost: publicIp });
    expect(r).toMatchObject({ delivered: true, status: 200, answer: { decision: 'allow' } });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ method: 'POST', url: 'https://gate.example.com/gates/onboarding/decide' });
    expect(readDeliveredPresentation(seen[0]?.body)).toBe('tok_abc');
  });

  it('a 403 refusal with a body is the gate answering; a 500 is not delivered', async () => {
    const mk = (status: number) => (async () => new Response(JSON.stringify({ decision: 'block' }), { status })) as unknown as typeof fetch;
    expect(await deliverPresentation(env, 't', { fetchFn: mk(403), resolveHost: publicIp })).toMatchObject({ delivered: true, status: 403 });
    expect(await deliverPresentation(env, 't', { fetchFn: mk(500), resolveHost: publicIp })).toMatchObject({ delivered: false, error: 'http_500' });
  });

  it('RED: an answer that never ends is cut off past the cap and the request aborted, never read whole', async () => {
    let pulled = 0;
    let aborted = false;
    const fetchFn = (async (_url: string, init: RequestInit) => {
      init.signal?.addEventListener('abort', () => { aborted = true; });
      const chunk = new Uint8Array(16 * 1024);
      const body = new ReadableStream<Uint8Array>({ pull(c) { pulled++; c.enqueue(chunk); } });
      return new Response(body, { status: 200 });
    }) as unknown as typeof fetch;
    const r = await deliverPresentation(env, 't', { fetchFn, resolveHost: publicIp });
    expect(r).toMatchObject({ delivered: false, error: 'answer_too_large' });
    expect(aborted).toBe(true);
    expect(pulled).toBeLessThan(10); // 64 KiB / 16 KiB chunks: stops on the fifth, never drains the stream
  });

  it('RED: a return address that resolves to a private address is refused by the egress guard, nothing sent', async () => {
    let calls = 0;
    const fetchFn = (async () => { calls++; return new Response('{}'); }) as unknown as typeof fetch;
    const r = await deliverPresentation(env, 't', { fetchFn, resolveHost: async () => ['10.0.0.5'] });
    expect(r.delivered).toBe(false);
    expect(calls).toBe(0);
  });

  it('RED: no return address (or a tampered unsigned one) sends nothing', async () => {
    let calls = 0;
    const fetchFn = (async () => { calls++; return new Response('{}'); }) as unknown as typeof fetch;
    const unsigned = { audience: 'gate.example.com', challenge: crypto.randomBytes(32).toString('hex'), return: 'https://gate.example.com/x' } as ChallengeEnvelope;
    expect(await deliverPresentation(unsigned, 't', { fetchFn, resolveHost: publicIp })).toMatchObject({ delivered: false, error: 'no_return_address' });
    expect(calls).toBe(0);
  });

  it('readDeliveredPresentation accepts only {token: string}', () => {
    expect(readDeliveredPresentation({ token: 'x' })).toBe('x');
    for (const bad of [null, [], 'nope', { token: 1 }, { token: '' }, {}]) expect(readDeliveredPresentation(bad)).toBeNull();
  });
});
