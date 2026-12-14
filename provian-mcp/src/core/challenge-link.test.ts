/**
 * MCP: the challenge link, local domain signing with a return address, and delivery.
 */
import { generateKeyPairSync } from 'crypto';
import { describe, it, expect } from 'vitest';
import { challengeLink, parseChallengeLink, deliverPresentation, readDeliveredPresentation, signDomainChallengeLocal, CHALLENGE_LINK_PREFIX } from './challenge-link';
import { verifyChallengeEnvelope, type RequesterJwk } from './challenge';

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
const x = (publicKey.export({ format: 'jwk' }) as { x: string }).x;
const KEYS: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x, kid: 'k1' }];
const publicIp = async () => ['93.184.216.34'];

describe('MCP challenge link + domain signing', () => {
  const env = signDomainChallengeLocal({ domain: 'gate.example.com', kid: 'k1', privateKeyPem: pem, ttlSeconds: 900,
    predicates: [{ field: 'continuity.active_days', op: 'gte', threshold: 30 }], returnUrl: 'https://gate.example.com/gates/onboarding/decide' });

  it('a locally signed challenge with a return address verifies, and round-trips through the link', async () => {
    expect((await verifyChallengeEnvelope(env, { fetchRequesterKeys: async () => KEYS })).status).toBe('verified');
    const link = challengeLink(env);
    expect(link.startsWith(CHALLENGE_LINK_PREFIX)).toBe(true);
    expect(parseChallengeLink(link)).toEqual(env);
  });

  it('RED: a return address off the domain is refused at signing; a corrupt link parses to null', () => {
    expect(() => signDomainChallengeLocal({ domain: 'gate.example.com', kid: 'k1', privateKeyPem: pem, ttlSeconds: 900, returnUrl: 'https://evil.example.com/x' })).toThrow(/return_url/);
    expect(parseChallengeLink(`https://evil.example.com/present#c=${challengeLink(env).slice(CHALLENGE_LINK_PREFIX.length)}`)).toBeNull();
  });

  it('delivers {token} to the return address and reads the answer; a private address sends nothing (RED)', async () => {
    const seen: string[] = [];
    const ok = (async (_u: string, init: RequestInit) => { seen.push(String(init.body)); return new Response('{"decision":"allow"}', { status: 200 }); }) as unknown as typeof fetch;
    expect(await deliverPresentation(env, 'tok', { fetchFn: ok, resolveHost: publicIp })).toMatchObject({ delivered: true, answer: { decision: 'allow' } });
    expect(readDeliveredPresentation(seen[0])).toBe('tok');
    expect((await deliverPresentation(env, 'tok', { fetchFn: ok, resolveHost: async () => ['192.168.1.4'] })).delivered).toBe(false);
    expect(seen).toHaveLength(1);
  });
});

describe('delivery answer cap', () => {
  const env = signDomainChallengeLocal({ domain: 'gate.example.com', kid: 'k1', privateKeyPem: pem, ttlSeconds: 900, returnUrl: 'https://gate.example.com/decide' });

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
});
