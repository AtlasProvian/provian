/**
 * Delivery to a challenge's return address, for the web app: the relay sends only the caller's own
 * presentation for exactly that signed challenge, under its outbound guards.
 */
import crypto from 'crypto';
import { Readable } from 'stream';
import { describe, it, expect } from '@jest/globals';
import type { Firestore } from 'firebase-admin/firestore';
import { deliverToReturnAddress, readCappedAnswer, type ReturnDeliveryDeps, type ReturnPostResult } from './return-delivery';
import { RETURN_ANSWER_MAX_BYTES, RETURN_DELIVERY_DEADLINE_MS } from './gate-wire';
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
    post: async (url, ip, body) => { sent.push({ url, ip, body }); return { kind: 'answer', status: 200, text: JSON.stringify({ decision: 'allow' }) }; },
    ...over,
  };
}

describe('deliverToReturnAddress', () => {
  it('sends the caller\'s own token to the signed return address and returns the gate answer', async () => {
    const sent: { url: string; ip: string; body: string }[] = [];
    const r = await deliverToReturnAddress(deps(ROW, sent), 'w_me', { token: token(), challenge_envelope: envelope() });
    expect(r).toEqual({ ok: true, delivered: true, status: 200, answer: { decision: 'allow' }, decision: 'allow', reasons: [], repeat: false });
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
    const at = (status: number, body: string) => deps(ROW, [], { post: async () => ({ kind: 'answer', status, text: body }) });
    expect(await deliverToReturnAddress(at(403, '{"decision":"block"}'), 'w_me', { token: token(), challenge_envelope: envelope() })).toMatchObject({ delivered: true, status: 403, decision: 'block' });
    expect(await deliverToReturnAddress(at(502, ''), 'w_me', { token: token(), challenge_envelope: envelope() })).toEqual({ ok: true, delivered: false, status: 502, error: 'http_502' });
    expect(await deliverToReturnAddress(at(302, ''), 'w_me', { token: token(), challenge_envelope: envelope() })).toEqual({ ok: true, delivered: false, status: 302, error: 'redirect_refused' });
  });
});

const BODY = () => ({ token: token(), challenge_envelope: envelope() });
const answering = (status: number, text: string | null) => deps(ROW, [], { post: async () => ({ kind: 'answer', status, text }) });

describe('the gate\'s answer, read by the shared gate-wire reader', () => {
  it('a plain-text 403 is a refusal with its first line as the reason; RED: a plain-text 500 is not delivered', async () => {
    expect(await deliverToReturnAddress(answering(403, 'Device not bound\nsee /help'), 'w_me', BODY()))
      .toEqual({ ok: true, delivered: true, status: 403, answer: null, decision: 'block', reasons: ['Device not bound'], repeat: false });
    expect(await deliverToReturnAddress(answering(403, ''), 'w_me', BODY())).toMatchObject({ delivered: true, decision: 'block', reasons: [] });
    expect(await deliverToReturnAddress(answering(500, 'Internal error'), 'w_me', BODY())).toEqual({ ok: true, delivered: false, status: 500, error: 'http_500' });
  });

  it('a 204 (or a decision-less 2xx) is received, never acceptance; RED: a 200 naming allow is allow', async () => {
    expect(await deliverToReturnAddress(answering(204, ''), 'w_me', BODY()))
      .toEqual({ ok: true, delivered: true, status: 204, answer: null, decision: 'received', reasons: [], repeat: false });
    expect(await deliverToReturnAddress(answering(200, '{"ok":true}'), 'w_me', BODY())).toMatchObject({ decision: 'received', answer: { ok: true } });
    expect(await deliverToReturnAddress(answering(200, '{"allowed":true}'), 'w_me', BODY())).toMatchObject({ decision: 'allow' });
  });

  it('a 409 is the gate\'s earlier answer (repeat); RED: a 200 is not a repeat', async () => {
    expect(await deliverToReturnAddress(answering(409, '{"decision":"allow","reasons":["already admitted"]}'), 'w_me', BODY()))
      .toEqual({ ok: true, delivered: true, status: 409, answer: { decision: 'allow', reasons: ['already admitted'] }, decision: 'allow', reasons: ['already admitted'], repeat: true });
    expect(await deliverToReturnAddress(answering(409, 'seen'), 'w_me', BODY())).toMatchObject({ delivered: true, decision: 'received', repeat: true });
    expect(await deliverToReturnAddress(answering(200, '{"decision":"allow"}'), 'w_me', BODY())).toMatchObject({ repeat: false });
  });

  it('an answer stopped over the limit is answer_too_large; RED: a connection failure is return_unreachable', async () => {
    expect(await deliverToReturnAddress(answering(200, null), 'w_me', BODY())).toEqual({ ok: true, delivered: false, status: 200, error: 'answer_too_large' });
    const down = deps(ROW, [], { post: async (): Promise<ReturnPostResult> => ({ kind: 'unreachable' }) });
    expect(await deliverToReturnAddress(down, 'w_me', BODY())).toEqual({ ok: true, delivered: false, error: 'return_unreachable' });
  });
});

describe('reading an answer under the size limit', () => {
  /** A body that never ends, counting how many 8 KiB chunks were pulled from it. */
  function endless(): { stream: Readable; pulled: () => number } {
    let n = 0;
    const chunk = Buffer.alloc(8192, 0x61);
    const stream = new Readable({ read() { n += 1; this.push(chunk); } });
    return { stream, pulled: () => n };
  }

  it('an oversized streamed answer stops just past the limit, never read whole', async () => {
    const { stream, pulled } = endless();
    expect(await readCappedAnswer(stream)).toEqual({ kind: 'too_large' });
    expect(pulled()).toBeLessThanOrEqual(RETURN_ANSWER_MAX_BYTES / 8192 + 2);
    expect(stream.destroyed).toBe(true);
  });

  it('a declared length over the limit stops before reading a byte', async () => {
    const { stream, pulled } = endless();
    expect(await readCappedAnswer(stream, String(RETURN_ANSWER_MAX_BYTES + 1))).toEqual({ kind: 'too_large' });
    expect(pulled()).toBe(0);
  });

  it('RED: an answer of exactly the limit is read whole', async () => {
    const text = 'b'.repeat(RETURN_ANSWER_MAX_BYTES);
    expect(await readCappedAnswer(Readable.from([Buffer.from(text.slice(0, 1000)), Buffer.from(text.slice(1000))]), String(RETURN_ANSWER_MAX_BYTES)))
      .toEqual({ kind: 'text', text });
  });
});

describe('one end-to-end deadline, from arrival', () => {
  /** A clock the slow steps move forward. */
  function slowWorld(opts: { lookupMs: number; keysMs: number }) {
    const clock = { t: 1_000_000 };
    const posts: string[] = [];
    const base = deps(ROW, []);
    const db = {
      collection: (name: string) => ({ doc: (id: string) => ({ get: async () => {
        clock.t += opts.lookupMs;
        return (base.db.collection(name).doc(id) as unknown as { get: () => Promise<unknown> }).get();
      } }) }),
    } as unknown as Firestore;
    const d: ReturnDeliveryDeps = {
      ...base,
      db,
      nowMs: () => clock.t,
      fetchRequesterKeys: async () => { clock.t += opts.keysMs; return KEYS; },
      // A POST that answers only if it is given time: it waits for the deadline's abort otherwise.
      post: (url, _ip, _body, signal) => new Promise<ReturnPostResult>((resolve) => {
        posts.push(url);
        if (signal.aborted) { resolve({ kind: 'deadline' }); return; }
        const t = setTimeout(() => resolve({ kind: 'answer', status: 200, text: '{"decision":"allow"}' }), 30);
        signal.addEventListener('abort', () => { clearTimeout(t); resolve({ kind: 'deadline' }); });
      }),
    };
    return { d, clock, posts };
  }

  it('slow lookups past the deadline stop before anything is sent', async () => {
    const { d, clock, posts } = slowWorld({ lookupMs: RETURN_DELIVERY_DEADLINE_MS + 1, keysMs: 0 });
    expect(await deliverToReturnAddress(d, 'w_me', BODY(), clock.t)).toEqual({ ok: true, delivered: false, error: 'deadline' });
    expect(posts).toHaveLength(0);
  });

  it('lookups that leave too little time make the POST itself time out at the deadline', async () => {
    const { d, clock, posts } = slowWorld({ lookupMs: 7_000, keysMs: RETURN_DELIVERY_DEADLINE_MS - 7_000 - 5 });
    expect(await deliverToReturnAddress(d, 'w_me', BODY(), clock.t)).toEqual({ ok: true, delivered: false, error: 'deadline' });
    expect(posts).toHaveLength(1);
  });

  it('RED: the same slow steps with time left (or counted from after the lookups) deliver', async () => {
    const quick = slowWorld({ lookupMs: 7_000, keysMs: 5_000 });
    expect(await deliverToReturnAddress(quick.d, 'w_me', BODY(), quick.clock.t)).toMatchObject({ delivered: true, decision: 'allow' });
    // A timer that started after the lookups (arrival placed after them) would have let the slow case through.
    const late = slowWorld({ lookupMs: 7_000, keysMs: RETURN_DELIVERY_DEADLINE_MS - 7_000 - 5 });
    expect(await deliverToReturnAddress(late.d, 'w_me', BODY(), late.clock.t + RETURN_DELIVERY_DEADLINE_MS)).toMatchObject({ delivered: true });
  });
});
