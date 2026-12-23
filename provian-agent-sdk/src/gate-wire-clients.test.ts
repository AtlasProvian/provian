/**
 * The SDK on the shared gate wire: challenge size (every accepted request makes a link every reader
 * opens), the reading of a gate's answer at the return address with one end-to-end deadline, the
 * contest statement rule, and outcome lists past the first page. Each accepting case has the input
 * that flips it beside it.
 */
import { generateKeyPairSync } from 'crypto';
import fs from 'fs';
import path from 'path';
import { describe, expect, it } from 'vitest';
import { challengeLink, parseChallengeLink, parseChallengeInput, deliverPresentation, CHALLENGE_LINK_PREFIX, CHALLENGE_LINK_MAX_LEN } from './challenge-link';
import { parseChallengeEnvelope, type ChallengeEnvelope } from './challenge';
import { issuePresentationChallenge } from './presentation-verify';
import { CHALLENGE_ENVELOPE_MAX_BYTES, utf8ByteLength } from './gate-wire';
import { CommonsInstitutions, ProvianValidationError } from './commons-institutions';

const publicIp = async () => ['93.184.216.34'];

/** The vocabulary's concrete fields in schema order (group by group, windows within each group). */
function schemaFields(): string[] {
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'schema', 'pe-schema.json'), 'utf8')) as unknown;
  const find = (o: unknown): { groups: Array<{ fields: string[] }> } | null => {
    if (typeof o !== 'object' || o === null) return null;
    const r = o as Record<string, unknown>;
    const v = r.vocabulary as { groups?: unknown } | undefined;
    if (v && Array.isArray(v.groups)) return v as { groups: Array<{ fields: string[] }> };
    for (const k of Object.keys(r)) { const f = find(r[k]); if (f) return f; }
    return null;
  };
  const vocab = find(schema);
  if (!vocab) throw new Error('schema has no vocabulary');
  return vocab.groups.flatMap((g) => g.fields).filter((f) => !f.includes('<'));
}

/** An envelope whose compact JSON is exactly `bytes` long (padding rides in `sig`, which the parser keeps as is). */
function envelopeOfSize(bytes: number): ChallengeEnvelope {
  const base = { audience: 'gate.example.com', challenge: 'a'.repeat(64), sig: '' };
  const pad = bytes - utf8ByteLength(JSON.stringify(base));
  const env = { ...base, sig: 'x'.repeat(pad) };
  expect(utf8ByteLength(JSON.stringify(env))).toBe(bytes);
  return env as unknown as ChallengeEnvelope;
}

describe('challenge size: every request the SDK accepts makes a link every reader opens', () => {
  it('the 60-question unsigned request for gate.example.com round-trips link → parse', () => {
    const fields = schemaFields().slice(0, 60);
    expect(fields).toHaveLength(60);
    const env = issuePresentationChallenge({ audience: 'gate.example.com', predicates: fields.map((field) => ({ field, op: 'gte' as const, threshold: 1 })), nowSeconds: 1790000000 });
    const link = challengeLink(env);
    // Longer than the old 4,096 limit every reader used to apply.
    expect(link.length).toBeGreaterThan(4096);
    expect(link.length).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
    expect(parseChallengeLink(link)).toEqual(env);
    expect(parseChallengeInput(link)).toEqual(env);
  });

  it('the largest envelope the parser accepts round-trips too', () => {
    const env = envelopeOfSize(CHALLENGE_ENVELOPE_MAX_BYTES);
    expect(parseChallengeEnvelope(env)).toEqual(env);
    const link = challengeLink(env);
    expect(link.length).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
    expect(parseChallengeLink(link)).toEqual(env);
  });

  it('RED: one byte over the limit is refused by the parser, its link by the reader, and no link is written for it', () => {
    const env = envelopeOfSize(CHALLENGE_ENVELOPE_MAX_BYTES + 1);
    expect(parseChallengeEnvelope(env)).toBeNull();
    expect(parseChallengeEnvelope(JSON.stringify(env))).toBeNull();
    const link = CHALLENGE_LINK_PREFIX + Buffer.from(JSON.stringify(env), 'utf8').toString('base64url');
    expect(parseChallengeLink(link)).toBeNull();
    expect(() => challengeLink(env)).toThrow(/longer than/);
    // A link past the length limit is refused before it is decoded.
    expect(parseChallengeLink(CHALLENGE_LINK_PREFIX + 'A'.repeat(CHALLENGE_LINK_MAX_LEN))).toBeNull();
  });

  it('issuing the largest request the field rules allow succeeds, and its link opens', () => {
    // 64 questions of 64 values each: far larger than any QR code, still within the shared limit,
    // so issuance never refuses a request the field rules allow.
    const fields = schemaFields();
    const huge = Array.from({ length: 64 }, (_, i) => ({ field: fields[i % fields.length], op: 'in' as const, set: Array.from({ length: 64 }, (_, j) => 1_000_000_000.5 + j) }));
    const env = issuePresentationChallenge({ audience: 'gate.example.com', predicates: huge });
    expect(utf8ByteLength(JSON.stringify(env))).toBeGreaterThan(50 * 1024);
    expect(parseChallengeLink(challengeLink(env))).toEqual(env);
    // RED control: the same writer refuses an envelope past the limit (no reader would open it).
    const over = { ...env, requester: { type: 'domain' as const, id: 'gate.example.com', kid: 'k'.repeat(CHALLENGE_ENVELOPE_MAX_BYTES) } };
    expect(() => challengeLink(over as ChallengeEnvelope)).toThrow(/longer than/);
  });
});

describe("the gate's answer at the return address", () => {
  const env = issuePresentationChallenge({
    requester: { domain: 'gate.example.com', kid: 'k1', privateKeyPem: generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' }).toString() },
    returnUrl: 'https://gate.example.com/gates/x/decide',
  });
  const answering = (status: number, body: string | null, headers: Record<string, string> = {}) =>
    (async () => new Response(body, { status, headers })) as unknown as typeof fetch;

  it('a 204 (or a 2xx naming no decision) is received, never acceptance; RED: a named allow reads as allow', async () => {
    expect(await deliverPresentation(env, 't', { fetchFn: answering(204, null), resolveHost: publicIp }))
      .toMatchObject({ delivered: true, status: 204, decision: 'received', reasons: [], repeat: false, answer: null });
    expect(await deliverPresentation(env, 't', { fetchFn: answering(200, '{"ok":true}'), resolveHost: publicIp }))
      .toMatchObject({ delivered: true, decision: 'received' });
    expect(await deliverPresentation(env, 't', { fetchFn: answering(200, '{"decision":"allow"}'), resolveHost: publicIp }))
      .toMatchObject({ delivered: true, decision: 'allow', answer: { decision: 'allow' } });
  });

  it('a plain-text 403 is a refusal with its first line as the reason; RED: a plain-text 500 is not a delivery', async () => {
    expect(await deliverPresentation(env, 't', { fetchFn: answering(403, 'Not admitted: record too short\ndetail'), resolveHost: publicIp }))
      .toMatchObject({ delivered: true, status: 403, decision: 'block', reasons: ['Not admitted: record too short'], answer: null });
    expect(await deliverPresentation(env, 't', { fetchFn: answering(500, 'boom'), resolveHost: publicIp }))
      .toMatchObject({ delivered: false, status: 500, error: 'http_500' });
  });

  it('a 409 is the earlier answer (repeat); RED: the same body on a 200 is not a repeat', async () => {
    expect(await deliverPresentation(env, 't', { fetchFn: answering(409, '{"decision":"block","reason":"already used"}'), resolveHost: publicIp }))
      .toMatchObject({ delivered: true, status: 409, decision: 'block', repeat: true, reasons: ['already used'] });
    expect(await deliverPresentation(env, 't', { fetchFn: answering(200, '{"decision":"block","reason":"already used"}'), resolveHost: publicIp }))
      .toMatchObject({ delivered: true, repeat: false });
  });

  it('distinguishes attempts, receipt, refusal, a fresh allow and the prior decision on redelivery', async () => {
    const deliver = (status: number, body: string | null) =>
      deliverPresentation(env, 'same-token', { fetchFn: answering(status, body), resolveHost: publicIp });
    const results = [
      await deliver(503, '{"decision":"allow"}'),
      await deliver(204, null),
      await deliver(200, '{"decision":"allow","allowed":false}'),
      await deliver(200, '{"decision":"allow"}'),
      await deliver(409, '{"already_decided":true,"decision":"allow"}'),
    ];
    expect(results).toMatchObject([
      { delivered: false, error: 'http_503' },
      { delivered: true, decision: 'received', repeat: false },
      { delivered: true, decision: 'block', repeat: false },
      { delivered: true, decision: 'allow', repeat: false },
      { delivered: true, decision: 'allow', repeat: true },
    ]);
    expect(results.filter(r => r.delivered && r.decision === 'allow' && !r.repeat)).toHaveLength(1);
  });

  it('a redirect is refused, not followed', async () => {
    expect(await deliverPresentation(env, 't', { fetchFn: answering(302, null, { location: 'https://elsewhere.example/' }), resolveHost: publicIp }))
      .toMatchObject({ delivered: false, error: 'redirect_refused' });
  });

  it('one deadline covers the whole delivery: a gate that sends headers then stalls is cut off; RED: the same gate answering in time is delivered', async () => {
    const stalling = (async () => new Response(new ReadableStream<Uint8Array>({ start(c) { c.enqueue(new TextEncoder().encode('{"deci')); } }), { status: 200 })) as unknown as typeof fetch;
    const started = Date.now();
    expect(await deliverPresentation(env, 't', { fetchFn: stalling, resolveHost: publicIp, timeoutMs: 200 }))
      .toMatchObject({ delivered: false, error: 'deadline_exceeded' });
    expect(Date.now() - started).toBeLessThan(5_000);
    // A gate that never answers at all (and ignores the abort) is cut off the same way.
    const silent = (() => new Promise<Response>(() => undefined)) as unknown as typeof fetch;
    expect(await deliverPresentation(env, 't', { fetchFn: silent, resolveHost: publicIp, timeoutMs: 100 }))
      .toMatchObject({ delivered: false, error: 'deadline_exceeded' });
    expect(await deliverPresentation(env, 't', { fetchFn: answering(200, '{"decision":"allow"}'), resolveHost: publicIp, timeoutMs: 200 }))
      .toMatchObject({ delivered: true, decision: 'allow' });
  });
});

// ─── outcomes past the first page, and the contest rule ─────────────────────────────────────────

const WALLET = 'wallet_aw_me';
function relay(total: number) {
  const rows = Array.from({ length: total }, (_, i) => ({ outcome_id: `go_${String(total - i).padStart(3, '0')}`, outcome: 'completed' }));
  const urls: string[] = [];
  const posts: Array<{ url: string; body: unknown }> = [];
  const fetchFn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    urls.push(url.pathname + url.search);
    if (init?.method === 'POST') {
      posts.push({ url: url.pathname, body: JSON.parse(String(init.body)) });
      return new Response(JSON.stringify({ contested: true }), { status: 201 });
    }
    const one = /\/outcomes\/([^/]+)$/.exec(url.pathname);
    if (one) {
      const row = rows.find((r) => r.outcome_id === decodeURIComponent(one[1]));
      return row ? new Response(JSON.stringify({ outcome: row }), { status: 200 }) : new Response(JSON.stringify({ error: 'outcome_not_found' }), { status: 404 });
    }
    const start = url.searchParams.get('cursor') ? Number(url.searchParams.get('cursor')!.slice(2)) : 0;
    const page = rows.slice(start, start + 50);
    const next = start + 50 < rows.length ? `c:${start + 50}` : null;
    return new Response(JSON.stringify({ outcomes: page, next_cursor: next }), { status: 200 });
  }) as typeof fetch;
  const c = new CommonsInstitutions({ relayUrl: 'https://relay.test', walletId: WALLET, apiKey: 'pvn_live_abc', apiSecret: 'pvns_' + 'x'.repeat(64), fetch: fetchFn, deviceStatementSource: null });
  return { c, urls, posts, rows };
}

describe('outcome lists go past the newest 50', () => {
  it('a 51-outcome agent: page 1 has 50 and a cursor, page 2 has the oldest; allOutcomes reaches all 51', async () => {
    const r = relay(51);
    const first = await r.c.listOutcomes({});
    expect(first.outcomes).toHaveLength(50);
    expect(first.next_cursor).toBe('c:50');
    const second = await r.c.listOutcomes({ cursor: first.next_cursor });
    expect(second.outcomes.map((o) => o.outcome_id)).toEqual(['go_001']);
    expect(second.next_cursor).toBeNull();
    expect(r.urls).toContain(`/v1/agent/wallet/${WALLET}/outcomes?cursor=c%3A50`);
    const all: string[] = [];
    for await (const o of r.c.allOutcomes()) all.push(String(o.outcome_id));
    expect(all).toHaveLength(51);
    expect(all.at(-1)).toBe('go_001');
  });

  it('RED: without a cursor only the newest 50 are seen (the old array return is still the first page)', async () => {
    const r = relay(51);
    const rows = await r.c.listOutcomes();
    expect(Array.isArray(rows)).toBe(true);
    expect(rows).toHaveLength(50);
    expect(rows.some((o) => o.outcome_id === 'go_001')).toBe(false);
  });

  it('getOutcome reads one outcome on any page; an unknown one is null; RED: a malformed id is refused before any request', async () => {
    const r = relay(51);
    expect(await r.c.getOutcome('go_001')).toEqual({ outcome_id: 'go_001', outcome: 'completed' });
    expect(await r.c.getOutcome('go_999')).toBeNull();
    const before = r.urls.length;
    await expect(r.c.getOutcome('go/1')).rejects.toBeInstanceOf(ProvianValidationError);
    expect(r.urls).toHaveLength(before);
  });

  it('RED: a relay whose cursor does not advance is an error, not an endless walk', async () => {
    const stuck = (async () => new Response(JSON.stringify({ outcomes: [{ outcome_id: 'go_1' }], next_cursor: 'same' }), { status: 200 })) as typeof fetch;
    const c = new CommonsInstitutions({ relayUrl: 'https://relay.test', walletId: WALLET, apiKey: 'pvn_live_abc', apiSecret: 'pvns_' + 'x'.repeat(64), fetch: stuck, deviceStatementSource: null });
    const walk = async () => { for await (const _ of c.allOutcomes()) { void _; } };
    await expect(walk()).rejects.toThrow(/did not advance/);
  });
});

describe("contest statements follow the relay's rule (2,000 code points after trimming)", () => {
  const emoji = '\u{1F600}';
  it('2,000 emoji (4,000 UTF-16 units) are accepted and sent trimmed', async () => {
    const r = relay(1);
    await r.c.contestOutcome('go_001', `  ${emoji.repeat(2000)}  `);
    expect(r.posts).toEqual([{ url: `/v1/agent/wallet/${WALLET}/outcomes/go_001/contest`, body: { statement: emoji.repeat(2000) } }]);
  });

  it('RED: 2,001 letters and 2,001 emoji are refused before anything is sent', async () => {
    const r = relay(1);
    await expect(r.c.contestOutcome('go_001', 'a'.repeat(2001))).rejects.toBeInstanceOf(ProvianValidationError);
    await expect(r.c.contestOutcome('go_001', emoji.repeat(2001))).rejects.toBeInstanceOf(ProvianValidationError);
    expect(r.posts).toHaveLength(0);
    // Control: 2,000 letters go.
    await r.c.contestOutcome('go_001', 'a'.repeat(2000));
    expect(r.posts).toHaveLength(1);
  });
});

