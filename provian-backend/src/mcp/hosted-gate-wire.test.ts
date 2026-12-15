/**
 * The HOSTED MCP core (mirrored into the relay from @provian/mcp) on the shared gate wire: challenge
 * links up to the shared size round-trip, the gate's answer reads the same way, outcome lists page
 * with a cursor, contest statements follow the relay's rule, and the hosted endpoint never
 * provisions a device (its callers supply the statement). Each accepting case has the input that
 * flips it beside it.
 */
import * as fs from 'fs';
import * as path from 'path';
import { challengeLink, parseChallengeLink, deliverPresentation, CHALLENGE_LINK_PREFIX, CHALLENGE_LINK_MAX_LEN } from './core/challenge-link';
import { parseChallengeEnvelope, type ChallengeEnvelope } from './core/challenge';
import { CHALLENGE_ENVELOPE_MAX_BYTES, utf8ByteLength } from './core/gate-wire';
import { callProvianTool, PROVIAN_TOOLS } from './core/tools';
import type { ToolContext } from './core/types';

function schemaFields(): string[] {
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'provian-agent-sdk', 'schema', 'pe-schema.json'), 'utf8')) as unknown;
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

function envelopeOfSize(bytes: number): ChallengeEnvelope {
  const base = { audience: 'gate.example.com', challenge: 'a'.repeat(64), sig: '' };
  const env = { ...base, sig: 'x'.repeat(bytes - utf8ByteLength(JSON.stringify(base))) };
  expect(utf8ByteLength(JSON.stringify(env))).toBe(bytes);
  return env as unknown as ChallengeEnvelope;
}

describe('hosted MCP: challenge links', () => {
  it('the 60-question unsigned request for gate.example.com round-trips link → parse', () => {
    const fields = schemaFields().slice(0, 60);
    expect(fields).toHaveLength(60);
    const env = parseChallengeEnvelope({ audience: 'gate.example.com', challenge: 'b'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
      predicates: fields.map((field) => ({ field, op: 'gte', threshold: 1 })) });
    expect(env).not.toBeNull();
    const link = challengeLink(env as ChallengeEnvelope);
    expect(link.length).toBeGreaterThan(4096);
    expect(parseChallengeLink(link)).toEqual(env);
  });

  it('the largest envelope the parser accepts round-trips', () => {
    const env = envelopeOfSize(CHALLENGE_ENVELOPE_MAX_BYTES);
    expect(parseChallengeEnvelope(env)).toEqual(env);
    const link = challengeLink(env);
    expect(link.length).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
    expect(parseChallengeLink(link)).toEqual(env);
  });

  it('RED: one byte over is refused by the parser and its link by the reader', () => {
    const env = envelopeOfSize(CHALLENGE_ENVELOPE_MAX_BYTES + 1);
    expect(parseChallengeEnvelope(env)).toBeNull();
    expect(parseChallengeLink(CHALLENGE_LINK_PREFIX + Buffer.from(JSON.stringify(env), 'utf8').toString('base64url'))).toBeNull();
    expect(() => challengeLink(env)).toThrow();
  });
});

describe("hosted MCP: the gate's answer", () => {
  // Delivery reads only the envelope's structure (the presenter verified its signature before the
  // burn), so a structurally signed domain envelope with a return address stands in here.
  const signed = {
    v: 1, audience: 'gate.example.com', challenge: 'c'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' }, return: 'https://gate.example.com/decide', sig: 's'.repeat(86),
  } as unknown as ChallengeEnvelope;
  const publicIp = async (): Promise<string[]> => ['93.184.216.34'];
  const answering = (status: number, body: string | null) => (async () => new Response(body, { status })) as unknown as typeof fetch;

  it('a 204 is received (never acceptance); RED: a named allow is allow', async () => {
    expect(await deliverPresentation(signed, 't', { fetchFn: answering(204, null), resolveHost: publicIp })).toMatchObject({ delivered: true, decision: 'received' });
    expect(await deliverPresentation(signed, 't', { fetchFn: answering(200, '{"decision":"allow"}'), resolveHost: publicIp })).toMatchObject({ delivered: true, decision: 'allow' });
  });

  it('a plain-text 403 is a refusal; RED: a plain-text 500 is not delivered', async () => {
    expect(await deliverPresentation(signed, 't', { fetchFn: answering(403, 'no'), resolveHost: publicIp })).toMatchObject({ delivered: true, decision: 'block', reasons: ['no'] });
    expect(await deliverPresentation(signed, 't', { fetchFn: answering(500, 'no'), resolveHost: publicIp })).toMatchObject({ delivered: false, error: 'http_500' });
  });
});

describe('hosted MCP: outcomes, contests and device binding', () => {
  const AUTH = { apiKey: 'pvn_live_' + 'a'.repeat(32), apiSecret: 'pvns_' + 'b'.repeat(64) };
  function ctxWith(route: (url: string) => Response): { ctx: ToolContext; urls: string[] } {
    const urls: string[] = [];
    const fetchImpl = (async (url: string) => { urls.push(String(url)); return route(String(url)); }) as unknown as typeof fetch;
    return { ctx: { baseUrl: 'https://relay.test', fetchImpl, auth: AUTH, mode: 'remote' }, urls };
  }
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

  it('list_outcomes passes the cursor and returns next_cursor; RED: without it the first page only', async () => {
    const rows = Array.from({ length: 51 }, (_, i) => ({ outcome_id: `go_${51 - i}` }));
    const { ctx, urls } = ctxWith((u) => {
      const cur = new URL(u).searchParams.get('cursor');
      return cur ? json(200, { outcomes: rows.slice(50), next_cursor: null }) : json(200, { outcomes: rows.slice(0, 50), next_cursor: 'p2' });
    });
    const first = JSON.parse((await callProvianTool('list_outcomes', { wallet_id: 'wallet_aw_me' }, ctx)).content[0].text) as { outcomes: unknown[]; next_cursor: string | null };
    expect(first.outcomes).toHaveLength(50);
    expect(first.next_cursor).toBe('p2');
    expect(JSON.stringify(first.outcomes)).not.toContain('"go_1"');
    const second = JSON.parse((await callProvianTool('list_outcomes', { wallet_id: 'wallet_aw_me', cursor: 'p2' }, ctx)).content[0].text) as { outcomes: Array<{ outcome_id: string }> };
    expect(second.outcomes).toEqual([{ outcome_id: 'go_1' }]);
    expect(urls[1]).toBe('https://relay.test/v1/agent/wallet/wallet_aw_me/outcomes?cursor=p2');
  });

  it('contest_outcome: 2,000 emoji go; RED: 2,001 letters or 2,001 emoji are refused with no relay call', async () => {
    const emoji = '\u{1F600}';
    const { ctx, urls } = ctxWith(() => json(201, { contested: true }));
    expect((await callProvianTool('contest_outcome', { wallet_id: 'wallet_aw_me', outcome_id: 'go_1', statement: emoji.repeat(2000) }, ctx)).isError).not.toBe(true);
    expect(urls).toHaveLength(1);
    expect((await callProvianTool('contest_outcome', { wallet_id: 'wallet_aw_me', outcome_id: 'go_1', statement: 'a'.repeat(2001) }, ctx)).isError).toBe(true);
    expect((await callProvianTool('contest_outcome', { wallet_id: 'wallet_aw_me', outcome_id: 'go_1', statement: emoji.repeat(2001) }, ctx)).isError).toBe(true);
    expect(urls).toHaveLength(1);
  });

  it('the present tool tells hosted callers to attach a device statement and notes unbound fallback when optional', () => {
    const present = PROVIAN_TOOLS.find((t) => t.name === 'present');
    const ds = JSON.stringify((present?.inputSchema as { properties?: Record<string, unknown> }).properties?.device_statement);
    expect(ds).toMatch(/Hosted callers attach a statement made on the calling device/);
    expect(ds).toMatch(/Local stdio attempts it automatically/);
    expect(ds).toMatch(/binding is optional.*unbound/);
  });
});
