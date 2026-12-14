/**
 * CLI on the shared gate wire: outcome lists past the first page (--cursor, --all), contest
 * statements under the relay's rule, the gate's answer said plainly (received is never accepted),
 * and a request-bound presentation left to its signed retry instead of the return address. Each
 * accepting case has the input that flips it beside it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import crypto from 'crypto';
import {
  CommonsInstitutions,
  deriveAddressFromPrivateKey,
  generateRequestKey,
  generateRequesterKey,
  requesterWellKnownDocument,
  signDomainChallenge,
  type CommonsInstitutionsConfig,
  type FetchRequesterKeys,
  type PresentationDelivery,
} from '@provian/agent-sdk';
import { cmdPresent, cmdRespond, deliverySummary, type PresentationCliDeps } from './presentation-commands';
import { cmdContestOutcome, cmdOutcomes } from './commons-institutions-commands';

const AGENT_KEY = 'a'.repeat(64);
const MY_ADDR = deriveAddressFromPrivateKey(AGENT_KEY).toLowerCase();
const DOMAIN = 'gate.example.com';
const RETURN_URL = 'https://gate.example.com/gates/x/decide';
const ENV_KEYS = ['PROVIAN_API_KEY', 'PROVIAN_API_SECRET', 'PROVIAN_AGENT_WALLET_ID', 'PROVIAN_RELAY_URL', 'PROVIAN_AGENT_PRIVATE_KEY'];
let saved: Record<string, string | undefined> = {};
beforeEach(() => {
  saved = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));
  process.env.PROVIAN_API_KEY = 'pvn_live_test';
  process.env.PROVIAN_API_SECRET = 'pvns_test';
  process.env.PROVIAN_AGENT_WALLET_ID = 'wallet_aw_me';
  process.env.PROVIAN_RELAY_URL = 'https://relay.invalid';
  process.env.PROVIAN_AGENT_PRIVATE_KEY = AGENT_KEY;
});
afterEach(() => {
  for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

// ─── outcomes and contests ──────────────────────────────────────────────────────────────────────

function stubOutcomes(total: number) {
  const rows = Array.from({ length: total }, (_, i) => ({ outcome_id: `go_${String(total - i).padStart(3, '0')}` }));
  const calls: Array<{ url: string; method: string; body: unknown }> = [];
  vi.stubGlobal('fetch', vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = new URL(String(input));
    calls.push({ url: url.pathname + url.search, method: String(init?.method ?? 'GET'), body: init?.body ? JSON.parse(String(init.body)) : undefined });
    if (init?.method === 'POST') return new Response(JSON.stringify({ contested: true }), { status: 201 });
    const start = url.searchParams.get('cursor') ? Number(url.searchParams.get('cursor')!.slice(2)) : 0;
    return new Response(JSON.stringify({ outcomes: rows.slice(start, start + 50), next_cursor: start + 50 < rows.length ? `c:${start + 50}` : null }), { status: 200 });
  }));
  return calls;
}

describe('provian outcomes pages past the newest 50', () => {
  it('--cursor reads page 2 (the oldest outcome); --all reads all 51', async () => {
    const calls = stubOutcomes(51);
    const first = await cmdOutcomes({}) as { outcomes: unknown[]; next_cursor: string | null };
    expect(first.outcomes).toHaveLength(50);
    expect(first.next_cursor).toBe('c:50');
    const second = await cmdOutcomes({ cursor: 'c:50' }) as { outcomes: Array<{ outcome_id: string }>; next_cursor: string | null };
    expect(second).toEqual({ outcomes: [{ outcome_id: 'go_001' }], next_cursor: null });
    expect(calls[1].url).toBe('/v1/agent/wallet/wallet_aw_me/outcomes?cursor=c%3A50');
    const all = await cmdOutcomes({ all: true }) as { outcomes: Array<{ outcome_id: string }>; next_cursor: string | null };
    expect(all.outcomes).toHaveLength(51);
    expect(all.outcomes.at(-1)).toEqual({ outcome_id: 'go_001' });
  });

  it('RED: without --cursor or --all only the newest 50 are seen; a bare --cursor, or --cursor with --all, is refused before any request', async () => {
    const calls = stubOutcomes(51);
    const first = await cmdOutcomes({}) as { outcomes: Array<{ outcome_id: string }> };
    expect(first.outcomes.some((o) => o.outcome_id === 'go_001')).toBe(false);
    const before = calls.length;
    expect(JSON.stringify(await cmdOutcomes({ cursor: true }))).toMatch(/Usage: provian outcomes/);
    expect(JSON.stringify(await cmdOutcomes({ all: true, cursor: 'c:50' }))).toMatch(/drop --cursor/);
    expect(calls).toHaveLength(before);
  });
});

describe("provian contest-outcome follows the relay's rule", () => {
  const emoji = '\u{1F600}';
  it('2,000 emoji go to the relay', async () => {
    const calls = stubOutcomes(1);
    expect(await cmdContestOutcome({ outcome: 'go_001', statement: emoji.repeat(2000) })).toEqual({ contested: true });
    expect(calls[0].body).toEqual({ statement: emoji.repeat(2000) });
  });
  it('RED: 2,001 letters or 2,001 emoji are refused before any request', async () => {
    const calls = stubOutcomes(1);
    expect(JSON.stringify(await cmdContestOutcome({ outcome: 'go_001', statement: 'a'.repeat(2001) }))).toMatch(/1 to 2000 characters/);
    expect(JSON.stringify(await cmdContestOutcome({ outcome: 'go_001', statement: emoji.repeat(2001) }))).toMatch(/1 to 2000 characters/);
    expect(calls).toHaveLength(0);
  });
});

// ─── the return address ─────────────────────────────────────────────────────────────────────────

const requesterKey = generateRequesterKey({ kid: 'k1' });
const fetchRequesterKeys: FetchRequesterKeys = async () => requesterWellKnownDocument([requesterKey.publicJwk]).keys;
function returnChallenge() {
  const now = Math.floor(Date.now() / 1000);
  return signDomainChallenge({
    domain: DOMAIN, kid: 'k1', privateKeyPem: requesterKey.privateKeyPem, challenge: crypto.randomBytes(32).toString('hex'),
    issuedAt: now, expiresAt: now + 900, presenter: MY_ADDR, return: RETURN_URL,
  });
}
/** One fetch for the relay and the gate's return address; the gate answers with `gate`. */
function harness(gate: () => Response) {
  const toReturn: string[] = [];
  const logs: string[] = [];
  const fetchFn = vi.fn(async (input: unknown, init?: RequestInit) => {
    const url = String(input);
    if (url === RETURN_URL) { toReturn.push(String(init?.body)); return gate(); }
    if (url.endsWith('/present/preflight')) return new Response('{"ok":true}', { status: 200 });
    return new Response('{}', { status: 500 });
  }) as unknown as typeof fetch;
  const makeInstitutions = (cfg: CommonsInstitutionsConfig): CommonsInstitutions => {
    const bank = new CommonsInstitutions({ ...cfg, fetch: fetchFn, deviceStatementSource: null });
    vi.spyOn(bank, 'sendBurn').mockImplementation((async (p: { amountAtomic: string | bigint }) => ({ burnId: 'burn_1', txHash: '0xtx', amountAtomic: String(p.amountAtomic), chain: 'base' as const })) as unknown as CommonsInstitutions['sendBurn']);
    vi.spyOn(bank, 'present').mockImplementation((async () => ({ tier: 'pe_fact' as const, presentation: {}, token: 'tok_1' })) as unknown as CommonsInstitutions['present']);
    vi.spyOn(bank, 'presentationFloorAtomic').mockResolvedValue(15n * 10n ** 18n);
    return bank;
  };
  const deps: Partial<PresentationCliDeps> = { log: (l: string) => { logs.push(l); }, isInteractive: () => false, fetchRequesterKeys, makeInstitutions, fetchFn, requestKey: () => generateRequestKey() };
  return { deps, toReturn, logs };
}
const respondFlags = { 'rpc-url': 'https://rpc.invalid', tier: 'reputation', yes: true } as Record<string, string | boolean>;

describe('respond / present and the return address', () => {
  it('--request-key: the token is NOT sent to the return address (its signed retry delivers it)', async () => {
    const h = harness(() => new Response('{"decision":"allow"}', { status: 200 }));
    const r = await cmdRespond({ ...respondFlags, 'challenge-json': JSON.stringify(returnChallenge()), 'request-key': true }, {}, h.deps);
    expect(r).toMatchObject({ status: 'ok', token: 'tok_1' });
    expect((r as Record<string, unknown>).delivery).toBeUndefined();
    expect(h.toReturn).toHaveLength(0);
    const p = await cmdPresent({ 'burn-id': 'b'.repeat(64), 'challenge-json': JSON.stringify(returnChallenge()), tier: 'reputation', 'request-key': true }, {}, h.deps);
    expect(p).toMatchObject({ status: 'ok' });
    expect(h.toReturn).toHaveLength(0);
  });

  it('RED: without --request-key it is sent there; --deliver sends a request-bound one too', async () => {
    const h = harness(() => new Response('{"decision":"allow"}', { status: 200 }));
    await cmdRespond({ ...respondFlags, 'challenge-json': JSON.stringify(returnChallenge()) }, {}, h.deps);
    expect(h.toReturn).toHaveLength(1);
    await cmdRespond({ ...respondFlags, 'challenge-json': JSON.stringify(returnChallenge()), 'request-key': true, deliver: true }, {}, h.deps);
    await cmdPresent({ 'burn-id': 'b'.repeat(64), 'challenge-json': JSON.stringify(returnChallenge()), tier: 'reputation', 'request-key': true, deliver: true }, {}, h.deps);
    expect(h.toReturn).toHaveLength(3);
  });

  it('a 204 prints "received", never acceptance; RED: a named allow prints allowed', async () => {
    const h = harness(() => new Response(null, { status: 204 }));
    const r = await cmdRespond({ ...respondFlags, 'challenge-json': JSON.stringify(returnChallenge()) }, {}, h.deps) as Record<string, unknown>;
    expect(r.delivery).toMatchObject({ delivered: true, decision: 'received' });
    expect(String(r.delivery_summary)).toMatch(/received[\s\S]*not an acceptance/);
    expect(h.logs.some((l) => /received/.test(l))).toBe(true);
    const ok = harness(() => new Response('{"decision":"allow"}', { status: 200 }));
    const a = await cmdRespond({ ...respondFlags, 'challenge-json': JSON.stringify(returnChallenge()) }, {}, ok.deps) as Record<string, unknown>;
    expect(String(a.delivery_summary)).toMatch(/: allowed/);
  });
});

describe('deliverySummary', () => {
  const at = { url: RETURN_URL, status: 200, answer: null, reasons: [] as string[], repeat: false };
  it('says received for a decision-less answer, and the decision and reasons otherwise', () => {
    expect(deliverySummary({ delivered: true, ...at, decision: 'received' } as PresentationDelivery)).toMatch(/received.*not an acceptance/);
    expect(deliverySummary({ delivered: true, ...at, decision: 'received' } as PresentationDelivery)).not.toMatch(/allowed/);
    expect(deliverySummary({ delivered: true, ...at, decision: 'allow' } as PresentationDelivery)).toMatch(/allowed$/);
    expect(deliverySummary({ delivered: true, ...at, status: 403, decision: 'block', reasons: ['too new'] } as PresentationDelivery)).toMatch(/refused: too new$/);
    expect(deliverySummary({ delivered: true, ...at, status: 409, decision: 'allow', repeat: true } as PresentationDelivery)).toMatch(/earlier answer/);
    expect(deliverySummary({ delivered: false, url: RETURN_URL, error: 'deadline_exceeded' })).toMatch(/Not delivered.*deadline_exceeded/);
  });
});
