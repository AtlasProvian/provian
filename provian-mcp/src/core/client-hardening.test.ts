/**
 * The local MCP on the shared gate wire, and device binding provisioned before anything is signed:
 *   - a request-bound presentation is not sent to the return address (its signed retry is its delivery);
 *   - the gate's answer reads as allow / block / received / repeat, with a one-line summary;
 *   - list_outcomes pages past the newest 50 with a cursor;
 *   - contest statements follow the relay's 2,000-code-point rule;
 *   - challenge links up to the shared size round-trip, one byte over is refused;
 *   - a device with no hardware key gets one before it presents, and a device with the hardware
 *     never presents unbound.
 * Each accepting case has the input that flips it beside it.
 */
import { createPrivateKey, sign as edSign } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callProvianTool, PROVIAN_TOOLS } from './tools';
import type { LocalDeviceKeyState, ToolContext } from './types';
import { challengeSigningString, parseChallengeEnvelope, type ChallengeEnvelope, type RequesterJwk } from './challenge';
import { challengeLink, parseChallengeLink, CHALLENGE_LINK_PREFIX, CHALLENGE_LINK_MAX_LEN } from './challenge-link';
import { CHALLENGE_ENVELOPE_MAX_BYTES, utf8ByteLength } from './gate-wire';

// The return address resolves to a public fixture address (the egress guard still checks it).
vi.mock('node:dns/promises', () => ({ lookup: vi.fn(async () => [{ address: '93.184.216.34', family: 4 }]) }));

const SEED = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const X = 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg';
const ME = '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5';
const NOW = 1790000100;
const KEYS: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: X, kid: 'k1' }];
const AUTH = { apiKey: 'pvn_live_' + 'a'.repeat(32), apiSecret: 'pvns_' + 'b'.repeat(64) };
const RETURN_URL = 'https://gate.example.com/gates/resource/decide';
const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(SEED, 'hex')]), format: 'der', type: 'pkcs8' });

function envelope(opts: { ret?: boolean; require?: { device_binding: true } } = {}): ChallengeEnvelope {
  const base = {
    v: 1, audience: 'gate.example.com', challenge: 'a'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain' as const, id: 'gate.example.com', kid: 'k1' },
    ...(opts.require ? { require: opts.require } : {}),
    ...(opts.ret ? { return: RETURN_URL } : {}),
  };
  const sig = edSign(null, Buffer.from(challengeSigningString({ ...base, presenter: undefined }), 'utf8'), priv).toString('base64url');
  return { ...base, sig };
}
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
interface Call { url: string; method: string; body: Record<string, unknown> | null }

function ctxWith(routes: (url: string, init?: RequestInit) => Response | null, over: Partial<ToolContext> = {}) {
  const calls: Call[] = [];
  const signed: string[] = [];
  const fetchImpl = (async (url: string, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? 'GET', body: init?.body ? JSON.parse(String(init.body)) as Record<string, unknown> : null });
    return routes(String(url), init) ?? json(500, { error: 'unexpected ' + String(url) });
  }) as unknown as typeof fetch;
  const ctx: ToolContext = {
    baseUrl: 'https://relay.test', fetchImpl, auth: AUTH, mode: 'local', fetchRequesterKeys: async () => KEYS,
    withLocalSovereignIdentity: (<T>(fn: (id: { address: string; walletId: string; pubkey: string; signEip191: (m: string) => string; signPop: (b: string) => string }) => T): T => fn({
      address: ME, walletId: 'wallet_aw_me', pubkey: 'ab'.repeat(64),
      signEip191: () => { throw new Error('unused'); }, signPop: (b) => { signed.push(b); return 'deadbeef'; },
    })) as ToolContext['withLocalSovereignIdentity'],
    hasDeviceStatementSource: () => false,
    ...over,
  };
  return { ctx, calls, signed };
}
const presentArgs = (env: ChallengeEnvelope, extra: Record<string, unknown> = {}) => ({ wallet_id: 'wallet_aw_me', burn_id: 'c'.repeat(64), challenge_envelope: env, tier: 'pe_fact', pe_facts: [], ...extra });
const resultOf = (r: { content: Array<{ text: string }> }): Record<string, unknown> => JSON.parse(r.content[0].text) as Record<string, unknown>;
const toReturn = (calls: Call[]) => calls.filter((c) => c.url === RETURN_URL);

beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'] }); vi.setSystemTime(NOW * 1000); });
afterEach(() => { vi.useRealTimers(); });

// ─── F01: a request-bound presentation is delivered by its signed retry ─────────────────────────

describe('present — the return address and a request key', () => {
  const jwk = { kty: 'OKP', crv: 'Ed25519', x: X };
  const routes = (gate: Response) => (url: string) => (url.endsWith('/present') ? json(200, { token: 'T' }) : url === RETURN_URL ? gate : null);

  it('with request_key_jwk the token is NOT posted to the return address', async () => {
    const { ctx, calls } = ctxWith(routes(json(200, { decision: 'allow' })));
    const out = resultOf(await callProvianTool('present', presentArgs(envelope({ ret: true }), { request_key_jwk: jwk }), ctx));
    expect(out.token).toBe('T');
    expect(out.delivery).toBeUndefined();
    expect(toReturn(calls)).toHaveLength(0);
  });

  it('RED: without a request key it is posted there on its own; deliver:true forces it for a request-bound one', async () => {
    const a = ctxWith(routes(json(200, { decision: 'allow' })));
    const plain = resultOf(await callProvianTool('present', presentArgs(envelope({ ret: true })), a.ctx));
    expect(toReturn(a.calls)).toHaveLength(1);
    expect(toReturn(a.calls)[0].body).toEqual({ token: 'T' });
    expect(plain.delivery).toMatchObject({ delivered: true, decision: 'allow', repeat: false });
    const b = ctxWith(routes(json(200, { decision: 'allow' })));
    await callProvianTool('present', presentArgs(envelope({ ret: true }), { request_key_jwk: jwk, deliver: true }), b.ctx);
    expect(toReturn(b.calls)).toHaveLength(1);
  });

  it('a decision-less answer is "received", never accepted; RED: a 403 in plain text is a refusal with its reason', async () => {
    const a = ctxWith(routes(new Response(null, { status: 204 })));
    const received = resultOf(await callProvianTool('present', presentArgs(envelope({ ret: true })), a.ctx));
    expect(received.delivery).toMatchObject({ delivered: true, status: 204, decision: 'received' });
    expect(String(received.delivery_summary)).toMatch(/received/);
    expect(String(received.delivery_summary)).toMatch(/not an acceptance/);
    expect(String(received.delivery_summary)).not.toMatch(/allowed/);
    const b = ctxWith(routes(new Response('Not admitted: too new', { status: 403 })));
    const refused = resultOf(await callProvianTool('present', presentArgs(envelope({ ret: true })), b.ctx));
    expect(refused.delivery).toMatchObject({ delivered: true, status: 403, decision: 'block', reasons: ['Not admitted: too new'] });
    expect(String(refused.delivery_summary)).toMatch(/refused: Not admitted: too new/);
    const c = ctxWith(routes(json(409, { decision: 'allow' })));
    const again = resultOf(await callProvianTool('present', presentArgs(envelope({ ret: true })), c.ctx));
    expect(again.delivery).toMatchObject({ decision: 'allow', repeat: true });
  });
});

// ─── F09: outcome lists are paged ───────────────────────────────────────────────────────────────

describe('list_outcomes pages past the newest 50', () => {
  const rows = Array.from({ length: 51 }, (_, i) => ({ outcome_id: `go_${String(51 - i).padStart(3, '0')}` }));
  const outcomes = (url: string) => {
    if (!url.includes('/outcomes')) return null;
    const u = new URL(url);
    const start = u.searchParams.get('cursor') ? Number(u.searchParams.get('cursor')!.slice(2)) : 0;
    return json(200, { outcomes: rows.slice(start, start + 50), next_cursor: start + 50 < rows.length ? `c:${start + 50}` : null });
  };

  it('page 1 returns 50 and next_cursor; the cursor reaches page 2 and the oldest outcome', async () => {
    const { ctx, calls } = ctxWith(outcomes);
    const first = resultOf(await callProvianTool('list_outcomes', { wallet_id: 'wallet_aw_me' }, ctx));
    expect((first.outcomes as unknown[]).length).toBe(50);
    expect(first.next_cursor).toBe('c:50');
    const second = resultOf(await callProvianTool('list_outcomes', { wallet_id: 'wallet_aw_me', cursor: first.next_cursor }, ctx));
    expect(second.outcomes).toEqual([{ outcome_id: 'go_001' }]);
    expect(second.next_cursor).toBeNull();
    expect(calls[1].url).toBe('https://relay.test/v1/agent/wallet/wallet_aw_me/outcomes?cursor=c%3A50');
  });

  it('RED: without the cursor only the newest 50 are ever seen', async () => {
    const { ctx } = ctxWith(outcomes);
    const again = resultOf(await callProvianTool('list_outcomes', { wallet_id: 'wallet_aw_me' }, ctx));
    expect((again.outcomes as Array<{ outcome_id: string }>).some((o) => o.outcome_id === 'go_001')).toBe(false);
  });

  it('the description says the list is paged, and no tool promises 4,000 characters', async () => {

    const list = PROVIAN_TOOLS.find((t) => t.name === 'list_outcomes');
    expect(list?.description).toMatch(/PAGED/);
    expect(JSON.stringify(list?.inputSchema)).toContain('cursor');
    expect(JSON.stringify(PROVIAN_TOOLS.map((t) => [t.description, t.inputSchema]))).not.toMatch(/4000 characters|4,000 characters/);
  });
});

// ─── F11: contest statements ────────────────────────────────────────────────────────────────────

describe('contest_outcome follows the relay rule (2,000 code points after trimming)', () => {
  const emoji = '\u{1F600}';
  const contest = (url: string) => (url.endsWith('/contest') ? json(201, { contested: true }) : null);
  it('2,000 emoji are accepted and sent', async () => {
    const { ctx, calls } = ctxWith(contest);
    const r = await callProvianTool('contest_outcome', { wallet_id: 'wallet_aw_me', outcome_id: 'go_1', statement: emoji.repeat(2000) }, ctx);
    expect(r.isError).not.toBe(true);
    expect(calls[0].body).toEqual({ statement: emoji.repeat(2000) });
  });
  it('RED: 2,001 letters and 2,001 emoji are refused with no relay call', async () => {
    const { ctx, calls } = ctxWith(contest);
    expect((await callProvianTool('contest_outcome', { wallet_id: 'wallet_aw_me', outcome_id: 'go_1', statement: 'a'.repeat(2001) }, ctx)).isError).toBe(true);
    expect((await callProvianTool('contest_outcome', { wallet_id: 'wallet_aw_me', outcome_id: 'go_1', statement: emoji.repeat(2001) }, ctx)).isError).toBe(true);
    expect(calls).toHaveLength(0);
  });
});

// ─── F13: challenge size ────────────────────────────────────────────────────────────────────────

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

describe('challenge links: every request accepted opens everywhere', () => {
  it('the 60-question unsigned request for gate.example.com round-trips link → parse', () => {
    const env = parseChallengeEnvelope({ audience: 'gate.example.com', challenge: 'b'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
      predicates: schemaFields().slice(0, 60).map((field) => ({ field, op: 'gte', threshold: 1 })) });
    expect(env).not.toBeNull();
    const link = challengeLink(env as ChallengeEnvelope);
    expect(link.length).toBeGreaterThan(4096);
    expect(parseChallengeLink(link)).toEqual(env);
  });
  it('the largest accepted envelope round-trips', () => {
    const env = envelopeOfSize(CHALLENGE_ENVELOPE_MAX_BYTES);
    expect(parseChallengeEnvelope(env)).toEqual(env);
    expect(parseChallengeLink(challengeLink(env))).toEqual(env);
  });
  it('RED: one byte over is refused by the parser and its link by the reader', () => {
    const env = envelopeOfSize(CHALLENGE_ENVELOPE_MAX_BYTES + 1);
    expect(parseChallengeEnvelope(env)).toBeNull();
    expect(parseChallengeLink(CHALLENGE_LINK_PREFIX + Buffer.from(JSON.stringify(env), 'utf8').toString('base64url'))).toBeNull();
    expect(() => challengeLink(env)).toThrow();
    expect(parseChallengeLink(CHALLENGE_LINK_PREFIX + 'A'.repeat(CHALLENGE_LINK_MAX_LEN))).toBeNull();
  });
});

// ─── Device binding provisioned locally, produced before anything is signed ─────────────────────

describe('present — local device binding is automatic with the hardware', () => {
  const presentOk = (url: string) => (url.endsWith('/v1/agent/wallet/wallet_aw_me/present') ? json(200, { token: 'T' }) : null);
  const statement = (binding: string) => ({ v: 1, device_id: 'dev_1', scheme: 'tpm_p256', binding_sha256: binding.length.toString(16).padStart(64, '0'), iat: NOW, signature: 'S' });

  it('no hardware key yet: the device gets one, then the presentation carries a statement made before the presenter signed', async () => {
    let provisioned = false;
    const order: string[] = [];
    const ensure = vi.fn(async (): Promise<LocalDeviceKeyState> => { provisioned = true; order.push('provision'); return { status: 'registered' }; });
    const { ctx, calls, signed } = ctxWith(presentOk, {
      ensureDeviceStatementKey: ensure,
      hasDeviceStatementSource: () => provisioned,
      produceDeviceStatement: (_w, binding) => { order.push(`statement:${signed.length}`); return statement(binding); },
    });
    const r = await callProvianTool('present', presentArgs(envelope()), ctx);
    expect(r.isError).not.toBe(true);
    expect(ensure).toHaveBeenCalledWith('wallet_aw_me');
    expect(order).toEqual(['provision', 'statement:0']); // the statement came before any signature
    expect(signed).toHaveLength(1);
    expect(calls[0].body?.device_statement).toMatchObject({ device_id: 'dev_1', scheme: 'tpm_p256' });
  });

  it('RED: the machine has the hardware but its key could not be registered → refused, nothing signed or sent', async () => {
    const { ctx, calls, signed } = ctxWith(presentOk, {
      ensureDeviceStatementKey: async () => ({ status: 'unavailable', reason: 'tpm_p256: http_503', hardware: true }),
      hasDeviceStatementSource: () => false,
    });
    const r = await callProvianTool('present', presentArgs(envelope({ require: { device_binding: true } })), ctx);
    expect(r.isError).toBe(true);
    expect(r.content[0].text).toMatch(/device_binding_unavailable[\s\S]*http_503/);
    expect(calls).toHaveLength(0);
    expect(signed).toHaveLength(0);
  });

  it('RED: a recorded key that cannot sign here is refused; control: no usable hardware presents unbound', async () => {
    const a = ctxWith(presentOk, { ensureDeviceStatementKey: async () => ({ status: 'present' }), hasDeviceStatementSource: () => false });
    expect((await callProvianTool('present', presentArgs(envelope({ require: { device_binding: true } })), a.ctx)).isError).toBe(true);
    expect(a.signed).toHaveLength(0);
    const b = ctxWith(presentOk, { ensureDeviceStatementKey: async () => ({ status: 'unavailable', reason: 'no TPM', hardware: false }), hasDeviceStatementSource: () => false });
    const ok = await callProvianTool('present', presentArgs(envelope()), b.ctx);
    expect(ok.isError).not.toBe(true);
    expect(b.calls[0].body?.device_statement).toBeUndefined();
  });

  it('pre-signed fields presented from a machine with the hardware also carry its statement; RED: a failing signer refuses', async () => {
    const pre = { agent_address: ME, iat: NOW, exp: NOW + 300, jti: 'pres_1', pop_signature: 'aa', pop_pubkey: 'bb'.repeat(64) };
    const produced: string[] = [];
    const a = ctxWith(presentOk, { hasDeviceStatementSource: () => true, produceDeviceStatement: (_w, b) => { produced.push(b); return statement(b); } });
    expect((await callProvianTool('present', presentArgs(envelope(), pre), a.ctx)).isError).not.toBe(true);
    expect(produced[0]).toContain('jti=pres_1');
    expect(a.calls[0].body?.device_statement).toBeDefined();
    const b = ctxWith(presentOk, { hasDeviceStatementSource: () => true, produceDeviceStatement: () => { throw new Error('locked'); } });
    expect((await callProvianTool('present', presentArgs(envelope(), pre), b.ctx)).isError).not.toBe(true);
    expect(b.calls[0].body?.device_statement).toBeUndefined();
    expect((await callProvianTool('present', presentArgs(envelope({ require: { device_binding: true } }), pre), b.ctx)).isError).toBe(true);
    expect(b.calls).toHaveLength(1);
  });

  it('preflights the final required statement without submitting the burn', async () => {
    const urlOk = (url: string) => url.endsWith('/present/preflight') ? json(200, { ok: true }) : null;
    const local = ctxWith(urlOk, { hasDeviceStatementSource: () => true, produceDeviceStatement: (_w, b) => statement(b) });
    const env = envelope({ require: { device_binding: true } });
    const burn = { preflight: true, burn_tx_hash: '0x' + 'b'.repeat(64), burn_amount_atomic: '15000000000000000000' };
    const { burn_id: _recordedBurn, ...presentation } = presentArgs(env);
    const args = { ...presentation, ...burn };
    const prepared = await callProvianTool('present', args, local.ctx);
    expect(prepared.isError).not.toBe(true);
    expect(JSON.parse(prepared.content[0].text)).toMatchObject({ ready: true, device_bound: true });
    expect(local.calls).toHaveLength(1);
    expect(local.calls[0].body?.burn).toBeUndefined();
    expect(local.calls[0].body?.device_statement).toBeDefined();

    const failing = ctxWith(urlOk, { hasDeviceStatementSource: () => true, produceDeviceStatement: () => null });
    const refusal = await callProvianTool('present', args, failing.ctx);
    expect(refusal.isError).toBe(true);
    expect(failing.calls).toHaveLength(0);
  });

  it('hosted mode never provisions: callers supply the statement', async () => {
    const ensure = vi.fn(async (): Promise<LocalDeviceKeyState> => ({ status: 'registered' }));
    const { ctx } = ctxWith(presentOk, { mode: 'remote', withLocalSovereignIdentity: undefined, ensureDeviceStatementKey: ensure });
    const pre = { agent_address: ME, iat: NOW, exp: NOW + 300, jti: 'pres_1', pop_signature: 'aa', pop_pubkey: 'bb'.repeat(64) };
    expect((await callProvianTool('present', presentArgs(envelope(), pre), ctx)).isError).not.toBe(true);
    expect(ensure).not.toHaveBeenCalled();
  });
});
