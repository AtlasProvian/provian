/**
 * Gates as witnesses: an outcome record is accepted only for a consumed presentation issued against
 * the gate's own verified challenge, inside its window, under the gate's key, from a gate that is not
 * the presenter's own domain, once per group. Every refusal has a RED control here.
 */
import crypto from 'crypto';
import type { Firestore, Transaction } from 'firebase-admin/firestore';
import { jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';

const sealed: Array<{ actionType: string; metadata: Record<string, unknown>; witnessClass?: string; walletId: string; agentId: string }> = [];
jest.mock('../agent-bank/pe-utils', () => ({
  generatePE: async (deps: { db: Firestore }, params: {
    actionType: string; metadata: Record<string, unknown>; witnessClass?: string; walletId: string; agentId: string;
    atomicEntityPrecondition?: (txn: Transaction, ctx: { prevHash: string }) => Promise<void>;
    atomicEntityWrite?: (txn: Transaction, peId: string, ctx: { prevHash: string; newHash: string; timestamp: number }) => void;
  }) => {
    const peId = `pe_test_${sealed.length + 1}`;
    await deps.db.runTransaction(async (txn) => {
      await params.atomicEntityPrecondition?.(txn, { prevHash: 'p' });
      params.atomicEntityWrite?.(txn, peId, { prevHash: 'p', newHash: 'n', timestamp: 0 });
    });
    sealed.push({ actionType: params.actionType, metadata: params.metadata, witnessClass: params.witnessClass, walletId: params.walletId, agentId: params.agentId });
    return { peId, peHash: 'n', prevHash: 'p' };
  },
}));

import { createFakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { canonicalJson } from '../presentation/disclosure-request';
import { presenterHandle, STANDING_HANDLE_SECRET_ENV } from '../standing-feed/handles';
import {
  acceptGateOutcome,
  contestGateOutcome,
  GateOutcomeError,
  GATE_OUTCOMES_COLLECTION,
  gatesInWindow,
  listGateOutcomes,
  readGateOutcomeStats,
  toPresenterFacingOutcome,
  type GateOutcomeKind,
  type StoredGateOutcome,
} from './outcome';
import { createAgentOutcomesRouter } from '../../routes/outcomes-agent';
import { forgePagesDomains, gateIsPresenterDomain, gateStaffId, gateStaffRows, GATE_STAFF_COLLECTION, resolvePresenterDomains } from './presenter-domains';

const GATE = 'gate.example.com';
const BURN = 'a'.repeat(64);
const NOW_S = 1_800_000_000;
const NOW = NOW_S * 1000;
const SECRET = '34'.repeat(32);
const gateKeys = crypto.generateKeyPairSync('ed25519');
const gateJwk = { ...(gateKeys.publicKey.export({ format: 'jwk' }) as { kty: string; crv: string; x: string }), kid: 'gate-1' };
const otherKeys = crypto.generateKeyPairSync('ed25519');

function sign(fields: Record<string, unknown>, key: crypto.KeyObject = gateKeys.privateKey): Record<string, unknown> {
  const unsigned = { v: 1, kind: 'provian-gate-outcome', gate: GATE, kid: 'gate-1', presentation_id: BURN, outcome: 'completed', occurred_at: NOW_S - 60, ...fields };
  const sig = crypto.sign(null, Buffer.from(`provian-gate-outcome-v1\n${canonicalJson(unsigned)}`, 'utf8'), key).toString('base64url');
  return { ...unsigned, sig };
}

function world(overrides: { presentation?: Record<string, unknown>; consumed?: boolean } = {}) {
  const db = createFakeFirestore();
  db.store.set(`commons_presentations/${BURN}`, {
    presentation_id: 'jti-1', tier: 'reputation', wallet_id: 'wallet_aw_1', presenter_kind: 'agent',
    presenter_address: '0x' + '1'.repeat(40), audience: GATE, burn_id: BURN, issued_at: NOW_S - 3600, expires_at: NOW_S - 3300,
    requester_type: 'domain', requester_id: GATE, ...overrides.presentation,
  });
  if (overrides.consumed !== false) db.store.set(`burn_consumptions/${BURN}`, { burn_id: BURN, product: 'presentation', wallet_id: 'wallet_aw_1', ref: 'jti-1' });
  db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', rotation_count: 1, address: '0x' + '1'.repeat(40) });
  const deps = {
    db: db as unknown as Firestore,
    peBuffer: { enqueue: () => undefined } as never,
    recordPEAccrual: (async () => undefined) as never,
    fetchRequesterKeys: async () => [gateJwk],
    env: { [STANDING_HANDLE_SECRET_ENV]: SECRET },
  };
  return { db, deps };
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try { await p; return 'accepted'; } catch (e) { return e instanceof GateOutcomeError ? e.reason : `threw:${String(e)}`; }
}

beforeEach(() => { sealed.length = 0; });

describe('accepting a gate outcome', () => {
  it('a favorable outcome seals gate_outcome_favorable at relay_verified, records the row and the distinct gate', async () => {
    const { db, deps } = world();
    const r = await acceptGateOutcome(deps, sign({ detail_sha256: 'sha256:' + 'b'.repeat(64) }), NOW);
    expect(r).toMatchObject({ outcome_id: `${BURN}__favorable`, group: 'favorable', outcome: 'completed', gate: GATE });
    expect(sealed).toEqual([{ actionType: 'gate_outcome_favorable', witnessClass: 'relay_verified', walletId: 'wallet_aw_1', agentId: 'agent-ext',
      metadata: { gate_domain: GATE, outcome: 'completed', presentation_id: BURN, occurred_at: NOW_S - 60, detail_sha256: 'sha256:' + 'b'.repeat(64) } }]);
    expect(db.store.get(`${GATE_OUTCOMES_COLLECTION}/${BURN}__favorable`)).toMatchObject({ contested: false, presenter_wallet_id: 'wallet_aw_1', pe_id: 'pe_test_1' });
    const stats = await readGateOutcomeStats(db as unknown as Firestore, 'wallet_aw_1');
    expect(stats.favorable_gates).toBe(1);
    expect(gatesInWindow(stats.favorable_recent, NOW, 30)).toBe(1);
    // No feed event for a favorable outcome.
    expect([...db.store.keys()].some((k) => k.startsWith('standing_feed_events_v1/'))).toBe(false);
  });

  it('an adverse outcome seals gate_outcome_adverse and stages adverse_outcome under the current epoch handle', async () => {
    const { db, deps } = world();
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);
    expect(sealed[0].actionType).toBe('gate_outcome_adverse');
    const events = [...db.store.entries()].filter(([k]) => k.startsWith('standing_feed_events_v1/')).map(([, v]) => v);
    expect(events).toEqual([{ kind: 'adverse_outcome', handle: presenterHandle(Buffer.from(SECRET, 'hex'), 'wallet_aw_1', 1), at_ms: (NOW_S - 60) * 1000, sequenced: false }]);
    expect((await readGateOutcomeStats(db as unknown as Firestore, 'wallet_aw_1')).adverse_gates).toBe(1);
    // A favorable record for the same presentation is its own group (one of each).
    await acceptGateOutcome(deps, sign({ outcome: 'paid' }), NOW);
    expect(sealed.map((s) => s.actionType)).toEqual(['gate_outcome_adverse', 'gate_outcome_favorable']);
  });

  it('RED: each acceptance rule refuses with its named reason and seals nothing', async () => {
    const cases: Array<[string, () => Promise<string>]> = [
      ['outcome_malformed', async () => refusal(acceptGateOutcome(world().deps, { ...sign({}), extra: 1 }, NOW))],
      ['outcome_unknown_kind', async () => refusal(acceptGateOutcome(world().deps, sign({ outcome: 'great' as GateOutcomeKind }), NOW))],
      ['presentation_not_found', async () => refusal(acceptGateOutcome(world().deps, sign({ presentation_id: 'c'.repeat(64) }), NOW))],
      ['gate_not_requester', async () => refusal(acceptGateOutcome(world({ presentation: { requester_type: 'wallet', requester_id: 'w' } }).deps, sign({}), NOW))],
      ['gate_not_requester', async () => refusal(acceptGateOutcome(world({ presentation: { requester_type: undefined, requester_id: undefined } }).deps, sign({}), NOW))],
      ['gate_not_requester', async () => refusal(acceptGateOutcome(world({ presentation: { audience: 'other.example.com' } }).deps, sign({}), NOW))],
      ['presentation_not_consumed', async () => refusal(acceptGateOutcome(world({ consumed: false }).deps, sign({}), NOW))],
      ['outcome_outside_window', async () => refusal(acceptGateOutcome(world().deps, sign({ occurred_at: NOW_S - 7200 }), NOW))],
      ['outcome_outside_window', async () => refusal(acceptGateOutcome(world().deps, sign({ occurred_at: NOW_S - 3600 + 31 * 86400 }), NOW + 40 * 86400_000))],
      ['outcome_outside_window', async () => refusal(acceptGateOutcome(world().deps, sign({ occurred_at: NOW_S + 600 }), NOW))],
      ['outcome_bad_signature', async () => refusal(acceptGateOutcome(world().deps, sign({}, otherKeys.privateKey), NOW))],
      ['outcome_bad_signature', async () => refusal(acceptGateOutcome(world().deps, { ...sign({}), outcome: 'paid' }, NOW))],
      ['outcome_wrong_key', async () => refusal(acceptGateOutcome(world().deps, sign({ kid: 'gate-2' }), NOW))],
      ['requester_key_unreachable', async () => refusal(acceptGateOutcome({ ...world().deps, fetchRequesterKeys: async () => { throw new Error('down'); } }, sign({}), NOW))],
      ['gate_is_presenter', async () => refusal(acceptGateOutcome({ ...world().deps, presenterDomains: async () => ({ domains: new Set(['example.com']), unresolvable: false }) }, sign({}), NOW))],
      ['presenter_identity_unresolvable', async () => refusal(acceptGateOutcome({ ...world().deps, presenterDomains: async () => ({ domains: new Set(), unresolvable: true }) }, sign({}), NOW))],
    ];
    for (const [expected, run] of cases) expect(await run()).toBe(expected);
    expect(sealed).toHaveLength(0);
    // GREEN beside it: the same base record is accepted, then refused as a duplicate.
    const { deps } = world();
    expect(await refusal(acceptGateOutcome(deps, sign({}), NOW))).toBe('accepted');
    expect(await refusal(acceptGateOutcome(deps, sign({ outcome: 'paid' }), NOW))).toBe('outcome_already_recorded');
    expect(sealed).toHaveLength(1);
  });
});

describe('the presenter domain set', () => {
  it('forge logins name their pages domains; a gate under one is the presenter', async () => {
    expect(forgePagesDomains('Alice')).toEqual(['alice.github.io', 'alice.gitlab.io', 'alice.bitbucket.io']);
    expect(forgePagesDomains('bad login')).toEqual([]);
    const db = createFakeFirestore();
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', linked_human_user_id: 'user-1' });
    db.store.set('service_installs/i1', { user_id: 'user-1', forge_account_login: 'alice' });
    const set = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'agent', walletId: 'wallet_aw_1', actorId: 'agent-ext' });
    expect(set.unresolvable).toBe(false);
    expect(gateIsPresenterDomain('docs.alice.github.io', set.domains)).toBe(true);
    // RED: an unrelated gate, and a lookalike suffix, are not the presenter's.
    expect(gateIsPresenterDomain('bob.github.io', set.domains)).toBe(false);
    expect(gateIsPresenterDomain('xalice.github.io', set.domains)).toBe(false);
  });

  it('the linked human\'s other agents\' forge pages are the presenter\'s too', async () => {
    const db = createFakeFirestore();
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', linked_human_user_id: 'user-1' });
    db.store.set('agent_wallets/wallet_aw_2', { agent_id: 'agent-sib', linked_human_user_id: 'user-1' });
    db.store.set('service_installs/i2', { user_id: 'wallet_aw_2', forge_account_login: 'sibling' });
    const set = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'agent', walletId: 'wallet_aw_1', actorId: 'agent-ext' });
    expect(gateIsPresenterDomain('sibling.github.io', set.domains)).toBe(true);
    // RED: the same install under an agent of another person is not.
    db.store.set('agent_wallets/wallet_aw_2', { agent_id: 'agent-sib', linked_human_user_id: 'user-2' });
    const other = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'agent', walletId: 'wallet_aw_1', actorId: 'agent-ext' });
    expect(gateIsPresenterDomain('sibling.github.io', other.domains)).toBe(false);
  });

  it('a gate that named the linked human to approve for another agent is held by that person: excluded for all of the person\'s agents', async () => {
    const db = createFakeFirestore();
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', linked_human_user_id: 'user-1' });
    db.store.set('agent_wallets/wallet_aw_2', { agent_id: 'agent-sib', linked_human_user_id: 'user-1' });
    db.store.set('agent_wallets/wallet_aw_9', { agent_id: 'agent-far', linked_human_user_id: 'user-9' });
    // evil.example named user-1 as an approver for agent-far (not user-1's agent).
    for (const row of gateStaffRows({ gateDomain: 'Evil.Example', approvers: [{ user_id: 'user-1', wallet_id: 'w_user1' }], agentLinkedHumanUserId: 'user-9', nowMs: NOW })) {
      db.store.set(`${GATE_STAFF_COLLECTION}/${gateStaffId(row.gate_domain, row.user_id)}`, { ...row });
    }
    const mine = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'agent', walletId: 'wallet_aw_1', actorId: 'agent-ext' });
    const sibling = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'agent', walletId: 'wallet_aw_2', actorId: 'agent-sib' });
    const person = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'human', walletId: 'w_user1', actorId: 'user-1' });
    expect(gateIsPresenterDomain('evil.example', mine.domains)).toBe(true);
    expect(gateIsPresenterDomain('api.evil.example', sibling.domains)).toBe(true);
    expect(gateIsPresenterDomain('evil.example', person.domains)).toBe(true);
    // RED: the agent the gate asked about belongs to someone else; for that agent the gate is independent.
    const far = await resolvePresenterDomains(db as unknown as Firestore, { kind: 'agent', walletId: 'wallet_aw_9', actorId: 'agent-far' });
    expect(gateIsPresenterDomain('evil.example', far.domains)).toBe(false);
  });

  it('RED: a gate asking an agent\'s own linked human to approve that agent says nothing about who holds the gate', () => {
    expect(gateStaffRows({ gateDomain: 'shop.example', approvers: [{ user_id: 'user-1', wallet_id: 'w1' }], agentLinkedHumanUserId: 'user-1', nowMs: NOW })).toEqual([]);
    expect(gateStaffRows({ gateDomain: 'shop.example', approvers: [{ user_id: 'user-1', wallet_id: 'w1' }, { user_id: 'user-3', wallet_id: 'w3' }], agentLinkedHumanUserId: 'user-1', nowMs: NOW }))
      .toEqual([{ gate_domain: 'shop.example', user_id: 'user-3', wallet_id: 'w3', last_named_at_ms: NOW }]);
  });

  it('end to end: a favorable outcome from a gate the presenter\'s person approves for is refused gate_is_presenter', async () => {
    const { db, deps } = world();
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', rotation_count: 1, address: '0x' + '1'.repeat(40), linked_human_user_id: 'user-1' });
    expect(await refusal(acceptGateOutcome(deps, sign({}), NOW))).toBe('accepted');
    const { db: db2, deps: deps2 } = world();
    db2.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext', rotation_count: 1, address: '0x' + '1'.repeat(40), linked_human_user_id: 'user-1' });
    db2.store.set(`${GATE_STAFF_COLLECTION}/${gateStaffId(GATE, 'user-1')}`, { gate_domain: GATE, user_id: 'user-1', wallet_id: 'w1', last_named_at_ms: NOW });
    sealed.length = 0;
    expect(await refusal(acceptGateOutcome(deps2, sign({}), NOW))).toBe('gate_is_presenter');
    expect(sealed).toHaveLength(0);
  });
});

describe('contesting an outcome', () => {
  const presenter = { kind: 'agent' as const, walletId: 'wallet_aw_1', actorId: 'agent-ext', address: null };

  it('contests once with a stored statement and a record-only PE; it shows beside the outcome', async () => {
    const { db, deps } = world();
    await acceptGateOutcome(deps, sign({ outcome: 'harmful_output' }), NOW);
    const id = `${BURN}__adverse`;
    const r = await contestGateOutcome(deps, presenter, id, '  The output was quoted out of context.  ', NOW + 1000);
    expect(r.statement_sha256).toBe(`sha256:${crypto.createHash('sha256').update('The output was quoted out of context.').digest('hex')}`);
    expect(sealed[1]).toMatchObject({ actionType: 'gate_outcome_contested', metadata: { outcome_id: id, statement_sha256: r.statement_sha256 } });
    const page = await listGateOutcomes(db as unknown as Firestore, 'wallet_aw_1');
    expect(page.outcomes).toHaveLength(1);
    expect(page.outcomes[0]).toMatchObject({ contested: true, contest: { statement: 'The output was quoted out of context.' } });
  });

  it('RED: a second contest, a foreign presenter, an unknown id and an over-long statement are refused', async () => {
    const { deps } = world();
    await acceptGateOutcome(deps, sign({ outcome: 'violated_policy' }), NOW);
    const id = `${BURN}__adverse`;
    expect(await refusal(contestGateOutcome(deps, presenter, id, 'x'.repeat(2001)))).toBe('statement_invalid');
    expect(await refusal(contestGateOutcome(deps, presenter, id, '   '))).toBe('statement_invalid');
    expect(await refusal(contestGateOutcome(deps, { ...presenter, walletId: 'wallet_other' }, id, 'mine'))).toBe('outcome_not_found');
    expect(await refusal(contestGateOutcome(deps, presenter, 'nope', 'mine'))).toBe('outcome_not_found');
    expect(await refusal(contestGateOutcome(deps, presenter, id, 'first'))).toBe('accepted');
    expect(await refusal(contestGateOutcome(deps, presenter, id, 'second'))).toBe('outcome_already_contested');
    expect(sealed.filter((s) => s.actionType === 'gate_outcome_contested')).toHaveLength(1);
  });
});

// The phone keeps a row only with outcome_id, gate_domain and outcome as strings, group favorable|adverse
// and a numeric occurred_at; it reads a contest's words from contest_statement.
const phoneKeeps = (r: Record<string, unknown>): boolean =>
  typeof r.outcome_id === 'string' && typeof r.gate_domain === 'string' && typeof r.outcome === 'string'
  && (r.group === 'favorable' || r.group === 'adverse') && typeof r.occurred_at === 'number';

describe('the presenter-facing outcome row', () => {
  const stored = (contest: StoredGateOutcome['contest']): StoredGateOutcome => ({
    outcome_id: 'p__adverse', presentation_id: 'p', group: 'adverse', outcome: 'exceeded_scope', gate_domain: 'gate.example.com',
    kid: 'k1', occurred_at: 1797208290, detail_sha256: null, presenter_wallet_id: 'wallet_1', presenter_kind: 'human',
    pe_id: 'pe_1', recorded_at_ms: 1797208293149, contested: contest !== null, contest, record: {},
  } as unknown as StoredGateOutcome);

  it('carries the site as gate and gate_domain, and a contest statement as contest_statement', () => {
    const plain = toPresenterFacingOutcome(stored(null));
    expect(plain.gate).toBe('gate.example.com');
    expect(plain.gate_domain).toBe('gate.example.com');
    expect(phoneKeeps(plain)).toBe(true);
    expect('contest_statement' in plain).toBe(false);
    const contested = toPresenterFacingOutcome(stored({ statement: 'It stayed in scope.', statement_sha256: 'sha256:x', contested_at_ms: 1 } as StoredGateOutcome['contest']));
    expect(contested.contest_statement).toBe('It stayed in scope.');
  });

  it('RED control: a row without gate_domain is one the phone drops', () => {
    const { gate_domain: _dropped, ...withoutDomain } = toPresenterFacingOutcome(stored(null));
    expect(phoneKeeps(withoutDomain)).toBe(false);
  });
});

describe('filing and contesting an outcome through the relay routes', () => {
  it('a filed outcome lists in the shape the phone keeps; the contest lists with its statement', async () => {
    const { deps } = world();
    const auth = (req: express.Request, _res: unknown, next: () => void) => {
      req.agentWallet = { id: 'wallet_aw_1', agent_id: 'agent-ext', address: '0x' + '1'.repeat(40) } as never;
      next();
    };
    const app = express().use(express.json()).use('/v1/agent/wallet', createAgentOutcomesRouter({ ...deps, authenticateAgent: auth as never }));
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);

    const before = await request(app).get('/v1/agent/wallet/wallet_aw_1/outcomes');
    expect(before.status).toBe(200);
    expect(before.body.outcomes).toHaveLength(1);
    const row = before.body.outcomes[0] as Record<string, unknown>;
    expect(phoneKeeps(row)).toBe(true);
    expect(row).toMatchObject({ gate: GATE, gate_domain: GATE, outcome: 'exceeded_scope', group: 'adverse', contested: false });
    expect('contest_statement' in row).toBe(false);

    const contested = await request(app).post(`/v1/agent/wallet/wallet_aw_1/outcomes/${String(row.outcome_id)}/contest`).send({ statement: 'It stayed inside the approved scope.' });
    expect(contested.status).toBe(201);
    const after = await request(app).get('/v1/agent/wallet/wallet_aw_1/outcomes');
    const again = after.body.outcomes[0] as Record<string, unknown>;
    expect(phoneKeeps(again)).toBe(true);
    expect(again).toMatchObject({ contested: true, contest_statement: 'It stayed inside the approved scope.' });

    // RED: the same row without gate_domain is one the phone would drop.
    const { gate_domain: _d, ...withoutDomain } = again;
    expect(phoneKeeps(withoutDomain)).toBe(false);
  });
});
