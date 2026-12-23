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
    // The meter commit that counts the act creates its priced row (its act key) by its PE id.
    await deps.db.collection('meter_act_keys_v1').doc(peId).set({ relay_pe_id: peId, row: { pe_id: peId, action_type: params.actionType } });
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
  listGateOutcomes,
  applyGateOutcomeToPair,
  gateOutcomePairDocId,
  GATE_OUTCOME_PAIRS_COLLECTION,
  GATE_OUTCOME_STATS_COLLECTION,
  GATE_OUTCOME_WINDOWS_VERSION,
  readGateOutcomeCounts,
  readGateOutcomeStats,
  toPresenterFacingOutcome,
  withdrawGateOutcome,
  type GateOutcomeKind,
  type StoredGateOutcome,
} from './outcome';
import { createGateOutcomesRouter } from '../../routes/gate-outcomes';
import { applyActorStatsBump, deriveCompositionSignals, emptyActorStats, utcDayKey, standingDecisionNeedsEnvelope, type ActorStatsBump } from '../pvt/actor-stats';
import { createAgentOutcomesRouter } from '../../routes/outcomes-agent';
import { createWalletOutcomesRouter } from '../../routes/outcomes-wallet';
import { decodeKeysetCursor, encodeKeysetCursor } from '../pagination/keyset-cursor';
import { CONTEST_STATEMENT_MAX_CODE_POINTS } from '../presentation/gate-wire';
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
    expect((await readGateOutcomeCounts(db as unknown as Firestore, 'wallet_aw_1', NOW)).favorable_windows[30]).toBe(1);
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

// =============================================================================
// Withdrawal: the filing gate cancels its own adverse outcome.
// =============================================================================

function signWithdrawal(fields: Record<string, unknown>, key: crypto.KeyObject = gateKeys.privateKey): Record<string, unknown> {
  const unsigned = { v: 1, kind: 'provian-gate-outcome-withdrawal', gate: GATE, kid: 'gate-1', outcome_id: `${BURN}__adverse`, withdrawn_at: NOW_S + 100, ...fields };
  const sig = crypto.sign(null, Buffer.from(`provian-gate-outcome-withdrawal-v1\n${canonicalJson(unsigned)}`, 'utf8'), key).toString('base64url');
  return { ...unsigned, sig };
}

describe('a gate withdrawing its own adverse outcome', () => {
  const presenter = { kind: 'agent' as const, walletId: 'wallet_aw_1', actorId: 'agent-ext', address: null };

  it('through the relay route: seals gate_outcome_withdrawn, marks it withdrawn in the list, clears the gate counters, stages outcome_withdrawn', async () => {
    const { db, deps } = world();
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);
    const id = `${BURN}__adverse`;
    const app = express().use(express.json()).use('/v1/gates', createGateOutcomesRouter({ ...deps, fetchRequesterKeys: async () => [gateJwk] }));
    const clock = jest.spyOn(Date, 'now').mockReturnValue(NOW + 100_000); // the route reads the real clock
    const res = await request(app).post('/v1/gates/outcomes/withdraw').send(signWithdrawal({}));
    clock.mockRestore();
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ withdrawn: true, outcome_id: id, gate: GATE, pe_id: 'pe_test_2' });
    expect(sealed[1]).toMatchObject({
      actionType: 'gate_outcome_withdrawn', witnessClass: 'relay_verified', walletId: 'wallet_aw_1', agentId: 'agent-ext',
      metadata: { outcome_id: id, gate_domain: GATE, outcome: 'exceeded_scope', withdrawn_pe_id: 'pe_test_1', withdrawn_action_type: 'gate_outcome_adverse', withdrawn_day: utcDayKey(NOW) },
    });
    expect(db.store.get(`${GATE_OUTCOMES_COLLECTION}/${id}`)).toMatchObject({ withdrawn: true, withdrawal: { pe_id: 'pe_test_2' } });
    // The presenter still sees it, marked withdrawn (it counts nowhere).
    const listed = (await listGateOutcomes(db as unknown as Firestore, 'wallet_aw_1')).outcomes;
    expect(listed).toHaveLength(1);
    expect(toPresenterFacingOutcome(listed[0]!)).toMatchObject({ withdrawn: true, withdrawn_at: expect.any(Number) });
    const stats = await readGateOutcomeStats(db as unknown as Firestore, 'wallet_aw_1');
    expect(stats.adverse_gates).toBe(0);
    expect((await readGateOutcomeCounts(db as unknown as Firestore, 'wallet_aw_1', NOW + 100_000)).adverse_windows).toEqual({ 30: 0, 90: 0, 365: 0 });
    expect([...db.store.keys()].some((k) => k.startsWith('gate_outcome_pairs_v1/') && k.includes('__adverse__'))).toBe(false);
    const kinds = [...db.store.entries()].filter(([k]) => k.startsWith('standing_feed_events_v1/')).map(([, v]) => (v as { kind: string }).kind).sort();
    expect(kinds).toEqual(['adverse_outcome', 'outcome_withdrawn']);
    // Withdrawn for good: no contest, no second withdrawal, no re-filing.
    expect(await refusal(contestGateOutcome(deps, presenter, id, 'mine'))).toBe('outcome_withdrawn');
    expect(await refusal(withdrawGateOutcome(deps, signWithdrawal({}), NOW + 200_000))).toBe('outcome_already_withdrawn');
    expect(await refusal(acceptGateOutcome(deps, sign({ outcome: 'harmful_output' }), NOW + 300_000))).toBe('outcome_already_recorded');
  });

  it('RED: each withdrawal rule refuses with its named reason and seals nothing', async () => {
    const filed = async (outcome: GateOutcomeKind = 'violated_policy') => { const w = world(); await acceptGateOutcome(w.deps, sign({ outcome }), NOW); sealed.length = 0; return w.deps; };
    const at = NOW + 200_000;
    const cases: Array<[string, () => Promise<string>]> = [
      ['withdrawal_malformed', async () => refusal(withdrawGateOutcome(await filed(), { ...signWithdrawal({}), extra: 1 }, at))],
      ['withdrawal_malformed', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ outcome_id: 'nope' }), at))],
      ['outcome_not_found', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ outcome_id: `${'c'.repeat(64)}__adverse` }), at))],
      ['gate_not_filer', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ gate: 'other.example.com' }), at))],
      ['withdrawal_adverse_only', async () => refusal(withdrawGateOutcome(await filed('completed'), signWithdrawal({ outcome_id: `${BURN}__favorable` }), at))],
      ['withdrawal_outside_window', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ withdrawn_at: NOW_S - 600 }), at))],
      ['withdrawal_outside_window', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ withdrawn_at: NOW_S + 3600 }), at))],
      // Thirty-one days after the outcome was recorded, it can no longer be withdrawn.
      ['withdrawal_outside_window', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ withdrawn_at: NOW_S + 31 * 86400 }), NOW + 31 * 86400_000))],
      ['outcome_bad_signature', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({}, otherKeys.privateKey), at))],
      ['outcome_bad_signature', async () => refusal(withdrawGateOutcome(await filed(), { ...signWithdrawal({}), withdrawn_at: NOW_S + 101 }, at))],
      ['outcome_wrong_key', async () => refusal(withdrawGateOutcome(await filed(), signWithdrawal({ kid: 'gate-2' }), at))],
      ['requester_key_unreachable', async () => refusal(withdrawGateOutcome({ ...(await filed()), fetchRequesterKeys: async () => { throw new Error('down'); } }, signWithdrawal({}), at))],
      // The outcome's own count has not reached Standing yet (its pricing is pending a retry).
      ['outcome_not_yet_counted', async () => {
        const deps = await filed();
        // The act still waits in its relay intake row, as it does until the meter commit counts it.
        const store = (deps.db as unknown as { store: Map<string, unknown> }).store;
        store.delete('meter_act_keys_v1/pe_test_1');
        store.set('meter_relay_acts_v1/pe_test_1', { pe_id: 'pe_test_1' });
        return refusal(withdrawGateOutcome(deps, signWithdrawal({}), at));
      }],
      // Neither the intake nor the priced row: the intake expired unpriced, or the act key aged out.
      ['outcome_count_unknown', async () => {
        const deps = await filed();
        (deps.db as unknown as { store: Map<string, unknown> }).store.delete('meter_act_keys_v1/pe_test_1');
        return refusal(withdrawGateOutcome(deps, signWithdrawal({}), at));
      }],
    ];
    for (const [expected, run] of cases) expect(await run()).toBe(expected);
    expect(sealed).toHaveLength(0);
    // GREEN beside it: the same base record withdraws.
    expect(await refusal(withdrawGateOutcome(await filed(), signWithdrawal({}), at))).toBe('accepted');
  });

  it('another adverse outcome from the same gate keeps that gate counted', async () => {
    const { db, deps } = world();
    const BURN2 = 'b'.repeat(64);
    db.store.set(`commons_presentations/${BURN2}`, { ...(db.store.get(`commons_presentations/${BURN}`) as Record<string, unknown>), burn_id: BURN2 });
    db.store.set(`burn_consumptions/${BURN2}`, { burn_id: BURN2, product: 'presentation', wallet_id: 'wallet_aw_1', ref: 'jti-2' });
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);
    await acceptGateOutcome(deps, sign({ outcome: 'harmful_output', presentation_id: BURN2 }), NOW);
    await withdrawGateOutcome(deps, signWithdrawal({}), NOW + 200_000);
    const stats = await readGateOutcomeStats(db as unknown as Firestore, 'wallet_aw_1');
    expect(stats.adverse_gates).toBe(1);
    expect((await readGateOutcomeCounts(db as unknown as Firestore, 'wallet_aw_1', NOW + 200_000)).adverse_windows[30]).toBe(1);
    expect([...db.store.keys()].some((k) => k.startsWith('gate_outcome_pairs_v1/') && k.includes('__adverse__'))).toBe(true);
    const listed = (await listGateOutcomes(db as unknown as Firestore, 'wallet_aw_1')).outcomes;
    expect(listed.filter((o) => o.withdrawn !== true).map((o) => o.outcome_id)).toEqual([`${BURN2}__adverse`]);
    expect(listed.filter((o) => o.withdrawn === true)).toHaveLength(1);
  });

  it('standing: the withdrawal cancels the adverse count, live and in a recount; RED: the same fields on another type cancel nothing', () => {
    const bump = (actionType: string, metadata: Record<string, unknown>, ts: number, witnessClass = 'relay_verified'): ActorStatsBump => ({
      actorId: 'agent-ext', actionType, family: 'other', witnessClass, timestampMs: ts, attestationTier: null,
      witnessObservedTokens: null, bodyDeclaredTokens: null, independentOriginCount: 0, approvalsCited: 0,
      composition: deriveCompositionSignals(metadata, null, { witnessClass }),
    });
    const day = utcDayKey(NOW);
    const withdrawal = { outcome_id: `${BURN}__adverse`, withdrawn_pe_id: 'pe_1', withdrawn_action_type: 'gate_outcome_adverse', withdrawn_day: day };
    const filedStats = applyActorStatsBump(emptyActorStats('agent-ext'), bump('gate_outcome_adverse', { gate_domain: GATE }, NOW), NOW);
    expect(filedStats.adverse_by_type).toEqual({ gate_outcome_adverse: 1 });
    expect(filedStats.days[day].adv).toBe(1);
    const after = applyActorStatsBump(filedStats, bump('gate_outcome_withdrawn', withdrawal, NOW + 86_400_000), NOW + 86_400_000);
    expect(after.adverse_by_type).toEqual({});
    expect(after.days[day].adv).toBe(0);
    expect(after.by_type).toMatchObject({ gate_outcome_adverse: 1, gate_outcome_withdrawn: 1 });
    // RED: the withdrawal fields on any other type are inert.
    const forged = applyActorStatsBump(filedStats, bump('gate_outcome_contested', withdrawal, NOW + 1), NOW + 1);
    expect(forged.adverse_by_type).toEqual({ gate_outcome_adverse: 1 });
    expect(forged.days[day].adv).toBe(1);
    // RED: a case or punctuation variant (a never-seen type a device could submit) and the exact type
    // under any class but relay_verified cancel nothing.
    for (const variant of ['GATE_OUTCOME_WITHDRAWN', 'Gate_Outcome_Withdrawn', 'gate-outcome-withdrawn']) {
      const v = applyActorStatsBump(filedStats, bump(variant, withdrawal, NOW + 1), NOW + 1);
      expect(v.adverse_by_type).toEqual({ gate_outcome_adverse: 1 });
      expect(v.days[day].adv).toBe(1);
    }
    for (const cls of ['device_observed', 'actor_declared', 'hardware_rooted']) {
      const v = applyActorStatsBump(filedStats, bump('gate_outcome_withdrawn', withdrawal, NOW + 1, cls), NOW + 1);
      expect(v.adverse_by_type).toEqual({ gate_outcome_adverse: 1 });
    }
    // A withdrawal with nothing left to cancel never goes below zero.
    const twice = applyActorStatsBump(after, bump('gate_outcome_withdrawn', withdrawal, NOW + 2), NOW + 2);
    expect(twice.adverse_by_type).toEqual({});
    expect(twice.days[day].adv).toBe(0);
    // A recount that cannot read a withdrawal's envelope cannot decide the actor's standing.
    expect(standingDecisionNeedsEnvelope('gate_outcome_withdrawn')).toBe(true);
  });
});

// =============================================================================
// Rolling distinct-gate windows: exact at any size, per group.
// =============================================================================

describe('rolling distinct-gate counts', () => {
  const DAY_MS = 86_400_000;
  const W = 'wallet_aw_1';
  const counts = (db: ReturnType<typeof world>['db'], at: number) => readGateOutcomeCounts(db as unknown as Firestore, W, at);

  it('4,000 distinct favorable gates yesterday + 1 new today reads 4,001 for 30, 90 and 365 days (no cap)', async () => {
    const { db, deps } = world();
    const yesterday = NOW - DAY_MS;
    for (let i = 0; i < 4000; i++) {
      const gate = `g${i}.example.com`;
      db.store.set(`${GATE_OUTCOME_PAIRS_COLLECTION}/${gateOutcomePairDocId(W, 'favorable', gate)}`,
        applyGateOutcomeToPair(null, { walletId: W, group: 'favorable', gate, momentMs: yesterday, nowMs: yesterday }) as unknown as Record<string, unknown>);
    }
    db.store.set(`${GATE_OUTCOME_STATS_COLLECTION}/${W}`, { wallet_id: W, favorable_gates: 4000, adverse_gates: 0, windows_v: GATE_OUTCOME_WINDOWS_VERSION, rev: 4000, updated_at_ms: yesterday });
    // Today's outcome from a new gate goes through the real acceptance path.
    await acceptGateOutcome(deps, sign({}), NOW);
    const c = await counts(db, NOW);
    expect(c.favorable_gates).toBe(4001);
    expect(c.favorable_windows).toEqual({ 30: 4001, 90: 4001, 365: 4001 });
    expect(c.adverse_windows).toEqual({ 30: 0, 90: 0, 365: 0 });
    // RED: the earlier capped map held at most 4,000 recent gates and read 4,000 here.
    expect(c.favorable_windows[30]).not.toBe(4000);
    // A repeat report from a gate already counted adds no gate.
    const BURN2 = 'b'.repeat(64);
    db.store.set(`commons_presentations/${BURN2}`, { ...(db.store.get(`commons_presentations/${BURN}`) as Record<string, unknown>), burn_id: BURN2 });
    db.store.set(`burn_consumptions/${BURN2}`, { burn_id: BURN2, product: 'presentation', wallet_id: W, ref: 'jti-2' });
    await acceptGateOutcome(deps, sign({ presentation_id: BURN2 }), NOW + 1000);
    expect((await counts(db, NOW + 1000)).favorable_windows[30]).toBe(4001);
  });

  it('RED: a gate whose last outcome is 31 days old is out of the 30-day count and in the 90-day count', async () => {
    const { db, deps } = world();
    await acceptGateOutcome(deps, sign({}), NOW);
    // Twenty-nine days on, the gate still counts in all three windows (GREEN beside the RED).
    expect((await counts(db, NOW + 29 * DAY_MS)).favorable_windows).toEqual({ 30: 1, 90: 1, 365: 1 });
    const later = await counts(db, NOW + 31 * DAY_MS);
    expect(later.favorable_windows).toEqual({ 30: 0, 90: 1, 365: 1 });
    expect(later.favorable_gates).toBe(1);
  });

  it('RED: withdrawing an adverse outcome removes its gate from the window counts; another gate stays', async () => {
    const { db, deps } = world();
    const BURN2 = 'b'.repeat(64);
    const OTHER = 'other.example.com';
    db.store.set(`commons_presentations/${BURN2}`, { ...(db.store.get(`commons_presentations/${BURN}`) as Record<string, unknown>), burn_id: BURN2, audience: OTHER, requester_id: OTHER });
    db.store.set(`burn_consumptions/${BURN2}`, { burn_id: BURN2, product: 'presentation', wallet_id: W, ref: 'jti-2' });
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);
    await acceptGateOutcome(deps, sign({ outcome: 'harmful_output', presentation_id: BURN2, gate: OTHER }), NOW);
    expect((await counts(db, NOW + 100_000)).adverse_windows).toEqual({ 30: 2, 90: 2, 365: 2 });
    await withdrawGateOutcome(deps, signWithdrawal({}), NOW + 100_000);
    const after = await counts(db, NOW + 100_000);
    expect(after.adverse_windows).toEqual({ 30: 1, 90: 1, 365: 1 });
    expect(after.adverse_gates).toBe(1);
  });

  it('a withdrawal moves the gate back to its latest remaining report', async () => {
    const { db, deps } = world();
    const BURN2 = 'b'.repeat(64);
    // An older adverse outcome from the same gate, recorded 40 days ago.
    db.store.set(`commons_presentations/${BURN2}`, { ...(db.store.get(`commons_presentations/${BURN}`) as Record<string, unknown>), burn_id: BURN2, issued_at: NOW_S - 40 * 86400 - 3600 });
    db.store.set(`burn_consumptions/${BURN2}`, { burn_id: BURN2, product: 'presentation', wallet_id: W, ref: 'jti-2' });
    await acceptGateOutcome(deps, sign({ outcome: 'harmful_output', presentation_id: BURN2, occurred_at: NOW_S - 40 * 86400 - 60 }), NOW - 40 * DAY_MS);
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);
    expect((await counts(db, NOW + 100_000)).adverse_windows).toEqual({ 30: 1, 90: 1, 365: 1 });
    await withdrawGateOutcome(deps, signWithdrawal({}), NOW + 100_000);
    // RED: the gate's remaining report is 40 days old, so it leaves the 30-day window but stays counted.
    const after = await counts(db, NOW + 100_000);
    expect(after.adverse_windows).toEqual({ 30: 0, 90: 1, 365: 1 });
    expect(after.adverse_gates).toBe(1);
  });

  it('a stats document from before the window layout is rebuilt from the outcome rows; RED: its pairs alone count nothing', async () => {
    const { db, deps } = world();
    await acceptGateOutcome(deps, sign({ outcome: 'exceeded_scope' }), NOW);
    await acceptGateOutcome(deps, sign({ outcome: 'paid' }), NOW);
    // Rewind to the old layout: capped day maps on the stats document, pairs without last_ms.
    db.store.set(`${GATE_OUTCOME_STATS_COLLECTION}/${W}`, { wallet_id: W, favorable_gates: 1, adverse_gates: 1, favorable_recent: {}, adverse_recent: {}, updated_at_ms: NOW });
    for (const group of ['favorable', 'adverse'] as const) {
      db.store.set(`${GATE_OUTCOME_PAIRS_COLLECTION}/${gateOutcomePairDocId(W, group, GATE)}`, { wallet_id: W, group, gate_domain: GATE, first_at_ms: NOW });
    }
    // A stale pair for a gate whose only outcome row no longer counts (withdrawn) is removed.
    const STALE = gateOutcomePairDocId(W, 'adverse', 'stale.example.com');
    db.store.set(`${GATE_OUTCOME_PAIRS_COLLECTION}/${STALE}`, { wallet_id: W, group: 'adverse', gate_domain: 'stale.example.com', first_at_ms: NOW });
    db.store.set(`${GATE_OUTCOMES_COLLECTION}/${'c'.repeat(64)}__adverse`, {
      outcome_id: `${'c'.repeat(64)}__adverse`, presenter_wallet_id: W, group: 'adverse', gate_domain: 'stale.example.com',
      occurred_at: NOW_S - 60, recorded_at_ms: NOW, withdrawn: true,
    });
    // RED: counted straight off the old pairs, no window sees anything.
    const raw = await (db as unknown as Firestore).collection(GATE_OUTCOME_PAIRS_COLLECTION)
      .where('wallet_id', '==', W).where('group', '==', 'adverse').where('last_ms', '>=', 0).count().get();
    expect(raw.data().count).toBe(0);
    const c = await counts(db, NOW + 1000);
    expect(c).toEqual({ favorable_gates: 1, adverse_gates: 1, favorable_windows: { 30: 1, 90: 1, 365: 1 }, adverse_windows: { 30: 1, 90: 1, 365: 1 } });
    expect(db.store.get(`${GATE_OUTCOME_STATS_COLLECTION}/${W}`)).toMatchObject({ windows_v: GATE_OUTCOME_WINDOWS_VERSION });
    expect(db.store.has(`${GATE_OUTCOME_PAIRS_COLLECTION}/${STALE}`)).toBe(false);
  });
});

// =============================================================================
// Paging and opening one outcome (the presenter's own).
// =============================================================================

describe('the presenter\'s outcome list pages and opens any outcome', () => {
  const W = 'wallet_aw_1';
  const rowFor = (i: number, recordedAtMs: number, walletId = W): StoredGateOutcome => {
    const id = `${i.toString(16).padStart(64, '0')}__adverse`;
    return {
      outcome_id: id, presentation_id: id.slice(0, 64), group: 'adverse', outcome: 'exceeded_scope', gate_domain: GATE, kid: 'gate-1',
      occurred_at: Math.floor(recordedAtMs / 1000) - 60, detail_sha256: null, presenter_wallet_id: walletId, presenter_kind: 'agent',
      pe_id: `pe_${i}`, recorded_at_ms: recordedAtMs, contested: false, contest: null, record: {} as StoredGateOutcome['record'],
    };
  };
  const seed = (db: ReturnType<typeof createFakeFirestore>, rows: StoredGateOutcome[]) => {
    for (const r of rows) db.store.set(`${GATE_OUTCOMES_COLLECTION}/${r.outcome_id}`, r as unknown as Record<string, unknown>);
  };
  const walkAll = async (db: ReturnType<typeof createFakeFirestore>): Promise<string[]> => {
    const seen: string[] = [];
    let cursor: { sortValue: number; documentId: string } | null = null;
    for (let guard = 0; guard < 20; guard++) {
      const page = await listGateOutcomes(db as unknown as Firestore, W, cursor);
      seen.push(...page.outcomes.map((o) => o.outcome_id));
      if (!page.next_cursor) return seen;
      // Round-trip the cursor as a client does.
      cursor = decodeKeysetCursor(encodeKeysetCursor(page.next_cursor.sortValue, page.next_cursor.documentId));
    }
    throw new Error('did not finish');
  };

  it('page two of 51 outcomes holds the oldest one', async () => {
    const db = createFakeFirestore();
    seed(db, Array.from({ length: 51 }, (_, i) => rowFor(i + 1, NOW + i * 1000)));
    const first = await listGateOutcomes(db as unknown as Firestore, W);
    expect(first.outcomes).toHaveLength(50);
    expect(first.next_cursor).not.toBeNull();
    const second = await listGateOutcomes(db as unknown as Firestore, W, first.next_cursor);
    expect(second.outcomes.map((o) => o.outcome_id)).toEqual([rowFor(1, NOW).outcome_id]);
    expect(second.next_cursor).toBeNull();
  });

  it('120 outcomes sharing one recording moment page through exactly once; RED: the earlier query skipped some', async () => {
    const db = createFakeFirestore();
    // Stored in Firestore's own order for equal times (document id, descending, the direction of the
    // last explicit order), which is what the earlier query saw.
    const rows = Array.from({ length: 120 }, (_, i) => rowFor(i + 1, NOW)).reverse();
    seed(db, rows);
    const all = await walkAll(db);
    expect(all).toHaveLength(120);
    expect(new Set(all).size).toBe(120);
    expect(all).toEqual(rows.map((r) => r.outcome_id));

    // RED control: the earlier query (recorded_at_ms <= the cursor time, a 101-row read, then a filter).
    const earlier = async (cursor: { sortValue: number; documentId: string } | null) => {
      let q = (db as unknown as Firestore).collection(GATE_OUTCOMES_COLLECTION).where('presenter_wallet_id', '==', W).orderBy('recorded_at_ms', 'desc');
      if (cursor) q = q.where('recorded_at_ms', '<=', cursor.sortValue);
      const snap = await q.limit(51 + (cursor ? 50 : 0)).get();
      let got = snap.docs.map((d) => d.data() as StoredGateOutcome);
      if (cursor) got = got.filter((r) => r.recorded_at_ms < cursor.sortValue || (r.recorded_at_ms === cursor.sortValue && r.outcome_id < cursor.documentId));
      got.sort((a, b) => (b.recorded_at_ms - a.recorded_at_ms) || (a.outcome_id < b.outcome_id ? 1 : -1));
      const page = got.slice(0, 50);
      const last = page[page.length - 1];
      return { page, next: got.length > 50 && last ? { sortValue: last.recorded_at_ms, documentId: last.outcome_id } : null };
    };
    const old: string[] = [];
    let c: { sortValue: number; documentId: string } | null = null;
    for (let guard = 0; guard < 20; guard++) {
      const r = await earlier(c);
      old.push(...r.page.map((o) => o.outcome_id));
      if (!r.next) break;
      c = r.next;
    }
    expect(new Set(old).size).toBeLessThan(120);
  });

  it('opens one outcome: 200 for the presenter\'s own; 404 for an unknown id and for another presenter\'s, alike', async () => {
    const db = createFakeFirestore();
    const own = rowFor(1, NOW);
    const theirs = rowFor(2, NOW, 'wallet_other');
    seed(db, [own, theirs]);
    db.store.set('wallets/wallet_h_1', { user_id: 'user-1', type: 'human', address: '0x' + '2'.repeat(40) });
    const humanOwn = rowFor(3, NOW, 'wallet_h_1');
    seed(db, [humanOwn]);
    const deps = { db: db as unknown as Firestore, peBuffer: {} as never, recordPEAccrual: (async () => undefined) as never };
    const agentAuth = (req: express.Request, _res: unknown, next: () => void) => { req.agentWallet = { id: W, agent_id: 'agent-ext', address: '0x' + '1'.repeat(40) } as never; next(); };
    const walletAuth = (req: express.Request, _res: unknown, next: () => void) => { req.user = { id: 'user-1' } as never; next(); };
    const app = express().use(express.json())
      .use('/v1/agent/wallet', createAgentOutcomesRouter({ ...deps, authenticateAgent: agentAuth as never }))
      .use('/v1/wallet', createWalletOutcomesRouter({ ...deps, authenticate: walletAuth as never }));

    const ok = await request(app).get(`/v1/agent/wallet/${W}/outcomes/${own.outcome_id}`);
    expect(ok.status).toBe(200);
    expect(ok.body).toEqual({ outcome: toPresenterFacingOutcome(own) });
    const foreign = await request(app).get(`/v1/agent/wallet/${W}/outcomes/${theirs.outcome_id}`);
    const unknown = await request(app).get(`/v1/agent/wallet/${W}/outcomes/${'f'.repeat(64)}__adverse`);
    const malformed = await request(app).get(`/v1/agent/wallet/${W}/outcomes/nope`);
    for (const r of [foreign, unknown, malformed]) {
      expect(r.status).toBe(404);
      expect(r.body).toEqual({ error: 'outcome_not_found' });
    }
    // RED: the wallet id must be the caller's own.
    expect((await request(app).get(`/v1/agent/wallet/wallet_other/outcomes/${theirs.outcome_id}`)).status).toBe(403);

    const mine = await request(app).get(`/v1/wallet/outcomes/${humanOwn.outcome_id}`);
    expect(mine.status).toBe(200);
    expect(mine.body).toEqual({ outcome: toPresenterFacingOutcome(humanOwn) });
    const notMine = await request(app).get(`/v1/wallet/outcomes/${own.outcome_id}`);
    expect(notMine.status).toBe(404);
    expect(notMine.body).toEqual({ error: 'outcome_not_found' });
  });
});

describe('contest statements follow the shared gate-wire rule', () => {
  const presenter = { kind: 'agent' as const, walletId: 'wallet_aw_1', actorId: 'agent-ext', address: null };
  const emoji = '\u{1F600}';
  it('2,000 emoji are accepted (4,000 UTF-16 units); RED: 2,001 emoji and 2,001 letters are refused', async () => {
    expect(CONTEST_STATEMENT_MAX_CODE_POINTS).toBe(2000);
    const fits = emoji.repeat(2000);
    expect(fits.length).toBe(4000);
    const filed = async () => { const w = world(); await acceptGateOutcome(w.deps, sign({ outcome: 'violated_policy' }), NOW); return w.deps; };
    const id = `${BURN}__adverse`;
    expect(await refusal(contestGateOutcome(await filed(), presenter, id, emoji.repeat(2001)))).toBe('statement_invalid');
    expect(await refusal(contestGateOutcome(await filed(), presenter, id, 'a'.repeat(2001)))).toBe('statement_invalid');
    expect(await refusal(contestGateOutcome(await filed(), presenter, id, fits))).toBe('accepted');
  });
});
