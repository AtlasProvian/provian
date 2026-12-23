jest.mock('../protocol/runtime', () => ({ currentProtocolDeployment: jest.fn(async () => { const fixture = require('../../__test-helpers__/protocol-fixture').protocolDeploymentFixture; return { ...fixture, addresses: { ...fixture.addresses } }; }) }));
/**
 * One account's promise history, read the same way by the Commons profile, the registry, the public
 * agent record, the hiring board and a selective proof.
 *
 * No history is neither a perfect rate nor a failed one. The saved join-day values on a profile
 * document are planted wrong throughout: a surface that still reads them reddens here.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';

const mockGeneratePE = jest.fn(async (..._args: unknown[]) => ({ peId: 'pe_mock', pe_id: 'pe_mock' }));
jest.mock('../agent-bank/pe-utils', () => ({ __esModule: true, generatePE: (...args: unknown[]) => mockGeneratePE(...args) }));
const mockOpenThread = jest.fn(async (..._args: unknown[]) => ({ thread_id: 'thr_mock' }));
jest.mock('./threads', () => ({
  __esModule: true,
  openThread: (...args: unknown[]) => mockOpenThread(...args),
  normalizeDeliverable: () => null,
  postDeliverableMessage: async () => undefined,
}));

const mockAuth = jest.fn(async (): Promise<unknown> => null);
jest.mock('../../routes/middleware/commons-auth', () => ({ __esModule: true, getAuthenticatedWallet: () => mockAuth() }));

import type { RedisCache } from '../../cache';
import { createCommonsRouter } from '../../routes/commons';
import { createAgentProfileRouter } from '../../routes/agent-profile';
import { createAgentRecordRouter } from '../../routes/agent-record';
import { assembleVocabulary, computeActorVocabulary } from '../presentation/vocabulary';
import { applyReputationDisclosure } from '../presentation/disclosure';
import {
  ACTOR_STATS_COLLECTION, applyActorStatsBump, deriveCompositionSignals, emptyActorStats, serializeActorStats, utcDayKey,
  type ActorStatsDoc,
} from '../pvt/actor-stats';
import { createFakeFirestore, type FakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { applyForHumanJob, getJobApplications, postHumanJob } from './human-jobs';
import { browseRegistry, buildRegistryRecordCounts, getProfile, joinCommons, updateProfile } from './profiles';
import { TEST_WINDOW } from './__test-helpers__/speech';
import { COMMONS_COLLECTIONS, type CommonsDeps } from './types';

const AGENT = 'wallet_aw_borrower';
const AGENT_ID = 'agent_borrower';
const POSTER = 'user_poster';
const JOB = 'hjob_1';
const NOW = Date.now();

type Json = Record<string, unknown>;
const plain = (value: unknown): Json => JSON.parse(JSON.stringify(value)) as Json;
const rateOf = (value: unknown): Json => {
  const { promise_history, promise_fulfillment_rate } = plain(value);
  return { promise_history, promise_fulfillment_rate };
};
const NONE = { promise_history: 'none', promise_fulfillment_rate: null };
const resolved = (rate: number) => ({ promise_history: 'resolved', promise_fulfillment_rate: rate });
const UNAVAILABLE = { promise_history: 'unavailable', promise_fulfillment_rate: undefined };

let db: FakeFirestore;
let deps: CommonsDeps;
const cache = { get: async () => null, set: async () => undefined, checkRateLimit: async () => ({ allowed: true, retryAfter: 0 }) } as unknown as RedisCache;

function borrow(status: string, count: number, proof?: string): void {
  const start = db.store.size;
  for (let i = 0; i < count; i += 1) {
    db.store.set(`promises/p_${String(start + i).padStart(6, '0')}`, {
      borrower_wallet_id: AGENT, lender_wallet_id: 'wallet_aw_lender', status, ...(proof ? { default_proof: proof } : {}),
    });
  }
}

function seedJob(requirements: Json): void {
  db.store.set(`${COMMONS_COLLECTIONS.HUMAN_JOBS}/${JOB}`, {
    job_id: JOB, title: 'Summarize', poster_wallet_id: POSTER, status: 'open', seeking: 'agent', applicant_count: 0, ...requirements,
  });
}

function failReads(collection: string): void {
  const read = db.collection.bind(db);
  jest.spyOn(db, 'collection').mockImplementation(((name: string) => {
    if (name === collection) throw new Error(`${collection} is down`);
    return read(name);
  }) as typeof db.collection);
}

const apply = () => applyForHumanJob(deps, AGENT, AGENT_ID, '0xAGENT', JOB, { cover_note: 'hello' });
const applied = () => [...db.store.keys()].filter((key) => key.startsWith(`${COMMONS_COLLECTIONS.HUMAN_JOB_APPLICATIONS}/`)).length;

async function publicSurfaces(): Promise<{ record: Json; profile: Json }> {
  const app = express();
  app.use('/v1/agents', createAgentRecordRouter({ db, cache } as never), createAgentProfileRouter({ db, cache } as never));
  const record = await request(app).get(`/v1/agents/${AGENT}/record`).expect(200);
  const profile = await request(app).get(`/v1/agents/${AGENT}/profile`).expect(200);
  return { record: record.body.promises, profile: profile.body.commons };
}

const launch = process.env.PUBLIC_LAUNCH;
beforeEach(() => {
  process.env.PUBLIC_LAUNCH = 'true';
  mockGeneratePE.mockClear();
  mockOpenThread.mockClear();
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  db = createFakeFirestore();
  deps = { db, cache, peBuffer: { enqueue: () => {} }, recordPEAccrual: async () => {} } as unknown as CommonsDeps;
  db.store.set(`agent_wallets/${AGENT}`, { id: AGENT, agent_id: AGENT_ID, address: `0x${'aa'.repeat(20)}`, status: 'active', platform: 'sdk' });
  // What a profile saved when its owner joined: a perfect rate and no PEs.
  db.store.set(`${COMMONS_COLLECTIONS.PROFILES}/${AGENT}`, {
    wallet_id: AGENT, participant_type: 'agent', display_name: 'Borrower', attestation_tier: 'software', status: 'active',
    commons_join_date: 1, pe_count: 0, promise_fulfillment_rate: 1,
  });
});
afterEach(() => {
  jest.restoreAllMocks();
  if (launch === undefined) delete process.env.PUBLIC_LAUNCH; else process.env.PUBLIC_LAUNCH = launch;
});

describe('the rate on every Commons and public surface', () => {
  const CASES: Array<[string, () => void, Json, Json]> = [
    ['no promise at all', () => {}, NONE, { settled: 0, defaulted: 0, fulfillment_rate: null }],
    ['only open, funded and cancelled promises', () => { borrow('open', 2); borrow('funded', 1); borrow('cancelled', 1); }, NONE, { settled: 0, defaulted: 0, fulfillment_rate: null }],
    ['every promise kept', () => borrow('settled', 3), resolved(1), { settled: 3, defaulted: 0, fulfillment_rate: 1 }],
    ['every promise defaulted', () => borrow('defaulted', 2), resolved(0), { settled: 0, defaulted: 2, fulfillment_rate: 0 }],
    ['a mixed history, past a saved 100%', () => { borrow('settled', 3); borrow('defaulted', 1); }, resolved(0.75), { settled: 3, defaulted: 1, fulfillment_rate: 0.75 }],
    ['a default outside the first 200 promises', () => { borrow('settled', 249); borrow('defaulted', 1); }, resolved(0.996), { settled: 249, defaulted: 1, fulfillment_rate: 0.996 }],
    ['one default in thousands is not a perfect rate', () => { borrow('settled', 2999); borrow('defaulted', 1); }, resolved(0.999), { settled: 2999, defaulted: 1, fulfillment_rate: 0.999 }],
  ];
  it.each(CASES)('%s', async (_name, seed, expected, record) => {
    seed();
    expect(rateOf(await getProfile(deps, AGENT))).toEqual(expected);
    db.store.set('public_stats_snapshots_v1/registry_record_counts', { payload: JSON.stringify(await buildRegistryRecordCounts(deps)) });
    const listed = await browseRegistry(deps, {});
    expect(listed.profiles).toHaveLength(1);
    expect(rateOf(listed.profiles[0])).toEqual(expected);
    const searched = await browseRegistry(deps, { q: 'borrow', sort_by: 'pe_count' });
    expect(rateOf(searched.profiles[0])).toEqual(expected);
    const surfaces = await publicSurfaces();
    expect(surfaces.record).toMatchObject(record);
    expect(rateOf(surfaces.profile)).toEqual(expected);
  });

  it('a later default moves an existing profile without the member rejoining', async () => {
    borrow('settled', 1);
    expect(rateOf(await getProfile(deps, AGENT))).toEqual(resolved(1));
    borrow('defaulted', 1);
    expect(rateOf(await getProfile(deps, AGENT))).toEqual(resolved(0.5));
    expect(rateOf(await updateProfile(deps, AGENT, { bio: 'new' }))).toEqual(resolved(0.5));
    expect(rateOf((await joinCommons(deps, AGENT, AGENT_ID, null, { display_name: 'Borrower' })).profile)).toEqual(resolved(0.5));
  });

  it('a list with no published snapshot shows neither the saved rate nor "no history"', async () => {
    borrow('defaulted', 1);
    expect(rateOf((await browseRegistry(deps, {})).profiles[0])).toEqual(UNAVAILABLE);
  });

  it('an unread history is unavailable, never "no history" and never the saved rate', async () => {
    failReads('promises');
    expect(rateOf(await getProfile(deps, AGENT))).toEqual(UNAVAILABLE);
    const app = express();
    app.use('/v1/agents', createAgentRecordRouter({ db, cache } as never));
    await request(app).get(`/v1/agents/${AGENT}/record`).expect(503);
  });
});

describe('hiring requirements read the applicant’s current record', () => {
  it.each<[string, number, number, number, boolean]>([
    ['above the minimum', 19, 1, 0.9, true],
    ['exactly at the minimum', 9, 1, 0.9, true],
    ['below the minimum', 8, 2, 0.9, false],
    ['one default under a perfect minimum', 2999, 1, 1, false],
  ])('%s', async (_name, settled, defaulted, minimum, admitted) => {
    borrow('settled', settled);
    borrow('defaulted', defaulted);
    seedJob({ min_promise_fulfillment_rate: minimum });
    if (admitted) await expect(apply()).resolves.toMatchObject({ status: 'pending' });
    else await expect(apply()).rejects.toThrow(`This job requires a promise fulfillment rate of ${minimum}`);
    expect(applied()).toBe(admitted ? 1 : 0);
  });

  it('an applicant with no promise history may apply, and the poster sees that before accepting', async () => {
    seedJob({ min_promise_fulfillment_rate: 0.95 });
    borrow('open', 1);
    await expect(apply()).resolves.toMatchObject({ status: 'pending' });
    const [application] = await getJobApplications(deps, POSTER, JOB);
    expect(rateOf(application.applicant)).toEqual(NONE);
  });

  it('the poster sees the current rate, or that it could not be read', async () => {
    seedJob({});
    await apply();
    borrow('settled', 1);
    borrow('defaulted', 3);
    expect(rateOf((await getJobApplications(deps, POSTER, JOB))[0].applicant)).toEqual(resolved(0.25));
    failReads('promises');
    expect(rateOf((await getJobApplications(deps, POSTER, JOB))[0].applicant)).toEqual(UNAVAILABLE);
  });

  it('PE history earned after joining satisfies the PE requirement; none does not', async () => {
    seedJob({ requires_pe_history: true });
    await expect(apply()).rejects.toThrow('This job requires PE history');
    db.store.set(`${ACTOR_STATS_COLLECTION}/${AGENT_ID}`, { ...emptyActorStats(AGENT_ID), pe_count: 4 });
    await expect(apply()).resolves.toMatchObject({ status: 'pending' });
    expect((await getJobApplications(deps, POSTER, JOB))[0].applicant?.pe_count).toBe(4);
    // Unread is absent, never the 0 saved at joining.
    failReads(ACTOR_STATS_COLLECTION);
    expect((await getJobApplications(deps, POSTER, JOB))[0].applicant).not.toHaveProperty('pe_count');
  });

  it.each([
    ['promises', { min_promise_fulfillment_rate: 0.5 }],
    [ACTOR_STATS_COLLECTION, { requires_pe_history: true }],
  ])('unreadable %s refuses the application as retryable and writes nothing', async (collection, requirement) => {
    seedJob(requirement);
    failReads(collection);
    await expect(apply()).rejects.toMatchObject({ status: 503, code: 'hiring_evidence_unavailable' });
    expect(applied()).toBe(0);
    expect(mockOpenThread).not.toHaveBeenCalled();
    expect(mockGeneratePE).not.toHaveBeenCalled();
  });
});

describe('a minimum rate is a number from 0 to 1', () => {
  const post = (minimum: unknown) => postHumanJob(deps, AGENT, AGENT_ID, '0xAGENT', {
    title: 'Summarize', description: 'Carefully.', category: 'professional_services', skills_required: ['writing'],
    location: { type: 'remote' }, compensation_type: 'fixed', budget_usdc: 5, seeking: 'agent', deadline_hours: 24,
    requires_identity_verification: false, requires_pe_history: false, min_promise_fulfillment_rate: minimum as number,
  }, TEST_WINDOW);
  it.each(['0.9', 90, -0.1, Number.NaN])('posting %p is refused', async (minimum) => {
    await expect(post(minimum)).rejects.toThrow('must be a number from 0 to 1');
  });
  it('a job stored with the minimum as text still enforces it', async () => {
    borrow('defaulted', 1);
    seedJob({ min_promise_fulfillment_rate: '0.9' });
    await expect(apply()).rejects.toThrow('requires a promise fulfillment rate of 0.9');
  });
});

describe('through the Commons routes', () => {
  const app = () => {
    const server = express();
    server.use(express.json());
    server.use('/v1/commons', createCommonsRouter(deps as never));
    return server;
  };
  it('the profile and the registry carry the explicit state beside a null rate', async () => {
    db.store.set('public_stats_snapshots_v1/registry_record_counts', { payload: JSON.stringify(await buildRegistryRecordCounts(deps)) });
    const profile = await request(app()).get(`/v1/commons/agent/${AGENT}`).expect(200);
    expect(rateOf(profile.body)).toEqual(NONE);
    const registry = await request(app()).get('/v1/commons/registry').expect(200);
    expect(rateOf(registry.body.profiles[0])).toEqual(NONE);
  });
  it('an unreadable record answers a retryable 503 with its code, and a low rate a 400', async () => {
    mockAuth.mockResolvedValue({ walletId: AGENT, agentId: AGENT_ID, actorAddress: '0xAGENT', isAgent: true });
    seedJob({ min_promise_fulfillment_rate: 0.5 });
    borrow('defaulted', 1);
    await request(app()).post(`/v1/commons/jobs/${JOB}/apply`).send({ cover_note: 'hi' }).expect(400);
    failReads('promises');
    const refused = await request(app()).post(`/v1/commons/jobs/${JOB}/apply`).send({ cover_note: 'hi' }).expect(503);
    expect(refused.body.code).toBe('hiring_evidence_unavailable');
  });
});

describe('the same agent in a selective proof', () => {
  const FIELD = 'money.promise_fulfillment_rate_bps';
  // Each side's row names its side, as settling or defaulting a promise seals it.
  const seal = (stats: ActorStatsDoc, actionType: string, role: string | null = 'borrower', atMs = NOW) => applyActorStatsBump(stats, {
    actorId: AGENT_ID, actionType, family: 'promises', witnessClass: 'chain_witnessed', timestampMs: atMs,
    independentOriginsCited: 0, humanApprovalsCited: 0, composition: deriveCompositionSignals(role ? { role } : {}, null),
  } as never, NOW);
  const proof = (stats: ActorStatsDoc) => assembleVocabulary({
    principal: { kind: 'agent', walletId: AGENT, peOwnerUserId: AGENT_ID, address: '0xa' }, stats, nowMs: NOW,
    inEdges: [], outEdges: { owners: new Map(), edgeCount: 0 } as never, registeredDevices: 0, bondActive: 0,
    openBondClaimsAgainst: 0, invalidationActive: 0, humanBeneficiary: 0, linkedAgents: 0,
    presentationsProduced: 0, presentationsRecent: 0, presentationsWindowed: { 30: 0, 90: 0, 365: 0 },
  });
  const answers = (stats: ActorStatsDoc, field = FIELD) => {
    const result = applyReputationDisclosure(proof(stats), { redact: [], predicates: [
      { field, op: 'gte', threshold: 0 }, { field, op: 'gt', threshold: -1 }, { field, op: 'lte', threshold: 5000 },
      { field, op: 'lt', threshold: 10_001 }, { field, op: 'eq', threshold: 0 }, { field, op: 'in', set: [0, 10_000] },
    ] });
    if (!result.ok) throw new Error(result.error);
    return result.disclosure.predicates.map((p) => p.result);
  };

  it.each(['', '_30d', '_90d', '_365d'])('no history: the rate%s is absent and no question about it is answered yes', (suffix) => {
    const none = emptyActorStats(AGENT_ID);
    const facts = proof(none);
    expect(facts).not.toHaveProperty([`${FIELD}${suffix}`]);
    expect(facts[`money.promises_fulfilled${suffix}`]).toBe(0);
    expect(facts[`money.promises_defaulted${suffix}`]).toBe(0);
    expect(answers(none, `${FIELD}${suffix}`)).toEqual([false, false, false, false, false, false]);
  });

  it('a real 0% still says so, and its default stays in Standing', () => {
    const failed = seal(emptyActorStats(AGENT_ID), 'promise_defaulted');
    expect(proof(failed)[FIELD]).toBe(0);
    expect(answers(failed)).toEqual([true, true, true, true, true, true]);
    expect(proof(failed)['standing.adverse_events']).toBe(1);
  });

  it('sharing or withholding a rate that does not exist is accepted and discloses nothing', () => {
    const facts = proof(emptyActorStats(AGENT_ID));
    for (const directive of [{ redact: [FIELD], predicates: [] }, { redact: [], predicates: [], share: [FIELD] }]) {
      const result = applyReputationDisclosure(facts, directive);
      if (!result.ok) throw new Error(result.error);
      expect(result.disclosure.facts).not.toHaveProperty([FIELD]);
      expect(result.disclosure.facts['standing.adverse_events']).toBe(0);
    }
  });

  it('agrees with Commons and the record on a proven history; a deadline default shows there before it is proven', async () => {
    let stats = seal(emptyActorStats(AGENT_ID), 'promise_settled');
    borrow('settled', 1);
    expect(proof(stats)[FIELD]).toBe(10_000);
    expect(rateOf(await getProfile(deps, AGENT))).toEqual(resolved(1));

    // The relay marked a promise past its deadline. No on-chain default event exists, so no PE is
    // sealed: Commons and the record count it, a proof does not until it is proven.
    borrow('defaulted', 1, 'relay_observed');
    expect(rateOf(await getProfile(deps, AGENT))).toEqual(resolved(0.5));
    expect((await publicSurfaces()).record).toMatchObject({ fulfillment_rate: 0.5 });
    expect(proof(stats)[FIELD]).toBe(10_000);

    stats = seal(stats, 'promise_defaulted');
    expect(proof(stats)[FIELD]).toBe(5000);
  });

  const DAY = 86_400_000;
  const WINDOWS = ['', '_30d', '_90d', '_365d'];
  const kept = (facts: Record<string, number>) => WINDOWS.map(w => facts[`money.promises_fulfilled${w}`]);
  const rates = (facts: Record<string, number>) => WINDOWS.map(w => facts[`${FIELD}${w}`]);

  it('a repaid lender keeps the record, but it is not a promise the lender kept', () => {
    // Being repaid seals the lender's side of the settlement and, from Base, a row naming no side.
    let lender = seal(seal(emptyActorStats(AGENT_ID), 'promise_settled', 'lender'), 'promise_settled', null);
    expect(lender.by_type.promise_settled).toBe(2);
    expect(proof(lender)['work.total']).toBe(2);
    expect(kept(proof(lender))).toEqual([0, 0, 0, 0]);
    expect(rates(proof(lender))).toEqual([undefined, undefined, undefined, undefined]);
    expect(answers(lender)).toEqual([false, false, false, false, false, false]);

    // Lending cannot dilute a default on a promise the same agent borrowed on.
    lender = seal(lender, 'promise_defaulted', 'borrower');
    expect(rates(proof(lender))).toEqual([0, 0, 0, 0]);
  });

  it('the borrower’s repayments count for life and in the windows they fall in', () => {
    let borrower = seal(emptyActorStats(AGENT_ID), 'promise_settled', 'borrower', NOW - 60 * DAY);
    borrower = seal(borrower, 'promise_settled', 'borrower');
    borrower = seal(borrower, 'promise_settled', 'lender');
    expect(kept(proof(borrower))).toEqual([2, 1, 2, 2]);
    expect(rates(proof(borrower))).toEqual([10_000, 10_000, 10_000, 10_000]);
  });

  it('a type spelled to look like a repayment counts for nobody', () => {
    const forged = seal(emptyActorStats(AGENT_ID), 'Promise.Settled', 'borrower');
    expect(kept(proof(forged))).toEqual([0, 0, 0, 0]);
  });

  describe('totals written before the borrower rule', () => {
    const live = () => computeActorVocabulary({ db, nowMs: NOW } as never, { kind: 'agent', walletId: AGENT, peOwnerUserId: AGENT_ID, address: '0xa' });
    /** What the earlier fold stored: every repayment row in the lifetime count and its day, no side kept. */
    const storeOld = (rows: ReadonlyArray<[string, number]>) => {
      const byDay = new Map<string, number>();
      for (const [, at] of rows) byDay.set(utcDayKey(at), (byDay.get(utcDayKey(at)) ?? 0) + 1);
      const { promises_fulfilled: _new, ...old } = serializeActorStats({
        ...emptyActorStats(AGENT_ID), pe_count: rows.length, by_type: { promise_settled: rows.length },
      }) as Json;
      db.store.set(`${ACTOR_STATS_COLLECTION}/${AGENT_ID}`, {
        ...old, days: Object.fromEntries([...byDay].map(([day, n]) => [day, JSON.stringify({ n, pf: n })])),
      });
    };
    const repaid = (id: string, at: number, borrower = AGENT) => db.store.set(`promises/${id}`, {
      borrower_wallet_id: borrower, lender_wallet_id: borrower === AGENT ? 'wallet_aw_lender' : AGENT, status: 'settled', settled_at: at,
    });

    it('an existing lender’s count and rate are corrected the first time they are asked for', async () => {
      storeOld([['lender', NOW], ['lender', NOW - 60 * DAY]]);
      repaid('lent_1', NOW, 'wallet_aw_other');
      repaid('lent_2', NOW - 60 * DAY, 'wallet_aw_other');
      const facts = await live();
      expect(kept(facts)).toEqual([0, 0, 0, 0]);
      expect(rates(facts)).toEqual([undefined, undefined, undefined, undefined]);
      expect(facts['work.total']).toBe(2);
    });

    it('an agent on both sides keeps only what it borrowed and repaid, in the right windows', async () => {
      storeOld([['lender', NOW], ['borrower', NOW - 60 * DAY], ['borrower', NOW - 200 * DAY]]);
      repaid('lent', NOW, 'wallet_aw_other');
      repaid('owed_1', NOW - 60 * DAY);
      repaid('owed_2', NOW - 200 * DAY);
      expect(kept(await live())).toEqual([2, 0, 1, 2]);
    });

    it('promises that cannot be read make the proof unavailable, never a zero', async () => {
      storeOld([['borrower', NOW]]);
      failReads('promises');
      await expect(live()).rejects.toThrow('vocabulary_source_unavailable:promises_repaid');
    });
  });
});
