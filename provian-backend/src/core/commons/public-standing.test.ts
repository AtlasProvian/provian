jest.mock('../protocol/runtime', () => ({ currentProtocolDeployment: jest.fn(async () => { const fixture = require('../../__test-helpers__/protocol-fixture').protocolDeploymentFixture; return { ...fixture, addresses: { ...fixture.addresses } }; }) }));
/**
 * What the public can read about an account's standing: its Commons court record, the bond and claim
 * lists, and the action counts on its public record.
 *
 * A saved court record is planted wrong throughout, and every private field carries PRIVATE: a
 * surface that serves either one reddens here.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import express from 'express';
import request from 'supertest';

jest.mock('../agent-bank/pe-utils', () => ({ __esModule: true, generatePE: async () => ({ peId: 'pe_mock', pe_id: 'pe_mock' }) }));
jest.mock('../../routes/middleware/commons-auth', () => ({ __esModule: true, getAuthenticatedWallet: async () => null }));

import type { RedisCache } from '../../cache';
import { createAgentProfileRouter } from '../../routes/agent-profile';
import { createAgentRecordRouter } from '../../routes/agent-record';
import { createCommonsRouter } from '../../routes/commons';
import { ACTOR_STATS_COLLECTION, ACTOR_STATS_SCHEMA, emptyActorStats } from '../pvt/actor-stats';
import { createFakeFirestore, type FakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { browseRegistry, buildRegistryRecordCounts, getProfile, joinCommons, updateProfile } from './profiles';
import { COMMONS_COLLECTIONS, type CommonsDeps } from './types';

const AGENT = 'wallet_aw_subject';
const AGENT_ID = 'agent_subject';
const PERSON = 'user_person';
const SAVED = {
  cases_as_plaintiff: 0, cases_as_defendant: 0, cases_as_arbitrator: 0, wins: 9, losses: 0, arbitrations_completed: 0, slashing_events: 0,
};
const court = (known: Record<string, number | null>) => ({
  cases_as_plaintiff: null, cases_as_defendant: null, cases_as_arbitrator: null, wins: null, losses: null,
  arbitrations_completed: null, slashing_events: null, ...known,
});

let db: FakeFirestore;
let deps: CommonsDeps;
const cache = { get: async () => null, set: async () => undefined, checkRateLimit: async () => ({ allowed: true, retryAfter: 0 }) } as unknown as RedisCache;

const stats = (fields: Record<string, unknown>, actor = AGENT_ID) =>
  db.store.set(`${ACTOR_STATS_COLLECTION}/${actor}`, { ...emptyActorStats(actor), pe_count: 5, ...fields });

function failReads(collection: string): void {
  const read = db.collection.bind(db);
  jest.spyOn(db, 'collection').mockImplementation(((name: string) => {
    if (name === collection) throw new Error(`${collection} is down`);
    return read(name);
  }) as typeof db.collection);
}

function app() {
  const server = express();
  server.use('/v1/agents', createAgentRecordRouter({ db, cache } as never), createAgentProfileRouter({ db, cache } as never));
  server.use('/v1/commons', createCommonsRouter(deps as never));
  return server;
}

/** The court record as each surface serves it. */
async function everywhere(wallet = AGENT, standingDown = false): Promise<unknown[]> {
  const server = app();
  const served: unknown[] = [(await getProfile(deps, wallet)).court_record];
  served.push((await request(server).get(`/v1/commons/agent/${wallet}`).expect(200)).body.court_record);
  db.store.set('public_stats_snapshots_v1/registry_record_counts', { payload: JSON.stringify(await buildRegistryRecordCounts(deps)) });
  const listed = await browseRegistry(deps, {});
  served.push(listed.profiles.find(p => p.wallet_id === wallet)?.court_record);
  served.push((await updateProfile(deps, wallet, { bio: 'new' })).court_record);
  if (wallet === AGENT) {
    const profile = await request(server).get(`/v1/agents/${wallet}/profile`);
    // Without its activity totals the whole profile is refused, court record included.
    if (standingDown) expect(profile.status).toBe(500); else served.push(profile.body.commons.court_record);
    served.push((await joinCommons(deps, wallet, AGENT_ID, null, { display_name: 'Subject' })).profile?.court_record);
  }
  return served;
}
const allEqual = (served: unknown[], expected: unknown) => {
  expect(served.length).toBeGreaterThanOrEqual(4);
  for (const record of served) expect(record).toEqual(expected);
};

const launch = process.env.PUBLIC_LAUNCH;
beforeEach(() => {
  process.env.PUBLIC_LAUNCH = 'true';
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
  db = createFakeFirestore();
  deps = { db, cache, peBuffer: { enqueue: () => {} }, recordPEAccrual: async () => {} } as unknown as CommonsDeps;
  db.store.set(`agent_wallets/${AGENT}`, { id: AGENT, agent_id: AGENT_ID, address: `0x${'aa'.repeat(20)}`, status: 'active', platform: 'sdk' });
  for (const [wallet, participant_type] of [[AGENT, 'agent'], [PERSON, 'human']]) {
    db.store.set(`${COMMONS_COLLECTIONS.PROFILES}/${wallet}`, {
      wallet_id: wallet, participant_type, display_name: 'Subject', attestation_tier: 'software', status: 'active',
      commons_join_date: 1, pe_count: 0, court_record: SAVED,
    });
  }
});
afterEach(() => {
  jest.restoreAllMocks();
  if (launch === undefined) delete process.env.PUBLIC_LAUNCH; else process.env.PUBLIC_LAUNCH = launch;
});

describe('the Commons court record', () => {
  it('takes penalties and losses from the adverse counts a proof uses, past a saved record of none', async () => {
    stats({
      by_type: { bond_slashed: 3, court_verdict: 5, promise_defaulted: 1 }, // the winner's and the wronged party's rows too
      adverse_by_type: { bond_slashed: 1, court_arbitrator_seat_forfeited: 1, court_verdict: 2, promise_defaulted: 1, gate_outcome_adverse: 1 },
    });
    db.store.set(`arbitrators/${AGENT}`, { total_cases: 4 });
    allEqual(await everywhere(), court({ cases_as_arbitrator: 4, losses: 2, slashing_events: 2 }));
  });

  it('a clean account has zero penalties and losses; what has no source is unknown, not zero', async () => {
    stats({});
    allEqual(await everywhere(), court({ cases_as_arbitrator: 0, losses: 0, slashing_events: 0 }));
    allEqual(await everywhere(PERSON), court({ cases_as_arbitrator: 0, losses: 0, slashing_events: 0 }));
  });

  it.each([
    ['standing that cannot be read', () => failReads(ACTOR_STATS_COLLECTION)],
    ['adverse rows that predate the party-at-fault split', () => stats({ by_type: { bond_slashed: 1 }, adverse_by_type: undefined })],
    ['totals that do not cover the whole history', () => stats({ history_complete: false })],
  ])('%s: penalties and losses are unknown, never "none"', async (name, seed) => {
    seed();
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    allEqual(await everywhere(AGENT, name === 'standing that cannot be read'), court({ cases_as_arbitrator: 0 }));
  });

  it('an unread or malformed arbitrator record leaves only that count unknown', async () => {
    stats({ adverse_by_type: { bond_slashed: 1 } });
    db.store.set(`arbitrators/${AGENT}`, { total_cases: 'four' });
    allEqual(await everywhere(), court({ losses: 0, slashing_events: 1 }));
    failReads('arbitrators');
    allEqual(await everywhere(), court({ losses: 0, slashing_events: 1 }));
  });

  it('a list with no published counts says nothing is known', async () => {
    stats({});
    for (const listed of (await browseRegistry(deps, {})).profiles) expect(listed.court_record).toEqual(court({}));
  });

  it('is never saved: rejoining replaces the old copy with "unknown"', async () => {
    stats({ adverse_by_type: { bond_slashed: 1 } });
    const key = `${COMMONS_COLLECTIONS.PROFILES}/${AGENT}`;
    db.store.set(key, { ...db.store.get(key), status: 'inactive' }); // the member left
    const { profile } = await joinCommons(deps, AGENT, AGENT_ID, null, {
      display_name: 'Subject', message_pubkey: Buffer.alloc(32, 7).toString('base64url'),
    });
    expect(profile?.court_record).toEqual(court({ cases_as_arbitrator: 0, losses: 0, slashing_events: 1 }));
    expect(db.store.get(key)?.court_record).toEqual(court({}));
  });
});

describe('GET /v1/commons/bonds/stats', () => {
  const A = `0x${'a1'.repeat(20)}`;
  const B = `0x${'b2'.repeat(20)}`;
  const CLAIM = `0x${'c3'.repeat(32)}`;
  const seed = () => {
    db.store.set('bonds/bond_PRIVATE_1', {
      bond_id: 'bond_PRIVATE_1', agent_wallet_id: 'wallet_PRIVATE', agent_address: A, autonomy_level: 2, amount_pvt: '4242', posted_locked_atomic: '500000000000000000000',
      total_deposited_pvt: '516', trust_discount_bps: 4242, status: 'active', chain: 'base', post_tx_hash: '0xPRIVATE',
      renewal_deadline: 900, last_renewal_at: 5, pending_claims: 1, pe_ids: ['pe_PRIVATE'], created_at: 10, updated_at: 20,
    });
    db.store.set('bonds/bond_PRIVATE_2', { agent_address: 'PRIVATE', amount_pvt: '9', status: 'active', chain: 'solana', created_at: 11 });
    const claim = {
      claim_id: 'claim_PRIVATE', bond_id: 'bond_PRIVATE_1', claimant_wallet_id: 'wallet_PRIVATE_c', claimant_address: B,
      respondent_wallet_id: 'wallet_PRIVATE_r', respondent_address: A, description: 'PRIVATE words', evidence_pe_ids: ['pe_PRIVATE'],
      filing_fee_pvt: '10', status: 'filed', chain: 'base', filing_tx_hash: '0xPRIVATE', filing_block_number: 7,
      onchain_claim_id: CLAIM, general_dispute_id: 'gd_PRIVATE', resolution_summary: 'PRIVATE', court_finding: 'PRIVATE',
      created_at: 30, updated_at: 40,
    };
    db.store.set('bond_claims/claim_1', claim);
    db.store.set('bond_claims/claim_2', { ...claim, onchain_claim_id: undefined, created_at: 31 }); // never on Base
    db.store.set('bond_claims/claim_3', { ...claim, onchain_claim_id: `0x${'d4'.repeat(32)}`, status: 'upheld', onchain_settlement: 'pending', created_at: 29 });
  };

  it('answers with what is on Base and nothing else', async () => {
    seed();
    const { body } = await request(app()).get('/v1/commons/bonds/stats').expect(200);
    expect(JSON.stringify(body)).not.toMatch(/PRIVATE|4242/);
    expect(body).toStrictEqual({
      active_bond_count: 1,
      recent_claim_count: 2,
      total_locked_pvt: '500.0',
      active_bonds: [{ bond_id: A, agent_address: A, autonomy_level: 2, amount_pvt: '500.0', status: 'active', created_at: 10, renewal_due_at: 900 }],
      recent_claims: [
        { claim_id: CLAIM, claimant_address: B, respondent_address: A, claimant_wallet_id: B, respondent_wallet_id: A, status: 'filed', filed_at: 30 },
        // Decided off-chain, still open on Base.
        { claim_id: `0x${'d4'.repeat(32)}`, claimant_address: B, respondent_address: A, claimant_wallet_id: B, respondent_wallet_id: A, status: 'filed', filed_at: 29 },
      ],
    });
  });

  it('gives a released app every value its bond screen prints', async () => {
    seed();
    const { body } = await request(app()).get('/v1/commons/bonds/stats').expect(200);
    for (const bond of body.active_bonds) for (const key of ['bond_id', 'agent_address', 'amount_pvt', 'created_at']) expect(bond[key]).toBeTruthy();
    // The screen takes a bare integer for atomic units: only a decimal string prints as 500 PVT.
    for (const amount of [body.total_locked_pvt, body.active_bonds[0].amount_pvt]) expect(() => BigInt(amount)).toThrow();
    for (const claim of body.recent_claims) for (const key of ['claim_id', 'claimant_wallet_id', 'respondent_wallet_id', 'status', 'filed_at']) expect(claim[key]).toBeTruthy();
  });

  it('answers empty lists and zero with no bonds', async () => {
    const { body } = await request(app()).get('/v1/commons/bonds/stats').expect(200);
    expect(body).toStrictEqual({ active_bond_count: 0, recent_claim_count: 0, total_locked_pvt: '0', active_bonds: [], recent_claims: [] });
  });
});

describe('private outcomes on the public agent record', () => {
  const read = async () => {
    const server = app();
    const record = (await request(server).get(`/v1/agents/${AGENT}/record`).expect(200)).body;
    const profile = (await request(server).get(`/v1/agents/${AGENT}/profile`).expect(200)).body;
    const provenance = (await request(server).get(`/v1/agents/${AGENT}/provenance`).expect(200)).body;
    return { record, profile, provenance };
  };
  const PRIVATE = {
    court_general_dispute_filed: 2, court_general_dispute_resolved: 1, court_evidence_submitted: 3, promise_broken: 1, promise_disputed: 1,
  };
  const ON_BASE = {
    court_verdict: 1, court_escalated: 1, escrow_disputed: 1, bond_claim_filed: 1, bond_slashed: 1, promise_defaulted: 1,
  };

  it('the activity breakdown names no private outcome, keeps everything on Base and still adds up', async () => {
    stats({ schema_version: ACTOR_STATS_SCHEMA, pe_count: 18, by_type: { ...PRIVATE, ...ON_BASE, test_run: 2, badge_earned: 2 } });
    const { record, profile, provenance } = await read();
    for (const types of [record.provenance.action_types, profile.action_type_breakdown, provenance.action_type_breakdown]) {
      expect(types).toEqual({ ...ON_BASE, test_run: 2, other: 10 });
    }
    expect(Object.values(record.provenance.families as Record<string, number>).reduce((a, b) => a + b, 0)).toBe(18);
    expect(record.provenance.breakdown_counts).toMatchObject({ actor_pe_count: 18, by_type: 18 });
    // The two Court events on Base; the off-chain cases would have made it eight.
    expect(record.provenance.families.governance).toBe(2);
  });

  it('"other" also holds account upkeep, so it does not reveal that a private outcome exists', async () => {
    stats({ pe_count: 3, by_type: { badge_earned: 2, test_run: 1 } });
    expect((await read()).record.provenance.action_types).toEqual({ other: 2, test_run: 1 });
  });

  it('the categories beside it do not single one out either', async () => {
    stats({ pe_count: 3, by_type: { promise_broken: 1, court_general_dispute_filed: 1, external_address_proven: 1 } });
    db.store.set(`pvt_accrual/${AGENT_ID}`, { totalPEs: 3, pesByCategory: { wallet: 0, agent: 0, x402: 0, promises: 1, other: 2 } });
    const { profile, provenance } = await read();
    for (const served of [profile, provenance]) {
      expect(served.action_type_breakdown).toEqual({ other: 3 });
      expect(served.provenance.category_breakdown).toMatchObject({ other: 3 });
      expect(served.provenance.category_breakdown).not.toHaveProperty('promises');
    }
  });

  it('only a dispute decided against the agent is counted', async () => {
    stats({});
    const dispute = (id: string, fields: Record<string, unknown>) => db.store.set(`general_disputes/${id}`, { respondent: AGENT, filed_by: 'wallet_aw_other', ...fields });
    dispute('open', { status: 'voting' });
    dispute('dismissed', { resolution: 'dismissed' });
    dispute('filed_by_agent', { respondent: 'wallet_aw_other', filed_by: AGENT });
    expect((await read()).record.court.general_disputes).toStrictEqual({ resolved_against_agent: 0 });
    dispute('upheld', { resolution: 'upheld' });
    dispute('partial', { resolution: 'partial' });
    expect((await read()).record.court.general_disputes).toStrictEqual({ resolved_against_agent: 2 });
  });
});
