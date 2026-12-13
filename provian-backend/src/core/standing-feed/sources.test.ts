/**
 * The adverse-standing source: an adverse event counted in `actor_stats_v1` stages its
 * `adverse_event` in the same transaction, under the presenter's current handle — and nothing else
 * does. RED controls: a non-adverse bump, a self-staged type, an unconfigured feed, and a failed
 * commit each stage nothing.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { bumpActorStatsWithOutcome, isAdverseFeedBump, type ActorStatsBump } from '../pvt/actor-stats';
import { STANDING_FEED_EVENTS_COLLECTION, standingFeedEventId } from './events';
import { presenterHandle, STANDING_HANDLE_SECRET_ENV } from './handles';

const SECRET = 'cd'.repeat(32);
const NOW = 1_800_000_000_000;

function bump(actionType: string, peId: string, extra: Partial<ActorStatsBump> = {}): ActorStatsBump {
  return {
    actorId: 'agent-ext-1', peId, actionType, family: 'institutional', witnessClass: 'relay_verified', timestampMs: NOW,
    attestationTier: 'software', witnessObservedTokens: null, bodyDeclaredTokens: null, independentOriginCount: 0,
    approvalsCited: 0, composition: null, ...extra,
  };
}

function feedEvents(db: ReturnType<typeof createFakeFirestore>): Array<[string, Record<string, unknown>]> {
  return [...db.store.entries()].filter(([k]) => k.startsWith(`${STANDING_FEED_EVENTS_COLLECTION}/`));
}

describe('adverse standing events reach the standing feed in the counting commit', () => {
  const saved = process.env[STANDING_HANDLE_SECRET_ENV];
  beforeEach(() => { process.env[STANDING_HANDLE_SECRET_ENV] = SECRET; });
  afterAll(() => { if (saved === undefined) delete process.env[STANDING_HANDLE_SECRET_ENV]; else process.env[STANDING_HANDLE_SECRET_ENV] = saved; });

  it('an adverse bump stages one adverse_event under the agent wallet handle at its current epoch', async () => {
    const db = createFakeFirestore();
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext-1', rotation_count: 2 });
    const r = await bumpActorStatsWithOutcome(db as unknown as Firestore, bump('promise_defaulted', 'pe_bad_1'), NOW);
    expect(r.applied).toBe(true);
    const events = feedEvents(db);
    expect(events).toHaveLength(1);
    expect(events[0][0]).toBe(`${STANDING_FEED_EVENTS_COLLECTION}/${standingFeedEventId({ kind: 'adverse_event', sourceId: 'pe_bad_1' })}`);
    expect(events[0][1]).toEqual({ kind: 'adverse_event', handle: presenterHandle(Buffer.from(SECRET, 'hex'), 'wallet_aw_1', 2), at_ms: NOW, sequenced: false });
    // The same PE bumped again is not counted, and so not staged, twice.
    await bumpActorStatsWithOutcome(db as unknown as Firestore, bump('promise_defaulted', 'pe_bad_1'), NOW);
    expect(feedEvents(db)).toHaveLength(1);
  });

  it('a person resolves to their wallets/ doc id at epoch 0', async () => {
    const db = createFakeFirestore();
    db.store.set('wallets/wallet_h1', { user_id: 'user-1', type: 'human' });
    await bumpActorStatsWithOutcome(db as unknown as Firestore, bump('promise_defaulted', 'pe_h', { actorId: 'user-1' }), NOW);
    expect(feedEvents(db)[0][1].handle).toBe(presenterHandle(Buffer.from(SECRET, 'hex'), 'wallet_h1', 0));
  });

  it('RED: a non-adverse bump, a self-staged gate outcome and an unconfigured feed stage nothing', async () => {
    expect(isAdverseFeedBump(bump('promise_defaulted', 'x'))).toBe(true);
    expect(isAdverseFeedBump(bump('promise_fulfilled', 'x'))).toBe(false);
    expect(isAdverseFeedBump(bump('gate_outcome_adverse', 'x'))).toBe(false);
    expect(isAdverseFeedBump(bump('promise_defaulted', 'x', { continuity: true }))).toBe(false);
    const db = createFakeFirestore();
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext-1', rotation_count: 0 });
    await bumpActorStatsWithOutcome(db as unknown as Firestore, bump('promise_fulfilled', 'pe_ok'), NOW);
    await bumpActorStatsWithOutcome(db as unknown as Firestore, bump('gate_outcome_adverse', 'pe_gate'), NOW);
    expect(feedEvents(db)).toHaveLength(0);
    delete process.env[STANDING_HANDLE_SECRET_ENV];
    await bumpActorStatsWithOutcome(db as unknown as Firestore, bump('promise_defaulted', 'pe_bad_2'), NOW);
    expect(feedEvents(db)).toHaveLength(0);
  });

  it('RED: when the feed write fails the adverse count rolls back with it', async () => {
    const db = createFakeFirestore({ failTxnWriteTo: STANDING_FEED_EVENTS_COLLECTION });
    db.store.set('agent_wallets/wallet_aw_1', { agent_id: 'agent-ext-1', rotation_count: 0 });
    await expect(bumpActorStatsWithOutcome(db as unknown as Firestore, bump('promise_defaulted', 'pe_bad_3'), NOW)).rejects.toThrow();
    expect(db.store.has('actor_stats_v1/agent-ext-1')).toBe(false);
  });
});
