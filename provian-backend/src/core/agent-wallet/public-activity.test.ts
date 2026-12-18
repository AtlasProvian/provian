import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { ACTOR_STATS_COLLECTION } from '../pvt/actor-stats';
import { readPublicAgentActivity } from './public-activity';

describe('single-agent public activity', () => {
  it('counts a shared key once and accepts older rows without continuity', async () => {
    const fake = createFakeFirestore();
    fake.store.set(`${ACTOR_STATS_COLLECTION}/one`, { pe_count: 1 });
    expect(await readPublicAgentActivity(fake as unknown as Firestore, 'one', 'one')).toEqual({
      pe_count: 1, witnessed_actions: 1, continuity_records: 0, total_envelopes: 1,
    });
  });

  it('preserves the ranking input even when only the wallet key has activity', async () => {
    const fake = createFakeFirestore();
    fake.store.set(`${ACTOR_STATS_COLLECTION}/wallet`, { pe_count: 4, continuity_records: 9 });
    expect(await readPublicAgentActivity(fake as unknown as Firestore, 'agent', 'wallet')).toEqual({
      pe_count: 0, witnessed_actions: 4, continuity_records: 9, total_envelopes: 13,
    });
  });
});
