import type { Firestore } from 'firebase-admin/firestore';
import { readActorStats, type ActorStatsDoc } from '../pvt/actor-stats';

export interface PublicActivityCounts {
  witnessed_actions: number;
  continuity_records: number;
  total_envelopes: number;
}

// Callers supply one row per distinct actor key. Historical accrual includes
// legacy adjustments, so it cannot supply either component of this identity.
export function publicActivityCounts(
  rows: readonly Pick<ActorStatsDoc, 'pe_count' | 'continuity_records'>[],
): PublicActivityCounts {
  let witnessed_actions = 0;
  let continuity_records = 0;
  for (const row of rows) {
    witnessed_actions += row.pe_count;
    continuity_records += row.continuity_records ?? 0;
  }
  return { witnessed_actions, continuity_records, total_envelopes: witnessed_actions + continuity_records };
}

// Single-profile lookups historically reported only the agent key in pe_count.
// Preserve that field for existing clients and ranking calculations.
export async function readPublicAgentActivity(db: Firestore, agentId: string, walletId: string) {
  const keys = [...new Set([agentId || walletId, walletId])];
  const rows = await Promise.all(keys.map(key => readActorStats(db, key)));
  return { ...publicActivityCounts(rows), pe_count: rows[0].pe_count };
}
