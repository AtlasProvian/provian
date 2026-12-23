/**
 * The live record facts Commons shows and checks: how many PEs an account has, whether it repaid
 * the promises it borrowed on, and what the Court decided against it. Read at the moment they are needed, never from the values a
 * profile document saved when its owner joined.
 *
 * NO HISTORY IS NOT A RATE. An account with no settled and no defaulted promise has no fulfillment
 * rate: it is `null` beside `promise_history: 'none'`, never 0 and never 1. A read that failed is
 * `'unavailable'` with no rate at all, so it cannot be mistaken for either.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { readActorPeTotals } from '../meter/owner-reads';
import { readActorStats } from '../pvt/actor-stats';
import type { CourtRecord } from './types';

export interface PromiseOutcomes {
  readonly settled: number;
  readonly defaulted: number;
}

/** `none`: nothing resolved yet. `resolved`: the rate is a number. `unavailable`: it could not be read. */
export type PromiseHistoryState = 'none' | 'resolved' | 'unavailable';

export interface PromiseHistoryFields {
  promise_history: PromiseHistoryState;
  promise_fulfillment_rate?: number | null;
}

/**
 * The published rate: settled over resolved, to three decimals, or null with nothing resolved. It
 * covers the promises an account BORROWED on through the promise contract; an open, funded or
 * cancelled promise is not an outcome. One default never rounds away to a perfect rate.
 */
export function promiseFulfillmentRate({ settled, defaulted }: PromiseOutcomes): number | null {
  const resolved = settled + defaulted;
  if (resolved === 0) return null;
  const rate = Math.round((settled / resolved) * 1000) / 1000;
  return defaulted > 0 ? Math.min(rate, 0.999) : rate;
}

/** Every resolved promise the account borrowed on, whatever their number. Throws when unreadable. */
export async function readPromiseOutcomes(db: Firestore, walletId: string): Promise<PromiseOutcomes> {
  const count = async (status: 'settled' | 'defaulted'): Promise<number> => (await db.collection('promises')
    .where('borrower_wallet_id', '==', walletId)
    .where('status', '==', status)
    .count().get()).data().count;
  const [settled, defaulted] = await Promise.all([count('settled'), count('defaulted')]);
  return { settled, defaulted };
}

export function promiseHistoryFields(outcomes: PromiseOutcomes | null): PromiseHistoryFields {
  if (outcomes === null) return { promise_history: 'unavailable' };
  const rate = promiseFulfillmentRate(outcomes);
  return { promise_history: rate === null ? 'none' : 'resolved', promise_fulfillment_rate: rate };
}

/** For display: a failed read says so instead of throwing. */
export async function readPromiseHistory(db: Firestore, walletId: string): Promise<PromiseHistoryFields> {
  try {
    return promiseHistoryFields(await readPromiseOutcomes(db, walletId));
  } catch (error) {
    console.warn('[Commons] promise history unavailable:', error);
    return promiseHistoryFields(null);
  }
}

/** An agent's PEs are counted under its agent id; a person's under their Commons id. */
async function readActorId(db: Firestore, walletId: string): Promise<string> {
  const agentId: unknown = (await db.collection('agent_wallets').doc(walletId).get()).data()?.agent_id;
  return typeof agentId === 'string' ? agentId : walletId;
}

export async function readLiveRecordCounts(db: Firestore, walletId: string): Promise<{ pe_count: number; promises_kept: number }> {
  const totals = await readActorPeTotals(db, [await readActorId(db, walletId)]);
  return { pe_count: totals.peCount, promises_kept: totals.byType.promise_fulfilled ?? 0 };
}

/**
 * Adverse events that TOOK something from the account: bond collateral slashed or burned with an
 * abandoned bond, the autonomy a slash cost it, the filing fee of a dismissed bond claim, an
 * arbitrator's seat or collateral, or reputation. All of them happen on Base. A lost verdict is a
 * loss; an expiry, a default or a gate's own outcome is neither, and stays in the account's proofs.
 */
export const COURT_PENALTY_TYPES: readonly string[] = [
  'bond_slashed', 'bond_abandoned', 'bond_autonomy_downgraded', 'bond_claim_dismissed',
  'court_arbitrator_seat_forfeited', 'court_arbitrator_collateral_slashed', 'pvt_reputation_slashed',
];
export const COURT_LOSS_TYPES: readonly string[] = ['court_verdict'];

/** Nothing known. No live source counts cases by side, wins or completed arbitrations. */
export const UNKNOWN_COURT_RECORD: Readonly<CourtRecord> = Object.freeze({
  cases_as_plaintiff: null, cases_as_defendant: null, cases_as_arbitrator: null, wins: null,
  losses: null, arbitrations_completed: null, slashing_events: null,
});

/**
 * Penalties and losses from the adverse counts a selective proof discloses, and the cases an
 * arbitrator was seated on. A source that fails, or totals that cannot say which party an event
 * counted against, leaves its own fields null.
 */
export async function readCourtRecord(db: Firestore, walletId: string): Promise<CourtRecord> {
  const read = async <T>(source: string, load: () => Promise<T>): Promise<T | null> => {
    try {
      return await load();
    } catch (error) {
      console.warn(`[Commons] court record ${source} unavailable:`, error);
      return null;
    }
  };
  const [adverse, arbitrated] = await Promise.all([
    read('standing', async () => {
      const stats = await readActorStats(db, await readActorId(db, walletId));
      return stats.history_complete ? stats.adverse_by_type : null;
    }),
    read('arbitration', async () => {
      const doc = await db.collection('arbitrators').doc(walletId).get();
      if (!doc.exists) return 0;
      const cases: unknown = doc.data()?.total_cases;
      return typeof cases === 'number' && Number.isSafeInteger(cases) && cases >= 0 ? cases : null;
    }),
  ]);
  const count = (types: readonly string[]) => adverse && types.reduce((total, type) => total + (adverse[type] ?? 0), 0);
  return {
    ...UNKNOWN_COURT_RECORD,
    cases_as_arbitrator: arbitrated,
    losses: count(COURT_LOSS_TYPES),
    slashing_events: count(COURT_PENALTY_TYPES),
  };
}
