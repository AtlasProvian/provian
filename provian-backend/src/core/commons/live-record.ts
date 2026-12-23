/**
 * The live record facts Commons shows and checks: how many PEs an account has, and whether it
 * repaid the promises it borrowed on. Read at the moment they are needed, never from the values a
 * profile document saved when its owner joined.
 *
 * NO HISTORY IS NOT A RATE. An account with no settled and no defaulted promise has no fulfillment
 * rate: it is `null` beside `promise_history: 'none'`, never 0 and never 1. A read that failed is
 * `'unavailable'` with no rate at all, so it cannot be mistaken for either.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { readActorPeTotals } from '../meter/owner-reads';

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
export async function readLiveRecordCounts(db: Firestore, walletId: string): Promise<{ pe_count: number; promises_kept: number }> {
  const agentId: unknown = (await db.collection('agent_wallets').doc(walletId).get()).data()?.agent_id;
  const totals = await readActorPeTotals(db, [typeof agentId === 'string' ? agentId : walletId]);
  return { pe_count: totals.peCount, promises_kept: totals.byType.promise_fulfilled ?? 0 };
}
