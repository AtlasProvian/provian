/**
 * Promises kept, for an actor whose running totals predate the borrower rule.
 *
 * Those totals counted a repayment on every row it sealed, the lender's included, and did not keep
 * which side each row was on. The promise itself names its borrower and when it was repaid, so the
 * lifetime count and every day bucket are answered from the promises this actor borrowed on. An
 * actor whose totals already carry the borrower's count is returned untouched and nothing is read.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { visitQueryDocuments } from '../provenance/private-store';
import { emptyDayBucket, utcDayKey, type ActorStatsDayBucket, type ActorStatsDoc } from '../pvt/actor-stats';

/** Throws when the promises cannot be read or do not settle the question: never a silent zero. */
export async function withBorrowerPromiseCredit(db: Firestore, stats: ActorStatsDoc, walletId: string): Promise<ActorStatsDoc> {
  if (stats.promises_fulfilled !== null) return stats;
  // Promises two people closed together carry no day of their own here, so once their count is mixed
  // with repayments no window can be stated.
  if ((stats.by_type.promise_fulfilled ?? 0) > 0) throw new Error('promise_credit_days_unknown');

  const repaidOn = new Map<string, number>();
  let repaid = 0;
  await visitQueryDocuments(
    db.collection('promises').where('borrower_wallet_id', '==', walletId).where('status', '==', 'settled'),
    (doc) => {
      const settledAt: unknown = doc.data().settled_at;
      if (typeof settledAt !== 'number' || !Number.isSafeInteger(settledAt) || settledAt <= 0) {
        throw new Error('promise_credit_settlement_time_missing');
      }
      repaid += 1;
      const day = utcDayKey(settledAt);
      repaidOn.set(day, (repaidOn.get(day) ?? 0) + 1);
    },
  );

  const days: Record<string, ActorStatsDayBucket> = {};
  for (const [day, bucket] of Object.entries(stats.days)) days[day] = { ...bucket, pf: repaidOn.get(day) ?? 0 };
  for (const [day, pf] of repaidOn) days[day] ??= { ...emptyDayBucket(), pf };
  return { ...stats, promises_fulfilled: repaid, days };
}
