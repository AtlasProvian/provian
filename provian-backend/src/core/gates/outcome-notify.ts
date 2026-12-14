/**
 * An outcome a site files about a person reaches them: a push to the person's phone, naming the site
 * and opening that outcome (with Contest) when tapped. Sent after the outcome is sealed; a failed push
 * never undoes the outcome, and the person still sees it in the app's attention rows.
 *
 * Only a person is notified here: an agent's outcomes reach the agent through its own record and
 * vocabulary. The push carries the outcome id and its group, nothing from the outcome's detail.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { sendPushToUser, type SendPushToUserResult } from '../notifications/pushDispatcher';

export interface OutcomeNotice {
  readonly presenterKind: string;
  readonly presenterWalletId: string;
  readonly outcomeId: string;
  readonly group: 'favorable' | 'adverse';
  readonly gate: string;
}

/** The person's user id for their first-party human wallet, or null. */
async function userIdForHumanWallet(db: Firestore, walletId: string): Promise<string | null> {
  const snap = await db.collection('wallets').doc(walletId).get();
  if (!snap.exists) return null;
  const w = snap.data() as { type?: unknown; user_id?: unknown };
  return w.type === 'human' && typeof w.user_id === 'string' && w.user_id.length > 0 ? w.user_id : null;
}

/** Push the outcome to the person it is about. Never throws; returns null when nobody was notified. */
export async function notifyOutcomeFiled(
  db: Firestore,
  notice: OutcomeNotice,
  send: typeof sendPushToUser = sendPushToUser,
): Promise<SendPushToUserResult | null> {
  if (notice.presenterKind !== 'human') return null;
  try {
    const userId = await userIdForHumanWallet(db, notice.presenterWalletId);
    if (!userId) return null;
    return await send(db, userId, {
      title: notice.group === 'adverse' ? 'A site reported a problem' : 'A site reported an outcome',
      body: notice.group === 'adverse'
        ? `${notice.gate} filed an adverse outcome on your record. Tap to see it and contest it.`
        : `${notice.gate} filed a good outcome on your record. Tap to see it.`,
      data: { type: 'gate_outcome', outcome_id: notice.outcomeId, group: notice.group },
      priority: notice.group === 'adverse' ? 'high' : 'normal',
    });
  } catch (err) {
    console.error('[GateOutcomes] outcome push failed (the outcome is recorded):', err instanceof Error ? err.message : 'unknown');
    return null;
  }
}
