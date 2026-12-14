/**
 * An outcome a site files about a person reaches them as a push; an agent's does not, and a push
 * failure never surfaces.
 */
import { describe, it, expect } from '@jest/globals';
import type { Firestore } from 'firebase-admin/firestore';
import { notifyOutcomeFiled } from './outcome-notify';
import type { sendPushToUser } from '../notifications/pushDispatcher';

function db(wallets: Record<string, Record<string, unknown>>): Firestore {
  return { collection: (name: string) => ({ doc: (id: string) => ({ get: async () => ({ exists: name === 'wallets' && id in wallets, data: () => wallets[id] }) }) }) } as unknown as Firestore;
}
type Sent = { userId: string; title: string; body: string; data: Record<string, string> | undefined };
const capture = (sent: Sent[]): typeof sendPushToUser => (async (_db, userId, m) => {
  sent.push({ userId, title: m.title, body: m.body, data: m.data });
  return { successCount: 1, failureCount: 0, invalidTokens: [], expoCount: 1, fcmCount: 0, hadTokens: true };
}) as typeof sendPushToUser;

describe('notifyOutcomeFiled', () => {
  const W = { w_h: { type: 'human', user_id: 'u_1' } };
  it('pushes an adverse outcome to the person, opening that outcome', async () => {
    const sent: Sent[] = [];
    await notifyOutcomeFiled(db(W), { presenterKind: 'human', presenterWalletId: 'w_h', outcomeId: 'go_1', group: 'adverse', gate: 'gate.example.com' }, capture(sent));
    expect(sent).toEqual([{ userId: 'u_1', title: 'A site reported a problem',
      body: 'gate.example.com filed an adverse outcome on your record. Tap to see it and contest it.',
      data: { type: 'gate_outcome', outcome_id: 'go_1', group: 'adverse' } }]);
  });
  it('a favorable outcome reads as one', async () => {
    const sent: Sent[] = [];
    await notifyOutcomeFiled(db(W), { presenterKind: 'human', presenterWalletId: 'w_h', outcomeId: 'go_2', group: 'favorable', gate: 'g.example.com' }, capture(sent));
    expect(sent[0]?.title).toBe('A site reported an outcome');
  });
  it('RED: an agent, an unknown wallet, or a non-human wallet notifies nobody; a failing push never throws', async () => {
    const sent: Sent[] = [];
    const n = { outcomeId: 'go', group: 'adverse' as const, gate: 'g.example.com' };
    expect(await notifyOutcomeFiled(db(W), { ...n, presenterKind: 'agent', presenterWalletId: 'w_h' }, capture(sent))).toBeNull();
    expect(await notifyOutcomeFiled(db(W), { ...n, presenterKind: 'human', presenterWalletId: 'w_none' }, capture(sent))).toBeNull();
    expect(await notifyOutcomeFiled(db({ w_a: { type: 'agent', user_id: 'u' } }), { ...n, presenterKind: 'human', presenterWalletId: 'w_a' }, capture(sent))).toBeNull();
    expect(sent).toHaveLength(0);
    const boom = (async () => { throw new Error('fcm down'); }) as unknown as typeof sendPushToUser;
    await expect(notifyOutcomeFiled(db(W), { ...n, presenterKind: 'human', presenterWalletId: 'w_h' }, boom)).resolves.toBeNull();
  });
});
