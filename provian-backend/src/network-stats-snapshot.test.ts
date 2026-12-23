import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore } from './core/pvt/__test-helpers__/fake-firestore';
import { type LeaderboardWindow } from './network-stats-projection';
import { readNetworkStatsSnapshot } from './network-stats-snapshot';

const leader = { rank: 1, address: 'public-agent', ownerType: 'agent', peCount: 14, displayName: 'Courier' };
const runnerUp = { rank: 2, address: 'public-person', ownerType: 'human', peCount: 9 };

function participation(wallets: number) {
  return {
    totalPEs: 80, activeWallets: wallets, humanWallets: wallets - 1, agentWallets: 1,
    pesLast24h: 23, leaderboard: [leader, runnerUp],
  };
}

async function read(window: LeaderboardWindow, stats: unknown) {
  const db = createFakeFirestore();
  db.store.set('public_network_stats_v1/current', {
    generation: 'current-board', weekStart: 123, stats: { [window]: stats },
  });
  return readNetworkStatsSnapshot(db as unknown as Firestore, window);
}

describe('public network participation snapshot', () => {
  it.each(['all', 'week'] as const)('keeps the %s board exact without disclosing a new participant’s result', async window => {
    // An internal breakdown of 7/10 followed by 7/11 or 8/11 would reveal the sole new result.
    const snapshot = async (wallets: number, successes: number) => read(window, {
      ...participation(wallets),
      outcomes: { attempts: wallets, successes, rate: successes / wallets },
      leaderboardOwnerIds: ['private-id'],
      leaderboard: [{ ...leader, by_customer: { successes } }, runnerUp],
    });
    const before = await snapshot(10, 7);
    const afterFailure = await snapshot(11, 7);
    const afterSuccess = await snapshot(11, 8);
    expect(before?.stats).toStrictEqual(participation(10));
    expect(afterFailure).toStrictEqual({ generation: 'current-board', weekStart: 123, stats: participation(11) });
    expect(afterSuccess).toStrictEqual(afterFailure);
  });

  it('publishes an empty board and zero counts unchanged', async () => {
    const empty = { totalPEs: 0, activeWallets: 0, humanWallets: 0, agentWallets: 0, pesLast24h: 0, leaderboard: [] };
    expect((await read('all', empty))?.stats).toStrictEqual(empty);
  });

  it('rejects nested private data in place of a public scalar', async () => {
    const extra = { result: 'private' };
    const stats = participation(1);
    expect(await read('all', { ...stats, totalPEs: extra })).toBeNull();
    expect(await read('week', { ...stats, leaderboard: [{ ...leader, displayName: extra }] })).toBeNull();
  });
});
