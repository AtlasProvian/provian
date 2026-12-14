/**
 * Opening one outcome marks only that outcome seen; a presentation still on its way to its gate is
 * an attention row until the gate answers and the person sees the answer.
 *
 * RED controls, in this suite: marking every fetched id seen (what the outcomes list used to do)
 * removes BOTH rows, so the per-outcome test tells the two apart; an empty outbox adds no return row.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

const store = new Map<string, string>();
vi.mock('@react-native-async-storage/async-storage', () => ({
    default: {
        getItem: async (k: string) => store.get(k) ?? null,
        setItem: async (k: string, v: string) => { store.set(k, v); },
        removeItem: async (k: string) => { store.delete(k); },
    },
}));

const getGateOutcomes = vi.fn();
vi.mock('../../services/RelayAPIService', () => ({
    default: {
        getWalletApprovalRequests: async () => [],
        getContinuityApprovals: async () => [],
        getWalletPresentationRequests: async () => [],
        getAgentRecoveryAlerts: async () => [],
        getLinkRequests: async () => ({ link_requests: [], count: 0 }),
        listMyHumanPromises: async () => ({ promises: [], myAddress: '0x00000000000000000000000000000000000000aa' }),
        getLinkedAgentIdentities: async () => ({ linked_agents: [] }),
        getCachedLinkedAgentIdentities: () => null,
        getHumanRecoveryAnchor: async () => undefined,
        getGateOutcomes: () => getGateOutcomes(),
    },
}));
vi.mock('../commons/CommonsService', () => ({
    unreadThreads: async () => ({ threads: [] }),
    getMyHumanJobs: async () => ({ posted: [], assigned: [], total: 0, has_more: false }),
    getJobDispute: async () => null,
    getHumanJobEscrowFunding: async () => null,
    getPendingConsents: async () => ({ consents: [] }),
    getMyChallenges: async () => ({ challenges: [], present_to_prefix: '' }),
    getPendingThreadPresentationRequests: async () => ({ requests: [], count: 0 }),
}));

import { loadAttention } from './attention';
import { markOutcomeOpened, markOutcomesSeen } from '../approvals/gateOutcomeSeen';
import { createReturnOutbox } from '../presentation/returnOutbox';
import type { ChallengeEnvelope } from '../presentation/challengeEnvelope';

const outcome = (id: string) => ({
    outcome_id: id, gate_domain: 'gate.example.com', outcome: 'violated_policy', group: 'adverse',
    occurred_at: 1790000000, presentation_id: 'p', contested: false,
});
const outcomeRows = async () => (await loadAttention()).items.filter((i) => i.kind === 'outcome').map((i) => i.outcome?.outcome_id);

beforeEach(() => {
    store.clear();
    getGateOutcomes.mockReset().mockResolvedValue([outcome('go_first'), outcome('go_second')]);
});

describe('opening one outcome', () => {
    it('two unread; open the first; the second\'s attention row remains', async () => {
        expect(await outcomeRows()).toEqual(['go_first', 'go_second']);
        await markOutcomeOpened('go_first');
        expect(await outcomeRows()).toEqual(['go_second']);
    });

    it('RED: marking every fetched outcome seen (the old list behavior) drops both rows', async () => {
        await markOutcomesSeen(['go_first', 'go_second']);
        expect(await outcomeRows()).toEqual([]);
    });
});

describe('a presentation on its way to its gate', () => {
    const ENV = {
        v: 1, audience: 'gate.example.com', challenge: 'b'.repeat(64), issuedAt: 1790000000, expiresAt: 4102444800,
        requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' }, return: 'https://gate.example.com/r', sig: 'x',
    } as unknown as ChallengeEnvelope;

    it('is a row while pending, then a row with the answer until seen (RED: an empty outbox adds none)', async () => {
        getGateOutcomes.mockResolvedValue([]);
        expect((await loadAttention()).items.filter((i) => i.kind === 'gate_return')).toEqual([]);

        let answer: 'fail' | 'allow' = 'fail';
        const outbox = createReturnOutbox({
            deliver: async () => (answer === 'fail' ? { delivered: false, error: 'deadline' } : { delivered: true, status: 200, decision: 'allow', reasons: [], repeat: false }),
        });
        const id = await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'gate.example.com', address: '0xa' });
        await outbox.deliverNow(id);
        let snap = await loadAttention();
        const pendingRow = snap.items.find((i) => i.kind === 'gate_return');
        expect(pendingRow?.gateReturn).toMatchObject({ kind: 'pending', gateName: 'gate.example.com', lastError: 'deadline' });
        expect(JSON.stringify(pendingRow)).not.toContain('"tok"');
        expect(snap.counts.gateReturns).toBe(1);

        answer = 'allow';
        await outbox.deliverNow(id);
        snap = await loadAttention();
        expect(snap.items.find((i) => i.kind === 'gate_return')?.gateReturn).toMatchObject({ kind: 'answered', decision: 'allow' });

        await outbox.acknowledge(id);
        expect((await loadAttention()).items.filter((i) => i.kind === 'gate_return')).toEqual([]);
    });
});
