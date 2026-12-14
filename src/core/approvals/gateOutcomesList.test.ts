/**
 * The outcomes list goes past the newest 50, and an outcome named by a notification opens wherever
 * it falls.
 *
 * RED controls, in this suite: a pager over a service that drops the cursor (the old behavior)
 * never reaches the 51st outcome; without the get-one fetch, a focused outcome off page one is not
 * on the screen at all; a failed get-one is `error`, never a silent empty.
 */
import { describe, it, expect, vi } from 'vitest';
import type { GateOutcome, GateOutcomePage } from '../../services/RelayAPIService';
import { loadFirstOutcomePage, loadNextOutcomePage, mergeOutcomePage, orderWithFocus, resolveFocusedOutcome } from './gateOutcomesList';

const outcome = (n: number): GateOutcome => ({
    outcome_id: `go_${String(n).padStart(3, '0')}`, gate_domain: 'gate.example.com', outcome: 'completed', group: 'favorable',
    occurred_at: 1790000000 - n, presentation_id: `p${n}`, contested: false,
});
const ALL = Array.from({ length: 51 }, (_, i) => outcome(i + 1)); // newest first; go_051 is the oldest

/** The relay: 50 a page, a cursor naming where the next page starts. */
const relay = vi.fn(async (cursor: string | null): Promise<GateOutcomePage> => {
    const start = cursor === null ? 0 : Number(cursor);
    const page = ALL.slice(start, start + 50);
    return { outcomes: page, nextCursor: start + 50 < ALL.length ? String(start + 50) : null };
});
/** The old client: the cursor never reached the relay. */
const cursorDropping = async (_cursor: string | null): Promise<GateOutcomePage> => relay(null);

describe('outcome pages', () => {
    it('the 51st outcome is reachable through the next page (RED: a cursor-dropping read never reaches it)', async () => {
        const first = await loadFirstOutcomePage(relay);
        expect(first.outcomes).toHaveLength(50);
        expect(first.nextCursor).toBe('50');
        const second = await loadNextOutcomePage(first, relay);
        expect(second.outcomes).toHaveLength(51);
        expect(second.outcomes[50].outcome_id).toBe('go_051');
        expect(second.nextCursor).toBeNull();
        expect(await loadNextOutcomePage(second, relay)).toBe(second);

        let stuck = await loadFirstOutcomePage(cursorDropping);
        for (let i = 0; i < 3; i++) stuck = await loadNextOutcomePage(stuck, cursorDropping);
        expect(stuck.outcomes.map((o) => o.outcome_id)).not.toContain('go_051');
        expect(stuck.outcomes).toHaveLength(50);
    });

    it('a page that repeats rows adds each outcome once; a read failure throws, leaving the loaded rows to the caller', async () => {
        expect(mergeOutcomePage([outcome(1), outcome(2)], [outcome(2), outcome(3)]).map((o) => o.outcome_id)).toEqual(['go_001', 'go_002', 'go_003']);
        const first = await loadFirstOutcomePage(relay);
        await expect(loadNextOutcomePage(first, async () => { throw new Error('HTTP 503'); })).rejects.toThrow('HTTP 503');
        expect(first.outcomes).toHaveLength(50);
    });
});

describe('an outcome a notification names', () => {
    it('one not on page one is fetched by id and leads the list (RED: without the fetch it is not shown at all)', async () => {
        const first = await loadFirstOutcomePage(relay);
        const fetchOne = vi.fn(async (id: string) => ALL.find((o) => o.outcome_id === id) ?? null);
        const focused = await resolveFocusedOutcome(first.outcomes, 'go_051', fetchOne);
        expect(focused).toEqual({ status: 'fetched', outcome: ALL[50] });
        expect(fetchOne).toHaveBeenCalledWith('go_051');
        const shown = orderWithFocus(first.outcomes, 'go_051', focused.status === 'fetched' ? focused.outcome : null);
        expect(shown[0].outcome_id).toBe('go_051');
        expect(shown).toHaveLength(51);
        expect(orderWithFocus(first.outcomes, 'go_051', null).map((o) => o.outcome_id)).not.toContain('go_051');
    });

    it('one already loaded is not fetched again; once its page loads it is not shown twice', async () => {
        const first = await loadFirstOutcomePage(relay);
        const fetchOne = vi.fn(async () => null);
        expect(await resolveFocusedOutcome(first.outcomes, 'go_010', fetchOne)).toEqual({ status: 'loaded' });
        expect(fetchOne).not.toHaveBeenCalled();
        const all = await loadNextOutcomePage(first, relay);
        const shown = orderWithFocus(all.outcomes, 'go_051', ALL[50]);
        expect(shown.filter((o) => o.outcome_id === 'go_051')).toHaveLength(1);
        expect(shown[0].outcome_id).toBe('go_051');
    });

    it('RED: a missing one is not_found and an unreadable one is error, never a quiet empty', async () => {
        expect(await resolveFocusedOutcome([], 'go_999', async () => null)).toEqual({ status: 'not_found' });
        expect(await resolveFocusedOutcome([], 'go_999', async () => { throw new Error('HTTP 503'); })).toEqual({ status: 'error' });
        expect(await resolveFocusedOutcome([], undefined, async () => { throw new Error('unused'); })).toEqual({ status: 'none' });
    });
});
