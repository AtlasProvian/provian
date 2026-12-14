/**
 * Gate outcomes over the relay: the list passes and returns the cursor, one outcome is read by id,
 * a contest statement is checked by the gate wire's rule (code points), and the web app's delivery
 * reads the relay's decision.
 *
 * RED controls, in this suite: the first page sends NO cursor (so the cursor test is the cursor's
 * doing); a 404 for one outcome is null while a 503 throws; 2,001 letters are refused before any
 * request while 2,000 emoji (4,000 UTF-16 units) go out; a relay that did not deliver is not delivered.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

vi.mock('../NotificationService', () => ({
    default: { getBackendUrl: async () => 'https://relay.test', getPushToken: async () => null },
}));
vi.mock('../../core/network/apiFetch', () => ({ apiFetch: vi.fn(), default: vi.fn() }));

import RelayAPIService from '../RelayAPIService';

type AuthFetch = (endpoint: string, options?: RequestInit, retryOnAuth?: boolean) => Promise<Response>;
const svc = RelayAPIService as unknown as { makeAuthenticatedRequest: AuthFetch };

function fakeResponse(status: number, body: unknown): Response {
    return { ok: status >= 200 && status < 300, status, json: async () => body } as unknown as Response;
}
const row = (id: string) => ({ outcome_id: id, gate_domain: 'gate.example.com', outcome: 'completed', group: 'favorable', occurred_at: 1790000000, presentation_id: 'p', contested: false });

let captured: { endpoint: string; options?: RequestInit }[] = [];
function stub(status: number, body: unknown): void {
    captured = [];
    vi.spyOn(svc, 'makeAuthenticatedRequest').mockImplementation(async (endpoint, options) => {
        captured.push({ endpoint, options });
        return fakeResponse(status, body);
    });
}

beforeEach(() => { captured = []; });

describe('gate outcomes paging', () => {
    it('passes the cursor and returns the next one (RED: the first page sends no cursor)', async () => {
        stub(200, { outcomes: [row('go_2')], next_cursor: 'c2' });
        const page = await RelayAPIService.getGateOutcomesPage('c1/+=');
        expect(captured[0].endpoint).toMatch(/^\/v1\/wallet\/outcomes\?cursor=c1%2F%2B%3D&_=/);
        expect(page).toEqual({ outcomes: [expect.objectContaining({ outcome_id: 'go_2' })], nextCursor: 'c2' });

        stub(200, { outcomes: [row('go_1')], next_cursor: null });
        const first = await RelayAPIService.getGateOutcomesPage(null);
        expect(captured[0].endpoint).not.toContain('cursor=');
        expect(first.nextCursor).toBeNull();
        expect(await RelayAPIService.getGateOutcomes()).toHaveLength(1);
    });

    it('reads one outcome by id; a 404 is null (RED: a 503 throws, never a quiet null)', async () => {
        stub(200, { outcome: row('go_9') });
        expect(await RelayAPIService.getGateOutcome('go_9')).toMatchObject({ outcome_id: 'go_9' });
        expect(captured[0].endpoint).toMatch(/^\/v1\/wallet\/outcomes\/go_9\?_=/);
        stub(404, { error: 'outcome_not_found' });
        expect(await RelayAPIService.getGateOutcome('go_9')).toBeNull();
        stub(503, {});
        await expect(RelayAPIService.getGateOutcome('go_9')).rejects.toThrow('HTTP 503');
    });
});

describe('contest statements by the gate wire\'s rule', () => {
    it('2,000 emoji are sent; RED: 2,001 letters are refused before any request', async () => {
        stub(201, { contested: true });
        const emoji = '😀'.repeat(2000);
        expect(emoji.length).toBe(4000);
        await RelayAPIService.contestGateOutcome('go_1', emoji);
        expect(captured).toHaveLength(1);
        expect(JSON.parse(String(captured[0].options?.body))).toEqual({ statement: emoji });

        stub(201, { contested: true });
        await expect(RelayAPIService.contestGateOutcome('go_1', 'a'.repeat(2001))).rejects.toThrow('contest_statement_invalid');
        await expect(RelayAPIService.contestGateOutcome('go_1', '   ')).rejects.toThrow('contest_statement_invalid');
        expect(captured).toHaveLength(0);
    });
});

describe('the web app delivery through the relay', () => {
    it('reads the relay\'s decision and waits past the relay\'s own deadline (RED: not delivered stays not delivered)', async () => {
        stub(200, { ok: true, delivered: true, status: 204, answer: null, decision: 'received', reasons: [], repeat: false });
        expect(await RelayAPIService.deliverPresentation('tok', { audience: 'a' })).toEqual({ delivered: true, status: 204, decision: 'received', reasons: [], repeat: false });
        expect((captured[0].options as { timeoutMs?: number }).timeoutMs).toBe(20_000);
        stub(200, { ok: true, delivered: false, error: 'answer_too_large', status: 200 });
        expect(await RelayAPIService.deliverPresentation('tok', { audience: 'a' })).toEqual({ delivered: false, error: 'answer_too_large', status: 200 });
    });
});
