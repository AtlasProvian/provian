/**
 * The present screen's return card. Every branch has its own negative: received is never the green
 * acceptance check (allow is, so the check is reachable); a refusal shows the gate's reasons (allow
 * with no reasons shows none); a failed send says the burn is done and offers Send again (an answer
 * offers no Send again); an unread outbox is loading, never "gone" (a read one with no entry is gone).
 */
import { describe, it, expect } from 'vitest';
import { returnCardLook, returnCardState } from './returnDisplay';
import type { AnsweredReturn, ReturnOutboxView } from './returnOutbox';

const pending = (attempts: number, lastError: string | null = null): ReturnOutboxView => ({
    kind: 'pending', id: 'c1', address: '0xa', gateName: 'gate.example.com', createdAt: 1, attempts, lastError,
    lastAttemptAt: attempts > 0 ? 2 : null, nextAttemptAt: 3, horizonAt: 4,
});
const answer = (decision: AnsweredReturn['decision'], reasons: string[] = [], repeat = false): AnsweredReturn => ({
    kind: 'answered', id: 'c1', address: '0xa', gateName: 'gate.example.com', createdAt: 1, attempts: 1, answeredAt: 5, decision, reasons, repeat,
});
const look = (entry: ReturnOutboxView | null, o: { loaded?: boolean; sending?: boolean; shown?: AnsweredReturn | null } = {}) =>
    returnCardLook(returnCardState({ loaded: o.loaded ?? true, entry, sending: o.sending ?? false, shownAnswer: o.shown ?? null }));

describe('return card', () => {
    it('received is neutral and says it is not acceptance (RED: allow keeps the green check)', () => {
        const received = look(answer('received'));
        expect(received).toMatchObject({ tone: 'neutral', icon: 'mail-open-outline', titleKey: 'trustLayer.presenter.gateReceived' });
        expect(received.bodyKeys).toContain('trustLayer.presenter.gateReceivedBody');
        expect(received.icon).not.toBe('shield-checkmark');
        expect(received.tone).not.toBe('success');
        expect(look(answer('allow'))).toMatchObject({ tone: 'success', icon: 'shield-checkmark', titleKey: 'trustLayer.presenter.gateAccepted' });
    });

    it('a refusal shows the gate\'s reasons (RED: an allow without reasons shows none)', () => {
        expect(look(answer('block', ['Not on the list']))).toMatchObject({ tone: 'error', icon: 'close-circle', titleKey: 'trustLayer.presenter.gateDeclined', reasons: ['Not on the list'] });
        expect(look(answer('allow')).reasons).toEqual([]);
    });

    it('a repeat says it is the earlier answer (RED: a first answer does not)', () => {
        expect(look(answer('allow', [], true)).bodyKeys).toContain('trustLayer.presenter.gateRepeat');
        expect(look(answer('allow')).bodyKeys).not.toContain('trustLayer.presenter.gateRepeat');
    });

    it('a failed send waits with Send again and the burn-is-done copy (RED: sending and answered offer no Send again)', () => {
        expect(look(pending(2, 'deadline'))).toMatchObject({ tone: 'warning', titleKey: 'trustLayer.presenter.sendFailed', bodyKeys: ['trustLayer.presenter.sendFailedBody'], canResend: true });
        expect(look(pending(0))).toMatchObject({ busy: true, canResend: false, titleKey: 'trustLayer.presenter.sendingTo' });
        expect(look(pending(2), { sending: true })).toMatchObject({ busy: true, canResend: false });
        expect(look(answer('block')).canResend).toBe(false);
    });

    it('the answer this screen showed stays after the outbox forgets it; an unread outbox is loading, not gone (RED: read and empty is gone)', () => {
        expect(look(null, { shown: answer('allow') })).toMatchObject({ titleKey: 'trustLayer.presenter.gateAccepted' });
        expect(returnCardState({ loaded: false, entry: null, sending: false, shownAnswer: null })).toEqual({ kind: 'loading' });
        expect(returnCardState({ loaded: true, entry: null, sending: false, shownAnswer: null })).toEqual({ kind: 'gone' });
    });
});
