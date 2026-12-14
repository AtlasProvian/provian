/**
 * How the present screen shows a presentation on its way back to its gate: one card, five states.
 *
 *   - sending: the first send, or any send in flight;
 *   - waiting: a send failed and the return outbox tries again on its own. The burn is done and the
 *     gate may already have decided, so the card says that, never that nothing was spent;
 *   - answered: the gate's decision. Only `allow` shows the green acceptance check. `received` (the
 *     gate took the presentation and named no decision, a 204 included) is neutral and says so;
 *     `block` is a refusal with the gate's reasons. A 409 repeat says it is the gate's earlier answer;
 *   - loading: the saved outbox has not been read yet (never shown as "gone");
 *   - gone: nothing is waiting any more (answered elsewhere, or past the time a gate would take it).
 */
import type { AnsweredReturn, ReturnOutboxView } from './returnOutbox';
import type { ReturnAnswerDecision } from './gateWire';

export type ReturnCardState =
    | { readonly kind: 'loading' }
    | { readonly kind: 'sending' }
    | { readonly kind: 'waiting'; readonly attempts: number; readonly lastError: string | null }
    | { readonly kind: 'answered'; readonly decision: ReturnAnswerDecision; readonly reasons: readonly string[]; readonly repeat: boolean }
    | { readonly kind: 'gone' };

export function returnCardState(input: {
    readonly loaded: boolean;
    readonly entry: ReturnOutboxView | null;
    readonly sending: boolean;
    readonly shownAnswer: AnsweredReturn | null;
}): ReturnCardState {
    const answered = input.shownAnswer ?? (input.entry?.kind === 'answered' ? input.entry : null);
    if (answered) return { kind: 'answered', decision: answered.decision, reasons: answered.reasons, repeat: answered.repeat };
    if (input.entry === null) return input.loaded ? { kind: 'gone' } : { kind: 'loading' };
    if (input.entry.kind !== 'pending') return { kind: 'gone' };
    if (input.sending || input.entry.attempts === 0) return { kind: 'sending' };
    return { kind: 'waiting', attempts: input.entry.attempts, lastError: input.entry.lastError };
}

export type ReturnCardIcon = 'paper-plane-outline' | 'cloud-offline-outline' | 'shield-checkmark' | 'close-circle' | 'mail-open-outline' | 'remove-circle-outline';
export type ReturnCardTone = 'neutral' | 'warning' | 'success' | 'error' | 'muted';

export interface ReturnCardLook {
    readonly icon: ReturnCardIcon;
    readonly tone: ReturnCardTone;
    /** i18n key of the title (takes `name`). */
    readonly titleKey: string;
    /** i18n keys of the lines under the title (each takes `name`). */
    readonly bodyKeys: readonly string[];
    readonly reasons: readonly string[];
    /** The busy spinner (loading and sending). */
    readonly busy: boolean;
    /** The Send again button. */
    readonly canResend: boolean;
}

const P = 'trustLayer.presenter.';

export function returnCardLook(state: ReturnCardState): ReturnCardLook {
    switch (state.kind) {
        case 'loading':
        case 'sending':
            return { icon: 'paper-plane-outline', tone: 'neutral', titleKey: `${P}sendingTo`, bodyKeys: [], reasons: [], busy: true, canResend: false };
        case 'waiting':
            return { icon: 'cloud-offline-outline', tone: 'warning', titleKey: `${P}sendFailed`, bodyKeys: [`${P}sendFailedBody`], reasons: [], busy: false, canResend: true };
        case 'gone':
            return { icon: 'remove-circle-outline', tone: 'muted', titleKey: `${P}deliveryGoneTitle`, bodyKeys: [`${P}deliveryGone`], reasons: [], busy: false, canResend: false };
        case 'answered': {
            const repeat = state.repeat ? [`${P}gateRepeat`] : [];
            if (state.decision === 'allow') {
                return { icon: 'shield-checkmark', tone: 'success', titleKey: `${P}gateAccepted`, bodyKeys: repeat, reasons: state.reasons, busy: false, canResend: false };
            }
            if (state.decision === 'block') {
                return { icon: 'close-circle', tone: 'error', titleKey: `${P}gateDeclined`, bodyKeys: repeat, reasons: state.reasons, busy: false, canResend: false };
            }
            return { icon: 'mail-open-outline', tone: 'neutral', titleKey: `${P}gateReceived`, bodyKeys: [`${P}gateReceivedBody`, ...repeat], reasons: state.reasons, busy: false, canResend: false };
        }
    }
}
