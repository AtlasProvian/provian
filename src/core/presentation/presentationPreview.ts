/**
 * The present screen's preview, before the burn: each question's answer as this person will give
 * it, and the one-line summary of what the presentation carries.
 *
 * ANSWERS. A question over a fact the phone has read answers yes or no. A fact it does not have is
 * NOT KNOWN, never a definite answer: the device and session facts the relay adds only when the
 * person presents, a predicate-only figure the self view never shows, any other field the record
 * does not list. When the record itself could not be read, every answer is unavailable and the
 * screen offers to try again.
 *
 * SUMMARY. Written from `presentationContents` (the list the relay's issued payload is checked
 * against), so it names everything that travels: the answers, the standing, every extra figure the
 * person switched on (by its words), the records they turned on, their wallet identity, the
 * signature and burn reference, the device facts, any session report, the standing handle and any
 * request key. Only then does it say the rest of the record stays private.
 */
import type { TFunction } from 'i18next';
import { evaluatePredicateLocally, type PredicateRequest } from './humanPresentation';
import { describeField } from './predicateLabels';
import type { PresentationContent, PresentationContentKind } from './presentationContents';

/** The person's own record as the screen holds it. */
export type VocabularyState =
    | { readonly status: 'loading' }
    | { readonly status: 'failed' }
    | { readonly status: 'loaded'; readonly facts: Readonly<Record<string, number>> };

export type PreviewAnswer = 'yes' | 'no' | 'when_presenting' | 'unavailable' | 'loading';

/** One question's previewed answer. */
export function previewAnswer(p: PredicateRequest, vocab: VocabularyState): PreviewAnswer {
    if (vocab.status === 'loading') return 'loading';
    if (vocab.status === 'failed') return 'unavailable';
    const r = evaluatePredicateLocally(p, vocab.facts);
    return r === null ? 'when_presenting' : r ? 'yes' : 'no';
}

/** The words beside a previewed answer. */
export function previewAnswerText(t: TFunction, a: PreviewAnswer): string {
    switch (a) {
        case 'yes': return t('trustLayer.presenter.answerYes');
        case 'no': return t('trustLayer.presenter.answerNo');
        case 'when_presenting': return t('trustLayer.presenter.answerWhenPresenting');
        case 'unavailable': return t('trustLayer.presenter.answerUnavailable');
        default: return '…';
    }
}

/** The i18n key of each kind's phrase in the summary (every kind has one). */
export const CONTENT_PHRASE_KEY: Readonly<Record<PresentationContentKind, string>> = {
    answers: 'trustLayer.presenter.contents.answers',
    standing: 'trustLayer.presenter.contents.standing',
    figures: 'trustLayer.presenter.contents.figures',
    records: 'trustLayer.presenter.contents.records',
    identity: 'trustLayer.presenter.contents.identity',
    proof: 'trustLayer.presenter.contents.proof',
    device: 'trustLayer.presenter.contents.device',
    session: 'trustLayer.presenter.contents.session',
    standing_handle: 'trustLayer.presenter.contents.standingHandle',
    request_key: 'trustLayer.presenter.contents.requestKey',
};

/** One phrase per listed kind, in the list's order. */
export function presentationContentPhrases(t: TFunction, contents: readonly PresentationContent[]): { kind: PresentationContentKind; text: string }[] {
    return contents.map((c) => {
        switch (c.kind) {
            case 'answers': return { kind: c.kind, text: t(CONTENT_PHRASE_KEY.answers, { count: c.count }) };
            case 'figures': return { kind: c.kind, text: t(CONTENT_PHRASE_KEY.figures, { labels: c.fields.map((f) => describeField(t, f).label).join(', ') }) };
            case 'records': {
                const answered = t(CONTENT_PHRASE_KEY.records);
                return { kind: c.kind, text: c.disclosed > 0 ? `${answered}${t('trustLayer.presenter.contents.separator')}${t('trustLayer.presenter.contents.recordsDisclosed', { count: c.disclosed })}` : answered };
            }
            case 'device': return {
                kind: c.kind,
                text: t(c.bound === true ? 'trustLayer.presenter.contents.deviceBound' : c.bound === false ? 'trustLayer.presenter.contents.deviceUnbound' : CONTENT_PHRASE_KEY.device),
            };
            default: return { kind: c.kind, text: t(CONTENT_PHRASE_KEY[c.kind]) };
        }
    });
}

/** The one-line summary: everything the presentation carries, then that the rest stays private. */
export function presentationSummary(t: TFunction, contents: readonly PresentationContent[]): string {
    const items = presentationContentPhrases(t, contents).map((p) => p.text).join(t('trustLayer.presenter.contents.separator'));
    return t('trustLayer.presenter.contents.line', { items });
}
