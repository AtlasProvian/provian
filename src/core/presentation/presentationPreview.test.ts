/**
 * The present screen's preview: the one-line summary names every kind the presentation carries
 * (the list the relay's issued payload is checked against in provian-backend's
 * presentation-contents.test.ts, for the same cases), a question over a fact the phone does not
 * have reads as not known (never a definite yes / no), and a witness with a public profile reads
 * by its name. Each guard with its RED control.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import i18next, { type TFunction } from 'i18next';
import en from '../../i18n/locales/en.json';
import { presentationContents, type PresentationContent, type PresentationContentsInput } from './presentationContents';
import { CONTENT_PHRASE_KEY, presentationSummary, previewAnswer, previewAnswerText, type VocabularyState } from './presentationPreview';
import { describeField } from './predicateLabels';
import { describeDisclosureRequest, witnessDisplayName, witnessIdsToResolve } from './disclosureDisplay';
import { fetchWitnessNames, readWitnessNames, WITNESS_NAMES_PATH } from './witnessNames';

let t: TFunction;
beforeAll(async () => {
    const inst = i18next.createInstance();
    await inst.init({ lng: 'en', resources: { en: { translation: en } }, interpolation: { escapeValue: false } });
    t = inst.t.bind(inst) as TFunction;
});

/** The phrase(s) a listed kind must put in the summary, looked up from the copy itself. */
function expectedPhrases(c: PresentationContent): string[] {
    switch (c.kind) {
        case 'answers': return [t(CONTENT_PHRASE_KEY.answers, { count: c.count })];
        case 'figures': return c.fields.map((f) => describeField(t, f).label);
        case 'records': return [t(CONTENT_PHRASE_KEY.records), ...(c.disclosed > 0 ? [t('trustLayer.presenter.contents.recordsDisclosed', { count: c.disclosed })] : [])];
        case 'device': return [t(c.bound === true ? 'trustLayer.presenter.contents.deviceBound' : c.bound === false ? 'trustLayer.presenter.contents.deviceUnbound' : CONTENT_PHRASE_KEY.device)];
        default: return [t(CONTENT_PHRASE_KEY[c.kind])];
    }
}

/** Every listed kind whose phrase is absent from the summary text. */
function missingFrom(text: string, contents: readonly PresentationContent[]): string[] {
    return contents.flatMap((c) => expectedPhrases(c).filter((p) => !text.includes(p)).map((p) => `${c.kind}: ${p}`));
}

const ASK = ['work.total', 'money.independent_payers'];
const BASE: PresentationContentsInput = { predicateFields: ASK, shared: [], disclosures: [], deviceStatement: false, sessionReport: false, standingHandle: true, requestKey: false };
// The same cases the relay builds with its real issuance path.
const CASES: readonly [string, PresentationContentsInput][] = [
    ['default', BASE],
    ['an extra figure switched on in Details', { ...BASE, shared: ['continuity.active_days'] }],
    ['a device statement rides', { ...BASE, deviceStatement: true }],
    ['a device statement with a session report', { ...BASE, deviceStatement: true, sessionReport: true }],
    ['a request key is bound', { ...BASE, requestKey: true }],
    ['no questions and no standing handle', { ...BASE, predicateFields: [], standingHandle: false }],
    ['records turned on and declined, device not known yet', { ...BASE, deviceStatement: null, disclosures: [{ election: 'disclosed', records: 2 }, { election: 'declined', records: 0 }] }],
];

describe('the one-line summary names everything the presentation carries', () => {
    it.each(CASES)('%s', (_name, input) => {
        const contents = presentationContents(input);
        expect(contents.length).toBeGreaterThanOrEqual(4); // never a pass over an empty list
        const text = presentationSummary(t, contents);
        expect(missingFrom(text, contents)).toEqual([]);
        // It may say the rest of the record stays private, never that everything else does.
        expect(text).toContain('The rest of your record stays private.');
        expect(text.toLowerCase()).not.toContain('everything else');
    });

    it('names the identity, the proof, the device facts and the standing handle on the default path', () => {
        const text = presentationSummary(t, presentationContents(BASE));
        expect(text).toContain('your wallet address and Provian wallet ID');
        expect(text).toContain('the burn reference');
        expect(text).toContain('that no device signed it');
        expect(text).toContain('follow changes to your standing');
    });

    it('names an elected extra figure by its plain words', () => {
        const text = presentationSummary(t, presentationContents({ ...BASE, shared: ['continuity.active_days_30d'] }));
        expect(text).toContain('Active (last 30 days)');
    });

    it('RED: a summary written without the elected figure is caught', () => {
        const withFigure = presentationContents({ ...BASE, shared: ['continuity.active_days'] });
        const stale = presentationSummary(t, presentationContents(BASE));
        expect(missingFrom(stale, withFigure)).toEqual([`figures: ${describeField(t, 'continuity.active_days').label}`]);
    });

    it('RED: a summary written without the device statement is caught', () => {
        const bound = presentationContents({ ...BASE, deviceStatement: true });
        const stale = presentationSummary(t, presentationContents(BASE));
        expect(missingFrom(stale, bound).some((m) => m.startsWith('device:'))).toBe(true);
    });

    it('RED: the old one-line promise misses every identifying kind', () => {
        const old = 'They see your answers and your standing. Everything else stays private.';
        const missing = missingFrom(old, presentationContents(BASE)).map((m) => m.split(':')[0]);
        expect(missing).toEqual(expect.arrayContaining(['identity', 'proof', 'device', 'standing_handle']));
    });
});

describe('a fact the phone does not have reads as not known, never a definite answer', () => {
    const loaded = (facts: Record<string, number>): VocabularyState => ({ status: 'loaded', facts });

    it('device.bound eq 1 before binding (the vocabulary has no device facts) shows not known, not "no"', () => {
        const a = previewAnswer({ field: 'device.bound', op: 'eq', threshold: 1 }, loaded({ 'work.total': 4 }));
        expect(a).toBe('when_presenting');
        expect(previewAnswerText(t, a)).toBe('known when you present');
    });

    it('x eq 0 with the field missing shows not known, not "yes"', () => {
        expect(previewAnswer({ field: 'money.witnessed_payment_volume_usd', op: 'lt', threshold: 1 }, loaded({ 'work.total': 4 }))).toBe('when_presenting');
        expect(previewAnswer({ field: 'standing.adverse_events', op: 'eq', threshold: 0 }, loaded({}))).toBe('when_presenting');
    });

    it('RED control: a field present with 0 still answers definitely', () => {
        expect(previewAnswer({ field: 'standing.adverse_events', op: 'eq', threshold: 0 }, loaded({ 'standing.adverse_events': 0 }))).toBe('yes');
        expect(previewAnswer({ field: 'work.total', op: 'gte', threshold: 1 }, loaded({ 'work.total': 0 }))).toBe('no');
        expect(previewAnswer({ field: 'continuity.active_days', op: 'in', set: [0, 5] }, loaded({ 'continuity.active_days': 5 }))).toBe('yes');
    });

    it('a record that could not be loaded makes every answer unavailable (with a retry), never a zero', () => {
        const failed: VocabularyState = { status: 'failed' };
        expect(previewAnswer({ field: 'standing.adverse_events', op: 'eq', threshold: 0 }, failed)).toBe('unavailable');
        expect(previewAnswer({ field: 'work.total', op: 'gte', threshold: 1 }, failed)).toBe('unavailable');
        expect(previewAnswerText(t, 'unavailable')).toBe('not loaded');
        expect(t('trustLayer.presenter.vocabRetry')).toBe('Try again');
        expect(previewAnswer({ field: 'work.total', op: 'gte', threshold: 1 }, { status: 'loading' })).toBe('loading');
    });
});

describe('a witness with a public profile reads by its name', () => {
    const KEY = 'e'.repeat(64);
    it('a signer key and a device with a public name show it; without one, the short key', () => {
        const names = { [KEY]: 'Alice Example', dev_alice: 'Alice Example' };
        expect(witnessDisplayName(t, KEY, names)).toBe('a key held by Alice Example');
        expect(witnessDisplayName(t, 'dev_alice', names)).toBe('a registered device of Alice Example');
        expect(describeDisclosureRequest(t, { kind: 'witness', signer: 'dev_alice', limit: 3 }, undefined, undefined, names)).toBe('Records signed by a registered device of Alice Example (up to 3)');
    });

    it('RED control: with no name for the id, the short key shows', () => {
        expect(witnessDisplayName(t, KEY, {})).toBe(`key ${KEY.slice(0, 8)}…${KEY.slice(-6)}`);
        expect(witnessDisplayName(t, 'dev_bob', { dev_alice: 'Alice' })).toBe('a registered device (dev_bob)');
    });

    it('the names come from the wallet route, sealed, and only for the ids asked', async () => {
        const calls: { method: string; path: string; body: unknown }[] = [];
        const names = await fetchWitnessNames([KEY, 'dev_alice', KEY], async (method, path, body) => {
            calls.push({ method, path, body });
            return { ok: true, json: async () => ({ names: { [KEY]: ' Alice Example ', dev_alice: '', other_id: 'Mallory', __proto__: 'x' } }) };
        });
        expect(calls).toEqual([{ method: 'POST', path: WITNESS_NAMES_PATH, body: { ids: [KEY, 'dev_alice'] } }]);
        expect(names).toEqual({ [KEY]: 'Alice Example' });
    });

    it('RED control: a failed or refused read names no one (the short key shows)', async () => {
        expect(await fetchWitnessNames([KEY], async () => ({ ok: false, json: async () => ({ names: { [KEY]: 'Alice' } }) }))).toEqual({});
        expect(await fetchWitnessNames([KEY], async () => { throw new Error('offline'); })).toEqual({});
        expect(readWitnessNames({ names: 'nope' }, [KEY])).toEqual({});
        expect(await fetchWitnessNames([], async () => { throw new Error('never called'); })).toEqual({});
    });

    it('only keys and device ids are sent to be named (never a pinned root, a chain or a domain)', () => {
        const pinned = '1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932';
        expect(witnessIdsToResolve([
            { kind: 'witness', issuer: pinned, signer: KEY, limit: 1 },
            { kind: 'witness', issuer: 'chain:base', limit: 1 },
            { kind: 'witness', issuer: 'github.com', signer: 'dev_alice', limit: 1 },
            { kind: 'pe', output_digest: 'f'.repeat(64) },
        ]).sort()).toEqual([KEY, 'dev_alice'].sort());
    });
});
