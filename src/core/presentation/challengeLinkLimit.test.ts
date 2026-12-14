/**
 * Any request the SDK accepts produces a link every reader opens: the app's envelope parser, the
 * phone's link and fragment readers, the deep-link router, the scan router and the website's hand-off
 * to the web app all use the shared gate-wire limits (an envelope of at most
 * CHALLENGE_ENVELOPE_MAX_BYTES, a link of at most CHALLENGE_LINK_MAX_LEN).
 *
 * The audit's case: an unsigned legacy request for gate.example.com with 60 schema questions, each
 * `gte 1`, in schema group then window order, and the largest envelope the limit allows. RED: one
 * byte over the envelope limit, and one character over the link limit, are refused by each reader.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import path from 'path';
import { utf8ToBytes } from '@noble/hashes/utils';
import { CHALLENGE_ENVELOPE_MAX_BYTES, CHALLENGE_LINK_MAX_LEN, utf8ByteLength } from './gateWire';
import { parseChallengeEnvelope, type ChallengeEnvelope } from './challengeEnvelope';
import { bytesToBase64Url, challengeFromLinkFragment, challengeLink, parseChallengeInput, parseChallengeLink, CHALLENGE_LINK_PREFIX, WEB_APP_CHALLENGE_LINK_PREFIX } from './challengeLink';
import { deepLinkValidator, isChallengeLink } from '../navigation/deepLinkValidator';
import { routeScannedCode } from '../scan/scanRouter';
import { webAppPresentUrl } from '../../../provian-website/src/lib/webAppLinks';

const SCHEMA = JSON.parse(readFileSync(path.resolve(__dirname, '../../../provian-agent-sdk/schema/pe-schema.json'), 'utf8')) as {
    presentation: { vocabulary: { groups: { fields: string[] }[]; windows: { fields: string[] } } };
};
const schemaFields = (): string[] => {
    const v = SCHEMA.presentation.vocabulary;
    return [...v.groups.flatMap((g) => g.fields), ...v.windows.fields].filter((f) => !f.includes('<') && !f.includes('['));
};

/** The audit's request: 60 schema questions, each `gte 1`, unsigned, for gate.example.com. */
function auditEnvelope(): Record<string, unknown> {
    const fields = schemaFields().slice(0, 60);
    expect(fields).toHaveLength(60);
    return { audience: 'gate.example.com', challenge: 'a'.repeat(64), predicates: fields.map((field) => ({ field, op: 'gte', threshold: 1 })) };
}

/** An unsigned envelope whose compact JSON is exactly `bytes` UTF-8 bytes. */
function envelopeOfBytes(bytes: number): Record<string, unknown> {
    const num = (i: number) => 100_000_000_000_000 + i; // 15 digits each
    const predicates: { field: string; op: 'in'; set: number[] }[] = [];
    const size = (env: Record<string, unknown>) => utf8ByteLength(JSON.stringify(env));
    const env = (challengeLen: number) => ({ audience: 'gate.example.com', challenge: 'c'.repeat(challengeLen), predicates });
    // Whole predicates of 64 numbers while a full one still fits with room to tune.
    while (size(env(16)) + 1100 < bytes - 400) predicates.push({ field: `work.total`, op: 'in', set: Array.from({ length: 64 }, (_, i) => num(i)) });
    // A last predicate filled number by number, then the challenge length takes up the remainder.
    const last: { field: string; op: 'in'; set: number[] } = { field: 'work.total', op: 'in', set: [num(0)] };
    predicates.push(last);
    while (last.set.length < 64 && size(env(16)) + 16 < bytes - 100) last.set.push(num(last.set.length));
    const remainder = bytes - size(env(16));
    expect(remainder).toBeGreaterThanOrEqual(0);
    expect(remainder).toBeLessThanOrEqual(496);
    const out = env(16 + remainder);
    expect(size(out)).toBe(bytes);
    return out;
}

/** Every reader's verdict on one envelope delivered as a link: the parsed audience, or null. */
function readEverywhere(envelope: Record<string, unknown>): Record<string, string | null> {
    const link = challengeLink(envelope as unknown as ChallengeEnvelope);
    const fragment = link.slice(CHALLENGE_LINK_PREFIX.length);
    const webLink = webAppPresentUrl(`#c=${fragment}`);
    const routed = deepLinkValidator(link);
    const routedWeb = webLink === null ? null : deepLinkValidator(webLink);
    const scanned = routeScannedCode(link, () => false);
    const viaRouter = (p: ReturnType<typeof deepLinkValidator>) => (p && isChallengeLink(p) ? challengeFromLinkFragment(p.params.c ?? '')?.audience ?? null : null);
    return {
        envelopeParser: parseChallengeEnvelope(JSON.stringify(envelope))?.audience ?? null,
        pastedJson: parseChallengeInput(JSON.stringify(envelope))?.audience ?? null,
        linkReader: parseChallengeLink(link)?.audience ?? null,
        fragmentReader: challengeFromLinkFragment(fragment)?.audience ?? null,
        deepLinkRouter: viaRouter(routed),
        scanRouter: scanned?.kind === 'challenge' ? scanned.envelope.audience : null,
        website: webLink === null ? null : 'gate.example.com',
        webAppLink: viaRouter(routedWeb),
    };
}
const ALL_OPEN = { envelopeParser: 'gate.example.com', pastedJson: 'gate.example.com', linkReader: 'gate.example.com', fragmentReader: 'gate.example.com', deepLinkRouter: 'gate.example.com', scanRouter: 'gate.example.com', website: 'gate.example.com', webAppLink: 'gate.example.com' };
const ALL_REFUSED = { envelopeParser: null, pastedJson: null, linkReader: null, fragmentReader: null, deepLinkRouter: null, scanRouter: null, website: null, webAppLink: null };

describe('every request within the shared limit opens everywhere', () => {
    it('the audit case: 60 schema questions, each gte 1, round-trips link → every reader', () => {
        const env = auditEnvelope();
        expect(challengeLink(env as unknown as ChallengeEnvelope).length).toBeGreaterThan(4096); // the old reader limit
        expect(readEverywhere(env)).toEqual(ALL_OPEN);
        expect(parseChallengeLink(challengeLink(env as unknown as ChallengeEnvelope))?.predicates).toHaveLength(60);
    });

    it('the largest envelope the limit allows opens everywhere, and its link fits the link limit with either prefix', () => {
        const env = envelopeOfBytes(CHALLENGE_ENVELOPE_MAX_BYTES);
        const link = challengeLink(env as unknown as ChallengeEnvelope);
        expect(link.length).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
        expect(WEB_APP_CHALLENGE_LINK_PREFIX.length + link.length - CHALLENGE_LINK_PREFIX.length).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
        expect(readEverywhere(env)).toEqual(ALL_OPEN);
    });

    it('RED: one byte over the envelope limit is refused by every reader', () => {
        const env = envelopeOfBytes(CHALLENGE_ENVELOPE_MAX_BYTES + 1);
        expect(readEverywhere(env)).toEqual(ALL_REFUSED);
    });

    it('RED: one character over the link limit is refused by every link reader', () => {
        const over = CHALLENGE_LINK_PREFIX + 'A'.repeat(CHALLENGE_LINK_MAX_LEN - CHALLENGE_LINK_PREFIX.length + 1);
        expect(over.length).toBe(CHALLENGE_LINK_MAX_LEN + 1);
        expect(parseChallengeLink(over)).toBeNull();
        expect(challengeFromLinkFragment('A'.repeat(CHALLENGE_LINK_MAX_LEN + 1))).toBeNull();
        expect(deepLinkValidator(over)).toBeNull();
        expect(routeScannedCode(over, () => true)).toBeNull();
        // The site hands on the encoded form of the largest envelope, and nothing one character longer.
        const largest = bytesToBase64Url(utf8ToBytes('x'.repeat(CHALLENGE_ENVELOPE_MAX_BYTES)));
        expect(webAppPresentUrl(`#c=${largest}`)).not.toBeNull();
        expect(webAppPresentUrl(`#c=${largest}A`)).toBeNull();
        expect(webAppPresentUrl(`#c=${'A'.repeat(CHALLENGE_LINK_MAX_LEN)}`)).toBeNull();
    });
});
