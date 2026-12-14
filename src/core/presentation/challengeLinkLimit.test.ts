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

/**
 * An envelope whose compact JSON is exactly `bytes` UTF-8 bytes. The field rules cap every list
 * well below the size limit, so the size is reached through the requester block, which every
 * parser carries through unchanged (its key id is checked only when the signature is verified).
 */
function envelopeOfBytes(bytes: number): Record<string, unknown> {
    const size = (env: Record<string, unknown>) => utf8ByteLength(JSON.stringify(env));
    const requester = { type: 'domain', id: 'gate.example.com', kid: '' };
    const env: Record<string, unknown> = { v: 1, audience: 'gate.example.com', challenge: 'a'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900, requester, sig: 'x'.repeat(86) };
    requester.kid = 'k'.repeat(bytes - size(env));
    expect(size(env)).toBe(bytes);
    return env;
}

/** The largest envelope the field rules allow: 64 questions of 64 of the longest numbers, 16 record requests of 32 longest fields. */
function largestValidEnvelope(): Record<string, unknown> {
    const num = (i: number) => -1.7976931348623157e308 + i * 1e292;
    const predicates = Array.from({ length: 64 }, (_, i) => ({ field: `f${String(i).padStart(3, '0')}`.padEnd(128, 'x'), op: 'in', set: Array.from({ length: 64 }, (_, n) => num(n)) }));
    const seg = (r: number, f: number, d: number) => `${r}_${f}_${d}_`.padEnd(d === 5 ? 46 : 41, 'y');
    const disclosures = Array.from({ length: 16 }, (_, r) => ({
        kind: 'witness', issuer: `i${r}`.padEnd(128, 'z'), signer: `s${r}`.padEnd(128, 'w'), limit: 50,
        fields: Array.from({ length: 32 }, (_, f) => Array.from({ length: 6 }, (_, d) => seg(r, f, d)).join('.')),
        content: ['artifacts', 'description', 'fact_tier', 'intent'],
    }));
    return { v: 1, audience: 'gate.example.com', challenge: 'c'.repeat(512), predicates, disclosures, issuedAt: 1790000000, expiresAt: 1790000900 };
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

    it('the largest envelope the field rules allow opens everywhere', () => {
        const env = largestValidEnvelope();
        expect(utf8ByteLength(JSON.stringify(env))).toBeGreaterThan(200 * 1024);
        expect(readEverywhere(env)).toEqual(ALL_OPEN);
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
