import { describe, it, expect } from 'vitest';
import {
    challengeLink, parseChallengeLink, parseChallengeInput, challengeReturnUrl, deliverToReturnAddress, readGateAnswer,
    utf8Decode, bytesToBase64Url, CHALLENGE_LINK_PREFIX, type DeliveryFetch,
} from './challengeLink';
import type { ChallengeEnvelope } from './challengeEnvelope';

// The pinned return= vector every package carries (signature verified in challengeEnvelope.test.ts).
const ENV = {
    v: 1, audience: 'gate.example.com', challenge: 'a'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' },
    return: 'https://gate.example.com/gates/onboarding/decide',
    sig: 'wCKhi7R6guyvFGbWMAq6y8qVlZglo7ci5P87VYSI-rM1qYPJJnSg8F53mi7rrPvhM-OXbeqc7OzUuwfiZ2blDA',
} as unknown as ChallengeEnvelope;

describe('challenge link', () => {
    it('encodes byte-identically to the SDK (Node base64url of the JSON) and round-trips', () => {
        const link = challengeLink(ENV);
        expect(link).toBe(CHALLENGE_LINK_PREFIX + Buffer.from(JSON.stringify(ENV), 'utf8').toString('base64url'));
        expect(parseChallengeLink(link)).toEqual(ENV);
        expect(parseChallengeInput(link)).toEqual(ENV);
        expect(parseChallengeInput(JSON.stringify(ENV))).toEqual(ENV);
        expect(parseChallengeLink(link.replace('https://provian.ai/', 'https://app.provian.ai/'))).toEqual(ENV);
    });

    it('base64url and UTF-8 agree with Node for every length and for non-ASCII text', () => {
        for (let n = 0; n < 40; n++) {
            const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255);
            expect(bytesToBase64Url(bytes)).toBe(Buffer.from(bytes).toString('base64url'));
        }
        const text = 'Gate · 認証 · ✓ · 😀';
        expect(utf8Decode(new Uint8Array(Buffer.from(text, 'utf8')))).toBe(text);
    });

    it('RED: malformed UTF-8, other hosts, paths, extra keys and oversized links are refused', () => {
        for (const bad of [[0xc0, 0x80], [0xe0, 0x80], [0xed, 0xa0, 0x80], [0xf8], [0xe2, 0x82]]) expect(utf8Decode(Uint8Array.from(bad))).toBeNull();
        const enc = challengeLink(ENV).slice(CHALLENGE_LINK_PREFIX.length);
        for (const bad of [
            `https://evil.example.com/present#c=${enc}`, `https://provian.ai/p#c=${enc}`, `https://provian.ai/present#d=${enc}`,
            `https://provian.ai/present#c=${enc}&x=1`, `https://provian.ai.evil.com/present#c=${enc}`, `${CHALLENGE_LINK_PREFIX}${'A'.repeat(5000)}`,
            `${CHALLENGE_LINK_PREFIX}${Buffer.from('{"audience":1}').toString('base64url')}`,
        ]) expect(parseChallengeLink(bad)).toBeNull();
    });

    it('return address only for a signed domain challenge naming its own domain', () => {
        expect(challengeReturnUrl(ENV)).toBe('https://gate.example.com/gates/onboarding/decide');
        expect(challengeReturnUrl({ ...ENV, return: 'https://evil.example.com/x' } as ChallengeEnvelope)).toBeNull();
        expect(challengeReturnUrl({ audience: 'x', challenge: 'a'.repeat(64), return: 'https://x/x' } as unknown as ChallengeEnvelope)).toBeNull();
        expect(challengeReturnUrl(null)).toBeNull();
    });
});

describe('delivery to the return address', () => {
    const answering = (status: number, body: string, extra: Partial<{ redirected: boolean; url: string }> = {}): { fetch: DeliveryFetch; sent: { url: string; body: string }[] } => {
        const sent: { url: string; body: string }[] = [];
        return { sent, fetch: async (url, init) => { sent.push({ url, body: init.body }); return { status, ...extra, text: async () => body }; } };
    };

    it('POSTs {token} to the return address and reads the decision', async () => {
        const f = answering(200, JSON.stringify({ decision: 'allow', reasons: ['ok'] }));
        expect(await deliverToReturnAddress(ENV, 'tok', f.fetch)).toEqual({ delivered: true, answer: 'allow', reasons: ['ok'] });
        expect(f.sent).toEqual([{ url: 'https://gate.example.com/gates/onboarding/decide', body: '{"token":"tok"}' }]);
    });

    it('a 403 refusal or a 409 already-decided with a body is the gate answering', async () => {
        expect(await deliverToReturnAddress(ENV, 't', answering(403, '{"decision":"block","reasons":["false: x"]}').fetch)).toMatchObject({ delivered: true, answer: 'block' });
        expect(await deliverToReturnAddress(ENV, 't', answering(409, '{"already_decided":true,"decision":"allow"}').fetch)).toMatchObject({ delivered: true, answer: 'allow' });
    });

    it('RED: a redirect, a 500, a timeout, or no return address is not delivered', async () => {
        expect(await deliverToReturnAddress(ENV, 't', answering(302, '').fetch)).toEqual({ delivered: false, error: 'redirect_refused' });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, '{}', { url: 'https://evil.example.com/' }).fetch)).toEqual({ delivered: false, error: 'redirect_refused' });
        expect(await deliverToReturnAddress(ENV, 't', answering(500, 'x').fetch)).toEqual({ delivered: false, error: 'http_500' });
        const hang: DeliveryFetch = () => new Promise(() => undefined);
        expect(await deliverToReturnAddress(ENV, 't', hang, 20)).toEqual({ delivered: false, error: 'timeout' });
        const none = answering(200, '{}');
        const { return: _r, ...noReturn } = ENV as unknown as Record<string, unknown>;
        expect(await deliverToReturnAddress(noReturn as unknown as ChallengeEnvelope, 't', none.fetch)).toEqual({ delivered: false, error: 'no_return_address' });
        expect(none.sent).toHaveLength(0);
    });

    it('readGateAnswer tolerates any JSON', () => {
        expect(readGateAnswer({ allowed: true })).toEqual({ answer: 'allow', reasons: [] });
        expect(readGateAnswer('x')).toEqual({ answer: 'unknown', reasons: [] });
        expect(readGateAnswer({ decision: 'maybe', reasons: [1, 'a'] })).toEqual({ answer: 'unknown', reasons: ['a'] });
    });
});
