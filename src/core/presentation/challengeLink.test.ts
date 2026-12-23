import { describe, it, expect } from 'vitest';
import {
    challengeLink, parseChallengeLink, parseChallengeInput, challengeReturnUrl, deliverToReturnAddress, readRelayDelivery,
    readBoundedAnswer, xhrDeliveryFetch, utf8Decode, bytesToBase64Url, CHALLENGE_LINK_PREFIX, type DeliveryFetch, type MinimalXhr,
} from './challengeLink';
import { RETURN_ANSWER_MAX_BYTES } from './gateWire';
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

describe('delivery to the return address (the gate wire reading)', () => {
    type Extra = Partial<{ redirected: boolean; url: string; headers: { get(name: string): string | null }; body: unknown }>;
    const answering = (status: number, body: string, extra: Extra = {}): { fetch: DeliveryFetch; sent: { url: string; body: string }[]; textCalls: number[] } => {
        const sent: { url: string; body: string }[] = [];
        const textCalls: number[] = [];
        return { sent, textCalls, fetch: async (url, init) => { sent.push({ url, body: init.body }); return { status, ...extra, text: async () => { textCalls.push(1); return body; } }; } };
    };

    it('POSTs {token} to the return address and reads the decision', async () => {
        const f = answering(200, JSON.stringify({ decision: 'allow', reasons: ['ok'] }));
        expect(await deliverToReturnAddress(ENV, 'tok', f.fetch)).toEqual({ delivered: true, status: 200, decision: 'allow', reasons: ['ok'], repeat: false });
        expect(f.sent).toEqual([{ url: 'https://gate.example.com/gates/onboarding/decide', body: '{"token":"tok"}' }]);
    });

    it('a 403 is a refusal whatever its body: JSON, plain text or empty (RED: a plain-text 401 is not delivered)', async () => {
        expect(await deliverToReturnAddress(ENV, 't', answering(403, '{"decision":"block","reasons":["false: x"]}').fetch))
            .toEqual({ delivered: true, status: 403, decision: 'block', reasons: ['false: x'], repeat: false });
        expect(await deliverToReturnAddress(ENV, 't', answering(403, 'Not on the list\nsecond line').fetch))
            .toEqual({ delivered: true, status: 403, decision: 'block', reasons: ['Not on the list'], repeat: false });
        expect(await deliverToReturnAddress(ENV, 't', answering(403, '').fetch)).toMatchObject({ delivered: true, decision: 'block', reasons: [] });
        expect(await deliverToReturnAddress(ENV, 't', answering(401, 'Not on the list').fetch)).toEqual({ delivered: false, error: 'http_401', status: 401 });
    });

    it('a 204 or a decision-less 2xx is received, never accepted (RED: a 2xx naming allow is allow)', async () => {
        expect(await deliverToReturnAddress(ENV, 't', answering(204, '').fetch)).toEqual({ delivered: true, status: 204, decision: 'received', reasons: [], repeat: false });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, '{"ok":true}').fetch)).toMatchObject({ delivered: true, decision: 'received' });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, 'thanks').fetch)).toMatchObject({ delivered: true, decision: 'received' });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, '{"allowed":true}').fetch)).toMatchObject({ delivered: true, decision: 'allow' });
    });

    it('a 409 is the earlier answer, marked repeat, with or without a body (RED: the same body on a 200 is not a repeat)', async () => {
        expect(await deliverToReturnAddress(ENV, 't', answering(409, '{"already_decided":true,"decision":"allow"}').fetch))
            .toEqual({ delivered: true, status: 409, decision: 'allow', reasons: [], repeat: true });
        expect(await deliverToReturnAddress(ENV, 't', answering(409, '').fetch)).toMatchObject({ delivered: true, decision: 'received', repeat: true });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, '{"already_decided":true,"decision":"allow"}').fetch)).toMatchObject({ repeat: false });
    });

    it('an answer declared over the limit is answer_too_large before any of it is read (RED: one at the limit is read)', async () => {
        const big = answering(200, '{}', { headers: { get: (n) => (n === 'content-length' ? String(RETURN_ANSWER_MAX_BYTES + 1) : null) } });
        expect(await deliverToReturnAddress(ENV, 't', big.fetch)).toEqual({ delivered: false, error: 'answer_too_large', status: 200 });
        expect(big.textCalls).toHaveLength(0);
        const atLimit = answering(200, '{"decision":"allow"}', { headers: { get: (n) => (n === 'content-length' ? String(RETURN_ANSWER_MAX_BYTES) : null) } });
        expect(await deliverToReturnAddress(ENV, 't', atLimit.fetch)).toMatchObject({ delivered: true, decision: 'allow' });
    });

    it('a streamed answer stops as soon as it passes the limit, the rest never read (RED: a short stream is read whole)', async () => {
        const stream = (chunks: number, size: number) => {
            let reads = 0;
            let cancelled = false;
            const body = { getReader: () => ({
                read: async () => (reads < chunks ? (reads++, { done: false, value: new Uint8Array(size).fill(0x20) }) : { done: true }),
                cancel: async () => { cancelled = true; },
            }) };
            return { body, reads: () => reads, cancelled: () => cancelled };
        };
        const s = stream(100, 16 * 1024);
        expect(await readBoundedAnswer({ status: 200, body: s.body, text: async () => { throw new Error('read whole'); } })).toBeNull();
        expect(s.reads()).toBe(5);
        expect(s.cancelled()).toBe(true);
        const short = stream(2, 10);
        expect(await readBoundedAnswer({ status: 200, body: short.body, text: async () => { throw new Error('read whole'); } })).toBe(' '.repeat(20));
        expect(short.cancelled()).toBe(false);
    });

    it('one end-to-end deadline covers the answer read too (RED: a prompt answer is delivered)', async () => {
        const hang: DeliveryFetch = () => new Promise(() => undefined);
        expect(await deliverToReturnAddress(ENV, 't', hang, 20)).toEqual({ delivered: false, error: 'deadline' });
        const slowBody: DeliveryFetch = async () => ({ status: 200, text: () => new Promise<string>(() => undefined) });
        expect(await deliverToReturnAddress(ENV, 't', slowBody, 20)).toEqual({ delivered: false, error: 'deadline' });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, '{"decision":"block"}').fetch, 20)).toMatchObject({ delivered: true, decision: 'block' });
    });

    it('RED: a redirect, a 500, an unreachable gate, or no return address is not delivered', async () => {
        expect(await deliverToReturnAddress(ENV, 't', answering(302, '').fetch)).toEqual({ delivered: false, error: 'redirect_refused', status: 302 });
        expect(await deliverToReturnAddress(ENV, 't', answering(200, '{}', { url: 'https://evil.example.com/' }).fetch)).toEqual({ delivered: false, error: 'redirect_refused', status: 200 });
        expect(await deliverToReturnAddress(ENV, 't', answering(500, 'x').fetch)).toEqual({ delivered: false, error: 'http_500', status: 500 });
        const down: DeliveryFetch = async () => { throw new Error('Network request failed'); };
        expect(await deliverToReturnAddress(ENV, 't', down)).toEqual({ delivered: false, error: 'return_unreachable' });
        const none = answering(200, '{}');
        const { return: _r, ...noReturn } = ENV as unknown as Record<string, unknown>;
        expect(await deliverToReturnAddress(noReturn as unknown as ChallengeEnvelope, 't', none.fetch)).toEqual({ delivered: false, error: 'no_return_address' });
        expect(none.sent).toHaveLength(0);
    });
});

describe('the phone transport (XMLHttpRequest, bounded while the answer arrives)', () => {
    class FakeXhr implements MinimalXhr {
        readyState = 0; status = 0; responseText = ''; responseURL = '';
        aborted = false; sentBody = ''; headers: Record<string, string> = {}; method = ''; url = '';
        onreadystatechange: (() => void) | null = null;
        onprogress: ((e: { loaded: number }) => void) | null = null;
        onload: (() => void) | null = null;
        onerror: (() => void) | null = null;
        onabort: (() => void) | null = null;
        constructor(private readonly script: (x: FakeXhr) => void, private readonly responseHeaders: Record<string, string> = {}) {}
        open(method: string, url: string): void { this.method = method; this.url = url; }
        setRequestHeader(n: string, v: string): void { this.headers[n] = v; }
        getResponseHeader(n: string): string | null { return this.responseHeaders[n.toLowerCase()] ?? null; }
        send(body: string): void { this.sentBody = body; queueMicrotask(() => this.script(this)); }
        abort(): void { this.aborted = true; this.onabort?.(); }
        /** Deliver `text` in `chunks`, stopping when aborted. */
        stream(status: string, text: string, chunks: number): void {
            this.status = Number(status); this.responseURL = this.url; this.readyState = 2; this.onreadystatechange?.();
            if (this.aborted) return;
            const step = Math.ceil(text.length / chunks);
            for (let i = 0; i < chunks && !this.aborted; i++) {
                this.responseText = text.slice(0, (i + 1) * step); this.readyState = 3;
                this.onprogress?.({ loaded: this.responseText.length });
            }
            if (this.aborted) return;
            this.readyState = 4; this.onload?.();
        }
    }

    it('aborts an answer as soon as it passes the limit while it arrives (RED: a small answer is delivered whole)', async () => {
        let xhr: FakeXhr | null = null;
        const big = 'x'.repeat(RETURN_ANSWER_MAX_BYTES * 4);
        const transport = xhrDeliveryFetch(() => (xhr = new FakeXhr((x) => x.stream('200', big, 64))));
        expect(await deliverToReturnAddress(ENV, 'tok', transport)).toEqual({ delivered: false, error: 'answer_too_large', status: 200 });
        expect(xhr!.aborted).toBe(true);
        expect(xhr!.responseText.length).toBeLessThan(big.length);
        expect(xhr!.sentBody).toBe('{"token":"tok"}');
        expect(xhr!.method).toBe('POST');

        const small = xhrDeliveryFetch(() => new FakeXhr((x) => x.stream('403', 'Refused: not on the list', 3)));
        expect(await deliverToReturnAddress(ENV, 'tok', small)).toEqual({ delivered: true, status: 403, decision: 'block', reasons: ['Refused: not on the list'], repeat: false });
    });

    it('aborts on a declared Content-Length over the limit before any of the body arrives', async () => {
        let xhr: FakeXhr | null = null;
        const transport = xhrDeliveryFetch(() => (xhr = new FakeXhr((x) => x.stream('200', '{"decision":"allow"}', 1), { 'content-length': String(RETURN_ANSWER_MAX_BYTES + 1) })));
        expect(await deliverToReturnAddress(ENV, 'tok', transport)).toMatchObject({ delivered: false, error: 'answer_too_large' });
        expect(xhr!.responseText).toBe('');
    });

    it('RED: a network error and a redirect seen in the final URL are not deliveries', async () => {
        const failing = xhrDeliveryFetch(() => new FakeXhr((x) => x.onerror?.()));
        expect(await deliverToReturnAddress(ENV, 'tok', failing)).toEqual({ delivered: false, error: 'return_unreachable' });
        const moved = xhrDeliveryFetch(() => new FakeXhr((x) => { x.stream('200', '{"decision":"allow"}', 1); }));
        const redirected: DeliveryFetch = async (url, init) => ({ ...(await moved(url, init)), url: 'https://other.example.com/x' });
        expect(await deliverToReturnAddress(ENV, 'tok', redirected)).toMatchObject({ delivered: false, error: 'redirect_refused' });
    });
});

describe('the web app delivery as the relay reports it', () => {
    it('reads decision, reasons and repeat from the relay (received stays received)', () => {
        expect(readRelayDelivery(true, 200, { ok: true, delivered: true, status: 409, answer: null, decision: 'block', reasons: ['too new'], repeat: true }))
            .toEqual({ delivered: true, status: 409, decision: 'block', reasons: ['too new'], repeat: true });
        expect(readRelayDelivery(true, 200, { ok: true, delivered: true, status: 204, answer: null, decision: 'received', reasons: [], repeat: false }))
            .toEqual({ delivered: true, status: 204, decision: 'received', reasons: [], repeat: false });
    });

    it('keeps prior decisions distinct even when the relay omits or contradicts the repeat flag', () => {
        const allow = { delivered: true, decision: 'allow' };
        expect(readRelayDelivery(true, 200, { ...allow, status: 200 })).toMatchObject({ decision: 'allow', repeat: false });
        expect(readRelayDelivery(true, 200, { ...allow, status: 409 })).toMatchObject({ decision: 'allow', repeat: true });
        expect(readRelayDelivery(true, 200, { ...allow, status: 409, repeat: false })).toMatchObject({ decision: 'allow', repeat: true });
        expect(readRelayDelivery(true, 200, { delivered: true, answer: { allowed: true }, repeat: true }))
            .toMatchObject({ decision: 'allow', repeat: true });
    });

    it('does not promote a conflicting relay summary over the gate refusal or missing decision', () => {
        const allow = { delivered: true, decision: 'allow' };
        expect(readRelayDelivery(true, 200, { ...allow, status: 403 })).toMatchObject({ decision: 'block' });
        expect(readRelayDelivery(true, 200, { ...allow, status: 204 })).toMatchObject({ decision: 'received' });
        expect(readRelayDelivery(true, 200, { ...allow, status: 200, answer: { decision: 'block', allowed: true } }))
            .toMatchObject({ decision: 'block' });
        expect(readRelayDelivery(true, 200, { delivered: true, decision: 'received', answer: { decision: 'allow' } }))
            .toMatchObject({ decision: 'received' });
    });

    it('preserves a failed gate status even when the relay reports delivery', () => {
        for (const summary of [{ decision: 'allow' }, { answer: { decision: 'allow' } }]) {
            expect(readRelayDelivery(true, 200, { delivered: true, status: 503, ...summary }))
                .toEqual({ delivered: false, status: 503, error: 'http_503' });
        }
    });

    it('checks both relay fields even alongside an affirmative original answer', () => {
        const raw = { delivered: true, answer: { decision: 'allow' } };
        for (const fields of [{ allowed: false }, { decision: 'allow', allowed: false }]) {
            expect(readRelayDelivery(true, 200, { ...raw, ...fields })).toMatchObject({ decision: 'block' });
        }
        expect(readRelayDelivery(true, 200, { ...raw, decision: 'unknown' })).toMatchObject({ decision: 'received' });
        expect(readRelayDelivery(true, 200, { ...raw, status: '403' })).toMatchObject({ delivered: false });
        expect(readRelayDelivery(true, 200, { ...raw, decision: 'allow', allowed: true })).toMatchObject({ decision: 'allow' });
    });

    it('bounds the reasons the relay passes on', () => {
        const out = readRelayDelivery(true, 200, { delivered: true, decision: 'block', reasons: ['a'.repeat(900), ...Array(10).fill('r'), 7] });
        expect(out.delivered && out.reasons.length).toBe(6);
        expect(out.delivered && out.reasons[0].length).toBe(500);
    });

    it('RED: a relay failure or a refused request is not delivered, with the relay\'s error', () => {
        expect(readRelayDelivery(true, 200, { ok: true, delivered: false, error: 'answer_too_large', status: 200 })).toEqual({ delivered: false, error: 'answer_too_large', status: 200 });
        expect(readRelayDelivery(true, 200, { ok: true, delivered: false, error: 'deadline' })).toEqual({ delivered: false, error: 'deadline' });
        expect(readRelayDelivery(false, 502, {})).toEqual({ delivered: false, error: 'http_502' });
        expect(readRelayDelivery(false, 400, { delivered: true, decision: 'allow' })).toMatchObject({ delivered: false });
        expect(readRelayDelivery(true, 200, null)).toEqual({ delivered: false, error: 'http_200' });
    });

    it('an older relay without a decision is read from its answer, the gate wire\'s way (RED: never allow without one)', () => {
        expect(readRelayDelivery(true, 200, { delivered: true, answer: { decision: 'allow' } })).toMatchObject({ delivered: true, decision: 'allow' });
        expect(readRelayDelivery(true, 200, { delivered: true, answer: null })).toMatchObject({ delivered: true, decision: 'received' });
        expect(readRelayDelivery(true, 200, { delivered: true, status: 403, answer: null })).toMatchObject({ delivered: true, decision: 'block' });
    });
});
