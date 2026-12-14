/**
 * A gate's challenge as a provian.ai link, and the presentation token's return to the gate.
 *
 * LINK FORM: `https://provian.ai/present#c=<base64url of the envelope JSON>` (the SDK, CLI, MCP and
 * reference gate produce it). The iPhone and Android camera apps open Provian straight to the
 * present screen; the web app takes the same envelope at `https://app.provian.ai/present#c=…`. The
 * envelope rides the URL fragment, which no server receives. The raw JSON form stays accepted.
 *
 * RETURN ADDRESS: a challenge SIGNED by a domain requester may name `return`, an https URL on that
 * same domain (checked in `challengeEnvelope.ts`; any other host verifies `bad_return` and nothing is
 * burned). After the burn the phone POSTs `{"token": "…"}` there and shows the gate's answer; the web
 * app asks the relay to send it (its Content-Security-Policy cannot reach the gate's domain).
 *
 * RN-safe: no Buffer, no Node URL; the same bytes as the SDK's `challenge-link.ts`.
 */
import { utf8ToBytes } from '@noble/hashes/utils';
import {
    base64UrlToBytes,
    isChallengeReturnUrl,
    isSignedChallenge,
    parseChallengeEnvelope,
    type ChallengeEnvelope,
} from './challengeEnvelope';
import { CHALLENGE_LINK_MAX_LEN } from './gateWire';

/** The longest challenge link the phone reads (the shared limit every surface uses). */
export { CHALLENGE_LINK_MAX_LEN };

export const CHALLENGE_LINK_PREFIX = 'https://provian.ai/present#c=';
/** The web app's own form of the same link. */
export const WEB_APP_CHALLENGE_LINK_PREFIX = 'https://app.provian.ai/present#c=';
export const DELIVERY_TIMEOUT_MS = 10_000;
export const DELIVERY_ANSWER_MAX_BYTES = 64 * 1024;

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** Unpadded base64url of raw bytes. */
export function bytesToBase64Url(bytes: Uint8Array): string {
    let out = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63] + B64URL[n & 63];
    }
    const rest = bytes.length - i;
    if (rest === 1) {
        const n = bytes[i] << 16;
        out += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63];
    } else if (rest === 2) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
        out += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63];
    }
    return out;
}

/** Strict UTF-8 decode (null on any malformed sequence). Hermes has no TextDecoder guarantee. */
export function utf8Decode(bytes: Uint8Array): string | null {
    let out = '';
    for (let i = 0; i < bytes.length;) {
        const b = bytes[i];
        let cp: number;
        let need: number;
        if (b < 0x80) { cp = b; need = 0; } else if (b >= 0xc2 && b < 0xe0) { cp = b & 0x1f; need = 1; } else if (b >= 0xe0 && b < 0xf0) { cp = b & 0x0f; need = 2; } else if (b >= 0xf0 && b < 0xf5) { cp = b & 0x07; need = 3; } else return null;
        if (need > 0 && i + need >= bytes.length) return null;
        for (let k = 1; k <= need; k++) {
            const c = bytes[i + k];
            if (c === undefined || (c & 0xc0) !== 0x80) return null;
            cp = (cp << 6) | (c & 0x3f);
        }
        if ((need === 2 && cp < 0x800) || (need === 3 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff)) return null;
        out += String.fromCodePoint(cp);
        i += need + 1;
    }
    return out;
}

/** The provian.ai link for a challenge envelope. */
export function challengeLink(envelope: ChallengeEnvelope): string {
    return CHALLENGE_LINK_PREFIX + bytesToBase64Url(utf8ToBytes(JSON.stringify(envelope)));
}

/** The envelope inside `#c=` (the fragment alone), or null. */
export function challengeFromLinkFragment(encoded: string): ChallengeEnvelope | null {
    if (typeof encoded !== 'string' || encoded.length === 0 || encoded.length > CHALLENGE_LINK_MAX_LEN) return null;
    const bytes = base64UrlToBytes(encoded);
    if (!bytes) return null;
    const json = utf8Decode(bytes);
    return json === null ? null : parseChallengeEnvelope(json);
}

/**
 * The envelope inside a challenge link (provian.ai or app.provian.ai), or null when the text is not
 * exactly that link: any other host, path, query or fragment key is refused.
 */
export function parseChallengeLink(url: string): ChallengeEnvelope | null {
    if (typeof url !== 'string') return null;
    const trimmed = url.trim();
    if (trimmed.length > CHALLENGE_LINK_MAX_LEN) return null;
    for (const prefix of [CHALLENGE_LINK_PREFIX, WEB_APP_CHALLENGE_LINK_PREFIX]) {
        if (trimmed.startsWith(prefix)) return challengeFromLinkFragment(trimmed.slice(prefix.length));
    }
    return null;
}

/** A challenge from any accepted form: the link, or the raw JSON envelope. */
export function parseChallengeInput(raw: string): ChallengeEnvelope | null {
    const t = raw.trim();
    return t.startsWith('https://') ? parseChallengeLink(t) : parseChallengeEnvelope(t);
}

/** The return address a presenter may send to: a signed DOMAIN challenge whose `return` is on that domain. */
export function challengeReturnUrl(envelope: ChallengeEnvelope | null | undefined): string | null {
    if (!envelope || envelope.return === undefined || !isSignedChallenge(envelope)) return null;
    const r = envelope.requester;
    if (!r || r.type !== 'domain') return null;
    return isChallengeReturnUrl(envelope.return, r.id) ? envelope.return : null;
}

/** What the gate answered, read from whatever JSON it returned. */
export type GateAnswer = 'allow' | 'block' | 'unknown';

export type DeliveryOutcome =
    | { readonly delivered: true; readonly answer: GateAnswer; readonly reasons: readonly string[] }
    | { readonly delivered: false; readonly error: string };

/** Read the gate's decision from its JSON answer (`{decision: 'allow'|'block', reasons?}`, or `{allowed}`). */
export function readGateAnswer(body: unknown): { answer: GateAnswer; reasons: string[] } {
    if (typeof body !== 'object' || body === null || Array.isArray(body)) return { answer: 'unknown', reasons: [] };
    const o = body as Record<string, unknown>;
    const answer: GateAnswer = o.decision === 'allow' || o.allowed === true ? 'allow'
        : o.decision === 'block' || o.allowed === false ? 'block' : 'unknown';
    const reasons = Array.isArray(o.reasons) ? o.reasons.filter((r): r is string => typeof r === 'string' && r.length <= 500).slice(0, 6) : [];
    return { answer, reasons };
}

/** Minimal fetch the phone delivery needs (injectable for tests). */
export type DeliveryFetch = (url: string, init: {
    method: 'POST';
    redirect: 'manual';
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
}) => Promise<{ status: number; type?: string; redirected?: boolean; url?: string; text(): Promise<string> }>;

/**
 * The phone's delivery: POST `{token}` to the verified return address (https on the requester's own
 * domain only), no redirects, a 10 s deadline, a 64 KiB answer. A 2xx, a 403 refusal with a body, or
 * a 409 "already decided" with a body is the gate answering. Never throws.
 */
export async function deliverToReturnAddress(
    envelope: ChallengeEnvelope,
    token: string,
    fetchImpl: DeliveryFetch,
    timeoutMs = DELIVERY_TIMEOUT_MS,
): Promise<DeliveryOutcome> {
    const url = challengeReturnUrl(envelope);
    if (url === null) return { delivered: false, error: 'no_return_address' };
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
        timer = setTimeout(() => { controller?.abort(); reject(new Error('timeout')); }, timeoutMs);
    });
    const work = (async (): Promise<DeliveryOutcome> => {
        const res = await fetchImpl(url, {
            method: 'POST',
            redirect: 'manual',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({ token }),
            ...(controller ? { signal: controller.signal } : {}),
        });
        if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect' || res.redirected === true
            || (typeof res.url === 'string' && res.url.length > 0 && res.url !== url)) {
            return { delivered: false, error: 'redirect_refused' };
        }
        const text = await res.text();
        if (utf8ToBytes(text).length > DELIVERY_ANSWER_MAX_BYTES) return { delivered: false, error: 'answer_too_large' };
        let body: unknown = null;
        try { body = text.length > 0 ? JSON.parse(text) : null; } catch { body = null; }
        if ((res.status >= 200 && res.status < 300) || ((res.status === 403 || res.status === 409) && body !== null)) {
            return { delivered: true, ...readGateAnswer(body) };
        }
        return { delivered: false, error: `http_${res.status}` };
    })();
    work.catch(() => undefined);
    try {
        return await Promise.race([work, deadline]);
    } catch (e) {
        return { delivered: false, error: e instanceof Error ? e.message : 'unreachable' };
    } finally {
        if (timer !== undefined) clearTimeout(timer);
    }
}
