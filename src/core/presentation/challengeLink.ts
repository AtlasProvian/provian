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
 * app asks the relay to send it (its Content-Security-Policy cannot reach the gate's domain). Both
 * read the answer by the shared gate wire (`gateWire.ts`). A send that does not reach the gate waits
 * in the return outbox (`returnOutbox.ts`) and is sent again automatically.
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
import {
    CHALLENGE_LINK_MAX_LEN,
    readReturnAnswer,
    utf8ByteLength,
    RETURN_ANSWER_MAX_BYTES,
    RETURN_ANSWER_MAX_REASONS,
    RETURN_ANSWER_REASON_MAX_CHARS,
    RETURN_DELIVERY_DEADLINE_MS,
    type ReturnAnswerDecision,
} from './gateWire';

/** The longest challenge link the phone reads (the shared limit every surface uses). */
export { CHALLENGE_LINK_MAX_LEN };

export const CHALLENGE_LINK_PREFIX = 'https://provian.ai/present#c=';
/** The web app's own form of the same link. */
export const WEB_APP_CHALLENGE_LINK_PREFIX = 'https://app.provian.ai/present#c=';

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

/**
 * The outcome of one delivery attempt, as the gate wire reads it (`readReturnAnswer`): the gate's
 * decision (`allow`, `block`, or `received` when it took the token and named no decision), with its
 * reasons and whether it was a 409 repeat of an earlier answer; or why it was not delivered.
 */
export type DeliveryOutcome =
    | { readonly delivered: true; readonly status: number; readonly decision: ReturnAnswerDecision; readonly reasons: readonly string[]; readonly repeat: boolean }
    | { readonly delivered: false; readonly error: string; readonly status?: number };

/** The parts of a response the bounded reader looks at (a fetch Response satisfies it). */
export interface DeliveryResponse {
    readonly status: number;
    readonly type?: string;
    readonly redirected?: boolean;
    readonly url?: string;
    readonly headers?: { get(name: string): string | null };
    /** A web ReadableStream body; read chunk by chunk so an oversized answer stops at the limit. */
    readonly body?: unknown;
    text(): Promise<string>;
    /**
     * A transport that already stopped reading past RETURN_ANSWER_MAX_BYTES (the phone's
     * XMLHttpRequest) gives the text here, or null when the answer passed the limit.
     */
    boundedText?: () => Promise<string | null>;
}

/** Minimal fetch the phone delivery needs (injectable for tests). */
export type DeliveryFetch = (url: string, init: {
    method: 'POST';
    redirect: 'manual';
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
}) => Promise<DeliveryResponse>;

interface ChunkReader { read(): Promise<{ done: boolean; value?: Uint8Array }>; cancel(): Promise<void> }

function chunkReaderOf(body: unknown): ChunkReader | null {
    if (typeof body !== 'object' || body === null) return null;
    const getReader = (body as { getReader?: unknown }).getReader;
    if (typeof getReader !== 'function') return null;
    return (getReader as () => ChunkReader).call(body);
}

function declaredTooLarge(declared: string | null | undefined, maxBytes: number): boolean {
    if (typeof declared !== 'string' || !/^\d+$/.test(declared.trim())) return false;
    return Number(declared.trim()) > maxBytes;
}

/**
 * The answer's text read under the size limit, or null once it passes `maxBytes`. A declared
 * Content-Length over the limit is refused before any of the body is read; a streamed body is read
 * chunk by chunk and cancelled as soon as it passes the limit; a transport that bounds its own read
 * answers through `boundedText`. Only a body with none of these is read whole and then measured.
 */
export async function readBoundedAnswer(res: DeliveryResponse, maxBytes: number = RETURN_ANSWER_MAX_BYTES): Promise<string | null> {
    if (declaredTooLarge(res.headers?.get('content-length'), maxBytes)) {
        const reader = chunkReaderOf(res.body);
        if (reader) void reader.cancel().catch(() => undefined);
        return null;
    }
    if (res.boundedText) return res.boundedText();
    const reader = chunkReaderOf(res.body);
    if (reader) {
        const chunks: Uint8Array[] = [];
        let total = 0;
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (!value) continue;
            total += value.length;
            if (total > maxBytes) { void reader.cancel().catch(() => undefined); return null; }
            chunks.push(value);
        }
        const all = new Uint8Array(total);
        let at = 0;
        for (const c of chunks) { all.set(c, at); at += c.length; }
        return utf8Decode(all) ?? '';
    }
    const text = await res.text();
    return utf8ByteLength(text) > maxBytes ? null : text;
}

/** A minimal XMLHttpRequest, as React Native and browsers provide it. */
export interface MinimalXhr {
    readonly readyState: number;
    readonly status: number;
    readonly responseText: string;
    readonly responseURL?: string;
    open(method: string, url: string): void;
    setRequestHeader(name: string, value: string): void;
    getResponseHeader(name: string): string | null;
    send(body: string): void;
    abort(): void;
    onreadystatechange: (() => void) | null;
    onprogress: ((e: { loaded: number }) => void) | null;
    onload: (() => void) | null;
    onerror: (() => void) | null;
    onabort: (() => void) | null;
}

function platformXhr(): MinimalXhr {
    const Xhr = (globalThis as unknown as { XMLHttpRequest: new () => MinimalXhr }).XMLHttpRequest;
    return new Xhr();
}

/**
 * The phone's transport: XMLHttpRequest, because React Native's fetch reads a whole body before
 * handing it over. With a progress handler set, React Native reports the answer as it arrives, so
 * an answer past RETURN_ANSWER_MAX_BYTES (declared up front, or counted while it arrives) is aborted
 * there and never read whole.
 */
export function xhrDeliveryFetch(makeXhr: () => MinimalXhr = platformXhr): DeliveryFetch {
    return (url, init) => new Promise<DeliveryResponse>((resolve, reject) => {
        const xhr = makeXhr();
        let settled = false;
        const finish = (text: string | null): void => {
            if (settled) return;
            settled = true;
            const finalUrl = typeof xhr.responseURL === 'string' && xhr.responseURL.length > 0 ? xhr.responseURL : undefined;
            resolve({
                status: xhr.status,
                ...(finalUrl !== undefined ? { url: finalUrl } : {}),
                text: async () => text ?? '',
                boundedText: async () => text,
            });
        };
        const stopTooLarge = (): void => {
            if (settled) return;
            finish(null);
            try { xhr.abort(); } catch { /* already finished */ }
        };
        xhr.onreadystatechange = () => {
            if (xhr.readyState >= 2) {
                const moved = typeof xhr.responseURL === 'string' && xhr.responseURL.length > 0 && xhr.responseURL !== url;
                if (moved || declaredTooLarge(xhr.getResponseHeader('content-length'), RETURN_ANSWER_MAX_BYTES)) stopTooLarge();
            }
        };
        xhr.onprogress = (e) => {
            if ((typeof e.loaded === 'number' && e.loaded > RETURN_ANSWER_MAX_BYTES)
                || utf8ByteLength(xhr.responseText ?? '') > RETURN_ANSWER_MAX_BYTES) stopTooLarge();
        };
        xhr.onload = () => {
            const text = xhr.responseText ?? '';
            finish(utf8ByteLength(text) > RETURN_ANSWER_MAX_BYTES ? null : text);
        };
        xhr.onerror = () => { if (!settled) { settled = true; reject(new Error('return_unreachable')); } };
        xhr.onabort = () => { if (!settled) { settled = true; reject(new Error('deadline')); } };
        if (init.signal) {
            if (init.signal.aborted) { settled = true; reject(new Error('deadline')); return; }
            init.signal.addEventListener('abort', () => { try { xhr.abort(); } catch { /* finished */ } });
        }
        xhr.open(init.method, url);
        for (const [k, v] of Object.entries(init.headers)) xhr.setRequestHeader(k, v);
        xhr.send(init.body);
    });
}

/**
 * The phone's delivery: POST `{token}` to the verified return address (https on the requester's own
 * domain only), no redirects, one end-to-end deadline (RETURN_DELIVERY_DEADLINE_MS from the start of
 * the attempt, the answer's read included), and an answer stopped as soon as it passes
 * RETURN_ANSWER_MAX_BYTES (`answer_too_large`). The reply is read by the shared gate wire: a 403 is a
 * refusal whatever its body, a 409 is the gate's earlier answer, a 2xx without a decision is
 * `received` (never shown as acceptance). Never throws.
 */
export async function deliverToReturnAddress(
    envelope: ChallengeEnvelope,
    token: string,
    fetchImpl: DeliveryFetch,
    deadlineMs: number = RETURN_DELIVERY_DEADLINE_MS,
): Promise<DeliveryOutcome> {
    const url = challengeReturnUrl(envelope);
    if (url === null) return { delivered: false, error: 'no_return_address' };
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<never>((_, reject) => {
        timer = setTimeout(() => { controller?.abort(); reject(new Error('deadline')); }, deadlineMs);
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
            return { delivered: false, error: 'redirect_refused', status: res.status };
        }
        const answer = readReturnAnswer(res.status, await readBoundedAnswer(res));
        return answer.delivered
            ? { delivered: true, status: answer.status, decision: answer.decision, reasons: answer.reasons, repeat: answer.repeat }
            : { delivered: false, error: answer.error, status: answer.status };
    })();
    work.catch(() => undefined);
    try {
        return await Promise.race([work, deadline]);
    } catch (e) {
        return { delivered: false, error: e instanceof Error && e.message === 'deadline' ? 'deadline' : 'return_unreachable' };
    } finally {
        if (timer !== undefined) clearTimeout(timer);
    }
}

const isDecision = (d: unknown): d is ReturnAnswerDecision => d === 'allow' || d === 'block' || d === 'received';

/**
 * The web app's delivery, as the relay reports it (`POST /v1/wallet/present/deliver`): the relay
 * reads the gate's reply by the same gate wire and returns `{delivered: true, status, decision,
 * reasons, repeat}`, or `{delivered: false, error, status?}`. Reasons are kept within the wire's
 * bounds. A relay that names no decision is read from the answer it returned, the gate wire's way.
 */
export function readRelayDelivery(httpOk: boolean, httpStatus: number, raw: unknown): DeliveryOutcome {
    const body = typeof raw === 'object' && raw !== null && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
    const status = typeof body.status === 'number' && Number.isInteger(body.status) ? body.status : undefined;
    if (!httpOk || body.delivered !== true) {
        const error = typeof body.error === 'string' && /^[a-z0-9_]{1,64}$/.test(body.error) ? body.error : `http_${httpStatus}`;
        return status === undefined ? { delivered: false, error } : { delivered: false, error, status };
    }
    // An older relay can omit the status or summary. An invalid status supplied
    // alongside a decision must never silently become a successful response.
    if (body.status !== undefined && status === undefined) return { delivered: false, error: 'invalid_gate_status' };
    const summary = readReturnAnswer(status ?? 200, JSON.stringify({ decision: body.decision, allowed: body.allowed }));
    if (!summary.delivered) return summary;
    const original = body.answer == null ? summary : readReturnAnswer(summary.status, JSON.stringify(body.answer));
    if (!original.delivered) return original;
    const hasSummary = body.decision !== undefined || body.allowed !== undefined;
    const decision = original.decision === 'block' || summary.decision === 'block' ? 'block'
        : hasSummary && summary.decision !== 'allow' ? 'received' : original.decision;
    const reasons = isDecision(body.decision) && Array.isArray(body.reasons)
        ? body.reasons.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
            .map((r) => r.trim().slice(0, RETURN_ANSWER_REASON_MAX_CHARS)).slice(0, RETURN_ANSWER_MAX_REASONS)
        : original.reasons;
    return { delivered: true, status: original.status, decision, reasons, repeat: original.repeat || body.repeat === true };
}
