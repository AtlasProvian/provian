/**
 * THE GATE WIRE — the limits and the answer reading every Provian surface shares with a gate.
 *
 * Carried byte for byte by the phone and web app, the relay, the SDK and both MCP transports
 * (a parity check refuses any difference), so a gate's answer, a challenge link and a contest
 * statement mean the same thing whichever surface handles them. No Node or browser globals: it
 * runs under Hermes, Node and the browser alike.
 *
 * CHALLENGE SIZE. A challenge envelope is at most CHALLENGE_ENVELOPE_MAX_BYTES of UTF-8 JSON.
 * Every parser refuses a larger one, so every envelope a surface accepts fits in a link of at
 * most CHALLENGE_LINK_MAX_LEN characters, and every link reader accepts links up to that length.
 *
 * THE GATE'S ANSWER. After the burn a presenter POSTs `{"token": "…"}` to the challenge's return
 * address. Every surface reads the reply with {@link readReturnAnswer}:
 *   - a 2xx carrying a JSON decision (`{"decision":"allow"|"block"}` or `{"allowed":true|false}`)
 *     is that decision; other 2xx replies, including bodyless 204 and 205, are `received`: the gate has the token and
 *     said nothing about it, which is never shown as acceptance;
 *   - a 403 is a refusal, whatever its body: JSON, plain text or empty;
 *   - a 409 is the gate's earlier answer to the same token, its decision when it names one, else
 *     `received`;
 *   - a 3xx is refused (no redirects are followed), and any other status is not a delivery;
 *   - an answer over RETURN_ANSWER_MAX_BYTES is stopped as soon as it passes the limit, before it
 *     is read whole, and is `answer_too_large` on every surface.
 * Delivery has one end-to-end deadline, RETURN_DELIVERY_DEADLINE_MS, counted from the start of the
 * attempt (on the relay, from the moment the request arrives, lookups included).
 *
 * CONTEST STATEMENTS are 1 to CONTEST_STATEMENT_MAX_CODE_POINTS Unicode code points after trimming,
 * the relay's rule, checked the same way before any surface sends one.
 */

/**
 * The largest challenge envelope any surface accepts, in UTF-8 bytes of its compact JSON. It is
 * above the largest envelope the field rules allow (64 questions of 64 values, 16 record requests
 * of 32 six-level fields, every name at its longest), so no valid request is refused for size.
 */
export const CHALLENGE_ENVELOPE_MAX_BYTES = 512 * 1024;
/** The longest challenge link any surface reads or writes (the base64url of the largest envelope, with either prefix). */
export const CHALLENGE_LINK_MAX_LEN = 700_000;
/** The end-to-end deadline for delivering a presentation to a return address. */
export const RETURN_DELIVERY_DEADLINE_MS = 15_000;
/** The largest answer a gate may send back. */
export const RETURN_ANSWER_MAX_BYTES = 64 * 1024;
/** How many of the gate's reasons are kept, and how long each may be. */
export const RETURN_ANSWER_MAX_REASONS = 6;
export const RETURN_ANSWER_REASON_MAX_CHARS = 500;
/** A contest statement's length, in Unicode code points after trimming. */
export const CONTEST_STATEMENT_MAX_CODE_POINTS = 2000;

/** What the gate said about the presentation it was sent. */
export type ReturnAnswerDecision = 'allow' | 'block' | 'received';

export type ReturnAnswer =
  | {
    readonly delivered: true;
    readonly status: number;
    readonly decision: ReturnAnswerDecision;
    readonly reasons: readonly string[];
    /** True for a 409: the gate had already answered this token. */
    readonly repeat: boolean;
    /** The JSON body, or null when the body was empty or not JSON. */
    readonly body: unknown;
  }
  | { readonly delivered: false; readonly status: number; readonly error: string };

/** The number of UTF-8 bytes in `s` (no TextEncoder needed). */
export function utf8ByteLength(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) { n += 4; i++; }
    else n += 3;
  }
  return n;
}

/** True when a parsed envelope's compact JSON is within the shared size limit. */
export function challengeEnvelopeWithinLimit(envelope: unknown): boolean {
  let json: string;
  try { json = JSON.stringify(envelope); } catch { return false; }
  return typeof json === 'string' && utf8ByteLength(json) <= CHALLENGE_ENVELOPE_MAX_BYTES;
}

/** A contest statement as the relay accepts it (trimmed, 1..2000 code points), or null. */
export function parseContestStatement(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (s.length === 0) return null;
  let points = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) i++;
    points++;
    if (points > CONTEST_STATEMENT_MAX_CODE_POINTS) return null;
  }
  return s;
}

function reasonsOf(body: unknown, text: string): string[] {
  const keep = (r: unknown): r is string => typeof r === 'string' && r.trim().length > 0;
  const clip = (r: string): string => r.trim().slice(0, RETURN_ANSWER_REASON_MAX_CHARS);
  if (typeof body === 'object' && body !== null && !Array.isArray(body)) {
    const o = body as Record<string, unknown>;
    if (Array.isArray(o.reasons)) {
      const rs = o.reasons.filter(keep).map(clip).slice(0, RETURN_ANSWER_MAX_REASONS);
      if (rs.length > 0) return rs;
    }
    if (keep(o.reason)) return [clip(o.reason)];
    if (keep(o.error)) return [clip(o.error)];
    return [];
  }
  if (body === null && text.trim().length > 0) {
    const line = text.trim().split(/\r?\n/)[0] ?? '';
    return line.trim().length > 0 ? [clip(line)] : [];
  }
  return [];
}

function decisionOf(body: unknown): 'allow' | 'block' | null {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) return null;
  const o = body as Record<string, unknown>;
  // An explicit refusal wins. If both fields are present, both must affirm an allow.
  if (o.decision === 'block' || o.allowed === false) return 'block';
  if (o.decision !== undefined && o.decision !== 'allow') return null;
  if (o.allowed !== undefined && o.allowed !== true) return null;
  return o.decision === 'allow' || o.allowed === true ? 'allow' : null;
}

/**
 * Read a gate's reply to a delivered presentation. `text` is the body as read under the size
 * limit, or null when the reader stopped because the body passed RETURN_ANSWER_MAX_BYTES.
 */
export function readReturnAnswer(status: number, text: string | null): ReturnAnswer {
  if (text === null) return { delivered: false, status, error: 'answer_too_large' };
  if (status >= 300 && status < 400) return { delivered: false, status, error: 'redirect_refused' };
  let body: unknown = null;
  if (text.length > 0) { try { body = JSON.parse(text) as unknown; } catch { body = null; } }
  const reasons = reasonsOf(body, text);
  const decided = status === 204 || status === 205 ? null : decisionOf(body);
  if (status >= 200 && status < 300) return { delivered: true, status, decision: decided ?? 'received', reasons, repeat: false, body };
  if (status === 403) return { delivered: true, status, decision: 'block', reasons, repeat: false, body };
  if (status === 409) return { delivered: true, status, decision: decided ?? 'received', reasons, repeat: true, body };
  return { delivered: false, status, error: `http_${status}` };
}
