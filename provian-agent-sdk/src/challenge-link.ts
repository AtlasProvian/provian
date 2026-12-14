/**
 * CHALLENGE LINKS AND THE RETURN ADDRESS — a gate's challenge as a provian.ai link, and the
 * presentation token coming back to the gate on its own.
 *
 * LINK FORM. A challenge envelope travels as
 *
 *   https://provian.ai/present#c=<base64url of the envelope's JSON>
 *
 * so the iPhone and Android camera apps open Provian straight to the present screen, and anyone
 * without the app lands on a provian.ai page that gets them the app. The envelope rides the URL
 * FRAGMENT, which a browser never sends to provian.ai's server. The raw JSON form stays valid
 * everywhere a challenge is accepted.
 *
 * RETURN ADDRESS. A challenge SIGNED by a domain requester may name `return`: an https URL on that
 * same domain (no other host, no port, no fragment), committed by the `return=` signing-string line.
 * After the burn, the presenter's surface POSTs `{"token": "<presentation token>"}` there as
 * `application/json` and shows the gate's answer. A challenge with a return address on any other
 * host fails verification (`bad_return`) and nothing is burned.
 */
import { guardedFetcher } from './guarded-fetch';
import type { HostResolver } from './egress-guard';
import {
  parseChallengeEnvelope,
  isSignedChallenge,
  isChallengeReturnUrl,
  type ChallengeEnvelope,
} from './challenge';

/** The link every Provian surface produces for a challenge. */
export const CHALLENGE_LINK_PREFIX = 'https://provian.ai/present#c=';
/** Links above this length are refused (a QR code holds about 2,900 bytes). */
export const CHALLENGE_LINK_MAX_LEN = 4096;
/** Bounds on the delivery POST and the gate's answer. */
export const PRESENTATION_DELIVERY_TIMEOUT_MS = 10_000;
export const PRESENTATION_DELIVERY_RESPONSE_MAX_BYTES = 64 * 1024;

/** The link for a challenge envelope (`https://provian.ai/present#c=…`). */
export function challengeLink(envelope: ChallengeEnvelope): string {
  return CHALLENGE_LINK_PREFIX + Buffer.from(JSON.stringify(envelope), 'utf8').toString('base64url');
}

/**
 * The envelope inside a challenge link, or null when `url` is not exactly the provian.ai present link
 * (any other host, path, query or fragment key is refused). Structural only, like
 * {@link parseChallengeEnvelope}: a presenter still verifies the envelope before burning.
 */
export function parseChallengeLink(url: string): ChallengeEnvelope | null {
  if (typeof url !== 'string') return null;
  const trimmed = url.trim();
  if (trimmed.length > CHALLENGE_LINK_MAX_LEN || !trimmed.startsWith(CHALLENGE_LINK_PREFIX)) return null;
  const encoded = trimmed.slice(CHALLENGE_LINK_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  let json: string;
  try { json = Buffer.from(encoded, 'base64url').toString('utf8'); } catch { return null; }
  return parseChallengeEnvelope(json);
}

/** A challenge from any accepted form: the provian.ai link, or the raw JSON envelope. */
export function parseChallengeInput(raw: unknown): ChallengeEnvelope | null {
  if (typeof raw === 'string' && raw.trim().startsWith('https://')) return parseChallengeLink(raw);
  return parseChallengeEnvelope(raw);
}

/** The return address a presenter may send to: a signed DOMAIN challenge whose `return` is on that domain. */
export function challengeReturnUrl(envelope: ChallengeEnvelope): string | null {
  if (envelope.return === undefined || !isSignedChallenge(envelope)) return null;
  const r = envelope.requester;
  if (!r || r.type !== 'domain') return null;
  return isChallengeReturnUrl(envelope.return, r.id) ? envelope.return : null;
}

/**
 * A gate reading a delivered presentation: the token from the POST body `{ token }`, or null when
 * the body is not exactly that. The gate then verifies it as it would any token.
 */
export function readDeliveredPresentation(body: unknown): string | null {
  let obj: unknown = body;
  if (typeof body === 'string') { try { obj = JSON.parse(body); } catch { return null; } }
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) return null;
  const token = (obj as Record<string, unknown>).token;
  return typeof token === 'string' && token.length > 0 && token.length <= 256 * 1024 ? token : null;
}

/** What the gate answered when the token was sent to its return address. */
export type PresentationDelivery =
  | { readonly delivered: true; readonly url: string; readonly status: number; readonly answer: unknown }
  | { readonly delivered: false; readonly url: string; readonly error: string; readonly status?: number };

/**
 * Read an answer body, stopping (and aborting the request) once it passes `max` bytes, so an
 * oversized answer is never held whole in memory. Null when it is too large.
 */
async function readCapped(res: Response, max: number, controller: AbortController): Promise<string | null> {
  const body = res.body;
  if (!body || typeof body.getReader !== 'function') {
    const text = await res.text();
    return new TextEncoder().encode(text).length > max ? null : text;
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      controller.abort();
      try { await reader.cancel(); } catch { /* already aborted */ }
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) { all.set(c, at); at += c.byteLength; }
  return new TextDecoder().decode(all);
}

/**
 * POST the presentation token to the challenge's return address through the SDK egress guard
 * (https only, public addresses only, no redirects). Never throws: a failure is reported in the
 * result, and the token stays the caller's to send again. `delivered` means the gate answered
 * (any 2xx, a 403 refusal with a body, or a 409 "already decided" with a body); its JSON answer is in `answer`.
 */
export async function deliverPresentation(
  envelope: ChallengeEnvelope,
  token: string,
  opts: { fetchFn?: typeof globalThis.fetch; resolveHost?: HostResolver; timeoutMs?: number } = {},
): Promise<PresentationDelivery> {
  const url = challengeReturnUrl(envelope);
  if (url === null) return { delivered: false, url: envelope.return ?? '', error: 'no_return_address' };
  const f = guardedFetcher(opts.fetchFn, opts.resolveHost);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), opts.timeoutMs ?? PRESENTATION_DELIVERY_TIMEOUT_MS);
  try {
    const res = await f(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ token }),
      redirect: 'manual',
      signal: controller.signal,
    });
    const text = await readCapped(res, PRESENTATION_DELIVERY_RESPONSE_MAX_BYTES, controller);
    if (text === null) {
      return { delivered: false, url, status: res.status, error: 'answer_too_large' };
    }
    let answer: unknown = null;
    try { answer = text.length > 0 ? JSON.parse(text) : null; } catch { answer = null; }
    if ((res.status >= 200 && res.status < 300) || ((res.status === 403 || res.status === 409) && answer !== null)) {
      return { delivered: true, url, status: res.status, answer };
    }
    return { delivered: false, url, status: res.status, error: `http_${res.status}` };
  } catch (err) {
    return { delivered: false, url, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
  }
}
