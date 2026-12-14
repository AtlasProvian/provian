/**
 * Presentation delivery to a gate's return address, for the web app.
 *
 * A challenge signed by a domain requester may name a return address on that domain (`return=`).
 * The phone app POSTs the token there itself; a page on app.provian.ai cannot, because its
 * Content-Security-Policy lists only Provian's own origins. So the web app asks the relay, and the
 * relay sends it under the same outbound rules it uses for the requester-key fetch (Security
 * Invariant #6): https only, every resolved address checked against the private-IP blocklist, the
 * socket pinned to the validated address, no redirects, a size cap and an end-to-end deadline.
 *
 * The relay sends only what it can tie to the caller: the token must be a presentation the relay
 * issued to THIS wallet, answering exactly this challenge (its stored challenge digest and verified
 * requester match), and the envelope's signature must verify under the requester's published key,
 * which is what makes the return address the requester's own. Anything else sends nothing.
 *
 * The gate's reply is read by the shared gate-wire reader every surface uses (`readReturnAnswer`):
 * a 403 is a refusal whatever its body, a 204 or a decision-less 2xx is `received`, a 409 is the
 * gate's earlier answer, and an answer over RETURN_ANSWER_MAX_BYTES is stopped while it streams and
 * reported as `answer_too_large`. The deadline, RETURN_DELIVERY_DEADLINE_MS, runs from the moment
 * the request arrives at the route: the lookups, the requester-key fetch, DNS and the POST all
 * spend it.
 */
import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import type { Readable } from 'stream';
import { Agent as HttpsAgent, request as httpsRequest } from 'https';
import type { Firestore } from 'firebase-admin/firestore';
import { isPrivateIp } from '../net/private-ip';
import { pinnedLookup } from '../net/pinned-lookup';
import { isChallengeReturnUrl, isSignedChallenge, parseChallengeEnvelope, verifyChallengeEnvelope, type ChallengeEnvelope, type RequesterJwk } from './challenge';
import { readReturnAnswer, RETURN_ANSWER_MAX_BYTES, RETURN_DELIVERY_DEADLINE_MS, type ReturnAnswerDecision } from './gate-wire';
import { COMMONS_PRESENTATIONS_COLLECTION, decodePresentationToken } from './types';

export const RETURN_DELIVERY_DNS_TIMEOUT_MS = 3_000;
export const RETURN_DELIVERY_TOKEN_MAX_BYTES = 256 * 1024;

/** What one POST to a return address came to. `text` is null when the answer passed RETURN_ANSWER_MAX_BYTES. */
export type ReturnPostResult =
  | { readonly kind: 'answer'; readonly status: number; readonly text: string | null }
  | { readonly kind: 'unreachable' }
  | { readonly kind: 'deadline' };

export interface ReturnDeliveryDeps {
  readonly db: Firestore;
  readonly fetchRequesterKeys: (domain: string) => Promise<ReadonlyArray<RequesterJwk>>;
  /** Test seams. */
  readonly resolveHostname?: (hostname: string) => Promise<string[]>;
  /** POST the body to the pinned address; `signal` aborts at the end-to-end deadline. */
  readonly post?: (url: string, pinnedIp: string, body: string, signal: AbortSignal) => Promise<ReturnPostResult>;
  readonly nowSeconds?: () => number;
  /** The clock the deadline is measured on (milliseconds). */
  readonly nowMs?: () => number;
}

export type ReturnDeliveryResult =
  | {
    readonly ok: true; readonly delivered: true; readonly status: number;
    /** The gate's JSON body, or null when it sent none (or not JSON). */
    readonly answer: unknown;
    readonly decision: ReturnAnswerDecision;
    readonly reasons: readonly string[];
    readonly repeat: boolean;
  }
  | { readonly ok: true; readonly delivered: false; readonly error: string; readonly status?: number }
  | { readonly ok: false; readonly httpStatus: number; readonly error: string };

async function defaultResolve(hostname: string): Promise<string[]> {
  const [v4, v6] = await Promise.all([
    dns.resolve4(hostname).catch(() => [] as string[]),
    dns.resolve6(hostname).catch(() => [] as string[]),
  ]);
  return [...v4, ...v6];
}

/** The end-to-end deadline passed (as opposed to a step's own shorter bound). */
class DeliveryDeadline extends Error {
  constructor() { super('deadline'); this.name = 'DeliveryDeadline'; }
}

function withTimeout<T>(p: Promise<T>, ms: number, onExpiry: () => Error): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const expiry = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(onExpiry()), Math.max(0, ms)); });
  return Promise.race([p, expiry]).finally(() => { if (timer) clearTimeout(timer); });
}

/** The outcome of reading an answer under the size limit. */
export type CappedAnswerRead = { readonly kind: 'text'; readonly text: string } | { readonly kind: 'too_large' } | { readonly kind: 'failed' };

/**
 * Read a response body up to RETURN_ANSWER_MAX_BYTES. A declared length over the limit, or the
 * first byte past it, stops the read there and destroys the stream: an oversized answer is never
 * read whole.
 */
export function readCappedAnswer(stream: Readable, declaredLength?: string | number): Promise<CappedAnswerRead> {
  return new Promise<CappedAnswerRead>((resolve) => {
    let done = false;
    const finish = (v: CappedAnswerRead): void => { if (!done) { done = true; resolve(v); } };
    const declared = typeof declaredLength === 'number' ? declaredLength : typeof declaredLength === 'string' ? Number(declaredLength) : NaN;
    if (Number.isFinite(declared) && declared > RETURN_ANSWER_MAX_BYTES) {
      stream.destroy();
      finish({ kind: 'too_large' });
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    stream.on('data', (chunk: Buffer | string) => {
      if (done) return;
      const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      total += buf.length;
      if (total > RETURN_ANSWER_MAX_BYTES) { stream.destroy(); finish({ kind: 'too_large' }); return; }
      chunks.push(buf);
    });
    stream.on('end', () => finish({ kind: 'text', text: Buffer.concat(chunks).toString('utf8') }));
    stream.on('error', () => finish({ kind: 'failed' }));
    stream.on('close', () => finish({ kind: 'failed' }));
  });
}

function pinnedPost(url: string, pinnedIp: string, body: string, signal: AbortSignal): Promise<ReturnPostResult> {
  const agent = new HttpsAgent({ lookup: pinnedLookup(pinnedIp) });
  return new Promise<ReturnPostResult>((resolve) => {
    let done = false;
    const outbound = httpsRequest(url, {
      method: 'POST', agent,
      headers: { 'content-type': 'application/json', accept: 'application/json', 'content-length': Buffer.byteLength(body) },
    }, (response) => {
      const status = response.statusCode ?? 0;
      // No redirects: a 3xx is answered as itself (the shared reader refuses it), its body unread.
      if (status >= 300 && status < 400) { response.resume(); finish({ kind: 'answer', status, text: '' }); return; }
      void readCappedAnswer(response, response.headers['content-length']).then((read) => {
        if (read.kind === 'text') finish({ kind: 'answer', status, text: read.text });
        else if (read.kind === 'too_large') { outbound.destroy(); finish({ kind: 'answer', status, text: null }); }
        else finish(signal.aborted ? { kind: 'deadline' } : { kind: 'unreachable' });
      });
    });
    const onAbort = (): void => { outbound.destroy(new Error('deadline')); finish({ kind: 'deadline' }); };
    function finish(v: ReturnPostResult): void {
      if (done) return;
      done = true;
      signal.removeEventListener('abort', onAbort);
      resolve(v);
    }
    outbound.on('error', () => finish(signal.aborted ? { kind: 'deadline' } : { kind: 'unreachable' }));
    if (signal.aborted) onAbort();
    else signal.addEventListener('abort', onAbort);
    outbound.end(body);
  }).finally(() => agent.destroy());
}

/**
 * Send the caller's presentation token to the return address its verified challenge names.
 * `arrivedAtMs` is when the request reached the route; the whole delivery fits inside
 * RETURN_DELIVERY_DEADLINE_MS from then.
 */
export async function deliverToReturnAddress(
  deps: ReturnDeliveryDeps,
  walletId: string,
  body: unknown,
  arrivedAtMs?: number,
): Promise<ReturnDeliveryResult> {
  const clock = deps.nowMs ?? Date.now;
  const deadlineAt = (arrivedAtMs ?? clock()) + RETURN_DELIVERY_DEADLINE_MS;
  const remaining = (): number => deadlineAt - clock();
  /** One step under the end-to-end deadline (and its own shorter bound, when it has one). */
  const step = <T>(p: Promise<T>, ownBoundMs?: number): Promise<T> => {
    const left = remaining();
    if (left <= 0) return Promise.reject(new DeliveryDeadline());
    if (ownBoundMs !== undefined && ownBoundMs < left) return withTimeout(p, ownBoundMs, () => new Error('step_timeout'));
    return withTimeout(p, left, () => new DeliveryDeadline());
  };
  const notDelivered = (error: string, status?: number): ReturnDeliveryResult => ({ ok: true, delivered: false, error, ...(status !== undefined ? { status } : {}) });

  const b = typeof body === 'object' && body !== null && !Array.isArray(body) ? body as Record<string, unknown> : {};
  const token = typeof b.token === 'string' ? b.token.trim() : '';
  if (token.length === 0 || Buffer.byteLength(token) > RETURN_DELIVERY_TOKEN_MAX_BYTES) return { ok: false, httpStatus: 400, error: 'token_required' };
  const env: ChallengeEnvelope | null = parseChallengeEnvelope(b.challenge_envelope);
  if (!env || !isSignedChallenge(env) || env.return === undefined || env.requester?.type !== 'domain'
    || !isChallengeReturnUrl(env.return, env.requester.id)) {
    return { ok: false, httpStatus: 400, error: 'no_return_address' };
  }
  const returnUrl = env.return;
  const requesterId = env.requester.id;

  // The token must be this wallet's own presentation, answering exactly this challenge.
  const presentation = decodePresentationToken(token);
  const payload = presentation?.payload as { jti?: unknown; burn_id?: unknown; chal?: unknown; aud?: unknown } | undefined;
  if (!payload || typeof payload.jti !== 'string' || typeof payload.burn_id !== 'string' || !/^[0-9a-f]{64}$/.test(payload.burn_id)) {
    return { ok: false, httpStatus: 400, error: 'token_malformed' };
  }
  if (payload.chal !== env.challenge || payload.aud !== env.audience) return { ok: false, httpStatus: 400, error: 'token_not_for_this_challenge' };

  try {
    const snap = await step(deps.db.collection(COMMONS_PRESENTATIONS_COLLECTION).doc(payload.burn_id).get());
    const row = snap.exists ? snap.data() as Record<string, unknown> : undefined;
    const chalDigest = crypto.createHash('sha256').update(env.challenge).digest('hex');
    if (!row || row.wallet_id !== walletId || row.presentation_id !== payload.jti || row.challenge_sha256 !== chalDigest
      || row.requester_type !== 'domain' || row.requester_id !== requesterId) {
      return { ok: false, httpStatus: 403, error: 'presentation_not_yours' };
    }

    // The envelope's signature makes the return address the requester's own. An expired challenge
    // still delivers: the presentation was issued against it in time.
    const now = deps.nowSeconds ? deps.nowSeconds() : Math.floor(Date.now() / 1000);
    const verdict = await step(verifyChallengeEnvelope(env, { fetchRequesterKeys: async (d) => [...await deps.fetchRequesterKeys(d)], nowSeconds: now }));
    if (verdict.status !== 'verified' && verdict.status !== 'expired') return { ok: false, httpStatus: 400, error: 'challenge_not_verified' };

    let addresses: string[];
    try {
      addresses = await step((deps.resolveHostname ?? defaultResolve)(requesterId), RETURN_DELIVERY_DNS_TIMEOUT_MS);
    } catch (err) {
      if (err instanceof DeliveryDeadline) throw err;
      addresses = [];
    }
    if (addresses.length === 0) return notDelivered('return_host_unresolvable');
    for (const addr of addresses) {
      if (!net.isIP(addr) || isPrivateIp(addr)) return notDelivered('return_host_private');
    }

    const left = remaining();
    if (left <= 0) return notDelivered('deadline');
    const controller = new AbortController();
    const abortTimer = setTimeout(() => controller.abort(), left);
    let sent: ReturnPostResult;
    try {
      sent = await step((deps.post ?? pinnedPost)(returnUrl, addresses[0] as string, JSON.stringify({ token }), controller.signal));
    } finally {
      clearTimeout(abortTimer);
      controller.abort();
    }
    if (sent.kind === 'deadline') return notDelivered('deadline');
    if (sent.kind === 'unreachable') return notDelivered('return_unreachable');
    const answer = readReturnAnswer(sent.status, sent.text);
    if (!answer.delivered) return notDelivered(answer.error, answer.status);
    return {
      ok: true, delivered: true, status: answer.status, answer: answer.body,
      decision: answer.decision, reasons: [...answer.reasons], repeat: answer.repeat,
    };
  } catch (err) {
    if (err instanceof DeliveryDeadline) return notDelivered('deadline');
    throw err;
  }
}
