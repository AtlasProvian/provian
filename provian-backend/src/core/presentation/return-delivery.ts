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
 */
import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import { Agent as HttpsAgent, request as httpsRequest } from 'https';
import type { Firestore } from 'firebase-admin/firestore';
import { isPrivateIp } from '../net/private-ip';
import { pinnedLookup } from '../net/pinned-lookup';
import { isChallengeReturnUrl, isSignedChallenge, parseChallengeEnvelope, verifyChallengeEnvelope, type ChallengeEnvelope, type RequesterJwk } from './challenge';
import { COMMONS_PRESENTATIONS_COLLECTION, decodePresentationToken } from './types';

export const RETURN_DELIVERY_TIMEOUT_MS = 10_000;
export const RETURN_DELIVERY_DNS_TIMEOUT_MS = 3_000;
export const RETURN_DELIVERY_RESPONSE_MAX_BYTES = 64 * 1024;
export const RETURN_DELIVERY_TOKEN_MAX_BYTES = 256 * 1024;

export interface ReturnDeliveryDeps {
  readonly db: Firestore;
  readonly fetchRequesterKeys: (domain: string) => Promise<ReadonlyArray<RequesterJwk>>;
  /** Test seams. */
  readonly resolveHostname?: (hostname: string) => Promise<string[]>;
  readonly post?: (url: string, pinnedIp: string, body: string) => Promise<{ status: number; body: Buffer } | null>;
  readonly nowSeconds?: () => number;
}

export type ReturnDeliveryResult =
  | { readonly ok: true; readonly delivered: true; readonly status: number; readonly answer: unknown }
  | { readonly ok: true; readonly delivered: false; readonly error: string; readonly status?: number }
  | { readonly ok: false; readonly httpStatus: number; readonly error: string };

async function defaultResolve(hostname: string): Promise<string[]> {
  const [v4, v6] = await Promise.all([
    dns.resolve4(hostname).catch(() => [] as string[]),
    dns.resolve6(hostname).catch(() => [] as string[]),
  ]);
  return [...v4, ...v6];
}

function withDeadline<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const expiry = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('deadline')), ms); });
  return Promise.race([p, expiry]).finally(() => { if (timer) clearTimeout(timer); });
}

function pinnedPost(url: string, pinnedIp: string, body: string): Promise<{ status: number; body: Buffer } | null> {
  const agent = new HttpsAgent({ lookup: pinnedLookup(pinnedIp) });
  return new Promise<{ status: number; body: Buffer } | null>((resolve) => {
    let done = false;
    const finish = (v: { status: number; body: Buffer } | null) => { if (!done) { done = true; clearTimeout(deadline); resolve(v); } };
    const deadline = setTimeout(() => { outbound.destroy(new Error('deadline')); finish(null); }, RETURN_DELIVERY_TIMEOUT_MS);
    const outbound = httpsRequest(url, {
      method: 'POST', agent, timeout: RETURN_DELIVERY_TIMEOUT_MS,
      headers: { 'content-type': 'application/json', accept: 'application/json', 'content-length': Buffer.byteLength(body) },
    }, (response) => {
      const status = response.statusCode ?? 0;
      if (status >= 300 && status < 400) { response.resume(); finish({ status, body: Buffer.alloc(0) }); return; } // no redirects
      const chunks: Buffer[] = [];
      let total = 0;
      response.on('data', (chunk: Buffer) => {
        total += chunk.length;
        if (total > RETURN_DELIVERY_RESPONSE_MAX_BYTES) { outbound.destroy(new Error('too_large')); finish(null); return; }
        chunks.push(chunk);
      });
      response.on('end', () => finish({ status, body: Buffer.concat(chunks) }));
      response.on('error', () => finish(null));
    });
    outbound.on('timeout', () => outbound.destroy(new Error('timeout')));
    outbound.on('error', () => finish(null));
    outbound.end(body);
  }).finally(() => agent.destroy());
}

/** Send the caller's presentation token to the return address its verified challenge names. */
export async function deliverToReturnAddress(deps: ReturnDeliveryDeps, walletId: string, body: unknown): Promise<ReturnDeliveryResult> {
  const b = typeof body === 'object' && body !== null && !Array.isArray(body) ? body as Record<string, unknown> : {};
  const token = typeof b.token === 'string' ? b.token.trim() : '';
  if (token.length === 0 || Buffer.byteLength(token) > RETURN_DELIVERY_TOKEN_MAX_BYTES) return { ok: false, httpStatus: 400, error: 'token_required' };
  const env: ChallengeEnvelope | null = parseChallengeEnvelope(b.challenge_envelope);
  if (!env || !isSignedChallenge(env) || env.return === undefined || env.requester?.type !== 'domain'
    || !isChallengeReturnUrl(env.return, env.requester.id)) {
    return { ok: false, httpStatus: 400, error: 'no_return_address' };
  }

  // The token must be this wallet's own presentation, answering exactly this challenge.
  const presentation = decodePresentationToken(token);
  const payload = presentation?.payload as { jti?: unknown; burn_id?: unknown; chal?: unknown; aud?: unknown } | undefined;
  if (!payload || typeof payload.jti !== 'string' || typeof payload.burn_id !== 'string' || !/^[0-9a-f]{64}$/.test(payload.burn_id)) {
    return { ok: false, httpStatus: 400, error: 'token_malformed' };
  }
  if (payload.chal !== env.challenge || payload.aud !== env.audience) return { ok: false, httpStatus: 400, error: 'token_not_for_this_challenge' };
  const snap = await deps.db.collection(COMMONS_PRESENTATIONS_COLLECTION).doc(payload.burn_id).get();
  const row = snap.exists ? snap.data() as Record<string, unknown> : undefined;
  const chalDigest = crypto.createHash('sha256').update(env.challenge).digest('hex');
  if (!row || row.wallet_id !== walletId || row.presentation_id !== payload.jti || row.challenge_sha256 !== chalDigest
    || row.requester_type !== 'domain' || row.requester_id !== env.requester.id) {
    return { ok: false, httpStatus: 403, error: 'presentation_not_yours' };
  }

  // The envelope's signature makes the return address the requester's own. An expired challenge
  // still delivers: the presentation was issued against it in time.
  const now = deps.nowSeconds ? deps.nowSeconds() : Math.floor(Date.now() / 1000);
  const verdict = await verifyChallengeEnvelope(env, { fetchRequesterKeys: async (d) => [...await deps.fetchRequesterKeys(d)], nowSeconds: now });
  if (verdict.status !== 'verified' && verdict.status !== 'expired') return { ok: false, httpStatus: 400, error: 'challenge_not_verified' };

  const host = env.requester.id;
  let addresses: string[];
  try { addresses = await withDeadline((deps.resolveHostname ?? defaultResolve)(host), RETURN_DELIVERY_DNS_TIMEOUT_MS); } catch { addresses = []; }
  if (addresses.length === 0) return { ok: true, delivered: false, error: 'return_host_unresolvable' };
  for (const addr of addresses) {
    if (!net.isIP(addr) || isPrivateIp(addr)) return { ok: true, delivered: false, error: 'return_host_private' };
  }
  const sent = await withDeadline((deps.post ?? pinnedPost)(env.return, addresses[0] as string, JSON.stringify({ token })), RETURN_DELIVERY_TIMEOUT_MS + 250)
    .catch(() => null);
  if (!sent) return { ok: true, delivered: false, error: 'return_unreachable' };
  if (sent.body.length > RETURN_DELIVERY_RESPONSE_MAX_BYTES) return { ok: true, delivered: false, status: sent.status, error: 'answer_too_large' };
  let answer: unknown = null;
  try { answer = sent.body.length > 0 ? JSON.parse(sent.body.toString('utf8')) : null; } catch { answer = null; }
  if ((sent.status >= 200 && sent.status < 300) || ((sent.status === 403 || sent.status === 409) && answer !== null)) {
    return { ok: true, delivered: true, status: sent.status, answer };
  }
  return { ok: true, delivered: false, status: sent.status, error: `http_${sent.status}` };
}
