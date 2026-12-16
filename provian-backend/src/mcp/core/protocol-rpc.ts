/** Public RPC reads share one bounded, rate-limit-aware lane per endpoint, including across
 * transport factories. Healthy reads run concurrently up to maxConcurrent with no artificial
 * delay; a 429 enters paced cooldown honoring Retry-After and recovers after clean reads.
 * Verification still reads both providers and never reuses a result. */
type RpcFetch = (url: string, init: RequestInit) => Promise<Response>;
interface Lane {
  active: number;
  cooldownUntil: number;
  spacingMs: number;
  nextAt: number;
  cleanStreak: number;
  waiters: Array<() => void>;
}
const lanes = new Map<string, Lane>();
const maxConcurrent = 4;
const rateLimitedSpacingMs = 1_000;
const cleanReadsToRecover = 10;
const maxRetryDelayMs = 30_000;
const sleep = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms));

const retryPauses = [250, 750, 1_500];
const reads = new Set(['eth_chainId', 'eth_blockNumber', 'eth_getBlockByNumber', 'eth_call', 'eth_getCode']);
const unavailable = 'We couldn’t verify the Base network. Please try again.';

// A load-balanced provider can report a head before every replica has it.
// Retry only a missing block on a canonical, hash-pinned state read. In
// particular, a noncanonical block, revert or ambiguous reply fails closed.
function missingPinnedBlock(method: string, params: readonly unknown[], reply: unknown): boolean {
  const pin = params[1];
  if ((method !== 'eth_call' && method !== 'eth_getCode') || !pin || typeof pin !== 'object'
    || !('requireCanonical' in pin) || pin.requireCanonical !== true || !('blockHash' in pin)
    || typeof pin.blockHash !== 'string' || !/^0x[0-9a-f]{64}$/i.test(pin.blockHash)) return false;
  if (!reply || typeof reply !== 'object' || 'result' in reply || !('id' in reply) || reply.id !== 1
    || !('jsonrpc' in reply) || reply.jsonrpc !== '2.0' || !('error' in reply)) return false;
  const error = reply.error;
  if (!error || typeof error !== 'object' || !('code' in error) || error.code !== -32001
    || !('message' in error) || typeof error.message !== 'string') return false;
  const match = /^block not found(?:: (?:canonical )?hash (0x[0-9a-f]{64}))?$/i.exec(error.message);
  return !!match && (!match[1] || match[1].toLowerCase() === pin.blockHash.toLowerCase());
}

function retryDelay(value: string | null, attempt: number): number {
  if (value === null) return 5_000 * 2 ** attempt;
  const delay = /^\d+(?:\.\d+)?$/.test(value.trim())
    ? Number(value) * 1_000 : Date.parse(value) - Date.now();
  // Never retry earlier than the provider requests, or wait without a bound.
  if (!Number.isFinite(delay)) throw new Error('protocol_rpc_unavailable');
  return Math.max(rateLimitedSpacingMs, delay);
}

function wakeAll(endpoint: Lane): void {
  while (endpoint.waiters.length > 0) endpoint.waiters.shift()!();
}

async function acquire(endpoint: Lane): Promise<void> {
  while (true) {
    const now = Date.now();
    const waitUntil = Math.max(endpoint.cooldownUntil, endpoint.spacingMs > 0 ? endpoint.nextAt : 0);
    if (waitUntil > now) {
      if (waitUntil - now > maxRetryDelayMs) throw new Error('protocol_rpc_unavailable');
      await sleep(waitUntil - now);
      continue;
    }
    const limit = endpoint.spacingMs > 0 ? 1 : maxConcurrent;
    if (endpoint.active >= limit) {
      await new Promise<void>(resolve => endpoint.waiters.push(resolve));
      continue;
    }
    endpoint.active++;
    if (endpoint.spacingMs > 0) endpoint.nextAt = Date.now() + endpoint.spacingMs;
    return;
  }
}

function release(endpoint: Lane): void {
  endpoint.active--;
  if (endpoint.waiters.length > 0) endpoint.waiters.shift()!();
}

export function protocolRpc(url: string, fetcher: RpcFetch): {
  request(method: string, params: readonly unknown[]): Promise<unknown>;
} {
  let lane = lanes.get(url);
  if (!lane) {
    lane = { active: 0, cooldownUntil: 0, spacingMs: 0, nextAt: 0, cleanStreak: 0, waiters: [] };
    lanes.set(url, lane);
  }
  const endpoint = lane;
  return { async request(method, params) {
    // Snapshot the bytes once. Delays run outside the lane and its deadline.
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
    let attempt = 0, transient = 0, pause = 0;
    function retryRead(): void {
      if (transient >= retryPauses.length) throw new Error(unavailable);
      pause = retryPauses[transient++];
    }
    while (true) {
      if (pause) { await sleep(pause); pause = 0; }
      await acquire(endpoint);
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 20_000);
      try {
        const response = await fetcher(url, { method: 'POST', redirect: 'error',
          headers: { 'content-type': 'application/json' },
          body,
          signal: controller.signal });
        if (reads.has(method) && [408, 500, 502, 503, 504].includes(response.status)
          && !response.headers.has('retry-after')) {
          await response.text();
          retryRead();
          continue;
        }
        if (reads.has(method) && (response.status === 429
          || (response.status === 503 && response.headers.has('retry-after')))) {
          // Consume the response before another request uses the connection.
          await response.text();
          endpoint.spacingMs = rateLimitedSpacingMs;
          endpoint.cleanStreak = 0;
          const now = Date.now();
          const priorCooldown = endpoint.cooldownUntil;
          const priorNextAt = endpoint.nextAt;
          // Even an invalid or too-long delay must not let queued reads bypass
          // the cooldown after this individual request refuses to wait.
          endpoint.cooldownUntil = Math.max(priorCooldown, now + maxRetryDelayMs);
          endpoint.nextAt = Math.max(priorNextAt, endpoint.cooldownUntil);
          let delay: number;
          try { delay = retryDelay(response.headers.get('retry-after'), attempt); }
          catch (err) { wakeAll(endpoint); throw err; }
          endpoint.cooldownUntil = Math.max(priorCooldown, now + delay);
          endpoint.nextAt = Math.max(priorNextAt, endpoint.cooldownUntil);
          wakeAll(endpoint);
          if (endpoint.cooldownUntil - now > maxRetryDelayMs) throw new Error('protocol_rpc_unavailable');
          if (attempt++ < 2) continue;
        }
        if (!response.ok) throw new Error('protocol_rpc_unavailable');
        const reply: unknown = await response.json();
        if (missingPinnedBlock(method, params, reply)) {
          retryRead();
          continue;
        }
        if (!reply || typeof reply !== 'object' || 'error' in reply || !('result' in reply)) {
          throw new Error('protocol_rpc_invalid');
        }
        if (endpoint.spacingMs > 0) {
          endpoint.cleanStreak++;
          if (endpoint.cleanStreak >= cleanReadsToRecover) {
            endpoint.spacingMs = 0;
            endpoint.cleanStreak = 0;
            wakeAll(endpoint);
          }
        }
        return reply.result;
      } catch (error) {
        // Native fetch and Node report a dropped connection differently.
        // Never retry policy refusals, redirects or arbitrary exceptions.
        if (reads.has(method) && error instanceof TypeError
          && /^(Network request failed|Failed to fetch|fetch failed|Load failed)$/i.test(error.message)
          && !controller.signal.aborted) {
          retryRead();
          continue;
        }
        throw error;
      } finally {
        clearTimeout(timeout);
        release(endpoint);
      }
    }
  } };
}

// Keep provider diagnostics out of wallet dialogs and agent tool responses.
export async function verificationResult<T>(work: Promise<T>): Promise<T> {
  try { return await work; }
  catch (error) {
    // Preserve specific refusals for retired contracts and invalid user input.
    if (error instanceof Error && /^protocol_(pointer_|component_|cache_)/.test(error.message)) {
      throw new Error(unavailable);
    }
    throw error;
  }
}

export function protocolReadTransport(url: string, fetcher: RpcFetch) {
  const rpc = protocolRpc(url, fetcher);
  return { async request(method: string, params: readonly unknown[]) {
    try { return await rpc.request(method, params); }
    catch (error) {
      if (!reads.has(method)) throw error;
      throw new Error(unavailable);
    }
  } };
}
