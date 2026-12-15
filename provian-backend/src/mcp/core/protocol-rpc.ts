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
    for (let attempt = 0; attempt < 3; attempt++) {
      await acquire(endpoint);
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 20_000);
      try {
        const response = await fetcher(url, { method: 'POST', redirect: 'error',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
          signal: controller.signal });
        if (response.status === 429) {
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
          if (attempt < 2) continue;
        }
        if (!response.ok) throw new Error('protocol_rpc_unavailable');
        const reply: unknown = await response.json();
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
      } finally {
        clearTimeout(timeout);
        release(endpoint);
      }
    }
    throw new Error('protocol_rpc_unavailable');
  } };
}
