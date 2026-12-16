import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { protocolRpc, verificationResult } from './protocol-rpc';

beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(100_000); });
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); });
const ok = (): Response => new Response(JSON.stringify({ result: '0x1' }));

it('works without AbortSignal.timeout and clears the deadline after a successful native read', async () => {
  vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => { throw Error('unsupported native API'); });
  let signal: AbortSignal | null | undefined;
  const fetcher = vi.fn(async (_url: string, init: RequestInit) => { signal = init.signal; return ok(); });
  expect(await protocolRpc('https://native-timeout.example', fetcher).request('eth_chainId', [])).toBe('0x1');
  await vi.advanceTimersByTimeAsync(20_000);
  expect(signal?.aborted).toBe(false);
  expect(vi.getTimerCount()).toBe(0);
});

it('aborts a stalled native request at the deadline and leaves the lane usable', async () => {
  const fetcher = vi.fn((_url: string, init: RequestInit): Promise<Response> => new Promise((_resolve, reject) => {
    init.signal?.addEventListener('abort', () => reject(Error('aborted')));
  }));
  const rpc = protocolRpc('https://native-stalled.example', fetcher);
  const result = expect(rpc.request('eth_chainId', [])).rejects.toThrow('aborted');
  await vi.advanceTimersByTimeAsync(19_999);
  expect(fetcher).toHaveBeenCalledTimes(1);
  await vi.advanceTimersByTimeAsync(1); await result;
  expect(vi.getTimerCount()).toBe(0);
  fetcher.mockImplementation(async () => ok());
  expect(await rpc.request('eth_chainId', [])).toBe('0x1');
});

it('runs healthy reads concurrently up to the per-endpoint cap while keeping independent providers independent', async () => {
  let active = 0, maximum = 0;
  const fetcher = vi.fn(async (_url: string, init: RequestInit) => {
    expect(init.redirect).toBe('error');
    expect(init.signal).toBeDefined();
    maximum = Math.max(maximum, ++active);
    await new Promise(resolve => setTimeout(resolve, 250));
    active--; return ok();
  });
  const a = protocolRpc('https://pace.example', fetcher);
  const b = protocolRpc('https://pace.example', fetcher);
  const other = vi.fn(async () => ok());
  const values = Promise.all(Array.from({ length: 18 }, (_, i) => (i % 2 ? a : b).request('eth_call', [i])));
  await protocolRpc('https://independent.example', other).request('eth_chainId', []);
  await vi.runAllTimersAsync();
  expect(await values).toHaveLength(18);
  expect(maximum).toBe(4);
  expect(other).toHaveBeenCalledTimes(1);
});

it('switches to sequential 1-second pacing after a 429 and recovers concurrency after clean reads', async () => {
  let calls = 0, active = 0, maxWhilePaced = 0, maxAfterRecovery = 0;
  let phase: 'limited' | 'paced' | 'recovered' = 'limited';
  const pacedStarts: number[] = [];
  const fetcher = vi.fn(async () => {
    calls++;
    if (calls === 1) return new Response('limited', { status: 429, headers: { 'retry-after': '2' } });
    if (phase === 'paced') {
      pacedStarts.push(Date.now());
      maxWhilePaced = Math.max(maxWhilePaced, ++active);
      await new Promise(resolve => setTimeout(resolve, 50));
      active--;
      return ok();
    }
    maxAfterRecovery = Math.max(maxAfterRecovery, ++active);
    await new Promise(resolve => setTimeout(resolve, 50));
    active--;
    return ok();
  });
  const rpc = protocolRpc('https://adaptive.example', fetcher);
  phase = 'paced';
  const initial = rpc.request('eth_call', [0]);
  await vi.runAllTimersAsync();
  expect(await initial).toBe('0x1');
  // 9 more clean reads (total 10 including the retried read) must be sequentially paced 1,000 ms apart.
  const pacedBatch = Promise.all(Array.from({ length: 9 }, (_, i) => rpc.request('eth_call', [i + 1])));
  await vi.runAllTimersAsync();
  await pacedBatch;
  expect(maxWhilePaced).toBe(1);
  expect(pacedStarts).toHaveLength(10);
  expect(pacedStarts.slice(1).every((at, i) => at - pacedStarts[i] >= 1_000)).toBe(true);
  // After 10 clean reads, concurrency recovers.
  phase = 'recovered';
  const recovered = Promise.all(Array.from({ length: 6 }, (_, i) => rpc.request('eth_call', [i + 100])));
  await vi.runAllTimersAsync();
  await recovered;
  expect(maxAfterRecovery).toBe(4);
});

it.each(['2', new Date(102_000).toUTCString()])('honors Retry-After %s and retries the identical read', async header => {
  const times: number[] = [];
  const fetcher = vi.fn(async () => { times.push(Date.now()); return times.length === 1
    ? new Response('limited', { status: 429, headers: { 'retry-after': header } }) : ok(); });
  const result = protocolRpc(`https://retry-${encodeURIComponent(header)}.example`, fetcher).request('eth_getCode', ['0x123', 'latest']);
  await vi.runAllTimersAsync();
  expect(await result).toBe('0x1');
  expect(times).toEqual([100_000, 102_000]);
});

it('bounds repeated rate limits and allows a later independent read to recover', async () => {
  const fetcher = vi.fn(async () => new Response('limited', { status: 429 }));
  const rpc = protocolRpc('https://exhaust.example', fetcher);
  const result = expect(rpc.request('eth_chainId', [])).rejects.toThrow('protocol_rpc_unavailable');
  await vi.runAllTimersAsync(); await result;
  expect(fetcher).toHaveBeenCalledTimes(3);
  fetcher.mockImplementation(async () => ok());
  const recovered = rpc.request('eth_chainId', []);
  await vi.runAllTimersAsync(); expect(await recovered).toBe('0x1');
});

it.each(['60', 'invalid'])('refuses an unbounded or invalid Retry-After without an early retry: %s', async header => {
  const fetcher = vi.fn(async () => new Response('limited', { status: 429, headers: { 'retry-after': header } }));
  await expect(protocolRpc(`https://refuse-${header}.example`, fetcher).request('eth_call', [])).rejects.toThrow('protocol_rpc_unavailable');
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('does not retry failures or interpret RPC errors as verified results', async () => {
  const denied = vi.fn(async () => new Response('denied', { status: 403 }));
  await expect(protocolRpc('https://denied.example', denied).request('eth_call', [])).rejects.toThrow('protocol_rpc_unavailable');
  expect(denied).toHaveBeenCalledTimes(1);
  const invalid = vi.fn(async () => new Response(JSON.stringify({ error: { code: -32000 }, result: '0x1' })));
  await expect(protocolRpc('https://invalid.example', invalid).request('eth_call', [])).rejects.toThrow('protocol_rpc_invalid');
  expect(invalid).toHaveBeenCalledTimes(1);
  const refused = vi.fn(async (): Promise<Response> => { throw new Error('egress_refused'); });
  await expect(protocolRpc('https://ssrf.example', refused).request('eth_call', [])).rejects.toThrow('egress_refused');
  expect(refused).toHaveBeenCalledTimes(1);
});

it('a long Retry-After also blocks queued and subsequent reads without issuing another fetch', async () => {
  const fetcher = vi.fn(async () => new Response('limited', { status: 429, headers: { 'retry-after': '60' } }));
  const rpc = protocolRpc('https://queued-cooldown.example', fetcher);
  const requests = Promise.allSettled(Array.from({ length: 8 }, () => rpc.request('eth_call', [])));
  await vi.runAllTimersAsync();
  expect((await requests).every(r => r.status === 'rejected')).toBe(true);
  // Only the 4 slots that launched concurrently before the first 429 hit fetcher; the 4 queued waiters never fetch.
  expect(fetcher).toHaveBeenCalledTimes(4);
  // Any subsequent read during the 60s cooldown is also rejected without fetching.
  await expect(rpc.request('eth_call', [])).rejects.toThrow('protocol_rpc_unavailable');
  expect(fetcher).toHaveBeenCalledTimes(4);
  fetcher.mockImplementation(async () => ok());
  await vi.advanceTimersByTimeAsync(60_000);
  expect(await rpc.request('eth_call', [])).toBe('0x1');
});

it('retains the same deadline through response body consumption and clears it on rejection', async () => {
  let readBody = false;
  let aborted = false;
  const fetcher = vi.fn(async (_url: string, init: RequestInit): Promise<Response> => {
    const response = new Response('{}');
    vi.spyOn(response, 'json').mockImplementation(async () => {
      readBody = true;
      return new Promise((_resolve, reject) => {
        init.signal?.addEventListener('abort', () => { aborted = true; reject(Error('body aborted')); });
      });
    });
    return response;
  });
  const rpc = protocolRpc('https://body-timeout.example', fetcher);
  const request = rpc.request('eth_chainId', []);
  const refusal = expect(request).rejects.toThrow('body aborted');
  await vi.advanceTimersByTimeAsync(19_999);
  expect(readBody).toBe(true);
  expect(aborted).toBe(false);
  await vi.advanceTimersByTimeAsync(1);
  expect(aborted).toBe(true);
  await refusal;
  expect(vi.getTimerCount()).toBe(0);
  fetcher.mockImplementation(async () => new Response(JSON.stringify({ result: '0x1' })));
  expect(await rpc.request('eth_chainId', [])).toBe('0x1');
});

const hash = '0x' + 'ab'.repeat(32);
const pin = { blockHash: hash, requireCanonical: true };
const missingBlock = (code = -32001, message = 'block not found: hash ' + hash) =>
  ({ jsonrpc: '2.0', id: 1, error: { code, message } });
const reply = (value: unknown) => new Response(JSON.stringify(value));

it.each(['eth_getCode', 'eth_call'])('recovers a lagging replica for %s without changing the canonical pin', async method => {
  const fetcher = vi.fn(async (_url: string, _init: RequestInit) => ok())
    .mockResolvedValueOnce(reply(missingBlock()))
    .mockResolvedValueOnce(reply(missingBlock(-32001, 'block not found: canonical hash ' + hash)));
  const result = expect(protocolRpc('https://lag.example', fetcher).request(method, ['0x123', pin])).resolves.toBe('0x1');
  await vi.runAllTimersAsync(); await result;
  expect(fetcher).toHaveBeenCalledTimes(3);
  for (const [, init] of fetcher.mock.calls) expect(JSON.parse(String(init.body))).toEqual({
    jsonrpc: '2.0', id: 1, method, params: ['0x123', pin],
  });
  expect(vi.getTimerCount()).toBe(0);
});

it.each([
  ['eth_call', pin, { ...missingBlock(), result: '0x' }],
  ['eth_call', pin, { ...missingBlock(), id: 2 }],
  ['eth_call', pin, missingBlock(-32000, 'block not canonical')],
  ['eth_call', pin, missingBlock(-32001, 'execution reverted')],
  ['eth_call', 'latest', missingBlock()],
  ['eth_sendRawTransaction', pin, missingBlock()],
] as const)('does not repeat unsafe or ambiguous reads (%s, %j, %j)', async (method, block, body) => {
  const fetcher = vi.fn(async () => reply(body));
  await expect(protocolRpc('https://strict.example', fetcher).request(method, ['0x123', block])).rejects.toThrow('protocol_rpc_invalid');
  expect(fetcher).toHaveBeenCalledTimes(1);
});

it('bounds unavailable block retries and allows an independent retry later', async () => {
  const fetcher = vi.fn(async () => reply(missingBlock()));
  const rpc = protocolRpc('https://offline.example', fetcher);
  const failed = expect(rpc.request('eth_call', ['0x123', pin])).rejects.toThrow(/Base.*try again/i);
  await vi.runAllTimersAsync(); await failed;
  expect(fetcher).toHaveBeenCalledTimes(4);
  fetcher.mockImplementation(async () => ok());
  expect(await rpc.request('eth_call', ['0x123', pin])).toBe('0x1');
});

it('recovers a temporary gateway or connection outage and never repeats a broadcast', async () => {
  const fetcher = vi.fn(async () => ok()).mockResolvedValueOnce(new Response('', { status: 502 }))
    .mockRejectedValueOnce(new TypeError('Network request failed'));
  const rpc = protocolRpc('https://gateway.example', fetcher);
  const check = expect(rpc.request('eth_chainId', [])).resolves.toBe('0x1');
  await vi.runAllTimersAsync(); await check;
  expect(fetcher).toHaveBeenCalledTimes(3);
  fetcher.mockResolvedValueOnce(new Response('', { status: 503 }));
  await expect(rpc.request('eth_sendRawTransaction', ['0x'])).rejects.toThrow('protocol_rpc_unavailable');
  expect(fetcher).toHaveBeenCalledTimes(4);
});

it('explains a failed verification while keeping a retired destination refusal distinct', async () => {
  await expect(verificationResult(Promise.reject(Error('protocol_pointer_rpc_disagreement')))).rejects.toThrow(/Base.*try again/i);
  await expect(verificationResult(Promise.reject(Error('protocol_contract_retired')))).rejects.toThrow('protocol_contract_retired');
});
