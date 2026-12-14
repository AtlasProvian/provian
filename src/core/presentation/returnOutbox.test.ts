/**
 * The return outbox keeps a presentation until its gate answers, across a reload.
 *
 * RED controls, in this suite: a reload over EMPTY storage finds nothing (so the survival test is
 * not reading memory); a failed send is NOT removed (so removal on success is the answer's doing); an
 * entry one millisecond before its horizon is still sent (so the drop is the horizon's doing); a 5xx
 * is NOT delivered while a 409 is.
 */
import { describe, it, expect, vi } from 'vitest';
import type { ChallengeEnvelope } from './challengeEnvelope';
import type { DeliveryOutcome } from './challengeLink';
import {
    createReturnOutbox, readReturnOutbox, readReturnOutboxViews, retryDelayMs, returnHorizonAt,
    RETURN_HORIZON_AFTER_DEADLINE_MS, RETURN_OUTBOX_KEY, RETURN_RETRY_FIRST_MS, RETURN_RETRY_MAX_MS, RETURN_ANSWER_KEEP_MS,
    type OutboxDeliver, type PendingReturn,
} from './returnOutbox';

const ENV = {
    v: 1, audience: 'gate.example.com', challenge: 'a'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' },
    return: 'https://gate.example.com/gates/onboarding/decide',
    sig: 'wCKhi7R6guyvFGbWMAq6y8qVlZglo7ci5P87VYSI-rM1qYPJJnSg8F53mi7rrPvhM-OXbeqc7OzUuwfiZ2blDA',
} as unknown as ChallengeEnvelope;
const T0 = 1790000000_000;
const ADDR = '0xAbC0000000000000000000000000000000000001';

function memStorage(seed?: Map<string, string>) {
    const m = seed ?? new Map<string, string>();
    return { map: m, getItem: async (k: string) => m.get(k) ?? null, setItem: async (k: string, v: string) => { m.set(k, v); } };
}
const failed = (error = 'return_unreachable'): DeliveryOutcome => ({ delivered: false, error });
const answered = (decision: 'allow' | 'block' | 'received', extra: Partial<{ status: number; repeat: boolean; reasons: string[] }> = {}): DeliveryOutcome =>
    ({ delivered: true, status: extra.status ?? 200, decision, reasons: extra.reasons ?? [], repeat: extra.repeat ?? false });

describe('return outbox: durable, resent, dropped when it can no longer matter', () => {
    it('survives a reload: a new outbox over the same storage finds the failed send, its token and its error (RED: empty storage finds nothing)', async () => {
        const storage = memStorage();
        let t = T0;
        const first = createReturnOutbox({ storage, now: () => t, deliver: async () => failed('deadline') });
        const id = await first.add({ token: 'tok_1', challengeEnvelope: ENV, gateName: 'gate.example.com', address: ADDR });
        await first.deliverNow(id);

        t += 1_000;
        const reloaded = createReturnOutbox({ storage: memStorage(new Map(storage.map)), now: () => t, deliver: async () => failed() });
        const [entry] = await reloaded.list();
        expect(entry).toMatchObject({ kind: 'pending', id, token: 'tok_1', gateName: 'gate.example.com', attempts: 1, lastError: 'deadline', address: ADDR.toLowerCase() });
        expect((entry as PendingReturn).challengeEnvelope).toEqual(ENV);
        expect(await readReturnOutbox(memStorage(new Map(storage.map)))).toHaveLength(1);

        const blank = createReturnOutbox({ storage: memStorage(), now: () => t, deliver: async () => failed() });
        expect(await blank.list()).toEqual([]);
    });

    it('a failed send is retried on its schedule and leaves the outbox once the gate answers (RED: it stays while sends fail)', async () => {
        const storage = memStorage();
        let t = T0;
        const deliver = vi.fn<OutboxDeliver>(async () => failed());
        const outbox = createReturnOutbox({ storage, now: () => t, deliver });
        const id = await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        await outbox.deliverNow(id);
        expect(await outbox.nextDueAt()).toBe(T0 + RETURN_RETRY_FIRST_MS);

        // Not due yet: nothing is sent.
        t += RETURN_RETRY_FIRST_MS - 1;
        expect(await outbox.runDue()).toBe(0);
        expect(deliver).toHaveBeenCalledTimes(1);

        // Due, still failing: retried, kept, and the next wait doubles.
        t += 1;
        expect(await outbox.runDue()).toBe(1);
        const [stillThere] = await outbox.list();
        expect(stillThere).toMatchObject({ kind: 'pending', attempts: 2, nextAttemptAt: t + 2 * RETURN_RETRY_FIRST_MS });

        // The gate answers: the token and challenge are gone, the answer waits to be seen.
        deliver.mockResolvedValueOnce(answered('allow', { reasons: ['welcome'] }));
        t += 2 * RETURN_RETRY_FIRST_MS;
        expect(await outbox.runDue()).toBe(1);
        const [done] = await outbox.list();
        expect(done).toMatchObject({ kind: 'answered', decision: 'allow', reasons: ['welcome'], attempts: 3, answeredAt: t });
        expect(JSON.stringify(done)).not.toContain('tok');
        expect(await outbox.nextDueAt()).toBeNull();
        expect(await outbox.runDue()).toBe(0);
        expect(deliver).toHaveBeenCalledTimes(3);

        // Seen: it leaves.
        await outbox.acknowledge(id);
        expect(await outbox.list()).toEqual([]);
    });

    it('an entry past its horizon (a day after the challenge deadline) is dropped unsent (RED: one ms before, it is still sent)', async () => {
        const storage = memStorage();
        let t = T0;
        const deliver = vi.fn<OutboxDeliver>(async () => failed());
        const outbox = createReturnOutbox({ storage, now: () => t, deliver });
        await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        const horizon = (ENV.expiresAt as number) * 1000 + RETURN_HORIZON_AFTER_DEADLINE_MS;
        expect(returnHorizonAt(ENV, T0)).toBe(horizon);

        t = horizon - 1;
        expect(await outbox.runDue()).toBe(1);
        expect(await outbox.list()).toHaveLength(1);

        t = horizon;
        expect(await outbox.runDue()).toBe(0);
        expect(await outbox.list()).toEqual([]);
        expect(await readReturnOutbox(storage)).toEqual([]);
        expect(deliver).toHaveBeenCalledTimes(1);
    });

    it('a 409 counts as delivered: the earlier answer is kept, marked repeat (RED: a 503 is not delivered)', async () => {
        const storage = memStorage();
        const deliver = vi.fn<OutboxDeliver>(async () => failed('http_503'));
        const outbox = createReturnOutbox({ storage, now: () => T0, deliver });
        const id = await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        expect(await outbox.deliverNow(id)).toMatchObject({ kind: 'pending', lastError: 'http_503' });
        deliver.mockResolvedValueOnce(answered('received', { status: 409, repeat: true }));
        expect(await outbox.deliverNow(id)).toMatchObject({ kind: 'answered', decision: 'received', repeat: true });
        expect(await outbox.runDue()).toBe(0);
    });

    it('an answer not seen within its keep time is dropped; a send that cannot be tried now counts no attempt', async () => {
        const storage = memStorage();
        let t = T0;
        const deliver = vi.fn<OutboxDeliver>(async () => null);
        const outbox = createReturnOutbox({ storage, now: () => t, deliver });
        const id = await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        expect(await outbox.deliverNow(id)).toMatchObject({ kind: 'pending', attempts: 0, lastError: null, nextAttemptAt: T0 + RETURN_RETRY_FIRST_MS });
        // Not looked at again before the first retry interval (no tight loop); RED: at the interval it is.
        expect(await outbox.runDue()).toBe(0);
        t += RETURN_RETRY_FIRST_MS;
        expect(await outbox.runDue()).toBe(1);
        expect(deliver).toHaveBeenCalledTimes(2);
        deliver.mockResolvedValueOnce(answered('block'));
        await outbox.deliverNow(id);
        t += RETURN_ANSWER_KEEP_MS - 1;
        expect(await readReturnOutboxViews(storage, t)).toHaveLength(1);
        t += 1;
        expect(await outbox.list()).toEqual([]);
    });

    it('adding the same challenge twice keeps one entry; a malformed saved entry is dropped on read', async () => {
        const storage = memStorage();
        const outbox = createReturnOutbox({ storage, now: () => T0, deliver: async () => failed() });
        await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        await outbox.add({ token: 'tok2', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        expect(await outbox.list()).toHaveLength(1);
        const raw = JSON.parse(storage.map.get(RETURN_OUTBOX_KEY) ?? '[]') as unknown[];
        storage.map.set(RETURN_OUTBOX_KEY, JSON.stringify([...raw, { kind: 'pending', id: 'x' }, 'junk']));
        expect(await readReturnOutbox(storage)).toHaveLength(1);
    });

    it('the views the screens read never carry the token', async () => {
        const storage = memStorage();
        const outbox = createReturnOutbox({ storage, now: () => T0, deliver: async () => failed() });
        await outbox.add({ token: 'secret_token_value', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
        const views = await readReturnOutboxViews(storage, T0);
        expect(views).toHaveLength(1);
        expect(JSON.stringify(views)).not.toContain('secret_token_value');
    });

    it('two sends of one entry started together send its token once (RED: the claim-after-read order sends twice)', async () => {
        const run = async (claimFirst: boolean) => {
            const storage = memStorage();
            let calls = 0;
            let release: () => void = () => undefined;
            const gate = new Promise<void>((r) => { release = r; });
            const deliver = vi.fn<OutboxDeliver>(async () => { calls++; await gate; return answered('allow'); });
            const outbox = createReturnOutbox({ storage, now: () => T0, deliver });
            const id = await outbox.add({ token: 'tok', challengeEnvelope: ENV, gateName: 'g', address: ADDR });
            if (claimFirst) {
                const a = outbox.runDue();
                const b = outbox.deliverNow(id);
                await new Promise((r) => setTimeout(r, 0));
                release();
                await Promise.all([a, b]);
            } else {
                // The old order: read the entry, then claim it. Both readers see it pending.
                const read = async () => (await outbox.list()).find((e) => e.id === id);
                const [x, y] = await Promise.all([read(), read()]);
                release();
                if (x?.kind === 'pending') await deliver(x);
                if (y?.kind === 'pending') await deliver(y);
            }
            return calls;
        };
        expect(await run(true)).toBe(1);
        expect(await run(false)).toBe(2);
    });

    it('backoff doubles from the first wait up to the cap', () => {
        expect(retryDelayMs(1)).toBe(RETURN_RETRY_FIRST_MS);
        expect(retryDelayMs(2)).toBe(2 * RETURN_RETRY_FIRST_MS);
        expect(retryDelayMs(3)).toBe(4 * RETURN_RETRY_FIRST_MS);
        expect(retryDelayMs(50)).toBe(RETURN_RETRY_MAX_MS);
    });
});
