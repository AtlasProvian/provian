import { describe, it, expect, vi } from 'vitest';
import { createPhoneDeviceKeyBinder, PHONE_KEY_BIND_RETRY_MS, type PhoneBindAnswer } from './phoneDeviceKeys';

function harness(answer: PhoneBindAnswer | (() => PhoneBindAnswer)) {
    const store = new Map<string, string>();
    let now = 1_000_000;
    const bind = vi.fn(async () => (typeof answer === 'function' ? answer() : answer));
    const binder = createPhoneDeviceKeyBinder({
        bind,
        getUserId: async () => 'user_1',
        getDeviceId: async () => 'device_1',
        read: async (k) => store.get(k) ?? null,
        write: async (k, v) => { store.set(k, v); },
        now: () => now,
    });
    return { binder, bind, store, advance: (ms: number) => { now += ms; } };
}

describe('phone device-key binder', () => {
    it('binds once with the right body, then answers from the marker', async () => {
        const h = harness('bound');
        expect(await h.binder.ensureBound('app_attest', 'kid1')).toBe(true);
        expect(h.bind).toHaveBeenCalledWith({ app_attest_key_id: 'kid1' });
        expect(await h.binder.ensureBound('app_attest', 'kid1')).toBe(true);
        expect(h.bind).toHaveBeenCalledTimes(1);
        expect(await h.binder.ensureBound('app_key', 'aok_1')).toBe(true);
        expect(h.bind).toHaveBeenLastCalledWith({ app_key_id: 'aok_1' });
    });

    it('RED: already bound to another key (409) is remembered as not usable, never retried, never thrown', async () => {
        const h = harness('conflict');
        expect(await h.binder.ensureBound('app_attest', 'kid2')).toBe(false);
        expect(await h.binder.ensureBound('app_attest', 'kid2')).toBe(false);
        expect(h.bind).toHaveBeenCalledTimes(1);
    });

    it('a failed bind backs off, then retries', async () => {
        let n = 0;
        const h = harness(() => (++n === 1 ? 'failed' : 'bound'));
        expect(await h.binder.ensureBound('app_key', 'aok_2')).toBe(false);
        expect(await h.binder.ensureBound('app_key', 'aok_2')).toBe(false);
        expect(h.bind).toHaveBeenCalledTimes(1);
        h.advance(PHONE_KEY_BIND_RETRY_MS);
        expect(await h.binder.ensureBound('app_key', 'aok_2')).toBe(true);
        expect(h.bind).toHaveBeenCalledTimes(2);
    });
});
