/**
 * Binding this phone's hardware keys to its session device id at the relay.
 *
 * A person's own presentation is device-bound when this phone signs a device statement with a key
 * the relay has bound to the phone's session device id: its App Attest key (iPhone) and/or its
 * registered app output key (the PE attestation key, `aok_…`). The relay binds each once
 * (write-once); binding again is harmless, and an `already bound to another key` answer is not an
 * error to surface — that key simply cannot make statements for this device id.
 *
 * Pure: the relay call and the small non-sensitive marker store are injected
 * (`phoneDeviceKeysRuntime.ts`). Never throws.
 */

export type PhoneKeyKind = 'app_attest' | 'app_key';
export type PhoneBindAnswer = 'bound' | 'conflict' | 'failed';

export interface PhoneDeviceKeyBinderDeps {
    bind(params: { app_attest_key_id?: string; app_key_id?: string }): Promise<PhoneBindAnswer>;
    getUserId(): Promise<string | null>;
    getDeviceId(): Promise<string | null>;
    /** Non-sensitive marker store (key ids + device id only). */
    read(key: string): Promise<string | null>;
    write(key: string, value: string): Promise<void>;
    now?(): number;
}

/** After a failed bind, another attempt for the same key waits this long. */
export const PHONE_KEY_BIND_RETRY_MS = 10 * 60 * 1000;
const MARKER_PREFIX = '@provian_phone_device_key_v1:';

export interface PhoneDeviceKeyBinder {
    /** Bind (if needed) and answer whether this key is bound to this phone's device id. */
    ensureBound(kind: PhoneKeyKind, keyId: string): Promise<boolean>;
}

export function createPhoneDeviceKeyBinder(deps: PhoneDeviceKeyBinderDeps): PhoneDeviceKeyBinder {
    const now = (): number => (deps.now ? deps.now() : Date.now());
    const failedAt = new Map<string, number>();
    const inFlight = new Map<string, Promise<boolean>>();
    const run = async (kind: PhoneKeyKind, keyId: string): Promise<boolean> => {
        const userId = await deps.getUserId();
        const deviceId = await deps.getDeviceId();
        if (!userId || !deviceId || !keyId) return false;
        const marker = `${MARKER_PREFIX}${userId}:${deviceId}:${kind}:${keyId}`;
        const known = await deps.read(marker).catch(() => null);
        if (known === 'bound') return true;
        if (known === 'conflict') return false;
        const last = failedAt.get(marker);
        if (last !== undefined && now() - last < PHONE_KEY_BIND_RETRY_MS) return false;
        const answer = await deps.bind(kind === 'app_attest' ? { app_attest_key_id: keyId } : { app_key_id: keyId }).catch(() => 'failed' as const);
        if (answer === 'failed') {
            failedAt.set(marker, now());
            return false;
        }
        failedAt.delete(marker);
        await deps.write(marker, answer).catch(() => undefined);
        return answer === 'bound';
    };
    return {
        ensureBound(kind, keyId) {
            const id = `${kind}:${keyId}`;
            const running = inFlight.get(id);
            if (running) return running;
            const p = run(kind, keyId).catch(() => false).finally(() => inFlight.delete(id));
            inFlight.set(id, p);
            return p;
        },
    };
}
