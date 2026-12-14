/**
 * Device-bound presentations — the phone's device statement.
 *
 * A presentation proves the wallet key signed. A device statement adds a fresh signature from this
 * phone's own secure hardware, committed to the exact presentation binding, so a copy of the wallet
 * key on another machine cannot produce the same presentation.
 *
 * Signed message: `provian-device-statement-v1\n` + canonicalJson(core), where core =
 * `{ v: 1, device_id, scheme, binding_sha256, iat }` — byte-identical to the relay
 * (`provian-backend/src/core/presentation/device-statement.ts`). Schemes the phone produces:
 *   - `apple_app_attest` (iPhone with App Attest): an App Attest assertion whose clientDataHash is
 *     sha256(message), by the App Attest key bound to this phone's device id. Attested.
 *   - `android_key` (Android): the PE attestation key (StrongBox / TEE) signs sha256(message); raw
 *     r||s, base64url. Attested when the relay holds a verified hardware key attestation.
 *   - `secure_enclave_p256` (iPhone without App Attest, or an Android key the relay cannot vouch
 *     for): the same P-256 signature, stated as asserted — this phone cannot prove its key can't be
 *     copied.
 * `device_id` is the session device id the relay authenticates this phone by.
 *
 * Pure module: the native key, App Attest and relay bindings are injected (`deviceStatementRuntime.ts`).
 * A producer never throws; it answers null when this phone cannot make a statement.
 */
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { canonicalJson } from './disclosureRequest';

export const DEVICE_STATEMENT_TAG = 'provian-device-statement-v1';
export const DEVICE_STATEMENT_VERSION = 1 as const;
export type DeviceStatementScheme = 'secure_enclave_p256' | 'android_key' | 'apple_app_attest';

export interface DeviceStatementCore {
    readonly v: typeof DEVICE_STATEMENT_VERSION;
    readonly device_id: string;
    readonly scheme: DeviceStatementScheme;
    readonly binding_sha256: string;
    readonly iat: number;
}

export interface DeviceStatement extends DeviceStatementCore {
    readonly signature?: string;
    readonly app_attest?: { readonly key_id: string; readonly assertion: string };
}

/** sha256 hex of the exact presentation binding string the wallet key signed. */
export function bindingSha256(binding: string): string {
    return bytesToHex(sha256(utf8ToBytes(binding)));
}

/** The exact bytes the device signs (and whose sha256 is the App Attest clientDataHash). */
export function deviceStatementMessage(core: DeviceStatementCore): string {
    const c = { v: DEVICE_STATEMENT_VERSION, device_id: core.device_id, scheme: core.scheme, binding_sha256: core.binding_sha256, iat: core.iat };
    return `${DEVICE_STATEMENT_TAG}\n${canonicalJson(c)}`;
}

/** sha256 hex of the statement message. */
export function deviceStatementDigestHex(core: DeviceStatementCore): string {
    return bytesToHex(sha256(utf8ToBytes(deviceStatementMessage(core))));
}

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** Unpadded base64url (RN-safe: no Buffer / btoa). */
export function bytesToBase64Url(bytes: Uint8Array): string {
    let s = '';
    let i = 0;
    for (; i + 2 < bytes.length; i += 3) {
        const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        s += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63] + B64URL[n & 63];
    }
    const rem = bytes.length - i;
    if (rem === 1) { const n = bytes[i] << 16; s += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63]; }
    if (rem === 2) { const n = (bytes[i] << 16) | (bytes[i + 1] << 8); s += B64URL[(n >> 18) & 63] + B64URL[(n >> 12) & 63] + B64URL[(n >> 6) & 63]; }
    return s;
}

/** A P-256 r||s signature (`0x` + 128 hex, from KeyManager) as 64-byte base64url, or null. */
export function rawP256SignatureToBase64Url(signature: string): string | null {
    const hex = signature.toLowerCase().replace(/^0x/, '');
    if (!/^[0-9a-f]{128}$/.test(hex)) return null;
    const bytes = new Uint8Array(64);
    for (let i = 0; i < 64; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return bytesToBase64Url(bytes);
}

/** The phone bindings a statement needs. */
export interface DeviceStatementDeps {
    /** `ios` | `android` | `web` | … (Platform.OS). */
    readonly platform: string;
    /** The session device id the relay authenticates this phone by. */
    getDeviceId(): Promise<string | null>;
    /** iPhone: an App Attest assertion whose clientDataHash is these 32 bytes (hex); null when unavailable. */
    appAttestAssert?(clientDataHashHex: string): Promise<{ key_id: string; assertion: string } | null>;
    /**
     * iPhone: whether App Attest is available on this device. When it is, the phone's device id is
     * bound to its App Attest key (a binding is one key, for good), so a failed assertion makes no
     * statement rather than binding the asserted app key in its place.
     */
    appAttestSupported?(): boolean;
    /** Whether this App Attest key is bound to this phone's device id at the relay (binds it when it can). */
    isAppAttestKeyBound(keyId: string): Promise<boolean>;
    /** Whether this phone's registered app key (the PE attestation key) is bound to its device id. */
    isAppKeyBound(): Promise<boolean>;
    /** Sign a 0x-prefixed 32-byte digest with the PE attestation key; `v` is null for P-256 hardware. */
    signDigest(digest0x: string): Promise<{ signature: string; v: number | null }>;
    /** Clock in ms (defaults to Date.now). */
    now?(): number;
}

export interface DeviceStatementOptions {
    /** Make the asserted P-256 statement (skip App Attest and the Android attested scheme). */
    readonly asserted?: boolean;
}

export type DeviceStatementProducer = (binding: string, opts?: DeviceStatementOptions) => Promise<DeviceStatement | null>;

/** Build the phone's device-statement producer. It never throws: null means no statement. */
export function createDeviceStatementProducer(deps: DeviceStatementDeps): DeviceStatementProducer {
    return async (binding, opts) => {
        try {
            if (deps.platform !== 'ios' && deps.platform !== 'android') return null;
            const deviceId = await deps.getDeviceId();
            if (!deviceId) return null;
            const iat = Math.floor((deps.now ? deps.now() : Date.now()) / 1000);
            const base = { v: DEVICE_STATEMENT_VERSION, device_id: deviceId, binding_sha256: bindingSha256(binding), iat };

            if (deps.platform === 'ios' && !opts?.asserted && deps.appAttestAssert) {
                const core: DeviceStatementCore = { ...base, scheme: 'apple_app_attest' };
                const witness = await deps.appAttestAssert(deviceStatementDigestHex(core)).catch(() => null);
                if (witness && witness.key_id && witness.assertion && (await deps.isAppAttestKeyBound(witness.key_id))) {
                    return { ...core, app_attest: { key_id: witness.key_id, assertion: witness.assertion } };
                }
                if (deps.appAttestSupported?.()) return null;
            }

            if (!(await deps.isAppKeyBound())) return null;
            const scheme: DeviceStatementScheme = deps.platform === 'android' && !opts?.asserted ? 'android_key' : 'secure_enclave_p256';
            const core: DeviceStatementCore = { ...base, scheme };
            const signed = await deps.signDigest(`0x${deviceStatementDigestHex(core)}`);
            // Only the hardware P-256 key makes a statement (the software fallback is secp256k1).
            if (signed.v !== null) return null;
            const signature = rawP256SignatureToBase64Url(signed.signature);
            if (signature === null) return null;
            return { ...core, signature };
        } catch {
            return null;
        }
    };
}

/** The relay's refusal reasons for a device statement (each refused before the burn is consumed). */
const DEVICE_REFUSALS: ReadonlySet<string> = new Set([
    'device_statement_malformed', 'device_statement_binding_mismatch', 'device_statement_stale',
    'device_not_registered', 'device_revoked', 'device_not_presenters', 'device_key_mismatch',
    'device_statement_signature_invalid', 'device_hardware_key_not_registered', 'device_continuity_unavailable',
]);

/** The relay's device-statement refusal reason carried by an error, or null. */
export function deviceRefusalReason(error: unknown): string | null {
    if (!(error instanceof Error)) return null;
    const m = error.message.replace(/^presentation_proof_invalid:/, '');
    return DEVICE_REFUSALS.has(m) || m === 'device_binding_required' ? m : null;
}

/** Thrown BEFORE any burn when a signed challenge requires a device-bound presentation this phone cannot make. */
export class DeviceBindingRequiredError extends Error {
    constructor() {
        super('device_binding_required');
        this.name = 'DeviceBindingRequiredError';
    }
}

/**
 * Thrown BEFORE any burn when this phone has the secure hardware to sign a device statement and the
 * statement could not be made: a phone that can bind its presentations never presents unbound.
 */
export class DeviceStatementUnavailableError extends Error {
    constructor() {
        super('device_statement_unavailable');
        this.name = 'DeviceStatementUnavailableError';
    }
}

/**
 * One presentation's device statement, with recovery.
 *
 * A phone that HAS the hardware (App Attest on an iPhone, a hardware-backed key on Android) binds
 * every presentation: a statement it cannot make, or one the relay refuses, stops the presentation
 * before the burn (`DeviceStatementUnavailableError`, or the relay's refusal), so the person can
 * try again; it never quietly presents unbound. The one step-down it takes is to the asserted
 * scheme for an Android key the relay cannot vouch for, which is still bound.
 *
 * A phone WITHOUT the hardware, on a request that does not require binding, steps down to the
 * asserted scheme and then to no statement rather than blocking. When the signed challenge requires
 * device binding the session never steps down to none.
 */
export interface DeviceStatementSession {
    readonly required: boolean;
    /** True when this phone has the hardware, so every presentation must carry a statement. */
    readonly expected: boolean;
    produce(binding: string): Promise<DeviceStatement | null>;
    /** After a refusal: true when one more attempt is worthwhile (the session changed its mode). */
    recover(reason: string): boolean;
}

export function createDeviceStatementSession(
    producer: DeviceStatementProducer,
    required: boolean,
    options: { readonly hardware?: boolean } = {},
): DeviceStatementSession {
    const expected = options.hardware === true;
    let mode: 'auto' | 'asserted' | 'off' = 'auto';
    let lastScheme: DeviceStatementScheme | null = null;
    return {
        required,
        expected,
        async produce(binding) {
            if (mode === 'off') return null;
            const s = await producer(binding, mode === 'asserted' ? { asserted: true } : undefined);
            lastScheme = s?.scheme ?? null;
            // A required statement that is missing is refused by the request builder
            // (DeviceBindingRequiredError); a phone with the hardware refuses here.
            if (s === null && expected && !required) throw new DeviceStatementUnavailableError();
            return s;
        },
        recover(reason) {
            if (!DEVICE_REFUSALS.has(reason)) return false;
            if (mode === 'auto' && lastScheme === 'android_key' && reason === 'device_key_mismatch') { mode = 'asserted'; return true; }
            if (!required && !expected && mode !== 'off') { mode = 'off'; return true; }
            return false;
        },
    };
}

/** Run an attempt, letting the session step down after a device-statement refusal (at most twice). */
export async function withDeviceStatementRecovery<T>(session: DeviceStatementSession, attempt: () => Promise<T>): Promise<T> {
    for (let i = 0; ; i++) {
        try {
            return await attempt();
        } catch (e) {
            const reason = deviceRefusalReason(e);
            if (i >= 2 || reason === null || !session.recover(reason)) throw e;
        }
    }
}

/** What a presentation's payload says about device binding, for the result card. */
export interface PresentationDeviceSummary {
    readonly bound: boolean;
    readonly nonExportability: 'attested' | 'asserted' | null;
}

export function presentationDeviceSummary(presentation: unknown): PresentationDeviceSummary | null {
    if (typeof presentation !== 'object' || presentation === null) return null;
    const payload = (presentation as { payload?: unknown }).payload;
    if (typeof payload !== 'object' || payload === null) return null;
    const device = (payload as { device?: unknown }).device;
    if (typeof device !== 'object' || device === null) return null;
    const d = device as Record<string, unknown>;
    if (d.bound !== true) return { bound: false, nonExportability: null };
    return { bound: true, nonExportability: d.non_exportability === 'attested' ? 'attested' : 'asserted' };
}
