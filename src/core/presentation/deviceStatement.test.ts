/**
 * Device statements — cross-package vector (relay output) + the phone producer + the step-down
 * session, each guard with its RED control.
 */
import { describe, it, expect, vi } from 'vitest';
import { p256 } from '@noble/curves/p256';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import {
    bindingSha256, createDeviceStatementProducer, createDeviceStatementSession, deviceRefusalReason,
    deviceStatementDigestHex, deviceStatementMessage, presentationDeviceSummary, rawP256SignatureToBase64Url,
    withDeviceStatementRecovery, DeviceBindingRequiredError, DeviceStatementUnavailableError, type DeviceStatementDeps,
} from './deviceStatement';
import { base64UrlToBytes } from './challengeEnvelope';
import { buildHumanPresentationRequest } from './humanPresentation';
import type { ChallengeEnvelope } from './challengeEnvelope';

// ── Relay output (provian-backend/src/core/presentation/device-statement.ts), pinned verbatim ──
const BINDING = `provian-presentation-v1\ntier=reputation\npresenter=0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5\naud=gate.example.com\nchal=${'a'.repeat(64)}\niat=1790000100\nexp=1790000400\njti=pres_x\nburn=${'c'.repeat(64)}\nclaims=${'d'.repeat(64)}`;
const VECTOR = {
    binding_sha256: '9f47fbf33e1834a9573b8fa105d5fdcd1482e4b29afadb115045489c078efe0c',
    message: 'provian-device-statement-v1\n{"binding_sha256":"9f47fbf33e1834a9573b8fa105d5fdcd1482e4b29afadb115045489c078efe0c","device_id":"device_00112233445566778899aabbccddeeff","iat":1790000150,"scheme":"apple_app_attest","v":1}',
    digest: 'd5801ebdf3c008af9b37ac979c26d59e2d2d791f6556c6acf7275e96ad17b459',
} as const;
const CORE = { v: 1 as const, device_id: 'device_00112233445566778899aabbccddeeff', scheme: 'apple_app_attest' as const, binding_sha256: VECTOR.binding_sha256, iat: 1790000150 };

describe('device statement message (cross-package pin)', () => {
    it('the binding hash, message bytes and digest are byte-identical to the relay', () => {
        expect(bindingSha256(BINDING)).toBe(VECTOR.binding_sha256);
        expect(deviceStatementMessage(CORE)).toBe(VECTOR.message);
        expect(deviceStatementDigestHex(CORE)).toBe(VECTOR.digest);
    });

    it('RED: any change to the core changes the bytes (scheme, iat, device id)', () => {
        expect(deviceStatementMessage({ ...CORE, scheme: 'secure_enclave_p256' })).not.toBe(VECTOR.message);
        expect(deviceStatementMessage({ ...CORE, iat: CORE.iat + 1 })).not.toBe(VECTOR.message);
        expect(deviceStatementMessage({ ...CORE, device_id: 'device_other' })).not.toBe(VECTOR.message);
    });

    it('extra members never ride the signed core (the proof is not signed into itself)', () => {
        const withExtras = { ...CORE, signature: 'x', app_attest: { key_id: 'k', assertion: 'a' } } as typeof CORE;
        expect(deviceStatementMessage(withExtras)).toBe(VECTOR.message);
    });
});

const PRIV = hexToBytes('0101010101010101010101010101010101010101010101010101010101010101');
const PUB = p256.getPublicKey(PRIV, false);

function deps(over: Partial<DeviceStatementDeps> = {}): DeviceStatementDeps {
    return {
        platform: 'android',
        getDeviceId: async () => 'device_abc',
        isAppAttestKeyBound: async () => true,
        isAppKeyBound: async () => true,
        signDigest: async (digest0x) => {
            const sig = p256.sign(hexToBytes(digest0x.slice(2)), PRIV, { prehash: false, lowS: true });
            return { signature: `0x${bytesToHex(sig.toCompactRawBytes())}`, v: null };
        },
        now: () => 1790000150_000,
        ...over,
    };
}

function verifies(statement: { signature?: string } & Parameters<typeof deviceStatementMessage>[0]): boolean {
    const sig = base64UrlToBytes(statement.signature ?? '');
    if (!sig) return false;
    return p256.verify(sig, sha256(utf8ToBytes(deviceStatementMessage(statement))), PUB, { prehash: false });
}

describe('createDeviceStatementProducer', () => {
    it('Android: android_key, signed over sha256(message) as raw r||s base64url (relay verify shape)', async () => {
        const s = await createDeviceStatementProducer(deps())(BINDING);
        expect(s).toMatchObject({ v: 1, device_id: 'device_abc', scheme: 'android_key', binding_sha256: VECTOR.binding_sha256, iat: 1790000150 });
        expect(base64UrlToBytes(s?.signature ?? '')?.length).toBe(64);
        expect(verifies(s!)).toBe(true);
        // RED: the same signature does not verify for another binding.
        expect(verifies({ ...s!, binding_sha256: bindingSha256(`${BINDING}x`) })).toBe(false);
    });

    it('asserted: the P-256 scheme is secure_enclave_p256', async () => {
        const s = await createDeviceStatementProducer(deps())(BINDING, { asserted: true });
        expect(s?.scheme).toBe('secure_enclave_p256');
        expect(verifies(s!)).toBe(true);
    });

    it('iPhone with App Attest: apple_app_attest, clientDataHash = sha256(message)', async () => {
        const assert = vi.fn(async (hex: string) => ({ key_id: 'kid1', assertion: `assert:${hex}` }));
        const s = await createDeviceStatementProducer(deps({ platform: 'ios', appAttestAssert: assert }))(BINDING);
        expect(s?.scheme).toBe('apple_app_attest');
        const expectedHash = deviceStatementDigestHex({ v: 1, device_id: 'device_abc', scheme: 'apple_app_attest', binding_sha256: VECTOR.binding_sha256, iat: 1790000150 });
        expect(assert).toHaveBeenCalledWith(expectedHash);
        expect(s?.app_attest).toEqual({ key_id: 'kid1', assertion: `assert:${expectedHash}` });
        expect(s?.signature).toBeUndefined();
    });

    it('RED: an iPhone that supports App Attest never falls back to (and so never binds) the app key', async () => {
        const isAppKeyBound = vi.fn(async () => true);
        const failing = await createDeviceStatementProducer(deps({
            platform: 'ios', appAttestSupported: () => true, appAttestAssert: async () => null, isAppKeyBound,
        }))(BINDING);
        expect(failing).toBeNull();
        const conflict = await createDeviceStatementProducer(deps({
            platform: 'ios', appAttestSupported: () => true, appAttestAssert: async () => ({ key_id: 'kid_other', assertion: 'a' }),
            isAppAttestKeyBound: async () => false, isAppKeyBound,
        }))(BINDING);
        expect(conflict).toBeNull();
        expect(isAppKeyBound).not.toHaveBeenCalled();
    });

    it('iPhone without App Attest: an App Attest key not bound to this device falls back to the asserted app key', async () => {
        const s = await createDeviceStatementProducer(deps({
            platform: 'ios', appAttestAssert: async () => ({ key_id: 'kid_other', assertion: 'a' }), isAppAttestKeyBound: async () => false,
        }))(BINDING);
        expect(s?.scheme).toBe('secure_enclave_p256');
        expect(verifies(s!)).toBe(true);
    });

    it('RED: no statement without a bound key, a device id, hardware P-256, or on web', async () => {
        expect(await createDeviceStatementProducer(deps({ isAppKeyBound: async () => false }))(BINDING)).toBeNull();
        expect(await createDeviceStatementProducer(deps({ getDeviceId: async () => null }))(BINDING)).toBeNull();
        expect(await createDeviceStatementProducer(deps({ signDigest: async () => ({ signature: `0x${'1'.repeat(130)}`, v: 27 }) }))(BINDING)).toBeNull();
        expect(await createDeviceStatementProducer(deps({ platform: 'web' }))(BINDING)).toBeNull();
        expect(await createDeviceStatementProducer(deps({ signDigest: async () => { throw new Error('no key'); } }))(BINDING)).toBeNull();
    });

    it('rawP256SignatureToBase64Url refuses anything but 64 bytes', () => {
        expect(rawP256SignatureToBase64Url(`0x${'ab'.repeat(64)}`)).toHaveLength(86);
        expect(rawP256SignatureToBase64Url(`0x${'ab'.repeat(65)}`)).toBeNull();
        expect(rawP256SignatureToBase64Url('zz')).toBeNull();
    });
});

describe('device statement session (step-down, never past a requirement)', () => {
    it('not required: android_key refused → asserted → none', async () => {
        const producer = vi.fn(async (_b: string, o?: { asserted?: boolean }) => ({ ...CORE, scheme: o?.asserted ? 'secure_enclave_p256' as const : 'android_key' as const }));
        const session = createDeviceStatementSession(producer, false);
        expect((await session.produce(BINDING))?.scheme).toBe('android_key');
        expect(session.recover('device_key_mismatch')).toBe(true);
        expect((await session.produce(BINDING))?.scheme).toBe('secure_enclave_p256');
        expect(session.recover('device_not_registered')).toBe(true);
        expect(await session.produce(BINDING)).toBeNull();
        expect(session.recover('device_not_registered')).toBe(false);
    });

    it('RED: required never steps down to no statement', async () => {
        const session = createDeviceStatementSession(async () => ({ ...CORE, scheme: 'secure_enclave_p256' as const }), true);
        await session.produce(BINDING);
        expect(session.recover('device_not_registered')).toBe(false);
    });

    it('a phone with the hardware never presents unbound: a missing statement refuses before anything is signed or burned', async () => {
        const session = createDeviceStatementSession(async () => null, false, { hardware: true });
        expect(session.expected).toBe(true);
        await expect(session.produce(BINDING)).rejects.toBeInstanceOf(DeviceStatementUnavailableError);
        // Through the request builder: the wallet key never signs.
        const sign = vi.fn(async () => '0xsig');
        await expect(buildHumanPresentationRequest({
            tier: 'reputation', burnId: 'c'.repeat(64), audience: 'gate.example.com', challenge: 'a'.repeat(64), nowSeconds: 1790000100,
            deviceStatement: (b) => session.produce(b),
        }, '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', sign)).rejects.toBeInstanceOf(DeviceStatementUnavailableError);
        expect(sign).not.toHaveBeenCalled();
    });

    it('a phone with the hardware never steps down to none after a relay refusal (asserted is still bound)', async () => {
        const producer = vi.fn(async (_b: string, o?: { asserted?: boolean }) => ({ ...CORE, scheme: o?.asserted ? 'secure_enclave_p256' as const : 'android_key' as const }));
        const session = createDeviceStatementSession(producer, false, { hardware: true });
        expect((await session.produce(BINDING))?.scheme).toBe('android_key');
        expect(session.recover('device_key_mismatch')).toBe(true);
        expect((await session.produce(BINDING))?.scheme).toBe('secure_enclave_p256');
        expect(session.recover('device_not_registered')).toBe(false);
    });

    it('RED control: a phone without the hardware keeps presenting unbound on a request that does not require binding', async () => {
        const session = createDeviceStatementSession(async () => null, false, { hardware: false });
        expect(session.expected).toBe(false);
        await expect(session.produce(BINDING)).resolves.toBeNull();
        const { body } = await buildHumanPresentationRequest({
            tier: 'reputation', burnId: 'c'.repeat(64), audience: 'gate.example.com', challenge: 'a'.repeat(64), nowSeconds: 1790000100,
            deviceStatement: (b) => session.produce(b),
        }, '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', async () => '0xsig');
        expect(body.device_statement).toBeUndefined();
        // and it may still step down after a refusal
        const stepping = createDeviceStatementSession(async () => ({ ...CORE, scheme: 'secure_enclave_p256' as const }), false);
        await stepping.produce(BINDING);
        expect(stepping.recover('device_not_registered')).toBe(true);
    });

    it('a non-device refusal is never recovered', () => {
        const session = createDeviceStatementSession(async () => null, false);
        expect(session.recover('bad_presenter_pop')).toBe(false);
    });

    it('withDeviceStatementRecovery retries only device refusals', async () => {
        const session = createDeviceStatementSession(async () => ({ ...CORE, scheme: 'android_key' as const }), false);
        let calls = 0;
        await expect(withDeviceStatementRecovery(session, async () => {
            calls++;
            if (calls === 1) throw new Error('presentation_proof_invalid:device_key_mismatch');
            return 'ok';
        })).resolves.toBe('ok');
        expect(calls).toBe(2);
        let other = 0;
        await expect(withDeviceStatementRecovery(createDeviceStatementSession(async () => null, false), async () => {
            other++;
            throw new Error('presentation_proof_invalid:bad_presenter_pop');
        })).rejects.toThrow('bad_presenter_pop');
        expect(other).toBe(1);
        expect(deviceRefusalReason(new Error('device_binding_required'))).toBe('device_binding_required');
        expect(deviceRefusalReason('device_key_mismatch')).toBeNull();
    });
});

describe('require-before-burn', () => {
    const REQUIRE_ENV: ChallengeEnvelope = {
        v: 1, audience: 'gate.example.com', challenge: 'a'.repeat(64), require: { device_binding: true },
        issuedAt: 1790000000, expiresAt: 1790000900, presenter: '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5',
        requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' }, sig: 'x',
    };
    const params = { tier: 'reputation' as const, burnId: 'c'.repeat(64), audience: 'gate.example.com', challenge: 'a'.repeat(64), nowSeconds: 1790000100, challengeEnvelope: REQUIRE_ENV };

    it('a signed challenge requiring device binding refuses BEFORE the wallet key signs when no statement can be made', async () => {
        const sign = vi.fn(async () => '0xsig');
        await expect(buildHumanPresentationRequest({ ...params, deviceStatement: async () => null }, '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', sign))
            .rejects.toBeInstanceOf(DeviceBindingRequiredError);
        await expect(buildHumanPresentationRequest(params, '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', sign))
            .rejects.toBeInstanceOf(DeviceBindingRequiredError);
        expect(sign).not.toHaveBeenCalled();
    });

    it('with a statement it is built and rides the body, committed to the exact binding', async () => {
        const producer = createDeviceStatementProducer(deps());
        const { body, binding } = await buildHumanPresentationRequest({ ...params, deviceStatement: (b) => producer(b) }, '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', async () => '0xsig');
        expect(body.device_statement).toMatchObject({ scheme: 'android_key', binding_sha256: bindingSha256(binding) });
    });

    it('RED control: without the requirement a missing statement presents unbound (no refusal)', async () => {
        const { require: _r, ...unrequired } = REQUIRE_ENV;
        const { body } = await buildHumanPresentationRequest({ ...params, challengeEnvelope: unrequired, deviceStatement: async () => null }, '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', async () => '0xsig');
        expect(body.device_statement).toBeUndefined();
    });
});

describe('presentationDeviceSummary', () => {
    it('reads the payload device facts', () => {
        expect(presentationDeviceSummary({ payload: { device: { bound: true, non_exportability: 'attested' } } })).toEqual({ bound: true, nonExportability: 'attested' });
        expect(presentationDeviceSummary({ payload: { device: { bound: true, non_exportability: 'asserted' } } })).toEqual({ bound: true, nonExportability: 'asserted' });
        expect(presentationDeviceSummary({ payload: { device: { bound: false } } })).toEqual({ bound: false, nonExportability: null });
        // A pre-change token states nothing.
        expect(presentationDeviceSummary({ payload: {} })).toBeNull();
        // Anything but 'attested' is never shown as attested.
        expect(presentationDeviceSummary({ payload: { device: { bound: true, non_exportability: 'ATTESTED' } } })?.nonExportability).toBe('asserted');
    });
});
