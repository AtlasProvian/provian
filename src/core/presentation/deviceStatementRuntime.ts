/**
 * The phone's device-statement producer, bound to the real keys (see `deviceStatement.ts`).
 *
 * Device id: the session device id RelayAPIService authenticates this phone with (the relay's
 * `req.user.device_id`), which the phone's keys are bound to (`phoneDeviceKeysRuntime.ts`).
 * iPhone: the App Attest key (assertion over sha256(statement message)); otherwise, or when App
 * Attest cannot answer, the PE attestation key (Secure Enclave / StrongBox) signs sha256(message).
 * The PE attestation key signs only inside the person's live approval, which the presenting screen
 * passes in.
 */
import { Platform } from 'react-native';
import KeyManager from '../security/KeyManager';
import AppAttestService from '../security/AppAttest';
import type { BiometricAction } from '../security/biometricAction';
import RelayAPIService from '../../services/RelayAPIService';
import { appOutputKeyId, canonicalP256PublicKey } from '../meter/output-signature';
import { createDeviceStatementProducer, type DeviceStatementProducer } from './deviceStatement';
import { bindAppAttestKey, bindAppKey } from './phoneDeviceKeysRuntime';

export function phoneDeviceStatementProducer(biometricAction?: BiometricAction): DeviceStatementProducer {
    return createDeviceStatementProducer({
        platform: Platform.OS,
        getDeviceId: () => RelayAPIService.getSessionDeviceId(),
        appAttestSupported: () => Platform.OS === 'ios' && AppAttestService.isSupported(),
        appAttestAssert: async (clientDataHashHex) => {
            const AppAttest = (await import('../security/AppAttest')).default;
            const w = await AppAttest.witnessForActNonceHex(clientDataHashHex, RelayAPIService);
            return w ? { key_id: w.key_id, assertion: w.assertion } : null;
        },
        isAppAttestKeyBound: (keyId) => bindAppAttestKey(keyId),
        isAppKeyBound: async () => {
            const pub = canonicalP256PublicKey(await KeyManager.getPublicKey());
            if (pub === null) return false;
            // The app key must be registered before it can be bound (registration binds it as well).
            const { ensureAppOutputKeyRegistered } = await import('../meter/outputSigningRuntime');
            if ((await ensureAppOutputKeyRegistered(biometricAction)) !== 'registered') return false;
            return bindAppKey(appOutputKeyId(pub));
        },
        signDigest: async (digest0x) => {
            const r = await KeyManager.signDigest(digest0x, 'auto_approve', biometricAction);
            return { signature: r.signature, v: r.v ?? null };
        },
    });
}

/**
 * Whether this phone has the hardware to bind every presentation: App Attest on an iPhone, a
 * hardware-backed key on Android. A phone that has it refuses to present unbound (see
 * `createDeviceStatementSession`); the web app and a phone without it never do.
 */
export async function phoneHasDeviceHardware(): Promise<boolean> {
    try {
        if (Platform.OS === 'ios') return AppAttestService.isSupported();
        if (Platform.OS === 'android') return (await KeyManager.getSecurityLevel()) !== 'software';
        return false;
    } catch {
        return false;
    }
}
