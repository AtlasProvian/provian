/**
 * The phone's output signer, bound to the real device key and relay (see `outputSigning.ts`).
 * The key is the PE attestation key (KeyManager, Secure Enclave / StrongBox), never the wallet key;
 * signing with it never prompts (the same key signs every PE). The "registered" marker is
 * non-sensitive (a key id + the wallet user id), so it lives in AsyncStorage.
 *
 * `ensureAppOutputKeyRegistered()` runs at wallet setup (AttestationScreen), at restore
 * (registerRecoveredHumanWallet) and on later opens (phoneMeterRuntime: unlock + foreground ticks):
 * best-effort, idempotent, never throws, never prompts. The device key signs only inside a live
 * approval: the unlock passes its own, so registration completes there; a tick or foreground without
 * one defers. It also installs the Commons signer so a
 * person's posts, wants, job posts, deliverables and thread messages carry the signature.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import { Platform } from 'react-native';
import AppAttest from '../security/AppAttest';
import KeyManager from '../security/KeyManager';
import type { BiometricAction } from '../security/biometricAction';
import RelayAPIService from '../../services/RelayAPIService';
import { createAppOutputSigner, type AppOutputSigner } from './outputSigning';
import { setCommonsOutputSigner } from '../commons/commonsOutputSigning';
import { bindAppKey } from '../presentation/phoneDeviceKeysRuntime';

const REGISTERED_KEY_PREFIX = '@provian_output_key_registered_v2:';

export const appOutputSigner: AppOutputSigner = createAppOutputSigner({
    getPublicKey: () => KeyManager.getPublicKey(),
    signDigest: (digest0x, action) => KeyManager.signDigest(digest0x, 'auto_approve', action),
    getUserId: () => RelayAPIService.getUserId(),
    register: (body) => RelayAPIService.registerOutputSigningKey(body),
    isRegistered: async (keyId, userId) => {
        try {
            return (await AsyncStorage.getItem(`${REGISTERED_KEY_PREFIX}${keyId}:${userId}`)) === '1';
        } catch {
            return false;
        }
    },
    markRegistered: async (keyId, userId) => {
        try {
            await AsyncStorage.setItem(`${REGISTERED_KEY_PREFIX}${keyId}:${userId}`, '1');
        } catch {
            // Re-registering is idempotent at the relay (200, created:false).
        }
    },
});

export type OutputKeyOutcome = 'registered' | 'deferred';

/** Register the phone's output key (if needed) and install the Commons signer. Never throws. */
export async function ensureAppOutputKeyRegistered(action?: BiometricAction): Promise<OutputKeyOutcome> {
    setCommonsOutputSigner((text, writeAction) => appOutputSigner.signOutput(text, writeAction));
    try {
        const keyId = await appOutputSigner.ensureRegistered(action);
        // Bind the registered key to this phone's device id (device-bound presentations). Best-effort.
        // A phone binds one key for good: an iPhone with App Attest binds its App Attest key instead
        // (at its first device-bound presentation), so the app key is not bound there.
        if (Platform.OS !== 'ios' || !AppAttest.isSupported()) await bindAppKey(keyId).catch(() => false);
        return 'registered';
    } catch {
        return 'deferred';
    }
}
