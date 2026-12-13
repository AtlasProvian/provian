/**
 * The phone's device-key binder, bound to the relay and AsyncStorage (see `phoneDeviceKeys.ts`).
 * The markers hold only key ids and the session device id, so AsyncStorage is the right store.
 * Called after App Attest registration and after the app output key registers; best-effort,
 * never throws, never prompts.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import RelayAPIService from '../../services/RelayAPIService';
import { createPhoneDeviceKeyBinder } from './phoneDeviceKeys';

export const phoneDeviceKeyBinder = createPhoneDeviceKeyBinder({
    bind: (params) => RelayAPIService.bindPhoneDeviceKeys(params),
    getUserId: () => RelayAPIService.getUserId(),
    getDeviceId: () => RelayAPIService.getSessionDeviceId(),
    read: (key) => AsyncStorage.getItem(key),
    write: (key, value) => AsyncStorage.setItem(key, value),
});

/** Bind this phone's App Attest key to its device id. Never throws. */
export async function bindAppAttestKey(keyId: string): Promise<boolean> {
    return phoneDeviceKeyBinder.ensureBound('app_attest', keyId).catch(() => false);
}

/** Bind this phone's registered app output key (`aok_…`) to its device id. Never throws. */
export async function bindAppKey(keyId: string): Promise<boolean> {
    return phoneDeviceKeyBinder.ensureBound('app_key', keyId).catch(() => false);
}
