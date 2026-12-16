import { afterEach, describe, expect, it, vi } from 'vitest';
import AsyncStorage from '@react-native-async-storage/async-storage';
import * as SecureStore from 'expo-secure-store';
import { PROTOCOL_POINTER_PIN } from './pointer-pin.generated';
import { protocolDeploymentCandidate, verifiedProtocolSnapshot } from './runtime';

vi.mock('./proof.generated', () => ({ BUILT_IN_PROTOCOL_PROOF: '' }));

const pointer = PROTOCOL_POINTER_PIN.address!;
const proofKey = 'provian.protocol.verified.v1.' + pointer;
const floorKey = 'provian.protocol.pointer.revision.' + pointer;

afterEach(async () => {
  await SecureStore.deleteItemAsync(proofKey);
  await SecureStore.deleteItemAsync('provian.protocol.verified.v1');
});

describe('installed wallet pointer upgrade', () => {
  it('keeps previous pointer evidence separate and requires a new live check', async () => {
    const old = JSON.stringify({ revision: '2', addresses: {}, runtimeHashes: Array(10).fill('') });
    await SecureStore.setItemAsync('provian.protocol.verified.v1', old);
    const floor = vi.spyOn(AsyncStorage, 'getItem').mockImplementation(async key =>
      key === 'provian.protocol.pointer.revision' ? '2' : null);
    await expect(protocolDeploymentCandidate()).resolves.toBeUndefined();
    expect(floor).toHaveBeenCalledWith(floorKey);
    expect(await SecureStore.getItemAsync('provian.protocol.verified.v1')).toBe(old);
    expect(() => verifiedProtocolSnapshot()).toThrow('protocol_pointer_resolution_required');
  });

  it('still rejects malformed evidence for this pointer', async () => {
    await SecureStore.setItemAsync(proofKey, '{}');
    await expect(protocolDeploymentCandidate()).rejects.toThrow('protocol_cache_invalid');
  });

  it('still checks the revision floor of this pointer', async () => {
    vi.spyOn(AsyncStorage, 'getItem').mockImplementation(async key => key === floorKey ? 'bad' : null);
    await expect(protocolDeploymentCandidate()).rejects.toThrow('protocol_pointer_revision_invalid');
  });
});
