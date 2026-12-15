import { beforeEach, expect, test, vi } from 'vitest';
import { Transaction, type Provider } from 'ethers';
import { ActionWallet } from './ActionWallet';
import type { BiometricAction } from './biometricAction';

const f = vi.hoisted(() => ({
  journals: new Map<string, unknown>(),
  sent: [] as string[],
  pointerChecks: 0,
  failNextBroadcast: false,
  failNextPointerCheck: false,
}));

vi.mock('expo-crypto', () => ({ randomUUID: () => globalThis.crypto.randomUUID() }));
vi.mock('./biometricAction', () => ({ assertBiometricAction: () => undefined }));
vi.mock('./secureNonceStore', () => ({
  secureNonceStore: () => ({
    transact: async (key: string, change: (current: unknown) => unknown) => {
      const next = change(f.journals.get(key) ?? null);
      f.journals.set(key, next);
      return next;
    },
  }),
}));
vi.mock('../protocol/runtime', () => ({ ownerChainNetwork: () => ({}) }));
vi.mock('../protocol/transaction', () => ({
  assertCurrentProtocolTransaction: async () => {
    f.pointerChecks++;
    if (f.failNextPointerCheck) {
      f.failNextPointerCheck = false;
      throw new Error('protocol_contract_retired');
    }
    return {};
  },
  assertCurrentProtocolAddresses: async () => ({}),
  typedDataProtocolAddresses: () => [],
}));

const key = `0x${'42'.repeat(32)}`;
const target = `0x${'33'.repeat(20)}`;
const call = '0xa9059cbb' + '0'.repeat(128);

function provider(): Provider {
  return {
    getNetwork: async () => ({ chainId: 8453n, name: 'base' }),
    estimateGas: async () => 50_000n,
    getFeeData: async () => ({ maxFeePerGas: 2n, maxPriorityFeePerGas: 1n, gasPrice: null }),
    getTransactionCount: async () => 0,
    getCode: async () => '0x6080',
    broadcastTransaction: async (raw: string) => {
      if (f.failNextBroadcast) {
        f.failNextBroadcast = false;
        throw new Error('rpc_temporary_down');
      }
      f.sent.push(raw);
      return { hash: Transaction.from(raw).hash };
    },
    getTransaction: async () => null,
    getTransactionReceipt: async () => null,
    getBlockNumber: async () => 1,
    getBlock: async () => null,
  } as unknown as Provider;
}

beforeEach(() => {
  f.journals.clear();
  f.sent = [];
  f.pointerChecks = 0;
  f.failNextBroadcast = false;
  f.failNextPointerCheck = false;
});

test('fresh Base transaction verifies the protocol pointer exactly once (at signing, not duplicated at broadcast)', async () => {
  await new ActionWallet(key, {} as BiometricAction, provider()).sendTransaction({ to: target, data: call });
  expect(f.sent).toHaveLength(1);
  expect(f.pointerChecks).toBe(1);
});

test('resumed/recovered Base transaction signed earlier is re-checked before broadcast and refuses retired contracts', async () => {
  const opId = 'op_resume_test_1';
  f.failNextBroadcast = true;
  await expect(new ActionWallet(key, {} as BiometricAction, provider(), opId).sendTransaction({ to: target, data: call }))
    .rejects.toThrow('SUBMISSION_UNCERTAIN');
  expect(f.pointerChecks).toBe(1);
  expect(f.sent).toHaveLength(0);

  // Recovery broadcasts the previously signed bytes WITHOUT re-signing, so broadcast MUST re-check the pointer.
  f.failNextPointerCheck = true;
  await expect(new ActionWallet(key, {} as BiometricAction, provider()).recoverOperation(opId))
    .rejects.toThrow('SUBMISSION_UNCERTAIN');
  expect(f.pointerChecks).toBe(2);
  expect(f.sent).toHaveLength(0);

  // When the pointer check passes, recovery completes after re-checking.
  await new ActionWallet(key, {} as BiometricAction, provider()).recoverOperation(opId);
  expect(f.pointerChecks).toBe(3);
  expect(f.sent).toHaveLength(1);
});
