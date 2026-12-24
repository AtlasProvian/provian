/** The bond-post check reports the collateral Base locked, which is not the deposit the agent paid in. */
import { ethers } from 'ethers';

const POOL = `0x${'61'.repeat(20)}`;
const AGENT = `0x${'11'.repeat(20)}`;
const HASH = `0x${'aa'.repeat(32)}`;
const { data, topics } = new ethers.Interface([
  'event BondPosted(address indexed agent, uint256 totalDeposit, uint256 lockedAmount, uint8 autonomyLevel)',
]).encodeEventLog('BondPosted', [AGENT, 1030n, 1000n, 2]);

jest.mock('./economic-finality', () => ({
  verifyBaseEconomicTransactionFinality: jest.fn(async () => ({ evidence: { blockNumber: 100, blockHash: `0x${'b'.repeat(64)}`, confirmations: 12 } })),
}));
const mockReceipt = jest.fn();
jest.mock('./rpc-provider', () => ({ getVerifierProvider: jest.fn(() => ({ getTransactionReceipt: () => mockReceipt() })) }));

import { verifyEvmBondPosted } from './tx-verifier';

it('returns the locked amount from the event', async () => {
  mockReceipt.mockResolvedValue({ status: 1, from: AGENT, to: POOL, blockNumber: 100, confirmations: async () => 12, logs: [{ address: POOL, topics, data }] });
  const result = await verifyEvmBondPosted({ chainId: 8453, txHash: HASH, bondPoolAddress: POOL, expectedAgent: AGENT, expectedAutonomyLevel: 2 });
  expect(result).toMatchObject({ ok: true, lockedAmountAtomic: '1000' });
});
