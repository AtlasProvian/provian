import { Interface } from 'ethers';
import { predecessorBurnAcceptances } from './predecessor-burns';
import { currentProtocolDeployment } from './runtime';
import { getOperatorBoundRpcLegs } from '../onchain/rpc-provider';
import type { ProtocolDeployment } from './pointer';
jest.mock('./runtime', () => ({ currentProtocolDeployment: jest.fn() }));
jest.mock('../onchain/rpc-provider', () => ({ getOperatorBoundRpcLegs: jest.fn() }));
const address = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
const current = address(10), prior = address(9), legacy = address(8), executor = address(20), priorExecutor = address(19);
const abi = new Interface(['function ownerAuthorization() view returns(address)', 'function kernel() view returns(address)',
  'function predecessor() view returns(address)', 'function lastGoodBlock() view returns(uint256)', 'function previousAuthorization() view returns(address)']);
let disagree = false, cycles = false, reverseCutoff = false;
const deployment = { addresses: { kernel: current }, manifestHash: 'current', blockHash: `0x${'bb'.repeat(32)}` } as ProtocolDeployment;
beforeEach(() => {
  jest.resetAllMocks(); disagree = false; cycles = false; reverseCutoff = false;
  jest.mocked(currentProtocolDeployment).mockResolvedValue(deployment);
  jest.mocked(getOperatorBoundRpcLegs).mockReturnValue([0, 1].map(index => ({ operatorId: String(index),
    provider: { send: async (_method: string, params: readonly unknown[]) => {
      expect(params[1]).toEqual({ blockHash: deployment.blockHash, requireCanonical: true });
      const call = params[0] as { to: string; data: string }, parsed = abi.parseTransaction({ data: call.data })!;
      const value = parsed.name === 'ownerAuthorization' ? executor : parsed.name === 'kernel' ? call.to === executor ? current : prior
        : parsed.name === 'predecessor' ? call.to === executor ? prior : legacy
        : parsed.name === 'previousAuthorization' ? call.to === executor ? priorExecutor : cycles ? executor : address(0)
        : call.to === executor ? 200 : reverseCutoff ? 300 : disagree && index === 1 ? 101 : 100;
      return abi.encodeFunctionResult(parsed.name, [value]);
    } },
  })) as unknown as ReturnType<typeof getOperatorBoundRpcLegs>);
});
test('all ordinary predecessor kernels inherit their exact immutable snapshot cutoff', async () => {
  expect(await predecessorBurnAcceptances(current)).toEqual([{ address: prior, maxBlock: 200 }, { address: legacy, maxBlock: 100 }]);
});
test('provider disagreement, cyclic history and reversed snapshot chronology refuse acceptance', async () => {
  disagree = true; await expect(predecessorBurnAcceptances(current)).rejects.toThrow('disagreement'); disagree = false;
  cycles = true; await expect(predecessorBurnAcceptances(current)).rejects.toThrow('invalid'); cycles = false;
  reverseCutoff = true; await expect(predecessorBurnAcceptances(current)).rejects.toThrow('invalid');
});
test('deployment changes cannot admit a burn using an obsolete current token', async () => {
  await expect(predecessorBurnAcceptances(prior)).rejects.toThrow('changed');
  jest.mocked(currentProtocolDeployment).mockResolvedValueOnce(deployment).mockResolvedValue({ ...deployment, manifestHash: 'new' });
  await expect(predecessorBurnAcceptances(current)).rejects.toThrow('changed');
});

test('the retirement snapshot is read-only, and the old executor is read only at retirement', async () => {
  const snapshot = address(30), hash = '0x78bab101ef4d16dca5b198b72561bd9b9090ada550b283c3d1066140553161e6';
  const pointer = await import('./pointer');
  const resolve = jest.spyOn(pointer, 'resolveHistoricalProtocolDeployment').mockResolvedValue({
    ...deployment, runtimeHashes: Array(10).fill(hash), pointer: pointer.ARCHIVE_POINTER.address, manifestHash: pointer.ARCHIVE_POINTER.manifest, blockHash: hash,
    addresses: { ...deployment.addresses, kernel: prior, ownerAuthorization: priorExecutor },
  });
  const frozen = new Interface(['function snapshotHash() view returns(bytes32)']);
  let wrong = false, reorg = false;
  jest.mocked(getOperatorBoundRpcLegs).mockReturnValue([0, 1].map(index => ({ operatorId: String(index),
    provider: { send: async (_method: string, params: readonly unknown[]) => {
      if (_method === 'eth_getBlockByNumber') return { number: params[0], hash: reorg && index === 1 ? deployment.blockHash : hash };
      const { to, data } = params[0] as { to: string; data: string };
      expect(params[1]).toEqual({ blockHash: to === priorExecutor ? hash : deployment.blockHash, requireCanonical: true });
      if (data === frozen.encodeFunctionData('snapshotHash')) return frozen.encodeFunctionResult('snapshotHash', [wrong ? deployment.blockHash : hash]);
      const name = abi.parseTransaction({ data })!.name;
      if (to === snapshot && name === 'predecessor') throw Error('snapshot is not an executor');
      const v = name === 'ownerAuthorization' ? executor : name === 'kernel' ? to === executor ? current : prior
        : name === 'predecessor' ? to === executor ? prior : legacy
        : name === 'previousAuthorization' ? to === executor ? snapshot : to === snapshot ? priorExecutor : address(0)
        : to === priorExecutor ? 100 : 71_021_543;
      return abi.encodeFunctionResult(name, [v]);
    } },
  })) as unknown as ReturnType<typeof getOperatorBoundRpcLegs>);
  try {
    resolve.mockRejectedValueOnce(Error('provider unavailable'));
    await expect(predecessorBurnAcceptances(current)).rejects.toThrow('provider unavailable');
    expect(await predecessorBurnAcceptances(current)).toEqual([{address: prior, maxBlock: 71_021_543}, {address: legacy, maxBlock: 100}]);
    wrong = true;
    await expect(predecessorBurnAcceptances(current)).rejects.toThrow('protocol_predecessor_invalid');
    wrong = false; reorg = true;
    await expect(predecessorBurnAcceptances(current)).rejects.toThrow('protocol_archive_reorg');
    expect(resolve).toHaveBeenCalledTimes(2);
  } finally { resolve.mockRestore(); }
});
