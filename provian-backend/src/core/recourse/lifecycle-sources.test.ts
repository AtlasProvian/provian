import { ARCHIVE_POINTER } from '../protocol/pointer';
jest.mock('../onchain/rpc-provider', () => ({ getOperatorBoundRpcLegs: () => [{operatorId:'one'}, {operatorId:'two'}] }));
import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { Interface, keccak256 } from 'ethers';
import { recourseLifecycleSources, type LifecycleSourcePort } from './lifecycle-sources';
import { protocolDeploymentFixture } from '../../__test-helpers__/protocol-fixture';
const a = (n: number) => `0x${n.toString(16).padStart(40, '0')}`;
const h = (n: number) => `0x${n.toString(16).padStart(64, '0')}`;
const abi = new Interface(['function poolSnapshot() view returns(address,uint256,bytes32,uint256,bool)',
  'function token() view returns(address)', 'function pointer() view returns(address)',
  'function registryOperator() view returns(address)', 'function ownerAuthorization() view returns(address)', 'function kernel() view returns(address)']);
function fixture(retired = false) {
  const base = protocolDeploymentFixture;
  const hashes = [...base.runtimeHashes]; hashes[8] = keccak256('0x6001');
  const deployment = { ...base, addresses: { ...base.addresses, kernel: a(20), recoursePool: a(21), ownershipRegistry: a(22), ownerAuthorization: a(23) }, runtimeHashes: hashes };
  let cycle = false, wrongKernel = false, cutoff = retired ? 71_021_543 : 80;
  const port: LifecycleSourcePort = {
    deployment: async () => deployment, finalized: async () => retired ? 71_022_000 : 100,
    async read(method, params) {
      if (method === 'eth_getCode') {
        const target = String(params[0]), tag = params[1];
        const birth = [a(20), a(21), a(22), a(23)].includes(target) ? 85 : 10;
        return typeof tag === 'string' && BigInt(tag) < BigInt(birth) ? '0x' : '0x6001';
      }
      const req = params[0] as { to: string; data: string }, call = abi.parseTransaction({ data: req.data })!;
      const current = [a(20), a(21), a(22), a(23)].includes(req.to);
      if (retired && !current) expect(params[1]).toEqual({ blockHash: '0x78bab101ef4d16dca5b198b72561bd9b9090ada550b283c3d1066140553161e6', requireCanonical: true });
      const value = call.name === 'poolSnapshot' ? current ? [a(11), cutoff, h(2), 3, true] : [cycle ? a(21) : a(0), 0, h(0), 0, false]
        : call.name === 'pointer' ? [retired && !current ? ARCHIVE_POINTER.address : deployment.pointer]
        : call.name === 'token' || call.name === 'kernel' ? [wrongKernel && call.name === 'kernel' ? a(99) : a(current ? 20 : 10)]
        : call.name === 'registryOperator' ? [a(current ? 22 : 12)] : [a(current ? 23 : 13)];
      return abi.encodeFunctionResult(call.name, value);
    },
  };
  return { port, cycle: () => { cycle = true; }, mismatch: () => { wrongKernel = true; }, invalidCutoff: () => { cutoff = 101; } };
}
test('a break preserves old source events only through its immutable custody cutoff', async () => {
  const f = fixture(), sources = await recourseLifecycleSources(f.port, createFakeFirestore() as unknown as Firestore);
  expect(sources).toHaveLength(6);
  expect(sources.filter(s => s.address === a(11))).toEqual([{ address: a(11), kind: 'pool', from: 10, through: 80 }]);
  expect(sources.find(s => s.address === a(23))).toEqual({ address: a(23), kind: 'restoration', from: 85, through: 100 });
});
test('wrong executor wiring, cycles and a future cutoff cannot nominate witness contracts', async () => {
  for (const mutate of ['cycle', 'mismatch', 'invalidCutoff'] as const) {
    const f = fixture(); f[mutate]();
    await expect(recourseLifecycleSources(f.port, createFakeFirestore() as unknown as Firestore)).rejects.toThrow(/recourse_lifecycle_/);
  }
});

test('retired pool, registry and executor must match the archive at the custody cutoff', async () => {
  const pointer = await import('../protocol/pointer');
  const archived = { ...protocolDeploymentFixture, pointer: ARCHIVE_POINTER.address, manifestHash: ARCHIVE_POINTER.manifest,
    blockHash: '0x78bab101ef4d16dca5b198b72561bd9b9090ada550b283c3d1066140553161e6',
    addresses: { ...protocolDeploymentFixture.addresses, kernel: a(10), recoursePool: a(11), ownershipRegistry: a(12), ownerAuthorization: a(13) },
    runtimeHashes: Array(10).fill(keccak256('0x6001')) };
  const resolve = jest.spyOn(pointer, 'resolveHistoricalProtocolDeployment').mockResolvedValue(archived);
  const run = () => recourseLifecycleSources(fixture(true).port, createFakeFirestore() as unknown as Firestore);
  try {
    const sources = await run();
    expect(sources.filter(s => s.through === 71_021_543).map(s => s.address).sort()).toEqual([a(11), a(12), a(13)]);
    for (const key of ['recoursePool', 'kernel', 'ownerAuthorization', 'ownershipRegistry']) {
      resolve.mockResolvedValueOnce({ ...archived, addresses: { ...archived.addresses, [key]: a(99) } });
      await expect(run()).rejects.toThrow('recourse_lifecycle_source_invalid');
    }
    resolve.mockResolvedValueOnce({ ...archived, pointer: a(88) });
    await expect(run()).rejects.toThrow('protocol_archive');
  } finally { resolve.mockRestore(); }
});
