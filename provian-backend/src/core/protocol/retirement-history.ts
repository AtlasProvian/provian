import { getOperatorBoundRpcLegs } from '../onchain/rpc-provider';
import { ARCHIVE_POINTER, resolveHistoricalProtocolDeployment, type PointerRpc, type ProtocolDeployment } from './pointer';
import { PROTOCOL_POINTER_PIN } from './pointer-pin.generated';

// Finalized retirement of the original pointer. Only the historical resolver
// may recover its last active manifest, and only for evidence up to this fence.
export const RETIREMENT_BLOCK = 71_021_543;
const RETIREMENT_HASH = '0x78bab101ef4d16dca5b198b72561bd9b9090ada550b283c3d1066140553161e6';

type Legs = ReturnType<typeof getOperatorBoundRpcLegs>;
// Both the pointer pin and the retired block are fixed for this build. Share
// only their immutable proof on the same pair of operator-bound transports.
const proofs = new WeakMap<Legs, Promise<ProtocolDeployment>>();

export async function retirementHistory(): Promise<ProtocolDeployment> {
  const legs = getOperatorBoundRpcLegs('base');
  if (legs[0].operatorId === legs[1].operatorId) throw Error('protocol_rpc_operators_not_independent');
  const known = proofs.get(legs);
  if (known) {
    const prior = await known;
    const blocks: unknown[] = await Promise.all(legs.map(leg =>
      leg.provider.send('eth_getBlockByNumber', ['0x' + RETIREMENT_BLOCK.toString(16), false])));
    for (const block of blocks) {
      if (!block || typeof block !== 'object' || !('hash' in block) || block.hash !== RETIREMENT_HASH
        || !('number' in block) || block.number !== '0x' + RETIREMENT_BLOCK.toString(16)) throw Error('protocol_archive_reorg');
    }
    return prior;
  }
  const proof = verifyRetirement(legs);
  proofs.set(legs, proof);
  try { return await proof; }
  catch (error) { proofs.delete(legs); throw error; }
}

async function verifyRetirement(legs: Legs): Promise<ProtocolDeployment> {
  const { address, runtimeHash } = PROTOCOL_POINTER_PIN;
  if (!address || !runtimeHash) throw Error('protocol_pointer_not_deployed');
  const rpc = (index: 0 | 1): PointerRpc => ({
    request: (method, params) => legs[index].provider.send(method, [...params]),
  });
  const prior = await resolveHistoricalProtocolDeployment([rpc(0), rpc(1)], address, runtimeHash, RETIREMENT_BLOCK, RETIREMENT_HASH);
  if (prior.pointer.toLowerCase() !== ARCHIVE_POINTER.address || prior.manifestHash !== ARCHIVE_POINTER.manifest
    || prior.blockHash !== RETIREMENT_HASH) throw Error('protocol_archive_invalid');
  return Object.freeze({ ...prior, addresses: Object.freeze({ ...prior.addresses }), runtimeHashes: Object.freeze([...prior.runtimeHashes]) });
}
