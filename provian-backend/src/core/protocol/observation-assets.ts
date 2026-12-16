import { currentProtocolDeployment } from './runtime';
import { predecessorBurnAcceptances } from './predecessor-burns';
import { baseAssetsForKernel } from '../pvt/wallet-exchange';

/** Observation-only historical assets. This is never a transaction builder,
 * swap quote or spending allowlist. Backlogged work before an immutable
 * succession cutoff retains its original witness; later retired-token activity
 * cannot become current PVT work. Undefined block is discovery's superset. */
export async function observationBaseAssets(block?: number): Promise<Readonly<Record<string, string>>> {
  return (await observationAssetHistory())(block);
}

/** Resolve once after sampling a scan's upper block. The returned selector is
 * local to that run. Actual evidence still uses a fresh lookup per receipt. */
export async function observationAssetHistory() {
  const deployment = await currentProtocolDeployment(), kernel = deployment.addresses.kernel.toLowerCase();
  const history = await predecessorBurnAcceptances(kernel);
  if ((await currentProtocolDeployment({ fresh: true })).manifestHash !== deployment.manifestHash) throw Error('protocol_pointer_changed');
  return (block?: number): Readonly<Record<string, string>> => {
    if (block !== undefined && (!Number.isSafeInteger(block) || block < 0)) throw Error('protocol_observation_block_invalid');
    const assets: Record<string, string> = { ...baseAssetsForKernel(kernel) };
    for (const previous of history) {
      if (block === undefined || block <= previous.maxBlock) assets[previous.address] = 'PVT';
    }
    return Object.freeze(assets);
  };
}
