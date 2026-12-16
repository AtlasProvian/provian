import type { Firestore, DocumentReference, DocumentData } from 'firebase-admin/firestore';
import { Interface, verifyMessage } from 'ethers';
import { isDeepStrictEqual } from 'node:util';
import { getOperatorBoundRpcLegs } from '../onchain/rpc-provider';
import { rpcChainFactsEqual } from '../onchain/rpc-chain-facts';
import { ARCHIVE_POINTER, resolveHistoricalProtocolDeployment, type PointerRpc } from '../protocol/pointer';
import { PROTOCOL_POINTER_PIN } from '../protocol/pointer-pin.generated';
import { createRecourseChainPort, predecessorLedger, snapshotRegisteredBalance, type FinalizedKernelHistory } from './chain-ledger';
import { persistLedgerEvents, type LedgerCheckpoint } from './ledger-store';
import { RECOURSE_COLLECTIONS as R, type RegisteredAddress } from './ownership';
import { reconcilePrivateMembershipDomain } from './private-membership-domain';

const abi = new Interface([
  'function ownerOf(address) view returns(bytes32)', 'function boundBlock(address) view returns(uint256)',
  'function previousRegistry() view returns(address)', 'function previousAuthorization() view returns(address)',
  'function predecessor() view returns(address)', 'function lastGoodBlock() view returns(uint256)',
  'function snapshotHash() view returns(bytes32)', 'function retired(address) view returns(bool)',
  'function poolHistoryReady() view returns(bool)', 'function administrativeHold() view returns(bool)',
  'function poolSnapshot() view returns(address,uint256,bytes32,uint256,bool)',
]);
const fail = (reason: string): never => { throw Error('recourse_binding_succession_' + reason); };
type Row = RegisteredAddress & { readonly checkpoint?: LedgerCheckpoint };
export interface BindingBoundary {
  readonly cutoff: number; readonly cutoffHash: string;
  readonly publication: number; readonly publicationHash: string;
}

export interface SnapshotBinding {
  readonly account: string;
  readonly identity: string;
  readonly height: number;
  readonly recoveredTx?: string;
}
export interface BindingCohort {
  readonly kernel: string;
  readonly bindings: readonly SnapshotBinding[];
  readonly confirmations: Readonly<Record<string,string>>;
}

/** Every first binding must have a confirmed private counterpart. The V1
 * recovered event alone never established consent of its destination. */
export async function verifyBindingCohort(db:Firestore, cohort:BindingCohort, applied?: {
  kernel:string; cutoffHash:string;
}):Promise<number> {
  const expected=new Map(cohort.bindings.map(b=>[b.account.toLowerCase(),b]));
  if (expected.size!==cohort.bindings.length) return fail('duplicate');
  const rows=await db.collection(R.addresses).get();
  for(const doc of rows.docs){
    const b=doc.data() as Row;
    if (b.chainBindingStatus!=='confirmed') continue;
    const original=expected.get(doc.id);
    const carried=applied && b.kernel===applied.kernel && b.succession?.cutoffHash===applied.cutoffHash
      && b.succession.oldKernel===cohort.kernel;
    if (!original || !b.ownerIdentity || b.address!==doc.id || (!carried && b.kernel!==cohort.kernel)
      || b.identity!==original.identity || b.boundBlock!==original.height || !b.checkpoint) return fail('cohort');
    if (original.recoveredTx) {
      const message=['Provian recovered address succession','8453',cohort.kernel,b.identity,b.address,original.recoveredTx].join('\n');
      const signature=cohort.confirmations[b.address];
      if(!signature || verifyMessage(message,signature).toLowerCase()!==b.address) return fail('recovered_consent');
    }
    expected.delete(doc.id);
  }
  if(expected.size) return fail('missing_binding');
  return cohort.bindings.length;
}

/** Run only after the pointer publication is final. The import mint is the
 * successor opening balance. It never counts again as this owner's earnings. */
export async function carryConfirmedBindings(db: Firestore, boundary: BindingBoundary, apply: boolean, cohort: BindingCohort,
  history?: FinalizedKernelHistory): Promise<number> {
  const { cutoff, cutoffHash, publication, publicationHash } = boundary;
  const pointer = PROTOCOL_POINTER_PIN.address, pin = PROTOCOL_POINTER_PIN.runtimeHash;
  const chain = createRecourseChainPort();
  if (!pointer || !pin || !Number.isSafeInteger(publication) || !Number.isSafeInteger(cutoff)
    || cutoff < 1 || publication <= cutoff || publication > await chain.finalizedBlock()) return fail('boundary');
  const legs = getOperatorBoundRpcLegs('base');
  if (!legs[0].operatorId || !legs[1].operatorId || legs[0].operatorId === legs[1].operatorId) return fail('operators');
  const rpcs: readonly [PointerRpc,PointerRpc] = [{ request:(m,p)=>legs[0].provider.send(m,[...p]) },
    { request:(m,p)=>legs[1].provider.send(m,[...p]) }];
  const before = await resolveHistoricalProtocolDeployment(rpcs,pointer,pin,cutoff,cutoffHash);
  const after = await resolveHistoricalProtocolDeployment(rpcs,pointer,pin,publication,publicationHash);
  if (before.manifestHash !== ARCHIVE_POINTER.manifest || after.pointer.toLowerCase() !== pointer.toLowerCase()
    || after.revision !== 1n) return fail('manifest');
  const call = async (to:string, method:string, args:readonly unknown[]=[], at=publicationHash) => {
    const values = await Promise.all(rpcs.map(rpc=>rpc.request('eth_call',[
      {to,data:abi.encodeFunctionData(method,args)},{blockHash:at,requireCanonical:true}])));
    if (typeof values[0] !== 'string' || !rpcChainFactsEqual(values[0],values[1])) return fail('disagreement');
    return abi.decodeFunctionResult(method,values[0]);
  };
  const old = before.addresses, live = after.addresses;
  const snapshot = await call(live.recoursePool,'poolSnapshot');
  const frozen = (await call(live.ownershipRegistry,'previousRegistry'))[0];
  if (snapshot[0] !== old.recoursePool || snapshot[1] !== BigInt(cutoff) || snapshot[3] === 0n || snapshot[4]
    || !(await call(live.recoursePool,'poolHistoryReady'))[0]
    || !(await call(live.kernel,'administrativeHold'))[0]
    || !(await call(pointer,'retired',[old.kernel]))[0] || !(await call(pointer,'retired',[old.recoursePool]))[0]
    || (await call(live.ownerAuthorization,'predecessor'))[0] !== old.kernel
    || (await call(live.ownerAuthorization,'previousAuthorization'))[0] !== frozen
    || (await call(frozen,'lastGoodBlock'))[0] !== BigInt(cutoff)
    || (await call(frozen,'snapshotHash'))[0] !== cutoffHash) return fail('ancestry');

  if (old.kernel.toLowerCase()!==cohort.kernel) return fail('cohort_kernel');
  const expected = await verifyBindingCohort(db,cohort,{kernel:live.kernel.toLowerCase(),cutoffHash});
  const openingHash = await chain.blockHash(publication-1);
  if (!openingHash) return fail('opening');
  const rows = await db.collection(R.addresses).get();
  const owners = new Set<string>();
  const oldKernel = old.kernel.toLowerCase(), kernel = live.kernel.toLowerCase();
  const predecessor = history ? await predecessorLedger(chain, history, oldKernel, cutoff, cutoffHash) : chain;
  let confirmed=0;
  const changes: Array<{ref: DocumentReference, b: Row, update: DocumentData}> = [];
  for (const row of rows.docs) {
    const b = row.data() as Row;
    if (b.chainBindingStatus !== 'confirmed') continue;
    ++confirmed;
    if (b.kernel === kernel && b.succession?.cutoffHash === cutoffHash) continue;
    if (b.kernel !== oldKernel || !b.ownerIdentity || b.address !== row.id || b.boundBlock > cutoff
      || !b.checkpoint || b.checkpoint.block > cutoff) return fail('row');
    const who = [b.address];
    for (const [registry, pool, at] of [[old.ownershipRegistry,old.recoursePool,cutoffHash],
      [live.ownershipRegistry,live.recoursePool,publicationHash]]) {
      if ((await call(registry,'ownerOf',who,at))[0] !== b.identity || (await call(pool,'ownerOf',who,at))[0] !== b.identity
        || (await call(registry,'boundBlock',who,at))[0] !== BigInt(b.boundBlock)) return fail('binding');
    }
    const c = b.checkpoint;
    const end = await snapshotRegisteredBalance({...b,boundBlock:c.block,boundBlockHash:c.blockHash,
      openingBalanceAtomic:c.balanceAtomic},cutoff,predecessor);
    if (end.throughBlockHash !== cutoffHash || BigInt(end.balanceAtomic) !== await chain.balance(kernel,b.address,openingHash))
      return fail('balance');
    // Migration mints end before publication. Real transfers and burns in
    // the publication block belong to the new ledger, including later logs.
    const liveBinding = {...b,kernel,boundBlock:publication-1,boundBlockHash:openingHash,openingBalanceAtomic:end.balanceAtomic};
    const start = await snapshotRegisteredBalance(liveBinding,publication,chain);
    if (start.throughBlockHash!==publicationHash || BigInt(start.mintedAtomic)!==0n) return fail('opening_mint');
    if (apply) {
      await persistLedgerEvents(db,b,end.events);
      await persistLedgerEvents(db,liveBinding,start.events);
    }
    const checkpoint = {block:publication,blockHash:publicationHash,balanceAtomic:start.balanceAtomic,
      mintedAtomic:String(BigInt(c.mintedAtomic)+BigInt(end.mintedAtomic)),
      receivedAtomic:String(BigInt(c.receivedAtomic)+BigInt(end.receivedAtomic)+BigInt(start.receivedAtomic))};
    owners.add(b.ownerIdentity);
    changes.push({ref:row.ref, b, update:{kernel,checkpoint,ledgerNeedsCatchup:true,
      succession:{...boundary,oldKernel,openingHash,openingBalanceAtomic:end.balanceAtomic}}});
  }
  if (confirmed!==expected) return fail('population_changed');
  if (!apply) return changes.length;
  for (const owner of owners) await reconcilePrivateMembershipDomain(db,owner);
  if (await chain.blockHash(cutoff)!==cutoffHash || await chain.blockHash(publication)!==publicationHash) return fail('reorg');
  await db.runTransaction(async tx=>{
    for (const change of changes) {
      const current = await tx.get(change.ref);
      if (!isDeepStrictEqual(current.data(),change.b)) return fail('concurrent');
    }
    for (const change of changes) tx.update(change.ref,change.update);
  });
  await verifyBindingCohort(db,cohort,{kernel,cutoffHash});
  return changes.length;
}
