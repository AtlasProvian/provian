import assert from 'node:assert/strict';
import { Interface, ZeroAddress, ZeroHash } from 'ethers';

// PVT 10's first ordinary owner domain has no earlier registry or authorization.
export async function ownerSnapshotAt({port,block,blockHash,kernel,registry,authorization,from,artifacts,pool}) {
  const state={bindings:[],changes:[],recoveries:[],intents:[],reversals:[]};
  const reg=new Interface(artifacts.ProvianOwnershipRegistry.abi);
  const auth=new Interface(artifacts.ProvianRestorationAuthorization.abi);
  const read=async (abi,to,method,args=[])=>abi.decodeFunctionResult(method,
    await port.call(to,abi.encodeFunctionData(method,args),blockHash))[0];
  const value=(method,...args)=>read(auth,authorization,method,args);
  const binding=(method,...args)=>read(reg,registry,method,args);
  assert.equal(await value('previousAuthorization'),ZeroAddress);
  assert.equal(await binding('previousRegistry'),ZeroAddress);
  assert.equal(await value('breakOrigin'),ZeroAddress);
  assert.equal(await value('reversalHistoryReady'),true);
  const current=new Map(),accounts=new Map(),requests=new Set();
  let last=-1n;
  for(const log of await port.logs([registry,authorization],from,block)){
    const index=(BigInt(log.blockNumber)<<64n)+BigInt(log.logIndex);
    assert(index>last && !log.removed && Number(log.blockNumber)>=from && Number(log.blockNumber)<=block);
    last=index;
    const owner=log.address.toLowerCase()===registry.toLowerCase();
    assert(owner||log.address.toLowerCase()===authorization.toLowerCase());
    const e=(owner?reg:auth).parseLog(log);
    assert(e,'unknown owner event');
    const a=e.args;
    switch(e.name){
      case 'OwnershipBound': case 'RecoveredAddressBound':
        assert.equal(a.kernel.toLowerCase(),kernel.toLowerCase());
        assert(!accounts.has(a.account)||accounts.get(a.account).identity===a.identity);
        if(!accounts.has(a.account))accounts.set(a.account,{account:a.account,identity:a.identity,height:Number(log.blockNumber),
          ...(e.name==='RecoveredAddressBound'?{recoveredTx:log.transactionHash}:{})});
        break;
      case 'OwnerAuthorizationBound': case 'OwnerAuthorizationConsumed': {
        const old=current.get(a.identity);
        assert(old?e.name==='OwnerAuthorizationConsumed'&&old.nonce===a.nonce:e.name==='OwnerAuthorizationBound');
        const row={identity:a.identity,commitment:a.nextCommitment??a.commitment,root:a.nextSigningRoot??a.signingRoot,nonce:old?a.nonce+1n:0n};
        assert(row.identity!==ZeroHash && row.commitment!==ZeroHash && row.root!==ZeroHash);
        current.set(a.identity,row);
        state.changes.push(row);
        break;
      }
      case 'RestorationIntentAuthorized': case 'RestorationIntentImported': case 'TheftReversed':
      case 'ReversalHistoryImported': requests.add(a.request);break;
      case 'BalanceMigrated': case 'IdentityRestored': case 'TheftEvidenceAdmitted': break;
      default: throw Error('owner_snapshot_event_'+e.name);
    }
  }
  const check=async (arr,fn)=>{for(let i=0;i<arr.length;i+=4)await Promise.all(arr.slice(i,i+4).map(fn));};
  state.bindings=[...accounts.values()];
  await check(state.bindings,async b=>{
    assert(current.has(b.identity));
    assert.equal(await binding('ownerOf',b.account),b.identity);
    assert.equal(await binding('boundBlock',b.account),BigInt(b.height));
  });
  const owner=new Interface(['function ownerOf(address) view returns(bytes32)']);
  await check(state.bindings,async b=>assert.equal(await read(owner,pool,'ownerOf',[b.account]),b.identity));
  await check(state.changes,async k=>{
    assert(await value('ownerUsedRecoveryCommitment',k.identity,k.commitment));
    assert(await value('ownerUsedSigningRoot',k.identity,k.root));
  });
  for(const [id,k] of current){
    const [nonce,root,commitment,destination,restored,pending]=await Promise.all([
      'ownerAuthorizationNonce','ownerSigningRoot','ownerRecoveryCommitment','recoveredDestination','restoredIdentity','snapshotRecoveryPending'
    ].map(method=>value(method,id)));
    assert(nonce===k.nonce && root===k.root && commitment===k.commitment && !pending);
    if(destination!==ZeroAddress||restored)state.recoveries.push({identity:id,destination,restored});
  }
  for(const request of requests){
    const intent=await value('restorationIntent',request);
    if(intent.identity!==ZeroHash)state.intents.push(intent.toObject());
    if(await value('reversalExecuted',request)){
      const evidence=await value('reversalEvidence',request);
      state.reversals.push({request,evidence:evidence.toObject()});
    }
  }
  assert.equal(await port.blockHash(block),blockHash);
  return JSON.parse(JSON.stringify({block,blockHash,kernel,authorization,state},(_,v)=>typeof v==='bigint'?String(v):v));
}
