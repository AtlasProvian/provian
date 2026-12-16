import assert from 'node:assert/strict';
import { Interface, keccak256, sha256, toUtf8Bytes, ZeroAddress } from 'ethers';
import { finalizePVT11PointerCalls } from './pvt11-succession.mjs';
import { verifyInstitutionRuntime } from './institution-snapshot.mjs';
import { boundedGasEstimate } from './transaction-gas-limit.mjs';

// Share the permissionless history calls between the two funded senders.
// All CREATEs take place first, so the admin nonce sequence stays intact.
export function importCalls(plan,gasPayer){
  const rows=[];
  for(const group of [plan.historyBatches,plan.economicImports,plan.balanceBatches,plan.custodyImports,plan.poolImports]){
    for(const [i,tx] of group.entries()){
      const from=group===plan.historyBatches && i%2===0 ? plan.deployer : gasPayer;
      rows.push({...tx,from});
    }
  }
  return rows;
}
export function deploymentCalls(plan,gasPayer){
  return [{...plan.pointerDeployment,from:gasPayer},...plan.creations,...importCalls(plan,gasPayer),...plan.configuration];
}

// Only accept the byte-for-byte plan for this retirement. A separate signer
// supplies the receipts. Never infer a successful inner call from its wrapper.
export async function runPVT11({input,cutoff,artifacts,port,submit,gasPayer,head,beforeResume,log=()=>{}}){
  assert.equal(typeof beforeResume,'function','activation verifier required');
  const {plan,ownerSnapshot,poolSnapshot}=input;
  const {digest,...payload}=plan;
  assert.equal(sha256(toUtf8Bytes(JSON.stringify(payload))),digest);
  assert.equal(plan.cutoff.number,cutoff.block);
  assert.equal(plan.cutoff.hash,cutoff.blockHash);
  assert.equal(await port.blockHash(cutoff.block),cutoff.blockHash);
  assert.notEqual(gasPayer.toLowerCase(),plan.deployer.toLowerCase(),'CREATE nonce reserved for deployer');
  const a=plan.addresses;
  const api=Object.fromEntries(Object.entries(artifacts).map(([name,x])=>[name,new Interface(x.abi)]));
  // Replay reads use the exact stage receipt, including after activation.
  // Otherwise a later transfer could invalidate a prior successful import.
  let checkpoint;
  const call=async(name,method,args=[])=>{
    const target=name==='ProvianProtocolPointerV2'?plan.pointer:a[name];
    const abi=api[name];
    return abi.decodeFunctionResult(method,await port.call(target,abi.encodeFunctionData(method,args),checkpoint))[0];
  };
  let gas=0n,max=0n,count=0;
  const execute=async(tx,from=tx.from)=>{
    assert(from && from!==ZeroAddress && tx.value==='0');
    let receipt;
    try {receipt=await submit(from,tx);}catch(err){throw Error(tx.label+' failed',{cause:err});}
    assert.equal(Number(receipt.status),1,tx.label);
    if(!tx.to)assert.equal(receipt.contractAddress.toLowerCase(),tx.address.toLowerCase(),tx.label);
    if(tx.address){
      const code=await port.code(tx.address,receipt.blockHash);
      assert(code!=='0x'&&(code.length-2)/2<=24576,tx.label);
      if(tx.runtimeHash)assert.equal(keccak256(code),tx.runtimeHash);
      else verifyInstitutionRuntime(artifacts[tx.label.split(':')[1]],code);
    }
    checkpoint=receipt.blockHash;
    assert.match(checkpoint,/^0x[0-9a-f]{64}$/);
    const used=BigInt(receipt.gasUsed);
    boundedGasEstimate(used);
    gas+=used;if(used>max)max=used;
    ++count;
    if(tx.address || count%100===0)log(count,tx.label,Number(used));
    return receipt;
  };
  await execute(plan.pointerDeployment,gasPayer);
  for(const tx of plan.creations)await execute(tx);
  for(const tx of importCalls(plan,gasPayer))await execute(tx);
  const kernel='ProvianRecourseKernel',pool='ProvianMemberRecoursePool',pointer='ProvianProtocolPointerV2';
  assert.equal(await call('ProvianRecoveryHistory','complete'),true);
  assert.equal(await call('ProvianRecoveryHistory','readPredecessor'),false);
  assert.equal(await call(kernel,'totalSupply'),BigInt(plan.snapshot.supply));
  for(const b of plan.snapshot.balances)assert.equal(await call(kernel,'balanceOf',[b.destination]),BigInt(b.amount),'holder');
  for(const b of ownerSnapshot.state.bindings){
    assert.equal(await call('ProvianOwnershipRegistry','ownerOf',[b.account]),b.identity);
    assert.equal(await call('ProvianOwnershipRegistry','boundBlock',[b.account]),BigInt(b.height));
    assert.equal(await call(pool,'ownerOf',[b.account]),b.identity);
  }
  assert.equal(await call(kernel,'balanceOf',[a[pool]]),BigInt(poolSnapshot.balance));
  assert.equal(await call(pool,'poolHistoryReady'),true);
  assert.equal((await call('ProvianX402FeeSettler','pvt')).toLowerCase(),a[kernel]);
  for(const key of ['usdc','operator','feeRecipient','permit2Proxy']) {
    assert.equal((await call('ProvianX402FeeSettler',key)).toLowerCase(),input.settler[key].toLowerCase(),key);
  }
  for(const tx of plan.configuration)await execute(tx);
  assert.equal(await call(kernel,'epochZeroArmed'),true);
  assert.equal(await call(kernel,'genesisEndsAt'),1798761600n);
  assert.equal(await call(kernel,'genesisAdmissionOpen'),true);
  assert.equal((await call(kernel,'operationalMinter')).toLowerCase(),a.ProvianMemberSettlement);
  assert.equal((await call('ProvianRecourseEligibilityVerifier','batchApprover')).toLowerCase(),plan.batchApprover.toLowerCase());
  for(const id of ['0x82f75d0cfcfffca5a7c2199b744c0dd280545a38f5065c32e14d2e8bf68f8a21',
      '0xeab4e43fcc5e4b8832bbdf2670570ebf8d20a6d8a8f5372646e0c5b7991aa822']){
    assert.equal(await call(kernel,'claimSettled',[id]),true,'historical claim missing');
  }
  for(const name of ['ProvianRecourseEscrow','ProvianRecourseBondPool'])assert.equal(await call(name,'custodySeedsReady'),true);
  const escrow='ProvianRecourseEscrow';
  let locked=0n;
  for(const seed of input.institutions.seedEscrows){
    const read=async method=>api[escrow].decodeFunctionResult(method,await port.call(a[escrow],
      api[escrow].encodeFunctionData(method,[seed.escrowId]),checkpoint));
    const current=await read('escrows');
    for(const name of ['depositor','recipient'])assert.equal(current[name].toLowerCase(),seed[name].toLowerCase());
    for(const name of ['amount','fee','autoReleaseAt','currency'])assert.equal(current[name],BigInt(seed[name]));
    assert.equal(current.status,BigInt(seed.status??0));
    assert.equal((await read('disputeDeadline'))[0],BigInt(seed.disputeDeadline??0));
    if(seed.status!==undefined)locked+=BigInt(seed.amount)-BigInt(seed.fee);
  }
  assert.equal(await call(escrow,'encumberedPVT'),locked);
  assert(await call(kernel,'balanceOf',[a[escrow]])>=locked);
  const first=await call(pool,'monthlyRuleAt',[0]);
  assert.equal(first.signedRuleHash,plan.ruleHash);
  assert.equal(await call(kernel,'administrativeHold'),true);
  assert.equal(await call(kernel,'nextFinalizedCursor'),BigInt(plan.snapshot.state.nextCursor));
  const finalized=await finalizePVT11PointerCalls(plan,async addr=>keccak256(await port.code(addr,checkpoint)),artifacts[pointer]);
  await execute(finalized.registerRetirementsCall,plan.pointerAuthority);
  const [old]=api[pointer].decodeFunctionData('registerLegacyRetirements',finalized.registerRetirementsCall.data);
  for(const target of old)assert(await call(pointer,'retired',[target]));
  const publication=await execute(finalized.publishCall,plan.pointerAuthority);
  assert.equal(await call(pointer,'revision'),1n);
  for(const [i,component] of plan.components.entries()){
    if(component!==ZeroAddress)assert.equal((await call(pointer,'component',[i])).toLowerCase(),component.toLowerCase());
  }
  assert.equal(await port.blockHash(cutoff.block),cutoff.blockHash);
  await beforeResume(publication,finalized);
  assert.equal(await port.blockHash(Number(publication.blockNumber)),publication.blockHash);
  assert.equal(await call(kernel,'administrativeHold'),true);
  await execute(plan.activation);
  assert.equal(await call(kernel,'administrativeHold'),false);
  checkpoint=await head();
  assert.equal((await call(pointer,'component',[0])).toLowerCase(),a[kernel]);
  assert.equal(await call(kernel,'administrativeHold'),false);
  assert.equal(await port.blockHash(cutoff.block),cutoff.blockHash);
  return {count,gas:String(gas),maximumGas:String(max),digest:finalized.digest};
}
