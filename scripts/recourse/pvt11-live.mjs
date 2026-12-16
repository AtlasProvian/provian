import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Interface, ZeroAddress, id, keccak256, sha256, toUtf8Bytes } from 'ethers';
import { openHashAuthorityOperationStore } from '../../provian-backend/src/core/recourse/hash-authority-operation-store.ts';
import { changeoverSources, retirementSteps, prepareRetired, runPublishedSuccession, verifyBeforeRetirement } from './pvt11-changeover.mjs';
import { readV1, V1, retirementCheckpoint } from './pvt10-retirement.mjs';
import { POINTER_CREATE2_FACTORY, POINTER_CREATE2_FACTORY_HASH } from './permanent-pointer-plan.mjs';
import { openDelivery, commonHead, checkedReceipt } from './pvt11-delivery.mjs';
import { executePointer } from './pvt11-authority.mjs';
import { deploymentCalls } from './pvt11-runner.mjs';
import { verifiedRule } from './pointer-publication-cli.mjs';

const pin=JSON.parse(readFileSync(new URL('../../config/protocol-pointer.json',import.meta.url)));
const digest=x=>sha256(toUtf8Bytes(JSON.stringify(x)));
const api=new Interface(['function operationalMinter() view returns(address)','function batchApprover() view returns(address)',
  'function revision() view returns(uint256)','function component(uint256) view returns(address)',
  'function epochZeroArmed() view returns(bool)','function nextFinalizedCursor() view returns(uint256)',
  'function totalSupply() view returns(uint256)','function administrativeHold() view returns(bool)','function standingMembership() view returns(address)']);
const read=async(port,to,method,h)=>api.decodeFunctionResult(method,await port.call(to,api.encodeFunctionData(method),h))[0];

async function retirementReceipt(port,hash){
  const r=await port.rpcs[0].request('eth_getTransactionReceipt',[hash]);
  const receipt=await checkedReceipt(port.rpcs,{hash,blockHash:r.blockHash,blockNumber:Number(r.blockNumber),contractAddress:null});
  assert((await port.finalizedBlock()).number>=Number(receipt.blockNumber));
  return receipt;
}

export function checkDeliverySettings(settings,admin){
  const {fees,gasPayer,signerReferences}=settings;
  const phases=['hold','retire:publish','deployment','pointer:registerLegacyRetirements','pointer:publish','activation'];
  assert.deepEqual(Object.keys(fees.budgets).sort(),phases.sort());
  for(const n of [fees.maxFeePerGas,fees.maxPriorityFeePerGas,...Object.values(fees.budgets)]){
    assert(typeof n==='string' && /^[1-9][0-9]*$/.test(n),'invalid fee');
  }
  assert(BigInt(fees.maxFeePerGas)>=BigInt(fees.maxPriorityFeePerGas));
  for(const sender of [admin,gasPayer]){
    assert.match(sender,/^0x[0-9a-f]{40}$/);
    assert.match(signerReferences[sender],/^op:\/\/.+\/.+\/.+$/);
  }
}
export async function executeSuccession({settings,state,db,port,vault,loadSigner,approve,approveHash,log=()=>{}}){
  const inputs=await changeoverSources(settings);
  const {artifacts,prior,rule}=inputs;
  const {gasPayer}=settings, admin=prior.deployer.toLowerCase(), account=prior.pointerAuthority.toLowerCase();
  assert.equal(admin,prior.admin.toLowerCase());
  assert.equal(gasPayer,prior.submitter.toLowerCase());
  assert.notEqual(gasPayer,admin);
  checkDeliverySettings(settings,admin);
  const signed=await verifiedRule(settings.signedRule);
  assert.deepEqual(signed.rule,{...rule.rule,pointer:pin.address});
  const terms={gasPayer,admin,account,pin,fees:settings.fees,rule:rule.ruleHash,attestation:signed.ruleHash};
  state.create('terms',terms);
  const fees=phase=>({budgetWei:settings.fees.budgets[phase],maxFeePerGas:BigInt(settings.fees.maxFeePerGas),
    maxPriorityFeePerGas:BigInt(settings.fees.maxPriorityFeePerGas),maxGas:16777216n});
  const base={port,db,loadSigner,approve,log};
  const pointer=(tx,validate)=>executePointer({...base,tx,account,pin,gasPayer,vault,approveHash,state,
    store:openHashAuthorityOperationStore(db),fees:fees(tx.label),validate});
  const head=async()=>(await commonHead(port)).hash;
  const checkFactory=async hash=>assert.equal(keccak256(await port.code(POINTER_CREATE2_FACTORY,hash)),POINTER_CREATE2_FACTORY_HASH);
  let retired=state.read('retired');
  if(!retired){
    let initial=state.read('initial');
    if(!initial){
      const b=await port.finalizedBlock();
      const v1=await readV1(port,b.hash);
      assert.equal(v1.authority.toLowerCase(),account);
      assert.equal(v1.manifest,V1.manifest);
      await checkFactory(b.hash);
      assert.equal(await port.code(pin.address,b.hash),'0x');
      const inventory=await verifyBeforeRetirement({inputs,port,settings,block:b.number,blockHash:b.hash,v1});
      initial=state.create('initial',{...b,inventory});
    }
    assert.equal(await port.blockHash(initial.number),initial.hash);
    const v1=await readV1(port,initial.hash);
    assert.equal(v1.authority.toLowerCase(),account);
    const {markers,freeze,retirement}=retirementSteps(v1,admin,artifacts.ProvianRetiredRole,gasPayer);
    const steps=[...markers,...freeze];
    const planDigest=digest({terms,steps,retirement});
    const [kernel,verifier]=v1.targets;
    const watched=[...new Set([...Object.values(prior.addresses),...v1.targets,V1.pointer,
      await read(port,v1.targets[8],'standingMembership',initial.hash)].map(x=>x.toLowerCase()).filter(x=>x!==ZeroAddress))];
    let baseline=initial;
    const verifyInventory=async()=>{
      for(;;){
        const h=await commonHead(port);
        assert(h.number>=baseline.number);
        const logs=h.number===baseline.number?[]:await port.logs(watched,baseline.number+1,h.number);
        const allowed=new Set(freeze.map((_,i)=>state.read('hold-'+i)?.hash).filter(Boolean));
        assert.equal(await port.blockHash(h.number),h.hash);
        assert.equal(await port.blockHash(baseline.number),baseline.hash);
        const changes=logs.filter(l=>!allowed.has(l.transactionHash));
        assert(logs.every(l=>!l.removed));
        // Ordinary ERC-20 movements are included at the eventual retirement
        // boundary. New institution and membership activity needs a full scan.
        if(changes.every(l=>l.address.toLowerCase()===kernel.toLowerCase()
          && [id('Transfer(address,address,uint256)'),id('Approval(address,address,uint256)')].includes(l.topics[0])))return;
        const next=await readV1(port,h.hash);
        const inventory=await verifyBeforeRetirement({inputs,port,settings,block:h.number,blockHash:h.hash,v1:next});
        assert.equal(await port.blockHash(h.number),h.hash);
        baseline=state.create('rescan-'+h.hash.slice(2),{...h,inventory});
        log('verified inventory',h.number,inventory.count);
      }
    };
    if(!state.read('held')){
      const validate=async(boundary,index)=>{
        if(boundary==='opening')return;
        if(boundary==='sign'||boundary==='broadcast'){
          const h=await head();
          await checkFactory(h);
          assert.equal((await readV1(port,h)).manifest,V1.manifest);
          if(index===0 || index===markers.length)await verifyInventory();
        }
      };
      const delivery=await openDelivery({...base,steps,planDigest,fees:fees('hold'),validate});
      try{
        for(const [i,step] of steps.entries()){
          const r=await delivery.submit(step.from,step);
          if(i<markers.length)assert.equal(keccak256(await port.code(step.address,r.blockHash)),step.runtimeHash);
          else state.create('hold-'+(i-markers.length),{hash:r.transactionHash});
        }
        await delivery.complete();
        state.create('held',{planDigest});
      }finally{await delivery.release();}
    }
    assert.equal(state.read('held').planDigest,planDigest);
    const checkHeld=async()=>{
      const h=await head();
      assert.equal((await readV1(port,h)).manifest,V1.manifest);
      assert.equal(await port.code(pin.address,h),'0x');
      for(const [target,method] of [[kernel,'operationalMinter'],[verifier,'batchApprover']]){
        assert.equal(await read(port,target,'administrativeHold',h),true);
        assert.equal(await read(port,target,method,h),ZeroAddress);
      }
      await verifyInventory();
    };
    if(!state.read('retirement-intent')){
      const b=await port.finalizedBlock();
      const current=await readV1(port,b.hash);
      const inventory=await verifyBeforeRetirement({inputs,port,settings,block:b.number,blockHash:b.hash,v1:current});
      baseline=state.create('rescan-'+b.hash.slice(2),{...b,inventory});
    }
    const r=await pointer(retirement,checkHeld);
    const cutoff=await retirementCheckpoint(port,r,artifacts.ProvianRetiredRole);
    retired=state.create('retired',{hash:r.transactionHash,cutoff});
    log('retired',cutoff.block,cutoff.blockHash);
  }
  const receipt=await retirementReceipt(port,retired.hash);
  const cutoff=await retirementCheckpoint(port,receipt,artifacts.ProvianRetiredRole);
  assert.deepEqual(cutoff,retired.cutoff);
  let prepared=state.read('successor');
  if(!prepared){
    const nonces=await Promise.all(port.rpcs.flatMap(r=>['latest','pending'].map(tag=>r.request('eth_getTransactionCount',[admin,tag]))));
    assert(nonces.every(n=>n===nonces[0]));
    prepared=state.create('successor',await prepareRetired({port,receipt,inputs,nonce:Number(nonces[0]),log}));
  }
  const {plan}=prepared.input;
  const validate=async()=>{
    assert.equal(await port.blockHash(cutoff.block),cutoff.blockHash);

  };
  const stages=deploymentCalls(plan,gasPayer);
  let deploy;
  const submit=async(from,tx)=>{
    if(from.toLowerCase()===account){
      assert(deploy);
      if(!state.read('deployed')){
        await deploy.complete();
        state.create('deployed',{digest:plan.digest});
      }
      assert.equal(state.read('deployed').digest,plan.digest);
      await deploy.release();
      deploy={release:async()=>{}};
      const fresh=async()=>{
        await validate();
        const h=await head(),kernel=plan.addresses.ProvianRecourseKernel;
        assert.equal(await read(port,pin.address,'revision',h),0n);
        assert.equal(await read(port,kernel,'administrativeHold',h),true);
        assert.equal(await read(port,kernel,'epochZeroArmed',h),true);
        assert.equal(await read(port,kernel,'totalSupply',h),BigInt(plan.snapshot.supply));
        assert.equal(await read(port,kernel,'nextFinalizedCursor',h),BigInt(plan.snapshot.state.nextCursor));
      };
      return pointer(tx,fresh);
    }
    if(tx.label===plan.activation.label){
      assert.deepEqual(tx,plan.activation);
      const live=async boundary=>{
        await validate();
        if(boundary==='opening')return;
        const h=await head(),kernel=plan.addresses.ProvianRecourseKernel;
        assert.equal(await read(port,kernel,'administrativeHold',h),true);
        assert.equal(await read(port,pin.address,'revision',h),1n);
        assert.equal(api.decodeFunctionResult('component',await port.call(pin.address,api.encodeFunctionData('component',[0]),h))[0].toLowerCase(),kernel);
      };
      const d=await openDelivery({...base,steps:[tx],planDigest:plan.digest,fees:fees('activation'),validate:live,
        requireCompleted:!!state.read('activated')});
      try{
        const r=await d.submit(from,tx);
        await d.complete();
        return r;
      }finally{await d.release();}
    }
    if(!deploy){
      await checkFactory(await head());
      deploy=await openDelivery({...base,steps:stages,planDigest:plan.digest,fees:fees('deployment'),validate,requireCompleted:!!state.read('deployed')});
    }
    return deploy.submit(from,tx);
  };
  try{
    const result=await runPublishedSuccession({settings:{...settings,retirementHash:retired.hash},prepared,receipt,port,submit,head,log});
    return state.create('activated',result);
  }finally{await deploy?.release();}
}
