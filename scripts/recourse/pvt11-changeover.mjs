#!/usr/bin/env -S tsx
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, realpathSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Interface, ZeroAddress, toQuantity, keccak256, toUtf8Bytes } from 'ethers';
import { snapshotRpcPort } from './snapshot-cli.mjs';
import { verifiedRule } from './pointer-publication-cli.mjs';
import { rehearseRetirement } from './pvt10-retirement-fork.mjs';
import { readV1, V1, retirementCheckpoint, retirementManifest } from './pvt10-retirement.mjs';
import { PVT11_CREATION_ORDER, pointerV2DeploymentPlan } from './pvt11-succession.mjs';
import { preparePVT11 } from './pvt11-inputs.mjs';
import { runPVT11 } from './pvt11-runner.mjs';

const root = fileURLToPath(new URL('../../',import.meta.url));
const read = file => JSON.parse(readFileSync(file,'utf8'));
const artifactSet = (dir,names) => Object.fromEntries(names.map(n=>[n,read(join(dir,n+'.sol',n+'.json'))]));
const pin = read(join(root,'config/protocol-pointer.json'));
const hold = new Interface(['function placeAdministrativeHold()', 'function revokeOperationalMinter()',
  'function revokeBatchApprover()', 'function BOOTSTRAP_ADMIN() view returns(address)',
  'function standingMembership() view returns(address)']);

export async function changeoverSources({history,previousBuild,lossProofs={}}) {
  const prior = read(join(history,'successor-bundle.json')).payload.plan;
  const configuration = read(join(history,'configuration.json')).payload;
  const rule = await verifiedRule(join(root,'config/policy/recourse-membership.signed.json'));
  assert.equal(prior.pointer.toLowerCase(),V1.pointer);
  const artifacts = artifactSet(join(root,'contracts/out-pvt11'),
    [...PVT11_CREATION_ORDER,'ProvianRetiredRole','ProvianProtocolPointerV2','ProvianHashAccount']);
  const previous = artifactSet(previousBuild,Object.keys(prior.addresses));
  for (const artifact of Object.values(artifacts)) {
    for (const [file,metadata] of Object.entries(artifact.metadata.sources)) {
      assert.equal(keccak256(toUtf8Bytes(readFileSync(join(root,'contracts',file),'utf8'))),metadata.keccak256,'stale production build');
    }
  }
  const pointer = pointerV2DeploymentPlan(prior.pointerAuthority,artifacts.ProvianProtocolPointerV2);
  assert.equal(pointer.pointer,pin.address);
  assert.equal(pointer.pointerRuntimeHash,pin.runtimeHash);
  return {prior,configuration,rule,artifacts,previous,lossProofs};
}

export function retirementSteps(v1,admin,marker,gasPayer) {
  assert.equal(v1.manifest,V1.manifest);
  assert.equal(v1.revision,1n);
  const plan=retirementManifest(marker);
  const actions=[[0,'placeAdministrativeHold'],[0,'revokeOperationalMinter'],
    [1,'placeAdministrativeHold'],[1,'revokeBatchApprover']];
  return {markers:plan.creations.map(tx=>({...tx,from:gasPayer})),
    freeze:actions.map(([role,method])=>({label:'hold:'+role+':'+method,from:admin,
      to:v1.targets[role].toLowerCase(),value:'0',data:hold.encodeFunctionData(method)})),
    retirement:{...plan.call,from:v1.authority.toLowerCase()}};
}

// Scan once for every exporter. Verify the common boundary before and after
// the range. Keep the full event population private, including owner events.
export async function verifiedHistory(port,prior,block,blockHash) {
  const v1=await readV1(port,blockHash);
  assert.equal(v1.manifest,V1.manifest);
  const [companion]=hold.decodeFunctionResult('standingMembership',await port.call(v1.targets[8],
    hold.encodeFunctionData('standingMembership'),blockHash));
  const sources=[...new Set([...Object.values(prior.addresses),...v1.targets,companion,V1.pointer]
    .map(x=>x.toLowerCase()).filter(a=>a!==ZeroAddress))];
  const from=prior.cutoff.number;
  assert.equal(await port.blockHash(block),blockHash);
  const logs=await port.logs(sources,from,block);
  assert.equal(await port.blockHash(block),blockHash);
  return {block,blockHash,from,sources,logs};
}

export function mergedHistory(past,tail,boundary) {
  return async(address,from,to)=>{
    const keys=[address].flat().map(a=>a.toLowerCase());
    assert(from>=past.from && keys.every(a=>past.sources.includes(a)) && to===boundary,'unverified history range');
    const rows=past.logs.filter(l=>keys.includes(l.address.toLowerCase())&&Number(l.blockNumber)>=from);
    const start=Math.max(from,past.block+1);
    return start>to ? rows : rows.concat(await tail(keys,start,to));
  };
}

// The live cutoff comes exclusively from the canonical receipt, never a
// preselected height, local clock, cached rehearsal or a transaction status.
export async function prepareRetired(options) {
  const {cutoff,input}=await rebuildRetired(options);
  return {cutoff,input};
}

async function rebuildRetired({port,receipt,inputs,nonce,log}) {
  const {number}=await port.finalizedBlock();
  assert(number>=Number(receipt.blockNumber));
  const cutoff=await retirementCheckpoint(port,receipt,inputs.artifacts.ProvianRetiredRole);
  const block=cutoff.block-1, hash=await port.blockHash(block);
  const v1=await readV1(port,hash);
  const past=await verifiedHistory(port,inputs.prior,block,hash);
  const scoped={...port,logs:mergedHistory(past,port.logs,cutoff.block)};
  // Never let a scoped RPC wrapper silently replace the verified log population.
  delete scoped.withHistoricalSnapshot;
  const input=await preparePVT11({...inputs,port:scoped,v1,cutoff,nonce,log});
  // Only this fresh two-provider scan supplies predecessor events. Include
  // retirement itself and require the full population used by the snapshot.
  const kernel=cutoff.predecessor.toLowerCase();
  assert.equal(kernel,input.ownerSnapshot.kernel.toLowerCase());
  const logs=await scoped.logs(kernel,past.from,cutoff.block);
  assert.equal(logs.length,input.plan.snapshot.counts.logs);
  assert.equal(await port.blockHash(cutoff.block),cutoff.blockHash);
  const history={kernel,from:past.from,through:cutoff.block,hash:cutoff.blockHash,logs};
  return {cutoff,input,history};
}

export async function rehearsePVT11({archive,inputs,portNumber,holder,past,save,log,check,fundEscrow=false}) {
  const {artifacts,prior}=inputs;
  assert.equal(await archive.blockHash(past.block),past.blockHash);
  return rehearseRetirement({portNumber,holder,fundEscrow,marker:artifacts.ProvianRetiredRole,afterRetirement:async ctx=>{
    const {rpc,v1,cutoff}=ctx;
    assert.equal(await ctx.port.blockHash(past.block),past.blockHash);
    assert.equal(cutoff.block,past.block+(fundEscrow?18:15));
    log('Fork retirement and snapshot',cutoff.block);
    const historic=new Set(past.logs.map(l=>l.blockHash));
    const port={
      blockHash:async n=>{
        if(n>=past.block)return ctx.port.blockHash(n);
        const h=await archive.blockHash(n); historic.add(h); return h;
      },
      code:(to,h)=>(historic.has(h)?archive:ctx.port).code(to,h),
      call:(to,data,h)=>(historic.has(h)?archive:ctx.port).call(to,data,h),
      transaction:hash=>archive.transaction(hash),
      logs:mergedHistory(past,(address,start,to)=>rpc('eth_getLogs',
        [{address,fromBlock:toQuantity(start),toBlock:toQuantity(to)}]),cutoff.block),
    };
    const nonce=Number(await rpc('eth_getTransactionCount',[prior.deployer,'latest']));
    const input=await preparePVT11({...inputs,port,v1,cutoff,nonce,log});
    await save(input);
    const head=async()=>(await rpc('eth_getBlockByNumber',['latest',false])).hash;
    const result=await runPVT11({input,cutoff,artifacts,port,head,submit:ctx.send,gasPayer:ctx.gasPayer,log,
      beforeResume: async receipt=>{assert.equal(receipt.status,'0x1');}});
    log(result);
    await check?.({ctx,input,result});
  }});
}

async function relayEvidence(settings,ownerSnapshot) {
  assert.equal(process.env.FIRESTORE_DATABASE_ID,'relay');
  assert.equal(process.env.GOOGLE_CLOUD_PROJECT,'provian-ai');
  const {scriptDb}=await import('../../provian-backend/scripts/lib/script-db.ts');
  const {verifyBindingCohort,carryConfirmedBindings}=await import('../../provian-backend/src/core/recourse/binding-succession.ts');
  const cohort={kernel:ownerSnapshot.kernel.toLowerCase(),bindings:ownerSnapshot.state.bindings,
    confirmations:settings.holderConfirmations??{}};
  const db=scriptDb();
  return {verify:applied=>verifyBindingCohort(db,cohort,applied),carry:(boundary,apply,history)=>carryConfirmedBindings(db,boundary,apply,cohort,history)};
}

export async function verifyBeforeRetirement({inputs,port,settings,block,blockHash,v1}) {
  const past=await verifiedHistory(port,inputs.prior,block,blockHash);
  const scoped={...port,logs:mergedHistory(past,port.logs,block)};
  delete scoped.withHistoricalSnapshot;
  const cutoff={block,blockHash,predecessor:v1.targets[0].toLowerCase(),pool:v1.targets[8].toLowerCase(),
    authority:v1.authority.toLowerCase()};
  const result=await preparePVT11({...inputs,v1,port:scoped,cutoff,preflight:true,nonce:0});
  const count=await (await relayEvidence(settings,result.ownerSnapshot)).verify();
  assert.equal(await port.blockHash(block),blockHash);
  return {count,inventory:result.institutions.digest,pool:result.poolSnapshot.root};
}

async function migratePublishedBindings({settings,input,publication,history,apply=false}){
  const relay=await relayEvidence(settings,input.ownerSnapshot);
  const boundary={cutoff:input.plan.cutoff.number,cutoffHash:input.plan.cutoff.hash,
    publication:Number(publication.blockNumber),publicationHash:publication.blockHash};
  const count=await relay.carry(boundary,apply,history);
  if(apply) assert.equal(await relay.carry(boundary,false,history),0,'binding migration incomplete');
  return count;
}

// Only the local Anvil harness uses its own transport. A live execution
// independently rebuilds the prepared inputs, verifies finality on both
// readers, and migrates the private relay state while issuance is held.
export async function runPublishedSuccession({settings,prepared,receipt,port,submit,head,log}) {
  const inputs=await changeoverSources(settings);
  const {prior,artifacts}=inputs;
  assert.equal(receipt.transactionHash,settings.retirementHash);
  assert.equal(typeof submit,'function');
  assert.equal(typeof head,'function');
  assert.notEqual(settings.gasPayer.toLowerCase(),prior.deployer.toLowerCase());
  const live=await rebuildRetired({port,receipt,inputs,nonce:prepared.input.plan.nonce,log});
  assert.equal(live.input.plan.digest,prepared.input.plan.digest,'plan changed');
  const {input,cutoff}=live;
  const relay=await relayEvidence(settings,input.ownerSnapshot);
  const expected=input.ownerSnapshot.state.bindings.length;
  await relay.verify({kernel:input.plan.addresses.ProvianRecourseKernel.toLowerCase(),cutoffHash:cutoff.blockHash});
  return runPVT11({input,cutoff,artifacts,port,submit,head,gasPayer:settings.gasPayer,log,
    beforeResume:async publication=>{
      const at=Number(publication.blockNumber);
      assert(Number.isSafeInteger(at) && at>cutoff.block);
      while((await port.finalizedBlock()).number<at) {
        assert.equal(await port.blockHash(at),publication.blockHash,'publication reorg');
        await new Promise(resolve=>setTimeout(resolve,12000));
      }
      assert.equal(await port.blockHash(at),publication.blockHash);
      const args={settings,input,publication,history:live.history};
      const count=await migratePublishedBindings(args);
      assert(count===0 || count===expected,'incomplete opening binding cohort');
      assert.equal(await migratePublishedBindings({...args,apply:true}),count);
      assert.equal(await port.blockHash(at),publication.blockHash);
      assert.equal(await port.blockHash(cutoff.block),cutoff.blockHash);
      log?.('Verified carried address records',count);
    }});
}

if (process.argv[1] && realpathSync(process.argv[1])===fileURLToPath(import.meta.url)) {
  const [mode,path]=process.argv.slice(2);
  assert(['rehearse','prepare-retirement','prepare-imports'].includes(mode) && path,
    'pvt11-changeover.mjs rehearse|prepare-retirement|prepare-imports PRIVATE_SETTINGS');
  const settings=read(path);
  const inputs=await changeoverSources(settings);
  const port=snapshotRpcPort([process.env.BASE_RPC_URL,process.env.BASE_RPC_URL_SECONDARY]);
  const save=value=>{
    const directory=realpathSync(settings.directory);
    assert(!directory.startsWith(realpathSync(root)+'/'));
    writeFileSync(resolve(directory,mode+'.json'),JSON.stringify(value),{mode:0o600,flag:'wx'});
  };
  const {prior}=inputs;
  if(mode==='rehearse'){
    const block=settings.forkBlock, past=await verifiedHistory(port,prior,block,await port.blockHash(block));
    console.log(await rehearsePVT11({archive:port,inputs,portNumber:settings.port,holder:settings.holder,past,save,log:console.log,fundEscrow:settings.fundEscrow===true}));
  }else if(mode==='prepare-retirement'){
    const {number,hash}=await port.finalizedBlock();
    const v1=await readV1(port,hash);
    const [admin]=hold.decodeFunctionResult('BOOTSTRAP_ADMIN',await port.call(v1.targets[0],hold.encodeFunctionData('BOOTSTRAP_ADMIN'),hash));
    assert.equal(admin.toLowerCase(),prior.deployer.toLowerCase());
    assert.equal(v1.authority.toLowerCase(),prior.pointerAuthority.toLowerCase());
    assert.notEqual(settings.gasPayer.toLowerCase(),admin.toLowerCase());
    const inventory=await verifyBeforeRetirement({inputs,port,settings,block:number,blockHash:hash,v1});
    save({number,hash,inventory,...retirementSteps(v1,admin.toLowerCase(),inputs.artifacts.ProvianRetiredRole,settings.gasPayer)});
  }else{
    const agree=async(method,args)=>{
      const [a,b]=await Promise.all(port.rpcs.map(r=>r.request(method,args)));
      assert.deepEqual(a,b);return a;
    };
    const receipts=await Promise.all(port.rpcs.map(r=>r.request('eth_getTransactionReceipt',[settings.retirementHash])));
    const [receipt,other]=receipts;
    for(const field of ['blockHash','blockNumber','transactionHash','status'])assert.equal(receipt[field],other[field]);
    assert.equal(receipt.transactionHash,settings.retirementHash);
    const nonce=Number(await agree('eth_getTransactionCount',[prior.deployer,'latest']));
    assert.equal(nonce,Number(await agree('eth_getTransactionCount',[prior.deployer,'pending'])));
    const prepared=await prepareRetired({port,receipt,inputs,nonce,log:console.log});
    await (await relayEvidence(settings,prepared.input.ownerSnapshot)).verify();
    save(prepared);
  }
}
