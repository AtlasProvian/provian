import { readFileSync } from 'node:fs';
import { Interface, ZeroAddress, keccak256 } from 'ethers';
import assert from 'node:assert/strict';
import { buildSuccessionSnapshot } from './snapshot.mjs';
import { buildPoolSnapshot } from './pool-snapshot.mjs';
import { buildInstitutionSnapshot, LEGACY_INSTITUTIONS } from './institution-snapshot.mjs';
import { V1 } from './pvt10-retirement.mjs';
import { ownerSnapshotAt } from './pvt10-owner-snapshot.mjs';
import { pvt11Locations, pointerV2DeploymentPlan, buildPVT11SuccessionPlan } from './pvt11-succession.mjs';

const origins={
  ProvianOwnershipRegistry:57358348,ProvianRecoveryHistory:57358899,ProvianRestorationAuthorization:57359452,
  ProvianRecourseKernel:57360016,ProvianRecourseEligibilityVerifier:57360577,ProvianRecourseEscrow:57361133,
  ProvianPromiseV3:57368503,ProvianRecourseProjectPool:57369055,ProvianRecourseBondPool:57369619,
  ProvianRecourseCourt:57370172,ProvianMemberRecoursePool:57370724,ProvianSuccessionImporter:57371286,
};
const contracts={escrowV4:'ProvianRecourseEscrow',promiseV3:'ProvianPromiseV3',poolV3:'ProvianRecourseProjectPool',
  bondPool:'ProvianRecourseBondPool',courtV2:'ProvianRecourseCourt',recoursePool:'ProvianMemberRecoursePool'};
export async function preparePVT11({v1,cutoff,port,prior,configuration,previous,artifacts,nonce,rule,preflight=false,lossProofs={},log=()=>{}}){
  const {block,blockHash,predecessor:kernel,pool}=cutoff;
  assert(v1.manifest===V1.manifest&&v1.revision===1n&&v1.authority.toLowerCase()===cutoff.authority);
  assert.equal(prior.pointer.toLowerCase(),V1.pointer);
  for(const [i,a] of v1.targets.entries())assert.equal(prior.components[i].toLowerCase(),a.toLowerCase());
  const a=prior.addresses;
  const pointerPlan=pointerV2DeploymentPlan(v1.authority,artifacts.ProvianProtocolPointerV2);
  const deployment={contracts:{},wiring:{...configuration.deployment.wiring,pvt:kernel,epochClock:kernel,issuanceIndex:kernel}};
  const old={};
  for(const [k,n] of Object.entries(contracts)){
    deployment.contracts[k]={address:a[n],block:origins[n]};
    if(LEGACY_INSTITUTIONS[k])old[LEGACY_INSTITUTIONS[k]]=previous[n];
  }
  const {deployer,identityAttestor,submitter,batchApprover}=prior;
  const {destinations,addresses}=pvt11Locations(deployment,deployer,nonce);
  const legacyRetirements=[];
  const retired=new Set([V1.pointer,...v1.targets,...Object.values(a),prior.snapshot.state.eligibilityVerifier.verifier,prior.predecessor,
    ...Object.keys(LEGACY_INSTITUTIONS).map(k=>configuration.deployment.contracts[k].address)].map(x=>x.toLowerCase()));
  retired.delete(ZeroAddress);
  for(const entry of configuration.legacyTokens){
    if(await port.code(entry,blockHash)!=='0x')retired.add(entry.toLowerCase());
  }
  for(const address of retired){
    const code=await port.code(address,blockHash);
    assert(code!=='0x','legacy runtime '+address);
    legacyRetirements.push({address,runtimeHash:keccak256(code)});
  }
  const abi=new Interface(previous.ProvianRecourseKernel.abi);
  for(const [method,name] of [['registryOperator','ProvianOwnershipRegistry'],['ownerAuthorization','ProvianRestorationAuthorization'],['predecessorHistory','ProvianRecoveryHistory']]){
    const [address]=abi.decodeFunctionResult(method,await port.call(kernel,abi.encodeFunctionData(method),blockHash));
    assert.equal(address.toLowerCase(),a[name].toLowerCase());
  }
  const [admin]=abi.decodeFunctionResult('BOOTSTRAP_ADMIN',await port.call(kernel,abi.encodeFunctionData('BOOTSTRAP_ADMIN'),blockHash));
  assert.equal(admin.toLowerCase(),deployment.wiring.admin.toLowerCase());
  const settler=JSON.parse(readFileSync(new URL('../../contracts/deployments/base-x402-fee-settler.json',import.meta.url)));
  const routing=new Interface(artifacts.ProvianX402FeeSettler.abi);
  for (const [key,expected] of Object.entries(settler.constructor_args)) {
    const [value]=routing.decodeFunctionResult(key,await port.call(settler.address,routing.encodeFunctionData(key),blockHash));
    assert.equal(value.toLowerCase(),expected.toLowerCase(),'settler '+key);
  }
  log('Reading institution liabilities');
  const institutions=await buildInstitutionSnapshot({port,deployment,artifacts:old,block,blockHash,carryUnallocated:true});
  for(const r of institutions.inventory){
    const slot=v1.targets.findIndex(x=>x.toLowerCase()===r.address);
    assert(slot>0 && r.runtimeHash===v1.hashes[slot]);
  }
  log('Reading membership');
  const poolSnapshot=await buildPoolSnapshot({port,pool,kernel,block,blockHash,lossProofs,deploymentBlock:origins.ProvianMemberRecoursePool,expectedRuntimeHash:v1.hashes[8]});
  log('Checking owner state');
  const ownerSnapshot=await ownerSnapshotAt({port,block,blockHash,kernel,pool,registry:a.ProvianOwnershipRegistry,
    authorization:a.ProvianRestorationAuthorization,from:origins.ProvianOwnershipRegistry,artifacts:previous});
  const reserved=new Set([...retired,...Object.values(addresses),pointerPlan.pointer]);
  for(const b of ownerSnapshot.state.bindings)assert(!reserved.has(b.account.toLowerCase()),'reserved binding');
  assert.equal(ownerSnapshot.state.bindings.length,poolSnapshot.entries.filter(x=>x.kind===7).length);
  if(preflight){
    assert.equal(await port.blockHash(block),blockHash);
    return {institutions,ownerSnapshot,poolSnapshot};
  }
  log('Reconciling historical issuance');
  const snapshot=await buildSuccessionSnapshot({port,kernelAbi:previous.ProvianRecourseKernel.abi,predecessor:kernel,
    deploymentBlock:origins.ProvianRecourseKernel,block,blockHash,expectedRuntimeHash:v1.hashes[0],destinations,
    institutions:Object.keys(destinations),priorSnapshot:prior.snapshot});
  assert.equal(BigInt(snapshot.counts.claims),BigInt(snapshot.state.nextCursor));
  assert.equal(await port.blockHash(block),blockHash);
  log('Encoding transactions');
  const plan=buildPVT11SuccessionPlan({snapshot,poolSnapshot,institutions,deployment,artifacts,pointerPlan,rule,
    deployer,nonce,identityAttestor,submitter,batchApprover,ownerSnapshot,legacyRetirements});
  return {plan,ownerSnapshot,institutions,poolSnapshot,settler: settler.constructor_args};
}
