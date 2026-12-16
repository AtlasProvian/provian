import { test, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { AbiCoder, Interface, ZeroAddress, keccak256, sha256, toUtf8Bytes } from 'ethers';
import {
  PVT11_CREATION_ORDER,
  PVT11_POINTER_COMPONENTS,
  buildPVT11SuccessionPlan,
  finalizePVT11PointerCalls,
  pointerV2DeploymentPlan,
  intrinsicCalldataGas,
} from './pvt11-succession.mjs';
import { LEGACY_INSTITUTIONS } from './institution-snapshot.mjs';
import { poolRecordTypes, poolStateLeaf } from './pool-snapshot.mjs';
import { V1 } from './pvt10-retirement.mjs';
import { balanceLeaf, historyLeaf, merkle, verifyProof } from './snapshot.mjs';
import { BASE_TRANSACTION_GAS_LIMIT } from './transaction-gas-limit.mjs';

const addr = n => '0x' + n.toString(16).padStart(40, '0');
const hash = n => '0x' + n.toString(16).padStart(64, '0');
const digest = o => sha256(toUtf8Bytes(JSON.stringify(o)));

const settler = {chain_id:8453,constructor_args:{usdc:addr(101),pvt:addr(100),operator:addr(501),
  feeRecipient:addr(502),permit2Proxy:addr(503)}};
const leaf=historyLeaf(addr(100),70909120,0,hash(22),1);
const monetaryHistory={ historyRoot:leaf,historyCount:1,
  history:[{type:'entry',kind:0,key:hash(22),value:'1',leaf,proof:[]}] };
function poolHistory(rule,balance) {
  const ruleHash=sha256(toUtf8Bytes('Provian Recourse Pool membership rule\n' + JSON.stringify(rule) + '\n'));
  const entries=[[0,balance],[0,[0,rule.participationBurnAtomic,rule.noEarningsContributionAtomic,rule.earningsBps,ruleHash]]]
    .map((values,kind)=>({kind,data:AbiCoder.defaultAbiCoder().encode(poolRecordTypes[kind],values)}));
  const tree=merkle(entries.map(e=>poolStateLeaf(addr(9),70909120,e.kind,e.data)));
  return {pool:addr(9),kernel:addr(100),block:70909120,blockHash:hash(70909120),balance:String(balance),root:tree.root,
    entries:entries.map((e,i)=>({...e,proof:tree.proofs[i]}))};
}
function loadArtifacts() {
  const names = [
    ...PVT11_CREATION_ORDER,
    'ProvianProtocolPointerV2',
    'ProvianHashAccount',
  ];
  return Object.fromEntries(
    names.map(name => [
      name,
      JSON.parse(readFileSync(new URL(`../../contracts/out-pvt11/${name}.sol/${name}.json`, import.meta.url), 'utf8')),
    ]),
  );
}

test('PVT 11 Pointer V2 deterministic CREATE2 deployment and 18-contract succession plan stay under Base gas bounds', () => {
  const artifacts = loadArtifacts();
  const pointerAuthority = '0xC3A324bc79E99FF9a079d1462B056C28Da04c936';
  const pointerPlan = pointerV2DeploymentPlan(pointerAuthority, artifacts.ProvianProtocolPointerV2);
  expect(pointerPlan.pointer).toMatch(/^0x[0-9a-f]{40}$/);
  expect(pointerPlan.pointerRuntimeHash).toMatch(/^0x[0-9a-f]{64}$/);
  expect(intrinsicCalldataGas(pointerPlan.transaction.data)).toBeLessThan(BASE_TRANSACTION_GAS_LIMIT);

  const contracts = {
    ...Object.fromEntries(Object.keys(LEGACY_INSTITUTIONS).map((k, i) => [k, { address: addr(i + 1) }])),
    recoursePool: { address: addr(9) },
  };
  const deployment = {
    contracts,
    wiring: {
      pvt: addr(100),
      usdc: addr(101),
      admin: addr(102),
      feeWallet: addr(103),
      provianTechWallet: addr(103),
      executor: addr(102),
    },
  };
  const rule = {
    schema: 'provian-recourse-membership/v1',
    chainId: 8453,
    pointer: V1.pointer,
    firstMonth: 0,
    participationBurnAtomic: '100000000000000000000',
    noEarningsContributionAtomic: '100000000000000000000',
    earningsBps: 100,
  };
  const signedRule = {
    rule,
    ruleHash: sha256(toUtf8Bytes('Provian Recourse Pool membership rule\n' + JSON.stringify(rule) + '\n')),
  };

  const initialBalances = [
    { previousOwner: addr(111), destination: addr(111), amount: '700' },
    { previousOwner: contracts.bondPool.address, destination: addr(300), amount: '500' },
    { previousOwner: contracts.recoursePool.address, destination: addr(400), amount: '490' },
  ];
  const tree = merkle(initialBalances.map(r => balanceLeaf(addr(100), 70909120, r.previousOwner, r.destination, r.amount)));
  const value = p => p.baseType === 'tuple'
    ? Object.fromEntries(p.components.map(c => [c.name, value(c)]))
    : p.baseType === 'array' ? [] : p.type === 'address' ? ZeroAddress : p.type === 'bool' ? false : p.type === 'bytes32' ? hash(0) : '0';
  const state = value(new Interface(artifacts.ProvianRecoveryHistory.abi).deploy.inputs[4]);
  state.administrativeHold = true;
  state.epochZeroStartsAt = '1790437560';
  state.genesisStartsAt = '1785715200';
  state.genesisEndsAt = '1798761600';
  state.lastOpenedEpoch = '11';
  state.mintRate = '1000000000000000000';
  state.agentFoundationBps = '50';
  state.genesisCap = '7500000000000000000000000';
  state.combinedCap = '10000000000000000000000000';
  state.provianTreasury = addr(103);
  state.foundationTreasury = addr(104);
  state.eligibilityVerifier = { verifier: addr(105), configurationId: hash(106), version: '1' };

  const snapshot = {
    format: 'provian-succession-snapshot',
    mode: 'ordinary',
    chainId: 8453,
    predecessor: addr(100),
    block: 70909120,
    blockHash: hash(70909120),
    supply: '1690',
    balanceRoot: tree.root,
    ...monetaryHistory,
    state,
    balances: initialBalances.map((r, i) => ({ ...r, proof: tree.proofs[i] })),
  };
  const institutions = {
    schema: 'provian.institution-snapshot.v1',
    block: 70909120,
    blockHash: hash(70909120),
    inventory: Object.entries(LEGACY_INSTITUTIONS).map(([key, name]) => ({ key, name, address: contracts[key].address, usdcBalance:"0",pvtBalance:key==="bondPool"?"500":"0" })),
    seedEscrows: [],
    seedBonds: [{
      agent: addr(500),
      amount: '500',
      autonomyLevel: 2,
      createdAt: '1789617949',
      lastRenewalAt: '1789617949',
      renewalDeadline: '1805169949',
      requiredAtPost: '500',
    }],
    seedBps: [{ param: '1', bps: '0' }, { param: '3', bps: '0' }],
  };
  institutions.digest = digest(institutions);

  const input = {
    snapshot,
    poolSnapshot: poolHistory(rule,490),
    feeSettler:settler,
    institutions,
    deployment,
    artifacts,
    pointerPlan,
    rule: signedRule,
    deployer: addr(202),
    nonce: 5,
    identityAttestor: addr(203),
    submitter: addr(204),
    batchApprover: addr(205),
    ownerSnapshot: {authorization:addr(207),block:70909120,blockHash:hash(70909120),kernel:addr(100),
      state:{bindings:[],changes:[],recoveries:[],intents:[],reversals:[]}},
    legacyRetirements: [{ address: addr(100), runtimeHash: hash(300) }],
  };
  expect(()=>buildPVT11SuccessionPlan({...input,poolSnapshot:null})).toThrow('pool_cutoff');
  expect(()=>buildPVT11SuccessionPlan({...input,poolSnapshot:{...input.poolSnapshot,block:1}})).toThrow('pool_cutoff');
  expect(()=>buildPVT11SuccessionPlan({...input,institutions:{...institutions,seedBonds:[]}})).toThrow('inventory_digest');
  expect(()=>buildPVT11SuccessionPlan({...input,rule:{...signedRule,rule:{...rule,pointer:addr(999)}}})).toThrow('membership_domain');
  expect(()=>buildPVT11SuccessionPlan({...input,snapshot:{...snapshot,history:[]}})).toThrow('history_population');
  const plan=buildPVT11SuccessionPlan(input);
  expect(plan.historyBatches).toHaveLength(1);
  const args = name => AbiCoder.defaultAbiCoder().decode(new Interface(artifacts[name].abi).deploy.inputs,
    '0x'+plan.creations.find(c=>c.label==='deploy:'+name).data.slice(artifacts[name].bytecode.object.length));
  expect(args('ProvianRecoveryHistory')[5]).toBe(false);
  expect(args('ProvianX402FeeSettler')[4].toLowerCase()).toBe(plan.addresses.ProvianRecourseKernel);

  expect(plan.creations).toHaveLength(18);
  expect(PVT11_POINTER_COMPONENTS).toHaveLength(13);
  expect(plan.components).toHaveLength(13);
  expect(plan.componentRuntimeHashes).toHaveLength(13);

  // Validate priorRegistry and priorSlot10 constructors
  const regIface = new Interface(artifacts.ProvianOwnershipRegistry.abi);
  const regCreation = plan.creations.find(c => c.label === 'deploy:ProvianOwnershipRegistry');
  const regArgs = AbiCoder.defaultAbiCoder().decode(regIface.deploy.inputs, '0x' + regCreation.data.slice(artifacts.ProvianOwnershipRegistry.bytecode.object.length));
  expect(regArgs[3].toLowerCase()).toBe(plan.addresses.ProvianOwnerSnapshot);

  const authIface = new Interface(artifacts.ProvianRestorationAuthorization.abi);
  const authCreation = plan.creations.find(c => c.label === 'deploy:ProvianRestorationAuthorization');
  const authArgs = AbiCoder.defaultAbiCoder().decode(authIface.deploy.inputs, '0x' + authCreation.data.slice(artifacts.ProvianRestorationAuthorization.bytecode.object.length));
  expect(authArgs[7].toLowerCase()).toBe(plan.addresses.ProvianOwnerSnapshot);

  // Custody remaps include both bondPool AND recoursePool while human/agent stays 1:1
  expect(plan.snapshot.balances[0].destination).toBe(addr(111));
  expect(plan.snapshot.balances[1].destination).toBe(plan.addresses.ProvianRecourseBondPool);
  expect(plan.snapshot.balances[2].destination).toBe(plan.addresses.ProvianMemberRecoursePool);
  for (const r of plan.snapshot.balances) expect(verifyProof(r.leaf, r.proof, plan.snapshot.balanceRoot)).toBe(true);

  expect(plan.retireAfterImport).toEqual([plan.addresses.ProvianSuccessionImporter]);
  expect(plan.runtimeHashesFinalized).toBe(false);
  expect(plan.activation.label).toBe('ProvianRecourseKernel:resumeFromAdministrativeHold');
});

test('finalizePVT11PointerCalls patches live codehashes into pointer publication calldata', async () => {
  const artifacts = loadArtifacts();
  const pointerAuthority = '0xC3A324bc79E99FF9a079d1462B056C28Da04c936';
  const pointerPlan = pointerV2DeploymentPlan(pointerAuthority, artifacts.ProvianProtocolPointerV2);
  const contracts = {
    ...Object.fromEntries(Object.keys(LEGACY_INSTITUTIONS).map((k, i) => [k, { address: addr(i + 1) }])),
    recoursePool: { address: addr(9) },
  };
  const rule = {
    schema: 'provian-recourse-membership/v1',
    chainId: 8453,
    pointer: V1.pointer,
    firstMonth: 0,
    participationBurnAtomic: '100000000000000000000',
    noEarningsContributionAtomic: '100000000000000000000',
    earningsBps: 100,
  };
  const value = p => p.baseType === 'tuple'
    ? Object.fromEntries(p.components.map(c => [c.name, value(c)]))
    : p.baseType === 'array' ? [] : p.type === 'address' ? ZeroAddress : p.type === 'bool' ? false : p.type === 'bytes32' ? hash(0) : '0';
  const state = value(new Interface(artifacts.ProvianRecoveryHistory.abi).deploy.inputs[4]);
  state.administrativeHold = true;
  state.epochZeroStartsAt = '1790437560';
  state.genesisStartsAt = '1785715200';
  state.genesisEndsAt = '1798761600';
  state.lastOpenedEpoch = '11';
  state.mintRate = '1000000000000000000';
  state.agentFoundationBps = '50';
  state.genesisCap = '7500000000000000000000000';
  state.combinedCap = '10000000000000000000000000';
  state.provianTreasury = addr(103);
  state.foundationTreasury = addr(104);
  state.eligibilityVerifier = { verifier: addr(105), configurationId: hash(106), version: '1' };
  const initialBalances = [{ previousOwner: addr(111), destination: addr(111), amount: '700' }];
  const tree = merkle(initialBalances.map(r => balanceLeaf(addr(100), 70909120, r.previousOwner, r.destination, r.amount)));
  const institutions = {
    schema: 'provian.institution-snapshot.v1',
    block: 70909120,
    blockHash: hash(70909120),
    inventory: Object.entries(LEGACY_INSTITUTIONS).map(([key, name]) => ({ key, name, address: contracts[key].address, usdcBalance:"0",pvtBalance:"0" })),
    seedEscrows: [],
    seedBonds: [],
    seedBps: [{ param: '1', bps: '0' }, { param: '3', bps: '0' }],
  };
  institutions.digest = digest(institutions);
  const plan = buildPVT11SuccessionPlan({
    snapshot: {
      format: 'provian-succession-snapshot',
      mode: 'ordinary',
      chainId: 8453,
      predecessor: addr(100),
      block: 70909120,
      blockHash: hash(70909120),
      supply: '700',
      balanceRoot: tree.root,
      ...monetaryHistory,
      state,
      balances: initialBalances.map((r, i) => ({ ...r, proof: tree.proofs[i] })),
    },
    poolSnapshot: poolHistory(rule,0),
    feeSettler:settler,
    institutions,
    deployment: { contracts, wiring: { pvt: addr(100), usdc: addr(101), admin: addr(102), feeWallet: addr(103), provianTechWallet: addr(103), executor: addr(102) } },
    artifacts,
    pointerPlan,
    rule: { rule, ruleHash: sha256(toUtf8Bytes('Provian Recourse Pool membership rule\n' + JSON.stringify(rule) + '\n')) },
    deployer: addr(202),
    nonce: 5,
    identityAttestor: addr(203),
    submitter: addr(204),
    batchApprover: addr(205),
    ownerSnapshot: {authorization:addr(207),block:70909120,blockHash:hash(70909120),kernel:addr(100),
      state:{bindings:[],changes:[],recoveries:[],intents:[],reversals:[]}},
    legacyRetirements: [{ address: addr(100), runtimeHash: hash(300) }],
  });

  const liveMap = Object.fromEntries(
    [...plan.components.filter(a => a !== ZeroAddress), plan.addresses.ProvianSuccessionImporter]
      .map((a, idx) => [a, hash(900 + idx)]),
  );
  const finalized = await finalizePVT11PointerCalls(plan, liveMap, artifacts.ProvianProtocolPointerV2);
  expect(finalized.runtimeHashesFinalized).toBe(true);
  const pointerIface = new Interface(artifacts.ProvianProtocolPointerV2.abi);
  const [, publishedComps, publishedHashes] = pointerIface.decodeFunctionData('publish', finalized.publishCall.data);
  expect(publishedComps.map(x => x.toLowerCase())).toEqual(plan.components);
  expect(publishedHashes[0].toLowerCase()).toBe(hash(900));
  expect(publishedHashes[2]).toBe(hash(0));
  const [, retiredHashes] = pointerIface.decodeFunctionData('registerLegacyRetirements', finalized.registerRetirementsCall.data);
  expect(retiredHashes[1].toLowerCase()).toBe(liveMap[plan.addresses.ProvianSuccessionImporter]);
});
