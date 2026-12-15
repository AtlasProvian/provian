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
import { balanceLeaf, merkle, verifyProof } from './snapshot.mjs';
import { BASE_TRANSACTION_GAS_LIMIT } from './transaction-gas-limit.mjs';

const addr = n => '0x' + n.toString(16).padStart(40, '0');
const hash = n => '0x' + n.toString(16).padStart(64, '0');
const digest = o => sha256(toUtf8Bytes(JSON.stringify(o)));

function loadArtifacts() {
  const names = [
    ...PVT11_CREATION_ORDER,
    'ProvianProtocolPointerV2',
    'ProvianHashAccount',
  ];
  return Object.fromEntries(
    names.map(name => [
      name,
      JSON.parse(readFileSync(new URL(`../../contracts/out/${name}.sol/${name}.json`, import.meta.url), 'utf8')),
    ]),
  );
}

test('PVT 11 Pointer V2 deterministic CREATE2 deployment and 16-contract succession plan stay under Base gas bounds', () => {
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
    pointer: addr(999),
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
    historyRoot: hash(22),
    historyCount: 15848,
    state,
    balances: initialBalances.map((r, i) => ({ ...r, proof: tree.proofs[i] })),
  };
  const institutions = {
    schema: 'provian.institution-snapshot.v1',
    block: 70909120,
    blockHash: hash(70909120),
    inventory: Object.entries(LEGACY_INSTITUTIONS).map(([key, name]) => ({ key, name, address: contracts[key].address })),
    seedEscrows: [],
    seedBonds: [{
      agent: addr(500),
      amount: '750000000000000000001',
      autonomyLevel: 2,
      createdAt: '1789617949',
      lastRenewalAt: '1789617949',
      renewalDeadline: '1805169949',
      requiredAtPost: '750000000000000000000',
    }],
    seedBps: [{ param: '1', bps: '0' }, { param: '3', bps: '0' }],
  };
  institutions.digest = digest(institutions);

  const plan = buildPVT11SuccessionPlan({
    snapshot,
    poolSnapshot: { pool: addr(9), block: 70909120, root: hash(88), entries: [{ kind: 0, data: '0x00', proof: [] }] },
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
    priorRegistry: addr(206),
    priorOwnerAuthorization: addr(207),
    legacyRetirements: [{ address: addr(100), runtimeHash: hash(300) }],
  });

  expect(plan.creations).toHaveLength(16);
  expect(PVT11_POINTER_COMPONENTS).toHaveLength(13);
  expect(plan.components).toHaveLength(13);
  expect(plan.componentRuntimeHashes).toHaveLength(13);

  // Validate priorRegistry and priorSlot10 constructors
  const regIface = new Interface(artifacts.ProvianOwnershipRegistry.abi);
  const regCreation = plan.creations.find(c => c.label === 'deploy:ProvianOwnershipRegistry');
  const regArgs = AbiCoder.defaultAbiCoder().decode(regIface.deploy.inputs, '0x' + regCreation.data.slice(artifacts.ProvianOwnershipRegistry.bytecode.object.length));
  expect(regArgs[3].toLowerCase()).toBe(addr(206));

  const authIface = new Interface(artifacts.ProvianRestorationAuthorization.abi);
  const authCreation = plan.creations.find(c => c.label === 'deploy:ProvianRestorationAuthorization');
  const authArgs = AbiCoder.defaultAbiCoder().decode(authIface.deploy.inputs, '0x' + authCreation.data.slice(artifacts.ProvianRestorationAuthorization.bytecode.object.length));
  expect(authArgs[7].toLowerCase()).toBe(addr(207));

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
    pointer: addr(999),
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
    inventory: Object.entries(LEGACY_INSTITUTIONS).map(([key, name]) => ({ key, name, address: contracts[key].address })),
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
      historyRoot: hash(22),
      historyCount: 1,
      state,
      balances: initialBalances.map((r, i) => ({ ...r, proof: tree.proofs[i] })),
    },
    poolSnapshot: null,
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
    priorRegistry: addr(206),
    priorOwnerAuthorization: addr(207),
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
