import { AbiCoder, Interface, ZeroAddress, ZeroHash, getAddress, getCreate2Address, keccak256, toUtf8Bytes } from 'ethers';
import { POINTER_CREATE2_FACTORY } from './permanent-pointer-plan.mjs';

// These pins are retirement evidence only. Never use them to resolve a live payment.
export const V1 = Object.freeze({
  pointer: '0x619eae740ce56c5a8edbb2b047e58369281ddad7',
  runtimeHash: '0x2648893ab83577f448cee74590d37439ffb8f8e6703ef6c72c176d9b50a4f0a7',
  manifest: '0xde8ff7473a7f2160cfdf6ed84ac6a8d68e4b7822f5d19486d2d303f1ba558975',
});
const pointer = new Interface([
  'function publish(uint256,address[10],bytes32[10])',
  'function current() view returns(uint256,bytes32,address[10],bytes32[10])',
  'function retired(address) view returns(bool)',
  'function authority() view returns(address)',
  'event DeploymentChanged(uint256 indexed revision,bytes32 indexed manifestHash,address[10] components,bytes32[10] runtimeHashes)',
]);
const hashManifest = (revision, targets, hashes) => keccak256(AbiCoder.defaultAbiCoder().encode(
  ['uint256','address','uint256','address[10]','bytes32[10]'], [8453,V1.pointer,revision,targets,hashes]));
function check(ok, reason) { if (!ok) throw Error('pvt10_retirement_' + reason); }

// V1 cannot publish an empty set. Every occupied role is replaced with its own
// inert, unconditional revert. This requires no addresses from a future snapshot.
export function retirementManifest(markerArtifact) {
  const init = markerArtifact.bytecode.object;
  const runtime = markerArtifact.deployedBytecode.object;
  check(/^0x[0-9a-f]+$/i.test(init) && /^0x[0-9a-f]+$/i.test(runtime), 'marker');
  const targets = [], hashes = [], creations = [];
  for (let i = 0; i < 10; i++) {
    if (i === 2) { targets.push(ZeroAddress); hashes.push(ZeroHash); continue; }
    const salt = keccak256(toUtf8Bytes('Provian V1 retired role ' + i));
    const address = getCreate2Address(POINTER_CREATE2_FACTORY, salt, keccak256(init));
    targets.push(address);
    hashes.push(keccak256(runtime));
    creations.push({label:'retire:marker:' + i, to:POINTER_CREATE2_FACTORY, value:'0',
      data:salt + init.slice(2), address, runtimeHash:keccak256(runtime)});
  }
  return { creations, targets, hashes, manifest:hashManifest(2, targets, hashes),
    call:{ label:'retire:publish', to:V1.pointer, value:'0', data:pointer.encodeFunctionData('publish',[1,targets,hashes]) } };
}

export async function readV1(port, blockHash) {
  check(keccak256(await port.code(V1.pointer,blockHash)) === V1.runtimeHash, 'pointer_code');
  const read = async (method,args=[]) => pointer.decodeFunctionResult(method,
    await port.call(V1.pointer,pointer.encodeFunctionData(method,args),blockHash));
  const [revision,manifest,targets,hashes] = await read('current');
  check(hashManifest(revision,targets,hashes) === manifest, 'manifest');
  for (const [i,target] of targets.entries()) {
    if (i === 2 && target === ZeroAddress && hashes[i] === ZeroHash) continue;
    const code = await port.code(target,blockHash);
    check(code !== '0x' && keccak256(code) === hashes[i] && !(await read('retired',[target]))[0], 'component');
  }
  return {revision,manifest,targets,hashes,authority:getAddress((await read('authority'))[0])};
}

// The hash account can consume its signature even when the inner call fails.
// A successful receipt alone is insufficient. Prove both sides of the boundary.
export async function retirementCheckpoint(port, receipt, markerArtifact) {
  const block = Number(receipt.blockNumber), blockHash = receipt.blockHash;
  check(Number.isSafeInteger(block) && block > 1 && Number(receipt.status) === 1
    && await port.blockHash(block) === blockHash, 'receipt');
  const before = await readV1(port,await port.blockHash(block-1));
  check(before.revision === 1n && before.manifest === V1.manifest, 'predecessor');
  const expected = retirementManifest(markerArtifact);
  const events = receipt.logs.filter(l=>l.address.toLowerCase()===V1.pointer && !l.removed)
    .map(l=>pointer.parseLog(l)).filter(e=>e?.name==='DeploymentChanged');
  check(events.length===1 && events[0].args[0]===2n && events[0].args[1]===expected.manifest,'event');
  const after = await readV1(port,blockHash);
  check(after.revision===2n && after.manifest===expected.manifest && after.authority===before.authority,'successor');
  for(const target of before.targets) {
    if(target === ZeroAddress) continue;
    const data = await port.call(V1.pointer,pointer.encodeFunctionData('retired',[target]),blockHash);
    check(pointer.decodeFunctionResult('retired',data)[0] === true,'not_retired');
  }
  check(await port.blockHash(block)===blockHash,'reorg');
  return {block,blockHash,predecessor:before.targets[0].toLowerCase(),pool:before.targets[8].toLowerCase(),
    authority:before.authority.toLowerCase(),manifest:after.manifest};
}
