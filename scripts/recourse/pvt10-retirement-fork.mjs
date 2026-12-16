import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Interface, ZeroAddress, keccak256, toQuantity } from 'ethers';
import { readV1, V1, retirementManifest, retirementCheckpoint } from './pvt10-retirement.mjs';
import { POINTER_CREATE2_FACTORY, POINTER_CREATE2_FACTORY_HASH } from './permanent-pointer-plan.mjs';

// Only local Anvil may sign or impersonate for this rehearsal.
export async function rehearseRetirement({portNumber, marker, holder, fundEscrow=false, afterRetirement}) {
  assert(Number.isInteger(portNumber) && portNumber > 0 && portNumber <= 65535);
  const rpc = async (method,params=[]) => {
    const reply = await fetch('http://127.0.0.1:'+portNumber, {redirect:'error',method:'POST',
      headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method,params})});
    const {result,error}=await reply.json();
    if(error) throw Error(method+': '+error.message);
    return result;
  };
  assert.match(await rpc('web3_clientVersion'),/anvil/i);
  assert.equal(await rpc('eth_chainId'),'0x2105');
  const fork=await rpc('anvil_nodeInfo');
  assert(fork.forkConfig?.forkBlockNumber);
  const checkpoint=await rpc('evm_snapshot');
  const byNumber=async n=>rpc('eth_getBlockByNumber',[toQuantity(n),false]);
  const tag=hash=>({blockHash:hash,requireCanonical:true});
  const port={
    code:(to,hash)=>rpc('eth_getCode',[to,tag(hash)]),
    blockHash:async n=>(await byNumber(n)).hash,
    call:(to,data,hash)=>rpc('eth_call',[{to,data},tag(hash)]),
  };
  const send=async (from,{to,data})=>{
    await rpc('anvil_impersonateAccount',[from]);
    await rpc('anvil_setBalance',[from,toQuantity(10n**19n)]);
    try {
      const id=await rpc('eth_sendTransaction',[{from,to,data,gas:'0xffffff'}]);
      let receipt;
      for(let attempt=0;attempt<200 && !receipt;attempt++) {
        receipt=await rpc('eth_getTransactionReceipt',[id]);
        if(!receipt) await new Promise(resolve=>setTimeout(resolve,100));
      }
      assert.equal(receipt?.status,'0x1', 'fork call failed '+data.slice(0,10));
      return receipt;
    } finally { await rpc('anvil_stopImpersonatingAccount',[from]); }
  };
  try {
    const base=await rpc('eth_getBlockByNumber',['latest',false]);
    await rpc('anvil_setBlockTimestampInterval',[1]);
    await rpc('evm_setNextBlockTimestamp',[Number(base.timestamp)+1]);
    const start=await port.blockHash(Number(await rpc('eth_blockNumber')));
    const v1=await readV1(port,start);
    assert.equal(v1.manifest,V1.manifest);
    assert.equal(keccak256(await port.code(POINTER_CREATE2_FACTORY,start)),POINTER_CREATE2_FACTORY_HASH);
    const [kernel,verifier]=v1.targets;
    const api=new Interface(['function BOOTSTRAP_ADMIN() view returns(address)','function placeAdministrativeHold()',
      'function revokeOperationalMinter()','function revokeBatchApprover()','function operationalMinter() view returns(address)',
      'function batchApprover() view returns(address)','function administrativeHold() view returns(bool)',
      'function balanceOf(address) view returns(uint256)','function transfer(address,uint256) returns(bool)',
      'function transferCurrent(address,uint256,uint256) returns(bool)','function protocolPointer() view returns(address)']);
    const read=async(to,name,hash,args=[])=>api.decodeFunctionResult(name,await port.call(to,api.encodeFunctionData(name,args),hash))[0];
    const admin=await read(kernel,'BOOTSTRAP_ADMIN',start);
    const plan=retirementManifest(marker);
    const [gasPayer,recipient]=await rpc('eth_accounts');
    const receipts=[];
    for(const tx of plan.creations) receipts.push(await send(gasPayer,tx));
    for(const [to,name] of [[kernel,'placeAdministrativeHold'],[kernel,'revokeOperationalMinter'],
      [verifier,'placeAdministrativeHold'],[verifier,'revokeBatchApprover']]) {
      receipts.push(await send(admin,{to,data:api.encodeFunctionData(name)}));
    }
    const before=await read(kernel,'balanceOf',start,[holder]);
    assert(before>1n);
    const move={to:kernel,data:api.encodeFunctionData('transfer',[recipient,1n])};
    await send(holder,move);
    // A regular escrow may be opened and funded after the holds.
    // Exercise this interleaving only inside the disposable Anvil snapshot.
    const extra=fundEscrow ? 10n**18n : 0n;
    if(fundEscrow) {
      const escrow=v1.targets[3], e=new Interface(['function createEscrow(bytes32,address,uint256,uint256,uint8)',
        'function fundEscrow(bytes32,bool)','function approveCurrent(address,uint256,uint256) returns(bool)']);
      const eid=keccak256(base.hash);
      assert.equal(await read(kernel,'administrativeHold',await port.blockHash(Number(await rpc('eth_blockNumber')))),true);
      assert(before>=extra+2n);
      await send(holder,{to:kernel,data:e.encodeFunctionData('approveCurrent',[escrow,extra,1])});
      await send(holder,{to:escrow,data:e.encodeFunctionData('createEscrow',[eid,recipient,extra,Number(base.timestamp)+3600,1])});
      await send(holder,{to:escrow,data:e.encodeFunctionData('fundEscrow',[eid,false])});
    }
    const retirement=await send(v1.authority,plan.call);
    receipts.push(retirement);
    const cutoff=await retirementCheckpoint(port,retirement,marker);
    for(const [to,name] of [[kernel,'operationalMinter'],[verifier,'batchApprover']]) {
      assert.equal(await read(to,name,cutoff.blockHash),ZeroAddress);
      assert.equal(await read(to,'administrativeHold',cutoff.blockHash),true);
    }
    await assert.rejects(read(plan.targets[0],'protocolPointer',cutoff.blockHash),/revert/i);
    await assert.rejects(rpc('eth_call',[{from:holder,to:kernel,data:api.encodeFunctionData('transferCurrent',[recipient,1,1])},'latest']),/revert/i);
    const later=await send(holder,move);
    assert.equal(await read(kernel,'balanceOf',later.blockHash,[holder]),before-2n-extra);
    assert.equal(await read(kernel,'balanceOf',cutoff.blockHash,[holder]),before-1n-extra);
    if(afterRetirement) await afterRetirement({port,send,cutoff,v1,admin,gasPayer,rpc});
    return {cutoff,guardedTransfer:'refused',rawTransfer:'succeeded',snapshotDelta:String(-1n-extra),laterDelta:String(-2n-extra),
      maxGas:Math.max(...receipts.map(r=>Number(r.gasUsed)))};
  } finally { assert(await rpc('evm_revert',[checkpoint])); }
}
if (process.argv[1]?.endsWith('/pvt10-retirement-fork.mjs')) {
  const marker=JSON.parse(readFileSync(process.argv[3] ?? 'contracts/out/ProvianRetiredRole.sol/ProvianRetiredRole.json','utf8'));
  console.log(JSON.stringify(await rehearseRetirement({portNumber:Number(process.argv[2]),marker,holder:process.argv[4]})));
}
