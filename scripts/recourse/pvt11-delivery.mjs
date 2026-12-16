import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';
import { Transaction, sha256, toUtf8Bytes, toQuantity } from 'ethers';
import { CHANGEOVER_STAGES, openChangeoverJournal } from '../../provian-backend/src/core/recourse/changeover-journal.ts';
import { openChangeoverFeeBudget } from '../../provian-backend/src/core/recourse/changeover-fees.ts';
import { changeoverRpcPort } from './changeover-rpc.mjs';
import { advanceChangeoverTransaction, validateChangeoverAttempt } from './changeover-transaction.mjs';

const digest = x => sha256(toUtf8Bytes(JSON.stringify(x)));
export const normalizeStep = (from, tx) => ({
  label:tx.label, from:from.toLowerCase(), ...(tx.to?{to:tx.to.toLowerCase()}:{}),
  data:tx.data.toLowerCase(), value:tx.value, ...(tx.address?{address:tx.address.toLowerCase()}:{}),
  ...(tx.nonce!==undefined?{nonce:tx.nonce}:{}),
});

export async function commonHead(port) {
  const heights=await Promise.all(port.rpcs.map(async r=>Number(await r.request('eth_blockNumber',[]))));
  const number=Math.min(...heights);
  assert(Number.isSafeInteger(number) && number>0 && Math.max(...heights)-number<=5,'inconsistent heads');
  return {number,hash:await port.blockHash(number)};
}
export async function checkedReceipt(readers, receipt) {
  const rows=await Promise.all(readers.map(r=>r.request('eth_getTransactionReceipt',[receipt.hash])));
  const fields=r=>[r.transactionHash,r.blockHash,r.blockNumber,r.gasUsed,r.status,r.contractAddress,
    r.logs.map(l=>[l.address,l.topics,l.data,l.logIndex,l.blockHash,l.transactionHash,Boolean(l.removed)])];
  assert.deepEqual(fields(rows[0]),fields(rows[1]));
  const r=rows[0];
  assert.equal(r.transactionHash,receipt.hash);
  assert.equal(r.blockHash,receipt.blockHash);
  assert.equal(r.blockNumber,toQuantity(receipt.blockNumber));
  assert.equal(r.status,'0x1');
  assert.equal(r.contractAddress?.toLowerCase()??null,receipt.contractAddress);
  assert(r.logs.every(l=>!l.removed && l.blockHash===r.blockHash && l.transactionHash===r.transactionHash));
  return r;
}

// Open a single ordered journal for the whole import. Each step waits for
// inclusion on both operators. The runner can read state between any two
// steps. No signer reservation is released until every receipt is final.
export async function openDelivery({db,port,steps,planDigest,fees,loadSigner,approve,validate,requireCompleted=false,log=()=>{}}) {
  const readers=port.rpcs;
  assert.equal(readers.length,2);
  assert(readers.every(r=>r.operatorId) && readers[0].operatorId!==readers[1].operatorId);
  assert.match(planDigest,/^0x[0-9a-f]{64}$/);
  const calls=steps.map(t=>normalizeStep(t.from,t));
  const stageDigest=digest({planDigest,steps:calls});
  const limits=structuredClone(fees);
  assert(/^[1-9][0-9]*$/.test(limits.budgetWei));
  const {maxFeePerGas,maxPriorityFeePerGas,maxGas}=limits;
  assert(maxFeePerGas>=maxPriorityFeePerGas && maxPriorityFeePerGas>0n && maxGas<=16777216n);
  await validate('opening');
  if(!requireCompleted)requireCompleted=(await db.collection(CHANGEOVER_STAGES).doc(stageDigest).get()).get('completed')===true;
  if(!requireCompleted)assert.equal(await approve({stageDigest,calls:structuredClone(calls),limits:structuredClone(limits)}),stageDigest);
  const store=await openChangeoverJournal(db,{steps:calls,planDigest,requireCompleted});
  try {
    assert.equal(store.stageDigest,stageDigest);
    const lease=()=>store.assertLease();
    const state=store.read();
    const budget=state.completed?null:await openChangeoverFeeBudget(db,{stageDigest,readers,assertLease:lease,approvedBudgetWei:limits.budgetWei});
    let cursor=0, busy=false;
    const check=async boundary=>{
      await lease();
      await validate(boundary,cursor);
      await lease();
    };
    const ports=new Map();
    for(const from of new Set(calls.map(c=>c.from))){
      const signer={getAddress:async()=>from,signTransaction:async tx=>{
        assert(!state.completed);
        const live=await loadSigner(from);
        assert.equal((await live.getAddress()).toLowerCase(),from);
        await check('sign');
        return live.signTransaction(tx);
      }};
      ports.set(from,changeoverRpcPort({rpcs:readers,signer,maxFeePerGas,maxPriorityFeePerGas,maxGas,
        assertLease:lease,assertExposure:check,assertBroadcast:()=>check('broadcast'),
        approveFee:async ({transaction,blockHash})=>{
          assert.equal(state.attempts[cursor].nonce,transaction.nonce);
          assert.equal(calls[cursor].from,from);
          await budget.reserve(cursor,from,transaction,blockHash);
        }}));
    }
    const submit=async(from,tx)=>{
      assert(!busy && cursor<calls.length,'unexpected submission');
      busy=true;
      const step=calls[cursor];
      assert.deepEqual(normalizeStep(from,tx),step);
      const rpc=ports.get(step.from),prior=state.attempts[cursor];
      if(prior?.raw){
        validateChangeoverAttempt(prior,step);
        const t=Transaction.from(prior.raw);
        assert(t.maxFeePerGas===maxFeePerGas && t.maxPriorityFeePerGas===maxPriorityFeePerGas && t.gasLimit<=maxGas);
      }
      let receipt;
      if(state.completed){
        receipt=await rpc.finalized(prior.raw);
      }else{
        await lease();
        const result=await advanceChangeoverTransaction({step,prior,port:rpc,persist:async attempt=>{
          state.attempts[cursor]=attempt;
          await store.persist(state);
        }});
        assert(result.status!=='reverted','transaction reverted');
        receipt=result.receipt;
        for(let n=0;!receipt && n<120;n++){
          if(n%10===0)await lease();
          receipt=await rpc.included(result.attempt.raw);
          if(!receipt)await delay(2000);
        }
      }
      assert(receipt?.status===1 && receipt.hash===state.attempts[cursor].hash,'unconfirmed transaction');
      const verified=await checkedReceipt(readers,receipt);
      if(!step.to)assert.equal(verified.contractAddress.toLowerCase(),step.address);
      log(cursor,step.label,receipt.hash,receipt.blockNumber);
      cursor++;busy=false;
      return verified;
    };
    const complete=async()=>{
      assert(!busy && cursor===calls.length,'incomplete delivery');
      if(state.completed)return;
      busy=true;
      await store.complete(async raw=>{
        const rpc=ports.get(Transaction.from(raw).from.toLowerCase());
        for(;;){
          const r=await rpc.finalized(raw);
          if(r)return r;
          await lease();
          await delay(12000);
        }
      });
    };
    return {submit,complete,release:()=>store.release()};
  }catch(e){await store.release();throw e;}
}
