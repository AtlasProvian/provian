#!/usr/bin/env -S tsx
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFileSync, realpathSync, statSync, writeFileSync, mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { formatEther, keccak256 } from 'ethers';
import { scriptDb } from '../../provian-backend/scripts/lib/script-db.ts';
import { changeoverSignerLoader } from './first-changeover-cli.mjs';
import { onePasswordAuthorityVault } from './hash-authority-vault.mjs';
import { snapshotRpcPort } from './snapshot-cli.mjs';
import { openChangeoverArtifacts } from './changeover-artifacts.mjs';
import { executeSuccession } from './pvt11-live.mjs';

const exec=promisify(execFile);
const read=file=>JSON.parse(readFileSync(file,'utf8'));
const describe={
  retirement:'Retire PVT 10 on the permanent V1 pointer. The execution block becomes the permanent snapshot. Old clients will refuse PVT 10.',
  legacy:'Register the legacy addresses and consumed importer as retired on Pointer V2.',
  publication:'Publish the PVT 11 authority set at revision 1 on Pointer V2. Issuance stays held for the binding check.',
};
const show=async(message,button,review)=>{
  const script=`on run argv
    activate
    set answer to display dialog (item 1 of argv) with title "Provian • Base mainnet 8453" buttons {"Cancel", "Review calls", (item 2 of argv)} default button "Cancel" cancel button "Cancel"
    return button returned of answer
  end run`;
  for(;;){
    const {stdout}=await exec('/usr/bin/osascript',['-e',script,'--',message,button]);
    if(stdout.trim()===button)return;
    assert.equal(stdout.trim(),'Review calls');
    await exec('/usr/bin/open',['-a','TextEdit',review]);
  }
};
export function clickApprovals(directory){
  const review=(key,lines)=>{
    const path=join(mkdtempSync(join(directory,'review-')),key+'.txt');
    writeFileSync(path,lines.join('\n')+'\n',{flag:'wx',mode:0o600});
    return path;
  };
  return {
    approveHash:async({name,plan,digest})=>{
      const lines=[describe[name],'Hash authority '+plan.account,'Target '+plan.target,'Nonce '+plan.nonce,
        '0 ETH value. A separate gas sponsorship follows. The signature rotates the account key and can be executed by anyone once exposed.',
        'Intent '+digest];
      await show(lines.join('\n'),'Sign intent',review(name,[...lines,JSON.stringify(plan,null,2)]));
      return digest;
    },
    approve:async({calls,limits,stageDigest})=>{
      const senders=[...new Set(calls.map(c=>c.from))];
      const action=describe[calls[0].label]??(calls[0].label.startsWith('retire:marker:')?
        'Deploy nine inert markers, hold PVT 10 settlement and revoke its minter and batch approver.':
        calls[0].label.includes('resumeFromAdministrativeHold')?'Resume PVT 11 issuance.':
        'Deploy Pointer V2, the successor contracts and x402 settler. Import the snapshot and history, then arm settlement under hold.');
      const lines=[action,...senders.map(a=>calls.filter(c=>c.from===a).length+' calls from '+a),
        '0 ETH transferred. Shared fee reservation up to '+formatEther(limits.budgetWei)+' ETH including quoted data and operator fees. These two charges can change before inclusion.',
        'Maximum execution price '+limits.maxFeePerGas+' wei/gas. Tip up to '+limits.maxPriorityFeePerGas+' wei/gas.',
        'Call set '+stageDigest];
      const path=review('signatures',[...lines,'',...calls.map((c,i)=>[
        String(i+1),c.label,c.from,'→',c.to??'CREATE',c.address??'',c.nonce??'next nonce','calldata hash',keccak256(c.data)].join(' '))]);
      for(const sender of senders){
        const count=calls.filter(c=>c.from===sender).length;
        await show([...lines,'','Authorize only the listed signatures for '+sender+' and their broadcast?'].join('\n'),
          'Approve '+count,path);
      }
      return stageDigest;
    },
  };
}
if(process.argv[1] && realpathSync(process.argv[1])===fileURLToPath(import.meta.url)){
  try{
    const [path,flag,...extra]=process.argv.slice(2);
    assert(path && flag==='--execute' && !extra.length,'usage: pvt11-live-cli.mjs PRIVATE_SETTINGS --execute');
    process.umask(0o077);
    assert.equal(process.platform,'darwin');
    assert.equal(process.env.FIRESTORE_DATABASE_ID,'relay');
    assert.equal(process.env.GOOGLE_CLOUD_PROJECT,'provian-ai');
    const settings=read(path);
    const directory=realpathSync(settings.directory);
    assert(!(directory+'/').startsWith(realpathSync(fileURLToPath(new URL('../../',import.meta.url)))+'/'));
    assert.equal(statSync(directory).mode&0o077,0);
    const state=openChangeoverArtifacts(directory);
    const port=snapshotRpcPort([process.env.BASE_RPC_URL,process.env.BASE_RPC_URL_SECONDARY],{requestSpacingMs:200});
    const result=await executeSuccession({settings,state,port,db:scriptDb(),loadSigner:changeoverSignerLoader(settings,true),
      vault:onePasswordAuthorityVault(settings.authorityVault),...clickApprovals(directory),log:console.log});
    console.log('Activated',result.digest);
  }catch(e){
    // Never print raw requests, secret references or private state.
    for(let error=e;error;error=error.cause){
      console.error('Execution stopped',/^[a-zA-Z0-9_ :.-]{1,100}$/.test(error.message)?error.message:error.name,
        error.stack?.split('\n').find(x=>x.includes('/scripts/recourse/'))?.split('/scripts/recourse/')[1]?.slice(0,100));
    }
    process.exitCode=1;
  }
}
