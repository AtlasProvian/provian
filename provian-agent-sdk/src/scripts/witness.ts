import fs from 'fs';
import { inspectPid, witnessHealth } from './witness-health';
import { loadCredentials } from './credentials';
import { configureProgram, readPrograms } from '../observer/program-witness';
import { witnessSetupLines } from '../witness-setup';
import { isDirectCliEntry } from './cli-entry';
export async function runWitnessCli(args = process.argv.slice(2)): Promise<void> {
  if (args[0] === 'health') { console.log(JSON.stringify(witnessHealth(), null, 2)); return; }
  if (args[0] === 'inspect' && args.length === 3 && args[1] === '--pid') {
    console.log(JSON.stringify(await inspectPid(args[2]), null, 2)); return;
  }
  if (args[0] === 'schema') {
    console.log(JSON.stringify({ program: 'your-program', processNames: ['your-executable'], scriptPaths: ['/absolute/script-or-package'], lane: 'transcript', session: {
      root: '/absolute/session-store', maxDepth: 5, suffix: '.jsonl', timestamp: 'timestamp', responseId:'response_id', atomicResponses:true, responseParts:'content.*',
      rules: [ { kind: 'model_response', where: [{path:'kind',equals:'assistant_response'}] },
        { kind: 'tool_call', at: 'content.*', where:[{path:'type',equals:'tool_call'}], name: 'name', id: 'id', input: 'arguments' },
        { kind: 'tool_result', where: [{path:'kind',equals:'result'}], id: 'call_id', text:'text' },
        { kind: 'ignore', at:'content.*', where:[{path:'type',equals:'text'}], text:'text' } ]
    } }, null, 2)); return;
  }
  if (args[0] === 'instructions' || args[0] === undefined) { console.log(witnessSetupLines().join('\n')); return; }
  if (args[0] === 'status') {
    const health = witnessHealth().filter(row => row.reader === 'registered');
    console.log(JSON.stringify(readPrograms().map(p => ({program:p.program,lane:p.lane,setupAtMs:p.setupAtMs,setup_complete:!!p.readyAtMs,first_tool_response_at_ms:p.readyAtMs??null, recognition:health.find(row => row.program === p.program)})), null, 2)); return; }
  if (args[0] !== 'configure') throw new Error('Use witness configure --description <local-json-file>, instructions, schema, status, health or inspect --pid <PID>');
  if (!loadCredentials()) throw new Error('Register this computer first: tool-call witnesses run on a registered device');
  const pos = args.indexOf('--description'); if (pos < 0 || !args[pos+1]) throw new Error('A local description JSON file is required');
  const result = configureProgram(JSON.parse(fs.readFileSync(args[pos+1], 'utf8')) as unknown);
  console.log(JSON.stringify({program:result.program.program,lane:result.program.lane,validated_records:result.records,validated_tool_calls:result.calls,validated_turns:result.turns,stored:'machine-only',setup_complete:!!result.program.readyAtMs,next:result.program.readyAtMs?'Keep the observer running':'Perform a real tool turn, then check witness status' }));
}
if (isDirectCliEntry(module)) void runWitnessCli().catch(e => { console.error(e.message); process.exitCode=1; });
