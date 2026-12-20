import { cliCommand, HOSTED_BUNDLE } from '../cli-command';
// On-demand local diagnostics. Project only recognition state. Never copy the
// command line, transcript, result or credentials into a notice or report.
import fs from 'fs';
import path from 'path';
import os from 'os';
import { programWitnessPath, readPrograms, runtimeScriptIndex } from '../observer/program-witness';
import { KNOWN_AI_TOOLS } from '../observer/ai-tools';
import { defaultProcessLister, type RunningProcess } from '../observer/running-programs';
import { stopSharedProcessTable } from '../observer/process-table';
import { ongoing, TOOL_WITNESS_IDLE_MS, type Recognition } from '../observer/transcript-health';

type Reader = 'registered' | 'built-in';
function localState(dir: string, name: string, field: string): Record<string, Recognition> {
  const file = path.join(dir, name);
  if (!fs.existsSync(file)) return {};
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'))[field] ?? {};
    if (typeof data === 'object' && !Array.isArray(data)) return data;
  } catch { /* Do not print a parser error with a fragment of a private record. */ }
  throw new Error('Local capture diagnostics unavailable. Keep the original observer state intact.');
}

export function witnessHealth(home = os.homedir(), now = Date.now()) {
  const dir = path.dirname(programWitnessPath(home));
  const custom = localState(dir, 'described-response-state.json', 'recognition');
  const standard = localState(dir, 'provider-session-state.json', 'toolWitness');
  function describe(program: string, reader: Reader, w?: Recognition) {
    const last = w?.lastMiss ?? w?.lastReadAt;
    const state = !w?.notRunning ? (w?.lastRecorded ? 'observed' : 'no_evidence')
      : last === undefined || now - last > TOOL_WITNESS_IDLE_MS ? 'inactive'
      : ongoing(w, now) ? 'recognition_gap' : 'awaiting_fresh_response';
    const guidance = state !== 'recognition_gap' ? undefined :
      'Check that this program is running on this computer. ' +
      (HOSTED_BUNDLE ? 'Check for a signed observer update with ' + cliCommand('update') + '. ' : 'Check the installed observer version. ') +
      (reader === 'registered'
        ? 'Compare its trusted installation with ' + cliCommand('witness inspect --pid <PID>') + '. If the entry changed, verify the publisher and resolved file independently. ' +
          'Keep the program, lane and session definition. Change only the exact scriptPaths in your local description. Confirm with ' + cliCommand('witness configure --description <file>') + '. Never allow an entire runtime or home directory. '
        : 'If the updated observer still misses this tool, report the tool name and version only. Do not register a second capture lane. ') +
      'Use the program normally and check ' + cliCommand('witness health') + ' again. Never resend old work.';
    return { program, reader, state, last_observed_ms: w?.lastRecorded ?? null,
      first_refusal_ms: w?.notRunningSince ?? null, reason: w?.notRunning ? 'program_not_running' : null, guidance };
  }
  return [
    ...readPrograms(programWitnessPath(home)).filter(p => p.lane === 'transcript')
      .map(p => describe(p.program, 'registered', custom['program:' + p.program])),
    ...KNOWN_AI_TOOLS.filter(t => Object.prototype.hasOwnProperty.call(standard, t.tool)).map(t => describe(t.tool, 'built-in', standard[t.tool])),
  ];
}

export function inspectEntry(p: RunningProcess) {
  if (!p.realExe || !path.isAbsolute(p.realExe)) throw new Error('Executable unavailable. No identity confirmed.');
  const i = runtimeScriptIndex(p.argv, path.basename(p.realExe));
  const arg = i === undefined ? undefined : p.argv[i];
  const file = arg && path.isAbsolute(arg) && fs.statSync(arg, { throwIfNoEntry: false })?.isFile() ? arg : null;
  return { executable: p.realExe, script: file, resolved_script: file && fs.realpathSync(file),
    note: 'Local observation only. No trust or registration has changed.' };
}

export async function inspectPid(value: string) {
  if (!/^[1-9][0-9]{0,9}$/.test(value)) throw new Error('Supply one local numeric process ID.');
  const list = defaultProcessLister();
  try {
    for (let n = 0; n < 30; n++) {
      const rows = list();
      if (rows) {
        const row = rows.find(p => p.pid === Number(value));
        if (row) return inspectEntry(row);
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  } finally { stopSharedProcessTable(); }
  throw new Error('Live process unavailable. No registration changed.');
}
