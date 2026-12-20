import { defaultSessionRoots, programDirNames } from '../observer/plugins/transcript/ProviderSessionPlugin';
import { hash } from '../observer/program-witness';
import { measureEntry } from '../observer/entry-continuity';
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
    const format = w?.formatSince !== undefined;
    const state = format ? 'format_gap' : !w?.notRunning ? (w?.lastRecorded ? 'observed' : 'no_evidence')
      : last === undefined || now - last > TOOL_WITNESS_IDLE_MS ? 'inactive'
      : ongoing(w, now) ? 'recognition_gap' : 'awaiting_fresh_response';
    const guidance = format ? 'The registered session format or store is unreadable, or recovery still needs fresh evidence. Check the original local store and its current structure. Update the description, keeping the program and lane. Run ' +
      cliCommand('witness configure --description <file> --pid <PID>') + ' after review. Confirm with a fresh recorded response. Never replay old sessions.' :
      state !== 'recognition_gap' ? undefined :
      'Check that this program is running on this computer. ' +
      (HOSTED_BUNDLE ? 'Check for a signed observer update with ' + cliCommand('update') + '. ' : 'Check the installed observer version. ') +
      (reader === 'registered'
        ? 'Compare its trusted installation with ' + cliCommand('witness inspect --pid <PID>') + '. If the entry changed, verify the publisher and resolved file independently. ' +
          'Keep the program, lane and session definition. Check the exact scriptPaths in your local description. Confirm with ' + cliCommand('witness configure --description <file> --pid <PID>') + '. Never allow an entire runtime or home directory. '
        : 'If the updated observer still misses this tool, report the tool name and version only. Do not register a second capture lane. ') +
      'Use the program normally and check ' + cliCommand('witness health') + ' again. Never resend old work.';
    const prior = w?.lastGap;
    return { program, reader, state,
      ...(prior ? { prior_gap: { since_ms: prior.since, fresh_record_ms: prior.fresh, reason: prior.reason } } : {}),
      last_observed_ms: w?.lastRecorded ?? null,
      first_refusal_ms: w?.formatSince ?? w?.notRunningSince ?? null, reason: format ? 'records_unread' : w?.notRunning ? 'program_not_running' : null, guidance };
  }
  return [
    ...readPrograms(programWitnessPath(home)).filter(p => p.lane === 'transcript')
      .map(p => describe(p.program, 'registered', custom['program:' + p.program])),
    ...KNOWN_AI_TOOLS.filter(t => Object.prototype.hasOwnProperty.call(standard, t.tool)).map(t => describe(t.tool, 'built-in', standard[t.tool])),
  ];
}

// Resolve only hints from the existing observer scan, on demand on this machine.
// No command line, transcript, program inventory or proposed grant leaves it.
export async function discoverCandidates(home = os.homedir(), now = Date.now(), roots = defaultSessionRoots(home)) {
  const file = path.join(path.dirname(programWitnessPath(home)),'provider-session-state.json');
  if (!fs.existsSync(file)) return [];
  const recent = new Set<string>();
  try {
    for (const c of JSON.parse(fs.readFileSync(file,'utf8')).candidates ?? [])
      if (c.seen <= now && now-c.seen < 86400000) recent.add(c.store);
  } catch { throw Error('Cannot check the local observer scan'); }
  if (!recent.size) return [];
  return (await programDirNames(roots,4096)).filter(name=>recent.has(hash(name))).map(store=>({
    store_hint:store, trusted:false, next:'Inspect this store and the live program independently. Use witness inspect --pid <PID> and review the description locally. Never replay history.'
  }));
}

export function inspectEntry(p: RunningProcess) {
  if (!p.realExe || !path.isAbsolute(p.realExe)) throw new Error('Executable unavailable. No identity confirmed.');
  const argv = p.exactArgv ?? p.argv;
  const i = runtimeScriptIndex(argv, path.basename(p.realExe));
  const arg = i === undefined ? undefined : argv[i];
  const file = arg && path.isAbsolute(arg) && fs.statSync(arg, { throwIfNoEntry: false })?.isFile() ? arg : null;
  let measurement: string | null = null;
  try { measurement = measureEntry(p).measurement; } catch { /* No verifiable entry. */ }
  return { measurement, executable: p.realExe, script: file, resolved_script: file && fs.realpathSync(file),
    note: 'Local observation only. No trust or registration has changed.' };
}

export async function liveProcess(value: string) {
  if (!/^[1-9][0-9]{0,9}$/.test(value)) throw new Error('Supply one local numeric process ID.');
  const list = defaultProcessLister();
  try {
    for (let n = 0; n < 30; n++) {
      const rows = list();
      if (rows) {
        const row = rows.find(p => p.pid === Number(value));
        if (row) return row;
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 100));
    }
  } finally { stopSharedProcessTable(); }
  throw new Error('Live process unavailable. No registration changed.');
}

export async function inspectPid(value: string) { return inspectEntry(await liveProcess(value)); }
