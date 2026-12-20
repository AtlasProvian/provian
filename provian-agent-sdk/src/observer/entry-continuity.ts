/**
 * Local enrollment for a previously unknown transcript program. A description
 * can propose a parser, never the trusted measurements. Only a local operator
 * can enroll these from an inspected live process. No process is launched.
 */
import fs from 'fs';
import path from 'path';
import { createHash, verify } from 'crypto';
import { genericProgramName, type RunningProcess } from './running-programs';
import { runtimeScriptIndex } from './program-witness';

export interface EntryBinding {
  readonly image: string;
  readonly entry: string | null;
  readonly approvals: readonly string[];
  readonly resolved: string;
  readonly publisher?: { key: string; product: string; sequence: number };
  readonly store: string;
  readonly since: number;
}

const hex = /^[a-f0-9]{64}$/;
const bare = (s: string) => path.basename(s).replace(/\.exe$/i, '').toLowerCase();
const runtime = /^(?:node|nodejs|python[0-9.]*w?)$/;
const unsafe = /^(?:sh|dash|bash|zsh|fish|powershell|pwsh|cmd|env|bun|deno|javaw?|ruby|php|perl|dotnet|wscript|cscript|osascript|electron|busybox)$/;
function regular(p: string) {
  if (!path.isAbsolute(p) || p.startsWith('\\\\') || p.startsWith('//')) throw Error('Local entry required');
  const real = fs.realpathSync(p);
  if (real.startsWith('\\\\') || real.startsWith('//')) throw Error('Local entry required');
  const stat = fs.statSync(real);
  if (!stat.isFile() || stat.size === 0 || (stat.mode & 2) !== 0 && process.platform !== 'win32') throw Error('Unsafe entry');
  return { real, stat };
}
const stamp = (s: fs.Stats) => [s.dev,s.ino,s.size,s.mtimeMs,s.ctimeMs,s.birthtimeMs].join(':');
// The observer reuses a measurement only while the complete filesystem stamp is unchanged.
const cache = new Map<string, string>();
function digest(real: string, stat: fs.Stats) {
  const key = real + '\0' + stamp(stat);
  const prior = cache.get(key);
  if (prior) return prior;
  const fd = fs.openSync(real, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  try {
    if (stamp(fs.fstatSync(fd)) !== stamp(stat)) throw Error('Entry changed');
    const h = createHash('sha256'), buf = Buffer.allocUnsafe(131072);
    let n: number, size = 0;
    while ((n = fs.readSync(fd,buf,0,buf.length,null)) > 0) {
      size += n;
      if (size > stat.size) throw Error('Entry grew');
      h.update(buf.subarray(0,n));
    }
    if (size !== stat.size || stamp(fs.fstatSync(fd)) !== stamp(stat) || stamp(fs.statSync(real)) !== stamp(stat)) throw Error('Entry changed');
    const value = h.digest('hex');
    if (cache.size >= 128) cache.clear();
    cache.set(key,value);
    return value;
  } finally { fs.closeSync(fd); }
}

function operand(p: RunningProcess, name: string) {
  if (runtime.test(name)) {
    // No eval, module mode, preload, substituted argv[0], or guessed joined words.
    const argv = p.exactArgv ?? p.argv;
    const i = runtimeScriptIndex(argv, name);
    if (i !== 1 || !argv[i] || !path.isAbsolute(argv[i])) throw Error('Require an absolute direct runtime entry');
    return argv[i];
  }
  if (genericProgramName(name) || unsafe.test(name)) throw Error('A shared interpreter is not a program');
  return null;
}

export function measureEntry(p: RunningProcess) {
  if (!p.realExe || !p.startMs || p.pid === process.pid || p.startMs > Date.now()) throw Error('Missing live image or start time');
  const exe = regular(p.realExe);
  const image = bare(exe.real), arg = operand(p,image);
  const file = arg && regular(arg);
  const argv = p.exactArgv ?? p.argv;
  if (file && (!argv[0] || bare(argv[0]) !== image || !/\.(?:[cm]?js|pyw?)$/i.test(file.real)))
    throw Error('Require a direct script with an unambiguous runtime');
  if (process.platform === 'linux') {
    const live = fs.statSync('/proc/' + p.pid + '/exe');
    if (live.dev !== exe.stat.dev || live.ino !== exe.stat.ino) throw Error('Different live image');
  }
  // Process start times may be rounded down to whole seconds.
  if ([exe,...(file ? [file] : [])].some(f => Math.max(f.stat.mtimeMs, f.stat.ctimeMs) >= p.startMs! + 1000))
    throw Error('Entry changed after launch. Verify and restart it.');
  const entry = file ? path.basename(file.real) : null;
  const measurement = createHash('sha256').update(JSON.stringify(['provian-live-entry-v1',digest(exe.real,exe.stat),
    file ? digest(file.real,file.stat) : null])).digest('hex');
  return { image, entry, measurement, resolved: file ? file.real : exe.real };
}
export function storeIdentity(root: string) {
  const real = fs.realpathSync(root);
  const s = fs.statSync(real);
  if (!s.isDirectory()) throw Error('Expected a local session directory');
  return createHash('sha256').update(JSON.stringify([real,s.dev,s.ino,s.birthtimeMs])).digest('hex');
}
export function validBinding(b: EntryBinding): boolean {
  return !!b && typeof b.resolved === 'string' && path.isAbsolute(b.resolved) &&
    (!b.publisher || (b.approvals?.length === 1 && validPublisher(b.publisher))) && typeof b.image === 'string' && !!b.image && (b.entry === null || typeof b.entry === 'string') &&
    Number.isSafeInteger(b.since) && b.since > 0 && hex.test(b.store) &&
    Array.isArray(b.approvals) && b.approvals.length > 0 && b.approvals.every(v => typeof v === 'string' && hex.test(v));
}
type Publisher = NonNullable<EntryBinding['publisher']>;
function validPublisher(p: Publisher) {
  return typeof p.product === 'string' && /^[a-zA-Z0-9_.-]{1,100}$/.test(p.product) &&
    Number.isSafeInteger(p.sequence) && p.sequence > 0 && typeof p.key === 'string' &&
    /^302a300506032b6570032100[a-f0-9]{64}$/.test(p.key);
}

// Optional offline evidence delivered WITH a self-contained installation. The
// operator pins a product and an existing publisher's Ed25519 public key once,
// out of band. There is no key discovery, network fetch or key generation.
export function releaseBytes(product: string, sequence: number, measurement: string) {
  return Buffer.from(JSON.stringify(['provian-entry-release-v1', product, sequence, measurement]));
}
function releaseSequence(m: ReturnType<typeof measureEntry>, anchor: Publisher): number {
  const sidecar = m.resolved + '.provian-release.json';
  if (!validPublisher(anchor) || !fs.lstatSync(sidecar).isFile()) throw Error('Missing local release proof');
  const fd = fs.openSync(sidecar, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 4096) throw Error('Invalid release proof');
    const buf = Buffer.alloc(stat.size);
    if (fs.readSync(fd,buf) !== stat.size || stamp(fs.fstatSync(fd)) !== stamp(stat)) throw Error('Changed release proof');
    const { sequence, signature } = JSON.parse(buf.toString());
    if (!Number.isSafeInteger(sequence) || sequence < anchor.sequence ||
        typeof signature !== 'string' || !/^[a-f0-9]{128}$/.test(signature) ||
        !verify(null, releaseBytes(anchor.product, sequence, m.measurement),
          {key:Buffer.from(anchor.key,'hex'),format:'der',type:'spki'}, Buffer.from(signature,'hex')))
      throw Error('Release proof does not match the pinned product, version or entry');
    return sequence;
  } catch { throw Error('Cannot verify local publisher evidence'); }
  finally { fs.closeSync(fd); }
}
export function bindEntry(p: RunningProcess, root: string, approvals: string[], now = Date.now(),
                          pin?: Pick<Publisher,'product'|'key'>): EntryBinding {
  const measured = measureEntry(p);
  const { image, entry, measurement, resolved } = measured;
  const publisher = pin && { ...pin, sequence: releaseSequence(measured,{...pin,sequence:1}) };
  const binding = { image, entry, resolved, approvals, store: storeIdentity(root), since: now, publisher };
  if (!validBinding(binding) || !approvals.includes(measurement)) throw Error('The live entry does not match the independent approval');
  return binding;
}

/** A different layout can carry exactly the same approved entry. Advance a
 * publisher pin only after persisting the higher sequence. Never learn a
 * measurement from a miss or allow two different live versions to compete. */
export function findEntry(b: EntryBinding, procs: readonly RunningProcess[],
                          advance?: (next: EntryBinding) => boolean): number | null {
  let earliest: number | null = null;
  let selected: string | undefined, successor: EntryBinding | undefined;
  for (const p of procs) {
    if (!p.realExe || bare(p.realExe) !== b.image || !p.startMs) continue;
    let potential = false;
    try {
      const script = operand(p,b.image);
      if (script && path.basename(script) !== b.entry && path.basename(fs.realpathSync(script)) !== b.entry) continue;
      potential = true;
      const m = measureEntry(p);
      if (m.entry !== b.entry || m.image !== b.image) continue;
      if (!b.approvals.includes(m.measurement)) {
        if (!b.publisher) continue;
        const sequence = releaseSequence(m,b.publisher);
        if (sequence <= b.publisher.sequence) return null;
        successor = { ...b, approvals:[m.measurement], resolved:m.resolved, publisher:{...b.publisher,sequence} };
      }
      if (selected && selected !== m.measurement) return null;
      selected = m.measurement;
      earliest = Math.min(earliest ?? Infinity, Math.max(b.since,p.startMs));
    } catch {
      if (potential) return null;
    }
  }
  if (successor && !advance?.(successor)) return null;
  return earliest;
}
