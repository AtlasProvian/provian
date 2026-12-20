/**
 * The machine's ONE record of the model responses its lanes have witnessed.
 *
 * Every lane that mints a tool-calling model response — the session-file lanes (described and
 * provider-format), the model proxy, OTel — claims the response here before it emits, under every
 * identity the response carries: the provider's response id and each tool-call id. A response
 * another lane already claimed is not emitted again, so one response mints once on this machine
 * whichever lanes see it (the relay's per-actor turn mint-once is the second net).
 *
 * The same record is what a commit's lineage and the desktop-chat lane read: each claimed turn keeps
 * its time, provider, and private (device-keyed MAC) markers of the files its tools touched and the
 * directory it ran in. Nothing here leaves the machine.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { hash, writeLocal } from './program-witness';

export interface TurnRecord {
  turn_id: string;
  at: number;
  provider: string | null;
  /** Device-keyed MACs of the files this turn's tools named. */
  files: string[];
  /** Device-keyed MACs of the turn's working directory and each of its ancestors. */
  dirs: string[];
  /** The program that hosted the session, as its store names it (`claude-desktop`, `cli`, `codex-desktop`, …); kept on this machine only. */
  host?: string | null;
}
// The device and authorized reader scope an alias. Never use similarity to
// attach a new identifier. A missing scope permits refusal only.
type Group = [provider: string, count: number, at: number, scope: string];
interface LedgerState {
  claims: Record<string, number>;
  /** The turn id each claim was made for. */
  owners: Record<string, string>;
  /** Turns whose PE their lane has persisted (time persisted). */
  settled: Record<string, number>;
  turns: TurnRecord[];
  /** Conflicting evidence: scoped response digest and time only, never a claim or owner. */
  unresolved: Record<string, number>;
  /** Only complete call-only groups can acquire an ID. Provider, cardinality and original claim time. */
  groups: Record<string, Group>;
  responses: Record<string, Group>;
  /** Digest of conflicting settled owners, never a reversal or new claim. */
  conflicts: Record<string, number>;
}

/** Claims and turns are kept this long; a re-read older than this cannot reach a mint (lanes start at their setup time). */
export const TURN_LEDGER_RETENTION_MS = 40 * 24 * 60 * 60 * 1000;
/** Turns kept for lineage and desktop-chat checks. */
export const TURN_LEDGER_MAX_TURNS = 5000;

export const turnLedgerPath = (home = os.homedir()): string => path.join(home, '.provian', 'model-response-ledger.json');

export function responseClaimKeys(provider: string | null, responseId: string | null, callIds: readonly (string | null | undefined)[]): string[] {
  const keys: string[] = [];
  if (responseId) keys.push(`r:${provider ?? ''}:${responseId}`);
  for (const id of callIds) if (typeof id === 'string' && id.trim()) keys.push(`c:${id.trim()}`);
  return keys;
}

export class TurnLedger {
  private state: LedgerState;
  private dirty = false;
  constructor(private readonly file = turnLedgerPath(), private readonly now: () => number = Date.now) {
    this.state = TurnLedger.load(file);
  }
  private static load(file: string): LedgerState {
    try {
      const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<LedgerState>;
      const obj = <T>(v: unknown): Record<string, T> => (v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, T> : {});
      return { unresolved: obj<number>(raw.unresolved), groups: obj<Group>(raw.groups), responses: obj<Group>(raw.responses), conflicts: obj<number>(raw.conflicts), claims: obj<number>(raw.claims), owners: obj<string>(raw.owners), settled: obj<number>(raw.settled), turns: Array.isArray(raw.turns) ? raw.turns : [] };
    } catch { return { unresolved: {}, groups: {}, responses: {}, conflicts: {}, claims: {}, owners: {}, settled: {}, turns: [] }; }
  }
  /**
   * A live, complete provider record may bridge an earlier call-only observation.
   * Never attach identifiers from a partial overlap, a different provider, an
   * unsettled turn, or a response that already has a different provider ID.
   * Caller has already checked source identity, grouping, and liveness.
   */
  retainResponse(provider: string | null, response: string | null, ids: readonly string[], scope: string | null = 'local'): boolean {
    if (!provider || !response || !ids.length || ids.some(x => !x.trim() || x !== x.trim())) return false;
    const calls = new Set(responseClaimKeys(null, null, ids));
    if (calls.size !== ids.length) return false;
    const target = responseClaimKeys(provider, response, [])[0];
    const state = this.state;
    if (this.claimed([target]) || state.unresolved[hash(target)] !== undefined) return false;
    const owner = state.owners['c:' + ids[0]];
    const group = state.groups[owner];
    if (!scope || !owner || !group || group[3] !== scope || group[0] !== provider || group[1] !== ids.length ||
        !Object.prototype.hasOwnProperty.call(state.settled, owner)) return false;
    const earliest = group[2];
    if (!Number.isSafeInteger(earliest) || earliest < this.now() - TURN_LEDGER_RETENTION_MS) return false;
    for (const k of calls) if (state.owners[k] !== owner || state.claims[k] !== earliest) return false;
    const groups = { ...state.groups };
    delete groups[owner];
    // No new turn, refreshed retention, actor change or economic claim.
    const unresolved = { ...state.unresolved };
    delete unresolved[hash(target)];
    const next = { ...state, groups, unresolved, claims: { ...state.claims, [target]: earliest },
      owners: { ...state.owners, [target]: owner } };
    writeLocal(this.file, next);
    this.state = next;
    return true;
  }
  private hold(field: 'unresolved' | 'conflicts', digest: string, at: number): void {
    if (this.state[field][digest] !== undefined) return;
    const next = { ...this.state, [field]: { ...this.state[field], [digest]: at } };
    writeLocal(this.file, next);
    this.state = next;
  }
  /** Local diagnostic only. A late overlap is not proof that two records are the same. */
  lateConflicts(): number {
    return Object.values(this.state.conflicts).filter(at => at >= this.now() - TURN_LEDGER_RETENTION_MS).length;
  }
  private groupDigest(provider: string, calls: string[]): string {
    return hash(JSON.stringify([provider, [...calls].sort()]));
  }
  /** An already recorded identity can only prevent replay. It cannot add
   * provenance, upgrade evidence or change ownership of any prior claim. */
  reconcileResponse(provider: string | null, response: string | null, ids: readonly string[], count: number,
      scope: string | null = 'local'): boolean {
    if (!provider || !response || !ids.length) return false;
    const target = responseClaimKeys(provider, response, [])[0];
    const state = this.state;
    const calls = responseClaimKeys(null, null, ids);
    const complete = ids.length === count && new Set(calls).size === count &&
      ids.every(id => id === id.trim() && !!id) && response === response.trim();
    const prior = calls.filter(k => Number.isSafeInteger(state.settled[state.owners[k]]));
    if (this.claimed([target])) {
      const owner = state.owners[target];
      if (!Number.isSafeInteger(state.settled[owner])) return false;
      const at = state.claims[target];
      const others = new Set(prior.map(k => state.owners[k]).filter(o => o !== owner));
      for (const other of others)
        this.hold('conflicts', hash(JSON.stringify([owner, other].sort())), Math.min(at, state.settled[other]));
      if (!complete || calls.some(k => state.claims[k] !== undefined)) return true;
      const group = state.responses[owner];
      if (state.unresolved[this.groupDigest(provider, calls)] !== undefined ||
          !scope || !group || group[3] !== scope || group[0] !== provider || group[1] !== count ||
          group[2] !== at || !Number.isSafeInteger(at) || at < this.now() - TURN_LEDGER_RETENTION_MS) {
        // Ambiguous association. Hold only this exact weaker view, never
        // take individual call IDs away from other, fully identified work.
        this.hold('unresolved', this.groupDigest(provider, calls), at);
        return true;
      }
      const responses = { ...state.responses };
      delete responses[owner];
      const claims = { ...state.claims }, owners = { ...state.owners };
      for (const k of calls) { claims[k] = at; owners[k] = owner; }
      const next = { ...state, responses, claims, owners };
      writeLocal(this.file, next);
      this.state = next;
      return true;
    }
    if (!prior.length) return false;
    if (complete && this.retainResponse(provider, response, ids, scope)) return true;
    this.hold('unresolved', hash(target), prior.reduce((t, k) => Math.min(t, state.claims[k]), this.now()));
    return true;
  }
  /** Re-read the file: another process on this machine (the commit hook) may read it, never write it. */
  reload(): void { this.state = TurnLedger.load(this.file); }
  /** True when any of these identities was already claimed. */
  claimed(keys: readonly string[]): boolean { return keys.some(k => this.state.claims[k] !== undefined); }
  /** True when any of these identities was claimed in [fromMs, toMs]. */
  claimedBetween(keys: readonly string[], fromMs: number, toMs: number): boolean {
    return keys.some(k => { const t = this.state.claims[k]; return t !== undefined && t >= fromMs && t <= toMs; });
  }
  /**
   * Claim a response under every identity it carries. Returns false (and claims nothing) when any is
   * already claimed by another turn, or by this turn once its PE was persisted (`settle`): that
   * response was witnessed by another lane or an earlier read. A claim this same turn made and never
   * settled (the lane stopped between claiming and persisting its PE) is the lane's own unfinished
   * work, so it is granted again and the response is not lost.
   */
  claim(keys: readonly string[], turn: TurnRecord, callCount?: number, scope: string | null = 'local'): boolean {
    if (!keys.length) return false;
    for (const key of keys) {
      if (!key.startsWith('r:')) continue;
      const since = this.state.unresolved[hash(key)];
      if (since !== undefined && since >= this.now() - TURN_LEDGER_RETENTION_MS) return false;
    }
    const held = keys.filter(k => this.state.claims[k] !== undefined);
    if (held.length && (this.state.settled[turn.turn_id] !== undefined || held.some(k => this.state.owners[k] !== turn.turn_id))) return false;
    const at = this.now();
    const calls = keys.filter(k => k.startsWith('c:'));
    const responses = keys.filter(k => k.startsWith('r:'));
    if (turn.provider && calls.length && !responses.length) {
      const heldAt = this.state.unresolved[this.groupDigest(turn.provider, calls)];
      if (heldAt !== undefined && heldAt >= at - TURN_LEDGER_RETENTION_MS) return false;
    }
    const id = turn.turn_id;
    const known = this.state.groups[id] ?? this.state.responses[id];
    if (held.length || known) {
      if (!known || held.length !== keys.length || known[0] !== turn.provider ||
          known[3] !== scope || known[1] !== (callCount ?? calls.length)) {
        delete this.state.groups[id];
        delete this.state.responses[id];
      }
    } else if (scope && turn.provider) {
      if (calls.length && calls.length === keys.length && (callCount ?? calls.length) === calls.length &&
          new Set(calls).size === calls.length) this.state.groups[id] = [turn.provider, calls.length, at, scope];
      if (responses.length === 1 && !calls.length && callCount && Number.isSafeInteger(callCount) && callCount > 0)
        this.state.responses[id] = [turn.provider, callCount, at, scope];
    }
    for (const k of keys) { this.state.claims[k] ??= at; this.state.owners[k] = turn.turn_id; }
    if (!this.state.turns.some(t => t.turn_id === turn.turn_id)) this.state.turns.push(turn);
    this.prune(at);
    this.save();
    return true;
  }
  /** The lane persisted this turn's PE: a later claim of the same response is refused. */
  settle(turnId: string): void {
    this.state.settled[turnId] = this.now();
    this.dirty = true;
    this.save();
  }
  /** Record a turn whose identity a lane decides without claim keys (no response or call id). */
  record(turn: TurnRecord): void { this.state.turns.push(turn); this.prune(this.now()); this.save(); }
  turns(): readonly TurnRecord[] { return this.state.turns; }
  private prune(at: number): void {
    const floor = at - TURN_LEDGER_RETENTION_MS;
    for (const [k, t] of Object.entries(this.state.conflicts)) if (t < floor) delete this.state.conflicts[k];
    for (const [id, g] of Object.entries(this.state.responses)) if (!g || g[2] < floor) delete this.state.responses[id];
    for (const [k, t] of Object.entries(this.state.unresolved)) if (t < floor) delete this.state.unresolved[k];
    for (const [id, g] of Object.entries(this.state.groups)) if (!g || g[2] < floor) delete this.state.groups[id];
    for (const [k, t] of Object.entries(this.state.claims)) if (t < floor) { delete this.state.claims[k]; delete this.state.owners[k]; }
    for (const [k, t] of Object.entries(this.state.settled)) if (t < floor) delete this.state.settled[k];
    this.state.turns = this.state.turns.filter(t => t.at >= floor).slice(-TURN_LEDGER_MAX_TURNS);
    this.dirty = true;
  }
  private save(): void { if (!this.dirty) return; writeLocal(this.file, this.state); this.dirty = false; }
}

let shared: TurnLedger | null = null;
const beside = new Map<string, TurnLedger>();
/** A ledger kept in the same directory as a lane's own state file (one instance per directory). */
export function ledgerBeside(stateFile: string): () => TurnLedger {
  const file = path.join(path.dirname(stateFile), 'model-response-ledger.json');
  // The daemon's own state directory: the one shared instance, never a second copy of the same file.
  if (path.resolve(file) === path.resolve(turnLedgerPath())) return sharedTurnLedger;
  return () => { let l = beside.get(file); if (!l) { l = new TurnLedger(file); beside.set(file, l); } return l; };
}
/** The daemon's one ledger instance (every lane in the process shares it). */
export function sharedTurnLedger(): TurnLedger { return shared ??= new TurnLedger(); }
/** Tests: point the shared ledger at a file. */
export function setSharedTurnLedgerForTests(ledger: TurnLedger | null): void { shared = ledger; }
