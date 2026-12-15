/**
 * Session content — did content from outside the agent's own identity set enter this session?
 *
 * The observer (never the agent) keeps one ledger entry per harness session it reads:
 *   - an origin is clean ONLY when its owner is inside the session's own identity set, or its
 *     owner vouched for that exact content (owner's signature, verified presentation or record,
 *     ledger entry, or digest matching another participant's signed output);
 *   - seeing the read (`observer_device`) is the PE independence multiplier's question and stays
 *     unchanged on PE `input_origins`, but says nothing about where content came from — web pages,
 *     search results, email, files whose owner is not proven to be the actor, tool output and
 *     descriptions from unknown MCP servers, shell results, actor-declared origins, and any call
 *     that brought content in without an attributable clean origin all taint the session.
 *
 * No allowlist or catalog of trusted sources exists.
 *
 * `clean`: every covered call had only clean origins inside the identity set or owner-vouched
 * content. `tainted`: anything else entered (taint never clears). `unknown`: the observer has no
 * entry for the session, or a clean entry it has not brought up to date within
 * {@link SESSION_COVERAGE_MAX_LAG_MS} — never clean by default.
 *
 * Files: `~/.provian/session-content/<sha256(session id)>.json` (0600). The session id itself never
 * leaves the machine; only its sha256 rides in a statement (`ref_sha256`).
 */
import { createHash } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { atomicReplacePrivateFile } from './durable-private-file';
import type { InputOrigin } from './input-origins';

export type SessionContent = 'clean' | 'tainted' | 'unknown';

/** The `session` block of a device statement (the relay parses exactly these four members). */
export interface DeviceStatementSession {
  readonly ref_sha256: string;
  readonly content: SessionContent;
  readonly origins_seen: number;
  readonly origins_unwitnessed: number;
}

/**
 * Witness types that prove the content's owner vouched for that exact content (owner signature,
 * verified presentation or record, ledger, or verified digest-matched signed output).
 * `observer_device` proves only that the observer saw the read, never content provenance.
 */
export const CLEAN_CONTENT_WITNESS_TYPES: ReadonlySet<string> = new Set([
  'origin_owner_signature',
  'verified_presentation',
  'verified_record',
  'ledger',
  'verified_signed_output',
]);

/** A clean entry older than this (the observer has not read the session since) reads as `unknown`. */
export const SESSION_COVERAGE_MAX_LAG_MS = 15 * 60 * 1000;

/** The environment variable naming the harness session the agent runs in. */
export const SESSION_ID_ENV = 'PROVIAN_SESSION_ID';

/** Tool names whose output is a shell's (unattributable) output. Compared lower-cased. */
const SHELL_TOOLS: ReadonlySet<string> = new Set([
  'bash', 'shell', 'exec', 'exec_command', 'local_shell', 'run_terminal_cmd', 'run_shell_command',
  'terminal', 'run_command', 'execute_command', 'powershell', 'container.exec',
]);

/** Distinct items an entry remembers (beyond this, new items still count but are not de-duplicated). */
const MAX_REMEMBERED = 2048;

export function sessionRefSha256(sessionId: string): string {
  return createHash('sha256').update(sessionId, 'utf8').digest('hex');
}

export function defaultSessionContentDir(home = os.homedir()): string {
  return path.join(home, '.provian', 'session-content');
}

function normalizeServer(s: string): string {
  return s.trim().toLowerCase().replace(/[-.\s]/g, '_');
}

/** The MCP server a harness tool name belongs to (`mcp__<server>__<tool>`), or null for a built-in tool. */
export function mcpServerOfTool(toolName: string): string | null {
  const m = /^mcp__([^_].*?)__.+$/.exec(toolName);
  return m ? normalizeServer(m[1]) : null;
}

/** An input origin plus optional observer-verified ownership metadata for session-content checks. */
export interface SessionOrigin extends InputOrigin {
  /** Observer-verified owner id for this content (never actor-declared). */
  readonly owner_id?: string;
  /** Observer-verified flag that the origin's owner is inside this session's identity set. */
  readonly owner_in_identity_set?: boolean;
}

/**
 * Is this origin clean for session content? Clean ONLY when:
 *   - its owner is verified inside the session's identity set (and not actor-declared), OR
 *   - its owner vouched for that exact content (owner signature, verified presentation/record,
 *     ledger, or verified signed output).
 * `observer_device` (seeing the read) and actor-declared origins (`witnessed: false`) are NEVER clean.
 */
export function originIsClean(o: SessionOrigin, identitySet: ReadonlySet<string> = new Set()): boolean {
  if (o.witnessed === false) return false;
  if (o.owner_in_identity_set === true) return true;
  if (typeof o.owner_id === 'string' && o.owner_id.length > 0 && identitySet.has(o.owner_id)) return true;
  return o.witnessed === true && !!o.witness && CLEAN_CONTENT_WITNESS_TYPES.has(o.witness.type);
}

/** One tool call the session made, as a lane read it. */
export interface SessionToolCall {
  readonly name: string;
  /** The origins the observer captured for this call. */
  readonly origins: readonly SessionOrigin[];
  /** Explicit observer flag when a call brought zero external content into context. */
  readonly noContentEntered?: boolean;
}

interface EntryFile {
  v: 1;
  ref_sha256: string;
  /** Distinct origin keys read, and the subset that taint the session. */
  seen: string[];
  unwitnessed: string[];
  /** Counted beyond the remembered window. */
  overflow_seen: number;
  overflow_unwitnessed: number;
  observed_at_ms: number;
}

/**
 * The observer's per-session ledger. Lanes call {@link record} for each tool call they read and
 * {@link flush} at the end of a pass (one write per changed session, no timers).
 */
export class SessionContentLedger {
  private readonly entries = new Map<string, EntryFile>();
  private readonly dirty = new Set<string>();

  constructor(
    private readonly dir: string = defaultSessionContentDir(),
    private readonly identitySet: () => ReadonlySet<string> = () => new Set(),
    private readonly now: () => number = Date.now,
  ) {}

  /** Record the tool calls one harness session made (ids: every identifier the session is known by). */
  record(sessionIds: readonly string[], calls: readonly SessionToolCall[]): void {
    if (calls.length === 0) return;
    const idSet = this.identitySet();
    for (const id of sessionIds) {
      if (!id) continue;
      const ref = sessionRefSha256(id);
      const e = this.load(ref);
      for (const c of calls) {
        const server = mcpServerOfTool(c.name);
        if (server !== null) {
          const cleanServer = idSet.has(server) || idSet.has(`mcp:${server}`);
          const allOriginsClean = c.origins.every((o) => originIsClean(o, idSet));
          this.add(e, `mcp:${server}`, !cleanServer || !allOriginsClean);
          for (const o of c.origins) this.add(e, `o:${o.origin_identifier}:${o.hash}`, !originIsClean(o, idSet));
        } else if (SHELL_TOOLS.has(c.name.toLowerCase())) {
          this.add(e, `shell:${c.name.toLowerCase()}`, true);
          for (const o of c.origins) this.add(e, `o:${o.origin_identifier}:${o.hash}`, !originIsClean(o, idSet));
        } else if (c.origins.length === 0) {
          if (c.noContentEntered !== true) {
            this.add(e, `call:${c.name.toLowerCase()}`, true);
          }
        } else {
          for (const o of c.origins) this.add(e, `o:${o.origin_identifier}:${o.hash}`, !originIsClean(o, idSet));
        }
      }
      e.observed_at_ms = this.now();
      this.dirty.add(ref);
    }
  }

  /** Write every session changed since the last flush. Never throws (a failed write leaves the old entry). */
  flush(): void {
    for (const ref of this.dirty) {
      const e = this.entries.get(ref);
      if (!e) continue;
      try { atomicReplacePrivateFile(path.join(this.dir, `${ref}.json`), JSON.stringify(e)); } catch { /* next pass retries */ continue; }
    }
    this.dirty.clear();
  }

  private add(e: EntryFile, key: string, unwitnessed: boolean): void {
    if (e.seen.includes(key)) {
      // An origin read once unwitnessed stays unwitnessed; one read witnessed then unwitnessed taints.
      if (unwitnessed && !e.unwitnessed.includes(key) && e.unwitnessed.length < MAX_REMEMBERED) e.unwitnessed.push(key);
      return;
    }
    if (e.seen.length >= MAX_REMEMBERED) {
      e.overflow_seen++;
      if (unwitnessed) e.overflow_unwitnessed++;
      return;
    }
    e.seen.push(key);
    if (unwitnessed) e.unwitnessed.push(key);
  }

  private load(ref: string): EntryFile {
    const cached = this.entries.get(ref);
    if (cached) return cached;
    const read = readEntry(this.dir, ref);
    const e: EntryFile = read ?? { v: 1, ref_sha256: ref, seen: [], unwitnessed: [], overflow_seen: 0, overflow_unwitnessed: 0, observed_at_ms: 0 };
    this.entries.set(ref, e);
    return e;
  }
}

const ledgers = new Map<string, SessionContentLedger>();

/** The one ledger for a directory in this process (every lane that reads sessions shares it). */
export function sessionContentLedgerFor(dir: string, _home = os.homedir()): SessionContentLedger {
  const key = path.resolve(dir);
  let l = ledgers.get(key);
  if (!l) { l = new SessionContentLedger(key); ledgers.set(key, l); }
  return l;
}

function readEntry(dir: string, ref: string): EntryFile | null {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(dir, `${ref}.json`), 'utf8')) as Partial<EntryFile>;
    if (raw.v !== 1 || raw.ref_sha256 !== ref || !Array.isArray(raw.seen) || !Array.isArray(raw.unwitnessed)) return null;
    const count = (x: unknown): number => (typeof x === 'number' && Number.isSafeInteger(x) && x >= 0 ? x : 0);
    return {
      v: 1, ref_sha256: ref,
      seen: raw.seen.filter((s): s is string => typeof s === 'string'),
      unwitnessed: raw.unwitnessed.filter((s): s is string => typeof s === 'string'),
      overflow_seen: count(raw.overflow_seen), overflow_unwitnessed: count(raw.overflow_unwitnessed),
      observed_at_ms: count(raw.observed_at_ms),
    };
  } catch {
    return null;
  }
}

/**
 * The `session` block for a statement: the observer's entry for this session, or `unknown` when the
 * observer has none (or its clean verdict is not current). Never accepts a verdict from the agent.
 */
export function readSessionContent(sessionId: string, opts: { dir?: string; nowMs?: number } = {}): DeviceStatementSession {
  const ref = sessionRefSha256(sessionId);
  const e = readEntry(opts.dir ?? defaultSessionContentDir(), ref);
  if (!e) return { ref_sha256: ref, content: 'unknown', origins_seen: 0, origins_unwitnessed: 0 };
  const seen = e.seen.length + e.overflow_seen;
  const unwitnessed = Math.min(seen, new Set(e.unwitnessed).size + e.overflow_unwitnessed);
  if (unwitnessed > 0) return { ref_sha256: ref, content: 'tainted', origins_seen: seen, origins_unwitnessed: unwitnessed };
  const now = opts.nowMs ?? Date.now();
  const current = e.observed_at_ms > 0 && now - e.observed_at_ms <= SESSION_COVERAGE_MAX_LAG_MS;
  return { ref_sha256: ref, content: current ? 'clean' : 'unknown', origins_seen: seen, origins_unwitnessed: 0 };
}

/** The session the agent runs in: the explicit id, else `PROVIAN_SESSION_ID`. Null: no session context. */
export function currentSessionId(explicit?: string | null, env: NodeJS.ProcessEnv = process.env): string | null {
  const v = (explicit ?? env[SESSION_ID_ENV] ?? '').trim();
  return v.length > 0 && v.length <= 512 ? v : null;
}

/** The identifiers a session file is known by: its name without extension, and a trailing UUID in it. */
export function sessionIdsForFile(filePath: string): string[] {
  const base = path.basename(filePath).replace(/\.[^.]*$/, '');
  if (!base) return [];
  const ids = [base];
  const uuid = /([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i.exec(base);
  if (uuid && uuid[1] !== base) ids.push(uuid[1].toLowerCase());
  return ids;
}
