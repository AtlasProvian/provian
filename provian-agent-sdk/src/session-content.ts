/**
 * Session content — what the observer saw a harness session read, stated as `clean`, `tainted` or
 * `unknown` in a presentation's device statement.
 *
 * The observer (never the agent) keeps one ledger entry per harness session it reads:
 *   - every input origin the session read, with whether a witness vouched it (origin-capture's
 *     witness types; an origin with no witness, or a witness type outside that set, is unwitnessed);
 *   - every MCP server whose tools the session called — a server outside this device's known set
 *     put its own tool descriptions into the session, which nothing witnessed;
 *   - every shell-class tool result — a shell's output can carry a web page, an email or a file the
 *     observer could not attribute, so it counts as an unwitnessed tool output.
 *
 * `clean`: every origin witnessed and no unknown MCP server. `tainted`: anything unwitnessed (taint
 * never clears). `unknown`: the observer has no entry for the session, or a clean entry it has not
 * brought up to date within {@link SESSION_COVERAGE_MAX_LAG_MS} — never clean by default.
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

/** Witness types the observer's own capture stamps (origin-capture.ts). Anything else is unwitnessed. */
export const SESSION_WITNESS_TYPES: ReadonlySet<string> = new Set([
  'observer_device', 'forge_webhook', 'chain_watcher', 'origin_owner_signature',
]);

/** A clean entry older than this (the observer has not read the session since) reads as `unknown`. */
export const SESSION_COVERAGE_MAX_LAG_MS = 15 * 60 * 1000;

/** The environment variable naming the harness session the agent runs in. */
export const SESSION_ID_ENV = 'PROVIAN_SESSION_ID';

/** Provian's own MCP server is always known. */
export const ALWAYS_KNOWN_MCP_SERVERS: readonly string[] = ['provian'];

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

/** The device's known MCP server set: `~/.provian/known-mcp-servers.json` `{ "servers": [...] }` plus Provian. */
export function readKnownMcpServers(home = os.homedir()): Set<string> {
  const known = new Set(ALWAYS_KNOWN_MCP_SERVERS);
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(home, '.provian', 'known-mcp-servers.json'), 'utf8')) as unknown;
    const list = (raw as { servers?: unknown }).servers;
    if (Array.isArray(list)) for (const s of list) if (typeof s === 'string' && s.length > 0) known.add(normalizeServer(s));
  } catch {
    // no file: only Provian's own server is known
  }
  return known;
}

function normalizeServer(s: string): string {
  return s.trim().toLowerCase().replace(/[-.\s]/g, '_');
}

/** The MCP server a harness tool name belongs to (`mcp__<server>__<tool>`), or null for a built-in tool. */
export function mcpServerOfTool(toolName: string): string | null {
  const m = /^mcp__([^_].*?)__.+$/.exec(toolName);
  return m ? normalizeServer(m[1]) : null;
}

/** Is this origin witnessed by a witness the observer's capture recognizes? */
export function originIsWitnessed(o: InputOrigin): boolean {
  return o.witnessed === true && !!o.witness && SESSION_WITNESS_TYPES.has(o.witness.type);
}

/** One tool call the session made, as a lane read it. */
export interface SessionToolCall {
  readonly name: string;
  /** The origins the observer captured for this call (already witness-stamped by the lane). */
  readonly origins: readonly InputOrigin[];
}

interface EntryFile {
  v: 1;
  ref_sha256: string;
  /** Distinct origin keys read, and the subset unwitnessed. */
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
    private readonly knownServers: () => ReadonlySet<string> = () => readKnownMcpServers(),
    private readonly now: () => number = Date.now,
  ) {}

  /** Record the tool calls one harness session made (ids: every identifier the session is known by). */
  record(sessionIds: readonly string[], calls: readonly SessionToolCall[]): void {
    if (calls.length === 0) return;
    const known = this.knownServers();
    for (const id of sessionIds) {
      if (!id) continue;
      const ref = sessionRefSha256(id);
      const e = this.load(ref);
      for (const c of calls) {
        for (const o of c.origins) this.add(e, `o:${o.origin_identifier}:${o.hash}`, !originIsWitnessed(o));
        const server = mcpServerOfTool(c.name);
        if (server !== null) this.add(e, `mcp:${server}`, !known.has(server));
        else if (SHELL_TOOLS.has(c.name.toLowerCase())) this.add(e, `shell:${c.name.toLowerCase()}`, true);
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
export function sessionContentLedgerFor(dir: string, home = os.homedir()): SessionContentLedger {
  const key = path.resolve(dir);
  let l = ledgers.get(key);
  if (!l) { l = new SessionContentLedger(key, () => readKnownMcpServers(home)); ledgers.set(key, l); }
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
