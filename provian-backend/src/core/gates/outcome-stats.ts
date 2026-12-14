/**
 * Per-presenter distinct-gate counts for the outcome vocabulary, exact at any size.
 *
 *   - `gate_outcome_pairs_v1/<wallet>__<group>__<gate key>`: one document per (presenter, group,
 *     gate), created the first time that gate reports in that group, holding `last_ms`, the moment of
 *     that gate's latest report in the group. A gate's report moves it forward; the withdrawal of an
 *     adverse outcome moves it back to the gate's latest remaining report, or deletes the document
 *     when none remains.
 *   - `gate_outcome_stats_v1/<wallet>`: the lifetime distinct-gate counts per group, written in the
 *     same commit as each pair change.
 *
 * A rolling window (30, 90 or 365 UTC days, today included) is a Firestore count() over the
 * presenter's pair documents of one group whose `last_ms` falls on or after the window's first day:
 * exact however many gates have reported, with no cap and no eviction.
 *
 * A stats document carries `windows_v` once every pair document of its presenter carries `last_ms`.
 * A document without it is rebuilt from the presenter's outcome rows (the source of truth) before
 * its windows are counted.
 */
import crypto from 'crypto';
import type { Firestore, Transaction } from 'firebase-admin/firestore';
import { windowStartDay } from '../pvt/actor-stats';
import { VOCABULARY_WINDOWS, type VocabularyWindow } from '../presentation/vocabulary-fields';

export type GateOutcomeGroup = 'favorable' | 'adverse';
export const GATE_OUTCOME_GROUPS: readonly GateOutcomeGroup[] = ['favorable', 'adverse'];

/** The outcome rows, one per (presentation, group). */
export const GATE_OUTCOMES_COLLECTION = 'gate_outcomes_v1';
/** Per (presenter, group, gate): the gate's latest report in that group. */
export const GATE_OUTCOME_PAIRS_COLLECTION = 'gate_outcome_pairs_v1';
/** Per presenter: lifetime distinct gates by group. */
export const GATE_OUTCOME_STATS_COLLECTION = 'gate_outcome_stats_v1';
/** The pair-document layout whose `last_ms` the window counts read. */
export const GATE_OUTCOME_WINDOWS_VERSION = 2;

// =============================================================================

export interface GateOutcomeStatsDoc {
  readonly wallet_id: string;
  /** Distinct gates with a favorable / (unwithdrawn) adverse outcome for this presenter. */
  readonly favorable_gates: number;
  readonly adverse_gates: number;
  /** {@link GATE_OUTCOME_WINDOWS_VERSION} once every pair document carries `last_ms`; 0 before. */
  readonly windows_v: number;
  /** Bumped by every write, so a rebuild can tell a concurrent outcome happened. */
  readonly rev: number;
  readonly updated_at_ms: number;
}

export interface GateOutcomePairDoc {
  readonly wallet_id: string;
  readonly group: GateOutcomeGroup;
  readonly gate_domain: string;
  readonly first_at_ms: number;
  /** The moment of this gate's latest (unwithdrawn) report in the group. */
  readonly last_ms: number;
}

/** What the vocabulary publishes: lifetime and windowed distinct gates per group. */
export interface GateOutcomeCounts {
  readonly favorable_gates: number;
  readonly adverse_gates: number;
  readonly favorable_windows: Readonly<Record<VocabularyWindow, number>>;
  readonly adverse_windows: Readonly<Record<VocabularyWindow, number>>;
}

export function emptyGateOutcomeStats(walletId: string): GateOutcomeStatsDoc {
  return { wallet_id: walletId, favorable_gates: 0, adverse_gates: 0, windows_v: GATE_OUTCOME_WINDOWS_VERSION, rev: 0, updated_at_ms: 0 };
}

export function emptyGateOutcomeCounts(): GateOutcomeCounts {
  return { favorable_gates: 0, adverse_gates: 0, favorable_windows: { 30: 0, 90: 0, 365: 0 }, adverse_windows: { 30: 0, 90: 0, 365: 0 } };
}

export function gateKey(domain: string): string {
  return crypto.createHash('sha256').update(domain.toLowerCase(), 'utf8').digest('hex').slice(0, 32);
}

export function gateOutcomePairDocId(walletId: string, group: GateOutcomeGroup, gate: string): string {
  return `${walletId}__${group}__${gateKey(gate)}`;
}

/** The moment an outcome counts at: when it occurred, never later than when it was recorded. */
export function outcomeMomentMs(occurredAtSeconds: number, recordedAtMs: number): number {
  return Math.min(occurredAtSeconds * 1000, recordedAtMs);
}

/** The first millisecond of a window of `days` UTC days (today included). */
export function windowCutoffMs(nowMs: number, days: number): number {
  return Date.parse(`${windowStartDay(nowMs, days)}T00:00:00.000Z`);
}

/** Decode a stored stats document. A malformed counter refuses (never read as zero). */
export function coerceGateOutcomeStats(walletId: string, raw: unknown): GateOutcomeStatsDoc {
  if (raw === undefined || raw === null) return emptyGateOutcomeStats(walletId);
  const r = raw as Record<string, unknown>;
  const count = (v: unknown): number => {
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new Error('gate_outcome_stats_malformed');
    return v;
  };
  const opt = (v: unknown): number => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : 0);
  return {
    wallet_id: walletId,
    favorable_gates: count(r.favorable_gates),
    adverse_gates: count(r.adverse_gates),
    windows_v: opt(r.windows_v),
    rev: opt(r.rev),
    updated_at_ms: typeof r.updated_at_ms === 'number' ? r.updated_at_ms : 0,
  };
}

function pairLastMs(raw: unknown): number | null {
  const v = (raw as { last_ms?: unknown } | null | undefined)?.last_ms;
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** Pure: the presenter's lifetime counts after one gate's outcome. */
export function applyGateOutcomeToStats(
  current: GateOutcomeStatsDoc,
  input: { group: GateOutcomeGroup; firstForPair: boolean; nowMs: number },
): GateOutcomeStatsDoc {
  const countField = input.group === 'favorable' ? 'favorable_gates' : 'adverse_gates';
  return {
    ...current,
    [countField]: current[countField] + (input.firstForPair ? 1 : 0),
    rev: current.rev + 1,
    updated_at_ms: input.nowMs,
  };
}

/** Pure: the pair document after one of its gate's outcomes (its latest report moves forward only). */
export function applyGateOutcomeToPair(
  prev: unknown,
  input: { walletId: string; group: GateOutcomeGroup; gate: string; momentMs: number; nowMs: number },
): GateOutcomePairDoc {
  const p = (prev ?? null) as Partial<GateOutcomePairDoc> | null;
  const last = pairLastMs(p);
  return {
    wallet_id: input.walletId,
    group: input.group,
    gate_domain: input.gate,
    first_at_ms: typeof p?.first_at_ms === 'number' ? p.first_at_ms : input.nowMs,
    last_ms: last === null ? input.momentMs : Math.max(last, input.momentMs),
  };
}

/**
 * Pure: the lifetime counts once one of a gate's adverse outcomes is withdrawn. `remainingMoments`
 * are the moments of that gate's other, unwithdrawn adverse outcomes: none left, and the gate no
 * longer counts.
 */
export function withdrawAdverseFromStats(
  current: GateOutcomeStatsDoc,
  remainingMoments: readonly number[],
  nowMs: number,
): GateOutcomeStatsDoc {
  return {
    ...current,
    adverse_gates: remainingMoments.length === 0 ? Math.max(0, current.adverse_gates - 1) : current.adverse_gates,
    rev: current.rev + 1,
    updated_at_ms: nowMs,
  };
}

/** Pure: the gate's pair document after a withdrawal, or null to delete it (no adverse report remains). */
export function withdrawAdverseFromPair(
  prev: unknown,
  input: { walletId: string; gate: string; remainingMoments: readonly number[]; nowMs: number },
): GateOutcomePairDoc | null {
  if (input.remainingMoments.length === 0) return null;
  const p = (prev ?? null) as Partial<GateOutcomePairDoc> | null;
  return {
    wallet_id: input.walletId,
    group: 'adverse',
    gate_domain: input.gate,
    first_at_ms: typeof p?.first_at_ms === 'number' ? p.first_at_ms : input.nowMs,
    last_ms: Math.max(...input.remainingMoments),
  };
}

// =============================================================================
// Reading
// =============================================================================

type CountableQuery = { count(): { get(): Promise<{ data(): { count?: unknown } }> } };

async function countPairsSince(db: Firestore, walletId: string, group: GateOutcomeGroup, cutoffMs: number): Promise<number> {
  const q = db.collection(GATE_OUTCOME_PAIRS_COLLECTION)
    .where('wallet_id', '==', walletId)
    .where('group', '==', group)
    .where('last_ms', '>=', cutoffMs);
  const agg = await (q as unknown as CountableQuery).count().get();
  const c = agg.data().count;
  if (typeof c !== 'number' || !Number.isSafeInteger(c) || c < 0) throw new Error('gate_outcome_window_count_malformed');
  return c;
}

export async function readGateOutcomeStats(db: Firestore, walletId: string): Promise<GateOutcomeStatsDoc> {
  const snap = await db.collection(GATE_OUTCOME_STATS_COLLECTION).doc(walletId).get();
  return coerceGateOutcomeStats(walletId, snap.exists ? snap.data() : null);
}

/**
 * The presenter's lifetime and windowed distinct-gate counts. A stats document from before the
 * window layout is rebuilt from the outcome rows first. Every read failure throws.
 */
export async function readGateOutcomeCounts(db: Firestore, walletId: string, nowMs: number): Promise<GateOutcomeCounts> {
  const snap = await db.collection(GATE_OUTCOME_STATS_COLLECTION).doc(walletId).get();
  let stats = coerceGateOutcomeStats(walletId, snap.exists ? snap.data() : null);
  if (snap.exists && stats.windows_v !== GATE_OUTCOME_WINDOWS_VERSION) {
    stats = await rebuildGateOutcomeWindows(db, walletId, nowMs);
  }
  if (stats.favorable_gates === 0 && stats.adverse_gates === 0) return emptyGateOutcomeCounts();
  const windows = async (group: GateOutcomeGroup): Promise<Record<VocabularyWindow, number>> => {
    const counts = await Promise.all(VOCABULARY_WINDOWS.map((w) => countPairsSince(db, walletId, group, windowCutoffMs(nowMs, w))));
    const out = { 30: 0, 90: 0, 365: 0 } as Record<VocabularyWindow, number>;
    VOCABULARY_WINDOWS.forEach((w, i) => { out[w] = counts[i] as number; });
    return out;
  };
  const [favorable_windows, adverse_windows] = await Promise.all([windows('favorable'), windows('adverse')]);
  return { favorable_gates: stats.favorable_gates, adverse_gates: stats.adverse_gates, favorable_windows, adverse_windows };
}

// =============================================================================
// Rebuilding from the outcome rows
// =============================================================================

interface OutcomeRowView {
  readonly group: GateOutcomeGroup;
  readonly gate_domain: string;
  readonly occurred_at: number;
  readonly recorded_at_ms: number;
  readonly withdrawn?: boolean;
}

function outcomeRowView(raw: unknown): OutcomeRowView | null {
  const r = (raw ?? {}) as Record<string, unknown>;
  if (r.group !== 'favorable' && r.group !== 'adverse') return null;
  if (typeof r.gate_domain !== 'string' || r.gate_domain.length === 0) return null;
  if (typeof r.occurred_at !== 'number' || !Number.isFinite(r.occurred_at)) return null;
  if (typeof r.recorded_at_ms !== 'number' || !Number.isFinite(r.recorded_at_ms)) return null;
  return { group: r.group, gate_domain: r.gate_domain, occurred_at: r.occurred_at, recorded_at_ms: r.recorded_at_ms, withdrawn: r.withdrawn === true };
}

/** Pure: the pair documents a presenter's outcome rows imply (withdrawn rows count nowhere). */
export function pairsFromOutcomeRows(walletId: string, rows: readonly unknown[]): Map<string, GateOutcomePairDoc> {
  const out = new Map<string, GateOutcomePairDoc>();
  for (const raw of rows) {
    const o = outcomeRowView(raw);
    if (o === null) throw new Error('gate_outcome_row_malformed');
    if (o.withdrawn === true) continue;
    const id = gateOutcomePairDocId(walletId, o.group, o.gate_domain);
    const moment = outcomeMomentMs(o.occurred_at, o.recorded_at_ms);
    const prev = out.get(id);
    out.set(id, {
      wallet_id: walletId,
      group: o.group,
      gate_domain: prev?.gate_domain ?? o.gate_domain,
      first_at_ms: Math.min(prev?.first_at_ms ?? o.recorded_at_ms, o.recorded_at_ms),
      last_ms: Math.max(prev?.last_ms ?? moment, moment),
    });
  }
  return out;
}

const REBUILD_PAGE = 500;
const REBUILD_ATTEMPTS = 3;

/**
 * Rebuild a presenter's pair documents and lifetime counts from its outcome rows, and mark the
 * stats document with the window layout. An outcome recorded while the rows were being read moves
 * the stats revision and the rebuild starts over.
 */
export async function rebuildGateOutcomeWindows(db: Firestore, walletId: string, nowMs: number): Promise<GateOutcomeStatsDoc> {
  const statsRef = db.collection(GATE_OUTCOME_STATS_COLLECTION).doc(walletId);
  for (let attempt = 0; attempt < REBUILD_ATTEMPTS; attempt++) {
    const before = await statsRef.get();
    const rev0 = coerceGateOutcomeStats(walletId, before.exists ? before.data() : null).rev;
    const rows: unknown[] = [];
    let cursor: FirebaseFirestore.QueryDocumentSnapshot | null = null;
    for (;;) {
      let q = db.collection(GATE_OUTCOMES_COLLECTION).where('presenter_wallet_id', '==', walletId);
      if (cursor) q = q.startAfter(cursor);
      const page = await q.limit(REBUILD_PAGE).get();
      for (const d of page.docs) rows.push(d.data());
      if (page.docs.length < REBUILD_PAGE) break;
      cursor = page.docs[page.docs.length - 1] ?? null;
    }
    const pairs = pairsFromOutcomeRows(walletId, rows);
    const existingQuery = db.collection(GATE_OUTCOME_PAIRS_COLLECTION).where('wallet_id', '==', walletId);
    const result = await db.runTransaction(async (txn: Transaction) => {
      const [fresh, existing] = await Promise.all([txn.get(statsRef), txn.get(existingQuery)]);
      const current = coerceGateOutcomeStats(walletId, fresh.exists ? fresh.data() : null);
      if (current.rev !== rev0) return null;
      const prevById = new Map(existing.docs.map((d) => [d.id, d.data() as Partial<GateOutcomePairDoc>]));
      for (const [id, pair] of pairs) {
        const prev = prevById.get(id);
        txn.set(db.collection(GATE_OUTCOME_PAIRS_COLLECTION).doc(id), {
          ...pair,
          first_at_ms: typeof prev?.first_at_ms === 'number' ? Math.min(prev.first_at_ms, pair.first_at_ms) : pair.first_at_ms,
        });
      }
      for (const d of existing.docs) if (!pairs.has(d.id)) txn.delete(d.ref);
      let favorable = 0; let adverse = 0;
      for (const p of pairs.values()) { if (p.group === 'favorable') favorable += 1; else adverse += 1; }
      const next: GateOutcomeStatsDoc = {
        wallet_id: walletId,
        favorable_gates: favorable,
        adverse_gates: adverse,
        windows_v: GATE_OUTCOME_WINDOWS_VERSION,
        rev: current.rev + 1,
        updated_at_ms: nowMs,
      };
      txn.set(statsRef, next as unknown as FirebaseFirestore.DocumentData);
      return next;
    });
    if (result !== null) return result;
  }
  throw new Error('gate_outcome_windows_rebuild_contended');
}
