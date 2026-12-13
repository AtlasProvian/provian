/**
 * Per-presenter distinct-gate counters for the outcome vocabulary — one document per presenter
 * (`gate_outcome_stats_v1/<wallet id>`), written in the same commit as each accepted outcome, so the
 * vocabulary reads one bounded document whatever the presenter's history.
 */
import crypto from 'crypto';
import type { Firestore } from 'firebase-admin/firestore';
import { utcDayKey, windowStartDay } from '../pvt/actor-stats';

export type GateOutcomeGroup = 'favorable' | 'adverse';

/** Per presenter: distinct gates by group (lifetime count + the last day each gate reported). */
export const GATE_OUTCOME_STATS_COLLECTION = 'gate_outcome_stats_v1';
/** The recent-gate map keeps the last 365 days (the longest vocabulary window), capped. */
export const GATE_OUTCOME_RECENT_DAYS = 366;
export const GATE_OUTCOME_RECENT_MAX_KEYS = 4000;

// =============================================================================

export interface GateOutcomeStatsDoc {
  readonly wallet_id: string;
  /** Distinct gates that ever reported a favorable / adverse outcome for this presenter. */
  readonly favorable_gates: number;
  readonly adverse_gates: number;
  /** Gate key (sha256 of the domain, 32 hex) → the last UTC day it reported, within the last 366 days. */
  readonly favorable_recent: Readonly<Record<string, string>>;
  readonly adverse_recent: Readonly<Record<string, string>>;
  readonly updated_at_ms: number;
}

export function emptyGateOutcomeStats(walletId: string): GateOutcomeStatsDoc {
  return { wallet_id: walletId, favorable_gates: 0, adverse_gates: 0, favorable_recent: {}, adverse_recent: {}, updated_at_ms: 0 };
}

export function gateKey(domain: string): string {
  return crypto.createHash('sha256').update(domain.toLowerCase(), 'utf8').digest('hex').slice(0, 32);
}

function dayMap(v: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof v !== 'object' || v === null) return out;
  for (const [k, d] of Object.entries(v as Record<string, unknown>)) {
    if (/^[0-9a-f]{32}$/.test(k) && typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d)) out[k] = d;
  }
  return out;
}

/** Decode a stored stats document. A malformed counter refuses (never read as zero). */
export function coerceGateOutcomeStats(walletId: string, raw: unknown): GateOutcomeStatsDoc {
  if (raw === undefined || raw === null) return emptyGateOutcomeStats(walletId);
  const r = raw as Record<string, unknown>;
  const count = (v: unknown): number => {
    if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new Error('gate_outcome_stats_malformed');
    return v;
  };
  return {
    wallet_id: walletId,
    favorable_gates: count(r.favorable_gates),
    adverse_gates: count(r.adverse_gates),
    favorable_recent: dayMap(r.favorable_recent),
    adverse_recent: dayMap(r.adverse_recent),
    updated_at_ms: typeof r.updated_at_ms === 'number' ? r.updated_at_ms : 0,
  };
}

/** Pure: record one gate's outcome in the presenter's counters. */
export function applyGateOutcomeToStats(
  current: GateOutcomeStatsDoc,
  input: { group: GateOutcomeGroup; gate: string; firstForPair: boolean; occurredMs: number; nowMs: number },
): GateOutcomeStatsDoc {
  const key = gateKey(input.gate);
  const day = utcDayKey(Math.min(input.occurredMs, input.nowMs));
  const oldest = windowStartDay(input.nowMs, GATE_OUTCOME_RECENT_DAYS);
  const field = input.group === 'favorable' ? 'favorable_recent' : 'adverse_recent';
  const recent: Record<string, string> = {};
  for (const [k, d] of Object.entries(current[field])) if (d >= oldest) recent[k] = d;
  if (day >= oldest && (recent[key] === undefined || recent[key] < day)) recent[key] = day;
  // Cap: drop the gates whose last report is oldest (each still counts in the lifetime total).
  const keys = Object.keys(recent);
  if (keys.length > GATE_OUTCOME_RECENT_MAX_KEYS) {
    keys.sort((a, b) => (recent[a] < recent[b] ? -1 : recent[a] > recent[b] ? 1 : a < b ? -1 : 1));
    for (const k of keys.slice(0, keys.length - GATE_OUTCOME_RECENT_MAX_KEYS)) delete recent[k];
  }
  const countField = input.group === 'favorable' ? 'favorable_gates' : 'adverse_gates';
  return {
    ...current,
    [field]: recent,
    [countField]: current[countField] + (input.firstForPair ? 1 : 0),
    updated_at_ms: input.nowMs,
  };
}

/** Pure: distinct gates in the last `days` UTC days (today included). */
export function gatesInWindow(recent: Readonly<Record<string, string>>, nowMs: number, days: number): number {
  const start = windowStartDay(nowMs, days);
  const today = utcDayKey(nowMs);
  let n = 0;
  for (const d of Object.values(recent)) if (d >= start && d <= today) n += 1;
  return n;
}

export async function readGateOutcomeStats(db: Firestore, walletId: string): Promise<GateOutcomeStatsDoc> {
  const snap = await db.collection(GATE_OUTCOME_STATS_COLLECTION).doc(walletId).get();
  return coerceGateOutcomeStats(walletId, snap.exists ? snap.data() : null);
}

