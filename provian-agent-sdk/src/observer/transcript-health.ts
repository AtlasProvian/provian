/** Local, per-reader diagnosis only. No liveness, enrollment or pricing decision depends on it. */
import { KNOWN_AI_TOOLS } from './ai-tools';

export const NOT_RUNNING_RESPONSES_MIN = 3;
export const NOT_RUNNING_MIN_MS = 10 * 60_000;
export const TOOL_WITNESS_IDLE_MS = 7 * 24 * 60 * 60_000;

export interface Recognition {
  formatSince?: number;
  /** Last confirmed interruption and recovery. Stays local to this reader. */
  lastGap?: { since: number; fresh: number; reason: 'recognition' | 'format' };
  notRunning: number;
  notRunningSince?: number;
  lastMiss?: number;
  lastReadAt?: number;
  lastRecorded?: number;
  // Only the distinct response digests needed for the threshold. Never tool arguments.
  refused?: string[];
}
export type RecognitionReport = { tool: string; reason: 'records_unread' | 'not_seen_running'; since_ms: number };

export function miss(w: Recognition, now: number, digest: string): void {
  if (w.refused?.includes(digest)) return;
  if (w.lastMiss !== undefined && now - w.lastMiss > TOOL_WITNESS_IDLE_MS) {
    w.notRunning = 0;
    delete w.notRunningSince;
    delete w.refused;
  }
  w.notRunningSince ??= now;
  w.lastReadAt = w.lastMiss = now;
  w.notRunning++;
  (w.refused ??= []).push(digest);
  if (w.refused.length > NOT_RUNNING_RESPONSES_MIN) w.refused.shift();
}

export function recorded(w: Recognition, start: number): void {
  if (!Number.isSafeInteger(start) || start <= (w.lastRecorded ?? 0)) return;
  w.lastRecorded = start;
  // An older response may have waited in a queue through a more recent failure.
  if (start <= (w.lastMiss ?? w.notRunningSince ?? 0)) return;
  if (w.notRunningSince !== undefined)
    w.lastGap = { since: w.notRunningSince, fresh: start, reason: 'recognition' };
  w.notRunning = 0;
  delete w.notRunningSince;
  delete w.lastMiss;
  delete w.refused;
}

export function ongoing(w: Recognition, now: number): boolean {
  const seen = w.lastMiss ?? w.lastReadAt;
  return w.notRunning >= NOT_RUNNING_RESPONSES_MIN && w.notRunningSince !== undefined &&
    now - w.notRunningSince >= NOT_RUNNING_MIN_MS && seen !== undefined && seen <= now && now - seen <= TOOL_WITNESS_IDLE_MS;
}

// Never include a customer-supplied name, path, PID, digest or source identifier in the heartbeat.
const publicTools = new Set(KNOWN_AI_TOOLS.map(t => t.tool));
export function recognitionReports(...groups: ReadonlyArray<readonly RecognitionReport[]>): RecognitionReport[] {
  const merged = new Map<string, RecognitionReport>();
  for (const group of groups) for (const { tool, reason, since_ms } of group) {
    const label = publicTools.has(tool) ? tool : 'registered-program';
    const key = label + ':' + reason;
    const current = merged.get(key);
    if (!current || since_ms < current.since_ms) merged.set(key, { tool: label, reason, since_ms });
  }
  return [...merged.values()].sort((a,b) => a.since_ms - b.since_ms || a.tool.localeCompare(b.tool));
}
