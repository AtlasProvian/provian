import type { SessionLog } from './session';

export type Verdict = 'ok' | 'no_record' | 'extra_records' | 'unmatched' | 'same_turn' | 'signed_out' | 'unreachable' | 'harness_error';
export interface Check { verdict: Verdict; records: number; detail?: string }

export function verdictOf(log: SessionLog, opts: { replies: number[]; expectSecondTurn: boolean; limited: string | null }): Check {
  // A typed chat is counted from the keyboard even when the markers see nothing, so a record alone
  // proves nothing about the markers. The markers must see every reply as a new turn: that is all a
  // voice chat has to be counted by.
  const counts = JSON.stringify(log.markerVerdicts.at(-1)?.counts ?? []);
  const missedFirst = !opts.replies[0];
  // A reply missing because the provider is refusing the account for now: say so, not that the
  // markers broke.
  if (opts.limited && opts.replies.some(n => n === 0)) return { verdict: 'unreachable', records: log.records, detail: `the provider is not answering: "${opts.limited}"` };
  const markersUnmatched = log.markerVerdicts.length > 0 && !log.markerVerdicts.some(v => v.matched);
  if (markersUnmatched || missedFirst) return { verdict: 'unmatched', records: log.records, detail: `the markers missed the first turn (counts ${counts})` };
  if (opts.expectSecondTurn && !opts.replies[1]) return { verdict: 'same_turn', records: log.records, detail: 'the second reply was no new turn' };
  if (log.records === 1) return { verdict: 'ok', records: 1 };
  if (log.records > 1) return { verdict: 'extra_records', records: log.records };
  return { verdict: 'no_record', records: 0, detail: `turns ${log.turnsAdded}, keyboard ${log.keyboardInputs}` };
}
