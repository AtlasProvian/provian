/**
 * Gate outcomes — display rules for the person's own outcomes view.
 */
import type { GateOutcome } from '../../services/RelayAPIService';
import { CONTEST_STATEMENT_MAX_CODE_POINTS, parseContestStatement } from '../presentation/gateWire';

/** The outcome names a site can record, each with its own label. */
export const GATE_OUTCOME_NAMES = [
    'completed', 'paid', 'violated_policy', 'exceeded_scope', 'harmful_output', 'security_incident',
] as const;

/** The i18n key for a known outcome, or null (an unknown outcome shows as recorded). */
export function outcomeLabelKey(outcome: string): string | null {
    return (GATE_OUTCOME_NAMES as readonly string[]).includes(outcome) ? `gateOutcomes.outcome.${outcome}` : null;
}

/**
 * Any outcome, favorable or adverse, can be contested once (the relay's rule): not one already
 * contested, and not one the site has withdrawn.
 */
export function canContestOutcome(o: Pick<GateOutcome, 'contested' | 'withdrawn'>): boolean {
    return !o.contested && o.withdrawn !== true;
}

/** A contest statement's length as the relay counts it: Unicode code points after trimming. */
export function contestStatementLength(raw: string): number {
    return Array.from(raw.trim()).length;
}

/** Whether the statement can be sent: 1 to CONTEST_STATEMENT_MAX_CODE_POINTS code points after trimming. */
export function contestStatementSendable(raw: string): boolean {
    return parseContestStatement(raw) !== null;
}

/**
 * The text box's own limit, in UTF-16 units (what a text input counts): room for the longest
 * statement the relay accepts even when every character takes two units, so the box never cuts a
 * valid statement short; the send button enforces the real limit.
 */
export const CONTEST_INPUT_MAX_UNITS = CONTEST_STATEMENT_MAX_CODE_POINTS * 2;
