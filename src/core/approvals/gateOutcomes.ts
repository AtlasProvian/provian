/**
 * Gate outcomes — display rules for the person's own outcomes view.
 */
import type { GateOutcome } from '../../services/RelayAPIService';

/** The outcome names a site can record, each with its own label. */
export const GATE_OUTCOME_NAMES = [
    'completed', 'paid', 'violated_policy', 'exceeded_scope', 'harmful_output', 'security_incident',
] as const;

/** The i18n key for a known outcome, or null (an unknown outcome shows as recorded). */
export function outcomeLabelKey(outcome: string): string | null {
    return (GATE_OUTCOME_NAMES as readonly string[]).includes(outcome) ? `gateOutcomes.outcome.${outcome}` : null;
}

/** Only an adverse outcome the person has not contested yet, and the site has not withdrawn, can be contested. */
export function canContestOutcome(o: Pick<GateOutcome, 'group' | 'contested' | 'withdrawn'>): boolean {
    return o.group === 'adverse' && !o.contested && o.withdrawn !== true;
}
