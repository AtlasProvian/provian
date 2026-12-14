/**
 * Which gate outcomes this person has already seen. A new outcome a site files about the person
 * stays in their attention rows until they open THAT outcome: tap it in the outcomes list, or open
 * it from a notification or an attention row. Loading the list marks nothing; another outcome that
 * merely appeared on the same page keeps its own reminder. Outcome ids are not secret, so
 * AsyncStorage holds the set.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import type { GateOutcome } from '../../services/RelayAPIService';

const KEY = 'provian_gate_outcomes_seen_v1';
/** The set is capped so it never grows without bound; the newest ids are kept. */
const MAX_IDS = 500;

export async function seenOutcomeIds(): Promise<Set<string>> {
    try {
        const raw = await AsyncStorage.getItem(KEY);
        const parsed: unknown = raw ? JSON.parse(raw) : [];
        return new Set(Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : []);
    } catch {
        return new Set();
    }
}

export async function markOutcomesSeen(ids: readonly string[]): Promise<void> {
    if (ids.length === 0) return;
    const seen = await seenOutcomeIds();
    let added = false;
    for (const id of ids) if (!seen.has(id)) { seen.add(id); added = true; }
    if (!added) return;
    const list = [...seen].slice(-MAX_IDS);
    try { await AsyncStorage.setItem(KEY, JSON.stringify(list)); } catch { /* best effort */ }
}

/** The person opened this one outcome: it alone is marked seen. */
export async function markOutcomeOpened(id: string): Promise<void> {
    if (typeof id !== 'string' || id.length === 0) return;
    await markOutcomesSeen([id]);
}

/** An outcome needs the person while it is new to them and still stands (a withdrawn one does not). */
export function outcomeNeedsAttention(o: Pick<GateOutcome, 'outcome_id' | 'withdrawn'>, seen: ReadonlySet<string>): boolean {
    return o.withdrawn !== true && !seen.has(o.outcome_id);
}
