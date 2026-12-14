/**
 * The person's gate-outcomes list, page by page: the relay returns 50 at a time, newest first, with
 * a cursor for the next (older) page. The list follows the cursor to the end, and an outcome named
 * by a notification or an attention row is shown wherever it falls: when it is not on a loaded page
 * it is fetched on its own.
 */
import type { GateOutcome, GateOutcomePage } from '../../services/RelayAPIService';

export interface OutcomeListState {
    readonly outcomes: readonly GateOutcome[];
    /** The next page's cursor; null when the last page is loaded. */
    readonly nextCursor: string | null;
}

/** Append a page, keeping the first copy of an outcome that appears twice. */
export function mergeOutcomePage(existing: readonly GateOutcome[], page: readonly GateOutcome[]): GateOutcome[] {
    const ids = new Set(existing.map((o) => o.outcome_id));
    return [...existing, ...page.filter((o) => !ids.has(o.outcome_id) && (ids.add(o.outcome_id), true))];
}

/** The first page. */
export async function loadFirstOutcomePage(fetchPage: (cursor: string | null) => Promise<GateOutcomePage>): Promise<OutcomeListState> {
    const page = await fetchPage(null);
    return { outcomes: mergeOutcomePage([], page.outcomes), nextCursor: page.nextCursor };
}

/** The next page appended (the state unchanged at the end of the list). Throws when the read fails. */
export async function loadNextOutcomePage(
    state: OutcomeListState,
    fetchPage: (cursor: string | null) => Promise<GateOutcomePage>,
): Promise<OutcomeListState> {
    if (state.nextCursor === null) return state;
    const page = await fetchPage(state.nextCursor);
    // A relay that hands back the same cursor would loop forever: stop at it.
    const nextCursor = page.nextCursor === state.nextCursor ? null : page.nextCursor;
    return { outcomes: mergeOutcomePage(state.outcomes, page.outcomes), nextCursor };
}

export type FocusedOutcome =
    | { readonly status: 'none' }
    | { readonly status: 'loaded' }
    | { readonly status: 'fetched'; readonly outcome: GateOutcome }
    | { readonly status: 'not_found' }
    | { readonly status: 'error' };

/**
 * The outcome a notification or attention row named: already on a loaded page, or fetched by id.
 * Never throws: an unreadable outcome is `error` (try again), a missing one `not_found`.
 */
export async function resolveFocusedOutcome(
    loaded: readonly GateOutcome[],
    focusId: string | null | undefined,
    fetchOne: (id: string) => Promise<GateOutcome | null>,
): Promise<FocusedOutcome> {
    if (!focusId) return { status: 'none' };
    if (loaded.some((o) => o.outcome_id === focusId)) return { status: 'loaded' };
    try {
        const one = await fetchOne(focusId);
        return one === null || one.outcome_id !== focusId ? { status: 'not_found' } : { status: 'fetched', outcome: one };
    } catch {
        return { status: 'error' };
    }
}

/** The list as shown: the focused outcome first (from the pages, else the one fetched for it), then the rest. */
export function orderWithFocus(outcomes: readonly GateOutcome[], focusId: string | null | undefined, fetched: GateOutcome | null): GateOutcome[] {
    if (!focusId) return [...outcomes];
    const focused = outcomes.find((o) => o.outcome_id === focusId) ?? (fetched?.outcome_id === focusId ? fetched : null);
    const rest = outcomes.filter((o) => o.outcome_id !== focusId);
    return focused ? [focused, ...rest] : rest;
}
