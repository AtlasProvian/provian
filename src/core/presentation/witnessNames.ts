/**
 * Witness and signer names: `POST /v1/wallet/witness-names` with up to 20 ids (a 64-hex signer key
 * or a device id) answers the PUBLIC profile name of each id's owner, where there is one. The
 * request goes through the wallet transport with its body sealed, so the ids are not readable on the
 * way. An id with no public name is absent; a failed read answers {} and the short key shows.
 */
import type { WitnessNames } from './disclosureDisplay';

export const WITNESS_NAMES_PATH = '/v1/wallet/witness-names';
export const WITNESS_NAMES_MAX_IDS = 20;

/** The names in an answer, for exactly the ids asked about (anything else in the answer is ignored). */
export function readWitnessNames(body: unknown, asked: readonly string[]): Record<string, string> {
    const out: Record<string, string> = {};
    if (typeof body !== 'object' || body === null) return out;
    const names = (body as { names?: unknown }).names;
    if (typeof names !== 'object' || names === null) return out;
    for (const id of asked) {
        if (!Object.prototype.hasOwnProperty.call(names, id)) continue;
        const v = (names as Record<string, unknown>)[id];
        if (typeof v === 'string' && v.trim().length > 0) out[id] = v.trim();
    }
    return out;
}

/** The authenticated request the wallet transport makes (RelayAPIService.commonsRequest). */
export type WalletRequest = (method: 'POST', path: string, body: unknown) => Promise<{ ok: boolean; json(): Promise<unknown> }>;

/** Resolve names for the ids (at most 20 per call); never throws. */
export async function fetchWitnessNames(ids: readonly string[], request: WalletRequest): Promise<WitnessNames> {
    const asked = [...new Set(ids)].slice(0, WITNESS_NAMES_MAX_IDS);
    if (asked.length === 0) return {};
    try {
        const res = await request('POST', WITNESS_NAMES_PATH, { ids: asked });
        if (!res.ok) return {};
        return readWitnessNames(await res.json(), asked);
    } catch {
        return {};
    }
}
