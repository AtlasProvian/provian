/**
 * An agent's bond and the claims against it, read from the relay.
 *
 * The relay answers in full to the person linked to a party's agent and publicly to everyone else, so
 * the read is signed when this phone can sign it. When it cannot, or the relay does not accept the
 * sign-in, the open answer is shown instead of nothing.
 */

/** Read by anyone but a party's own person, `description` and `evidence_pe_ids` are empty. */
export interface AgentBondClaim {
    claim_id: string;
    bond_id: string;
    claimant_wallet_id: string;
    respondent_wallet_id: string;
    description: string;
    evidence_pe_ids: string[];
    filing_fee_pvt: string;
    status: string;
    created_at: number;
    resolved_at?: number;
}

export interface AgentBondDetails {
    bond: {
        bond_id: string;
        status: string;
        /** Null when the relay holds no amount from Base. */
        amount_pvt: string | null;
        trust_discount_bps: number | null;
        renewal_deadline: number;
        last_renewal_at: number;
        pending_claims: number;
        chain: string;
        created_at: number;
    };
    claims: AgentBondClaim[];
    renewals: Array<{ renewal_id: string; new_deadline: number; renewed_at: number }>;
    /** The relay did not take the sign-in, so this is the public answer: an empty claim list is not "no claims". */
    signInFailed: boolean;
}

export interface AgentBondReader {
    /** The request signed with this person's wallet, or null when the phone holds no sign-in. */
    signedIn(path: string): Promise<Response | null>;
    open(path: string): Promise<Response>;
}

/**
 * Null when the agent has no bond. Throws when that is not known: the relay could not be read, or it
 * did not take the sign-in and the open read, which leaves out a bond that has ended, found nothing.
 */
export async function readAgentBond(agentId: string, reader: AgentBondReader): Promise<AgentBondDetails | null> {
    const path = `/v1/bonds/${encodeURIComponent(agentId)}`;
    const signed = await reader.signedIn(path).catch(() => undefined);
    if (signed?.status === 404) return null;
    const response = signed?.ok ? signed : await reader.open(path);
    if (response.status === 404 && signed === null) return null;
    if (!response.ok) throw new Error(`Bond read failed: HTTP ${response.status}`);
    const details = await response.json() as Omit<AgentBondDetails, 'signInFailed'>;
    return { ...details, signInFailed: signed !== null && response !== signed };
}

/** What names a claim in a list: its own words, or a short form of its id for a reader who may not see them. */
export function claimHeading(claim: Pick<AgentBondClaim, 'claim_id' | 'description'>): string {
    if (claim.description) return claim.description;
    return claim.claim_id.length > 14 ? `${claim.claim_id.slice(0, 8)}…${claim.claim_id.slice(-4)}` : claim.claim_id;
}
