/**
 * The public view of bonds and claims, on the Commons and on `/v1/bonds`: only what the BondPool contract on Base already publishes.
 *
 * Each row is built from named fields. A relay record also holds the claim's description, its
 * evidence, the relay's own wallet and claim ids and notes on how it was resolved; none of those are
 * on Base and none appear here. A record for another chain, or a claim with no on-chain id, is left out.
 */
import { formatUnits } from 'ethers';
import type { BondClaimDocument, BondDocument, BondRenewalDocument } from '../agent-bank/types';

export interface PublicBond {
  /** The bonded address: Base keys a bond by it. */
  bond_id: string;
  agent_address: string;
  autonomy_level: number;
  /** The collateral last recorded from a Base event: posting, top-up or slash. Null when none was. */
  amount_pvt: string | null;
  status: string;
  created_at: number;
  renewal_due_at: number;
}

export interface PublicBondClaim {
  /** The bytes32 id from the claim's on-chain filing. */
  claim_id: string;
  claimant_address: string;
  respondent_address: string;
  /** Released apps print these two names; they carry the same Base addresses. */
  claimant_wallet_id: string;
  respondent_wallet_id: string;
  status: string;
  filed_at: number;
}

type RecordedCollateral = Pick<BondDocument, 'collateral_atomic' | 'posted_locked_atomic'>;

/** Below a millionth of a PVT: what the contract's own rounding leaves on a 750 PVT bond. */
const DUST_ATOMIC = 10n ** 12n;

/**
 * Always with a decimal point (`750.0`). Released apps take a bare integer for atomic units and would
 * print 750 as 0.00.
 */
export function pvtFromAtomic(atomic: bigint): string {
  const shown = atomic - (atomic % DUST_ATOMIC);
  return shown === 0n ? '0' : formatUnits(shown, 18);
}

/** `amount_pvt` on the relay record is the relay's own requirement, worked out from a private score. */
export function publicBondAtomic(bond: RecordedCollateral): bigint | null {
  const recorded = bond.collateral_atomic ?? bond.posted_locked_atomic;
  return recorded !== undefined && /^\d+$/.test(recorded) ? BigInt(recorded) : null;
}

export function publicBondAmount(bond: RecordedCollateral): string | null {
  const atomic = publicBondAtomic(bond);
  return atomic === null ? null : pvtFromAtomic(atomic);
}

export function publicBond(bond: BondDocument): PublicBond | null {
  if (bond.chain !== 'base' || !bond.agent_address) return null;
  return {
    bond_id: bond.agent_address,
    agent_address: bond.agent_address,
    autonomy_level: bond.autonomy_level,
    amount_pvt: publicBondAmount(bond),
    // `expired` is the relay's own late-renewal mark; the bond is still active on Base.
    status: bond.status === 'expired' ? 'active' : bond.status,
    created_at: bond.created_at,
    renewal_due_at: bond.renewal_deadline,
  };
}

export function publicBondClaim(claim: BondClaimDocument): PublicBondClaim | null {
  if (claim.chain !== 'base' || !claim.onchain_claim_id) return null;
  return {
    claim_id: claim.onchain_claim_id,
    claimant_address: claim.claimant_address,
    respondent_address: claim.respondent_address,
    claimant_wallet_id: claim.claimant_address,
    respondent_wallet_id: claim.respondent_address,
    // A decision recorded before its settlement on Base is still an open claim there.
    status: claim.onchain_settlement === 'pending' ? 'filed' : claim.status,
    filed_at: claim.created_at,
  };
}

export interface PublicBondDetails {
  bond: PublicBond & {
    chain: string;
    /** Always null: the relay's figure comes from a private score, and the bond's owner reads it signed in. */
    trust_discount_bps: null;
    renewal_deadline: number;
    last_renewal_at: number;
    pending_claims: number;
  };
  claims: PublicBondClaimDetails[];
  renewals: { renewal_id: string; tx_hash: string; new_deadline: number; renewed_at: number }[];
}

export interface PublicBondClaimDetails extends PublicBondClaim {
  bond_id: string;
  filing_fee_pvt: string;
  filing_tx_hash: string;
  created_at: number;
  resolved_at?: number;
  /**
   * Always empty: the claim's words and evidence belong to its parties. Released apps read both
   * names without checking for them, so they are sent rather than left out.
   */
  description: '';
  evidence_pe_ids: [];
}

/** `bond_id` here is the relay's handle: renewing and topping up take it. */
export function publicBondClaimDetails(claim: BondClaimDocument): PublicBondClaimDetails | null {
  const row = publicBondClaim(claim);
  if (!row) return null;
  return {
    ...row,
    bond_id: claim.bond_id,
    filing_fee_pvt: claim.filing_fee_pvt,
    filing_tx_hash: claim.filing_tx_hash,
    created_at: claim.created_at,
    ...(row.status !== 'filed' && claim.resolved_at ? { resolved_at: claim.resolved_at } : {}),
    description: '',
    evidence_pe_ids: [],
  };
}

export function publicBondDetails(details: {
  bond: BondDocument; claims: BondClaimDocument[]; renewals: BondRenewalDocument[];
}): PublicBondDetails | null {
  const row = publicBond(details.bond);
  if (!row) return null;
  const { bond } = details;
  const claims = details.claims.flatMap((claim) => publicBondClaimDetails(claim) ?? []);
  return {
    bond: {
      ...row,
      bond_id: bond.bond_id,
      chain: bond.chain,
      trust_discount_bps: null,
      renewal_deadline: bond.renewal_deadline,
      last_renewal_at: bond.last_renewal_at,
      pending_claims: claims.filter((claim) => claim.status === 'filed').length,
    },
    claims,
    renewals: details.renewals.map((renewal) => ({
      renewal_id: renewal.tx_hash,
      tx_hash: renewal.tx_hash,
      new_deadline: renewal.new_deadline,
      renewed_at: renewal.renewed_at,
    })),
  };
}
