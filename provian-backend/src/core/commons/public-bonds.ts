/**
 * The Commons view of bonds and claims: only what the BondPool contract on Base already publishes.
 *
 * Each row is built from named fields. A relay record also holds the claim's description, its
 * evidence, the relay's own wallet and claim ids and notes on how it was resolved; none of those are
 * on Base and none appear here. A record for another chain, or a claim with no on-chain id, is left out.
 */
import type { BondClaimDocument, BondDocument } from '../agent-bank/types';

export interface PublicBond {
  /** The bonded address: Base keys a bond by it. */
  bond_id: string;
  agent_address: string;
  autonomy_level: number;
  amount_pvt: string;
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

export function publicBond(bond: BondDocument): PublicBond | null {
  if (bond.chain !== 'base' || !bond.agent_address) return null;
  return {
    bond_id: bond.agent_address,
    agent_address: bond.agent_address,
    autonomy_level: bond.autonomy_level,
    amount_pvt: bond.amount_pvt,
    status: bond.status,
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
