/** Why a payee is withheld while its owner changes membership. */
export const MEMBERSHIP_TRANSITION_PENDING = 'recourse_membership_transition_pending';
export const ADDRESS_BINDING_PENDING = 'recourse_address_binding_pending';
export const UNKNOWN_ADDRESS_BINDING = 'recourse_unknown_binding';
/**
 * A recipient cannot be paid right now, through no fault of the batch or of the system: its owner
 * is part-way through joining, leaving or renewing, and until that completes the owner's
 * membership — and so what its issuance contributes — is undecided. It is a verdict about that one
 * recipient, never about the payees it shares a batch with.
 */
export class IssuanceRecipientWithheld extends Error {
  constructor(readonly reason: string, readonly account?: string) { super(`recourse_settlement_execution_${reason}`); }
}
