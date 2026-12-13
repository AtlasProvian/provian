/**
 * GATE-WRITTEN APPROVAL REQUEST — the pure rules (no Firestore, no clock beyond an injected `nowMs`).
 *
 * A gate action ({@link ./gate-action}) verified by the relay becomes ONE request in the approval
 * request collection, addressed to every approver the gate named. The first approver is the
 * request's `human_user_id` (so the existing inbox, seal and account-deletion paths find it); each
 * further approver gets a small SLOT record in the same collection that points at the request, so
 * it reaches that approver's inbox too. A slot carries no agent id, so it never appears in an
 * agent's own listing.
 *
 * Each approver answers once, with an EIP-191 signature from their own wallet address over the gate
 * approval message. The request is `satisfied` when distinct approvers who approved reach the
 * gate's `required`; any approver rejecting makes it `rejected`.
 *
 * The request id is derived from the action hash, so carrying the same signed action twice returns
 * the one existing request instead of opening a second.
 */
import crypto from 'crypto';
import type { GateActionEnvelope } from './gate-action';
import {
  APPROVAL_REQUEST_TTL_MS,
  type GateApproval,
  type GateApprover,
  type HumanApprovalRequestRecord,
} from './human-approval-request';

export const GATE_APPROVAL_SLOT_KIND = 'gate_action_slot';

/** A further approver's pointer into the request (same collection, never visible to the agent). */
export interface GateApprovalSlotRecord {
  /** The slot's own id (`<request id>_a<index>`); the inbox pages on it. */
  readonly request_id: string;
  readonly kind: typeof GATE_APPROVAL_SLOT_KIND;
  readonly parent_request_id: string;
  readonly human_user_id: string;
  /** `pending` until this approver answers (`answered`) or the request closes (`closed`). */
  readonly status: 'pending' | 'answered' | 'closed';
  readonly created_at_ms: number;
  readonly expires_at_ms: number;
}

/** The request id for a gate action: `apr_` + 32 hex of a domain-separated hash of the action. */
export function gateApprovalRequestId(actionSha256: string): string {
  return `apr_${crypto.createHash('sha256').update(`provian-gate-approval-request:${actionSha256}`, 'utf8').digest('hex').slice(0, 32)}`;
}

export function gateApprovalSlotId(requestId: string, index: number): string {
  return `${requestId}_a${index}`;
}

/**
 * Build the request + slot records from a VERIFIED envelope and the approvers the relay resolved
 * (in envelope order). The request lives no longer than the gate's own `exp`.
 */
export function buildGateApprovalRequest(input: {
  readonly envelope: GateActionEnvelope;
  readonly actionSha256: string;
  readonly approvers: readonly GateApprover[];
  readonly nowMs: number;
}): { record: HumanApprovalRequestRecord; slots: GateApprovalSlotRecord[] } {
  const { envelope, actionSha256, approvers, nowMs } = input;
  if (approvers.length === 0) throw new Error('gate approval request needs an approver');
  const requestId = gateApprovalRequestId(actionSha256);
  const expiresAtMs = Math.min(nowMs + APPROVAL_REQUEST_TTL_MS, envelope.exp * 1000);
  const record: HumanApprovalRequestRecord = {
    request_id: requestId,
    agent_wallet_id: envelope.agent.wallet_id,
    human_user_id: approvers[0].user_id,
    // The gate's own text (never agent-written), for this request's approvers only.
    action_description: envelope.text,
    action_description_sha256: actionSha256,
    subject_pe_id: null,
    status: 'pending',
    created_at_ms: nowMs,
    expires_at_ms: expiresAtMs,
    satisfied_by_pe_id: null,
    decision: null,
    kind: 'gate_action',
    gate_action: JSON.parse(JSON.stringify(envelope)) as Record<string, unknown>,
    gate_domain: envelope.gate,
    action_sha256: actionSha256,
    approvers_required: envelope.approvers.required,
    approvers: approvers.map((a) => ({ ...a, address: a.address.toLowerCase() })),
    approvals: [],
    sealed_approvers: {},
    sealed_decisions: {},
  };
  const slots = approvers.slice(1).map((a, i): GateApprovalSlotRecord => ({
    request_id: gateApprovalSlotId(requestId, i + 1),
    kind: GATE_APPROVAL_SLOT_KIND,
    parent_request_id: requestId,
    human_user_id: a.user_id,
    status: 'pending',
    created_at_ms: nowMs,
    expires_at_ms: expiresAtMs,
  }));
  return { record, slots };
}

/** Outcome of a set of approvals against `required`: any rejection rejects; enough approvals satisfy. */
export function gateApprovalOutcome(
  approvals: readonly Pick<GateApproval, 'approver_wallet_id' | 'decision'>[],
  required: number,
): 'pending' | 'satisfied' | 'rejected' {
  if (approvals.some((a) => a.decision === 'rejected')) return 'rejected';
  const approved = new Set(approvals.filter((a) => a.decision === 'approved').map((a) => a.approver_wallet_id));
  return approved.size >= required ? 'satisfied' : 'pending';
}

/** The approver entry for an authenticated human, or null when the request does not address them. */
export function approverForUser(record: Pick<HumanApprovalRequestRecord, 'approvers'>, userId: string): GateApprover | null {
  if (!userId) return null;
  return (record.approvers ?? []).find((a) => a.user_id === userId) ?? null;
}

/**
 * What an addressed approver's phone reads: the gate's verbatim signed envelope (so the phone
 * re-verifies the domain signature itself), the domain, the action hash it signs, and where the
 * request stands. `action_description` carries the gate's own text for clients that read that key.
 */
export function toApproverFacingGateRequest(r: HumanApprovalRequestRecord, approver: GateApprover): Record<string, unknown> {
  const mine = (r.approvals ?? []).find((a) => a.approver_wallet_id === approver.wallet_id) ?? null;
  return {
    request_id: r.request_id,
    kind: 'gate_action',
    agent_wallet_id: r.agent_wallet_id,
    gate_action: r.gate_action ?? null,
    gate_domain: r.gate_domain ?? null,
    action_sha256: r.action_sha256 ?? r.action_description_sha256,
    action_description: r.action_description,
    action_description_sha256: r.action_description_sha256,
    subject_pe_id: r.subject_pe_id,
    required: r.approvers_required ?? 1,
    approvals: (r.approvals ?? []).filter((a) => a.decision === 'approved').length,
    approver_wallet_id: approver.wallet_id,
    approver_address: approver.address,
    your_decision: mine?.decision ?? null,
    status: r.status,
    created_at_ms: r.created_at_ms,
    expires_at_ms: r.expires_at_ms,
  };
}
