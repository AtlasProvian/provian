import * as crypto from 'crypto';
import {
  HUMAN_APPROVAL_SEAL_STAMP_SINCE_MS,
  humanApprovalVerifiedFields,
  verifyApprovalRequestForSeal,
  type ApprovalRequestSealVerdict,
  type VerifiedApprovalRequest,
} from './human-approval-earning';
import { ORDINARY_ACCRUAL_REPLAY_SOURCE } from './cutover/ordinary-accrual-intake';

// After the seal-stamp line, so a satisfied request without a stamp is a live, unsealed one.
const NOW = HUMAN_APPROVAL_SEAL_STAMP_SINCE_MS + 86_400_000;
const REQ = `apr_${'a'.repeat(32)}`;
const SUBJECT = `sha256:${'d'.repeat(64)}`;
const HUMAN = 'human_1';
const AGENT = 'wallet_aw_1';
const PE = 'pe_approval_1';
const hashOf = (anchor: string) => crypto.createHash('sha256').update(`human_approval:${anchor}`).digest('hex');

const record = (over: Record<string, unknown> = {}): Record<string, unknown> => ({
  request_id: REQ,
  agent_wallet_id: AGENT,
  human_user_id: HUMAN,
  action_description: 'Pay 12 USDC',
  action_description_sha256: SUBJECT,
  subject_pe_id: null,
  status: 'pending',
  created_at_ms: NOW - 1000,
  expires_at_ms: NOW + 60_000,
  satisfied_by_pe_id: null,
  decision: null,
  ...over,
});

const verify = (over: {
  requestId?: string | null;
  request?: unknown;
  callerUserId?: string;
  approval?: Partial<{ agent_wallet_id: string; subject_hash: string | null; decision: 'approved' | 'rejected' }>;
  approvalPeId?: string;
  clientPeId?: string | null;
  nowMs?: number;
} = {}): ApprovalRequestSealVerdict => verifyApprovalRequestForSeal({
  requestId: 'requestId' in over ? over.requestId : REQ,
  request: 'request' in over ? over.request : record(),
  callerUserId: over.callerUserId ?? HUMAN,
  approval: { agent_wallet_id: AGENT, subject_hash: SUBJECT, decision: 'approved', ...(over.approval ?? {}) },
  approvalPeId: over.approvalPeId ?? PE,
  ...('clientPeId' in over ? { clientPeId: over.clientPeId } : {}),
  nowMs: over.nowMs ?? NOW,
});

const refusal = (v: ApprovalRequestSealVerdict): string => (v.ok ? 'ok' : v.reason);

describe('verifyApprovalRequestForSeal — a human_approval answers a REAL, live request addressed to this human (2026-09-30)', () => {
  it('ADMIT: an existing pending, unexpired request of mine, same agent, matching subject hash', () => {
    const v = verify();
    expect(v.ok).toBe(true);
    expect(v.ok && v.verified.requestId).toBe(REQ);
    expect(v.ok && v.verified.claim).toBe('pending');
  });

  it('ADMIT: a request the app already resolved with THIS envelope (resolve runs before the PE queue flushes)', () => {
    const v = verify({ request: record({ status: 'satisfied', satisfied_by_pe_id: PE, decision: 'approved' }) });
    expect(v.ok && v.verified.claim).toBe('satisfied_by_this_pe');
  });

  it('RED: no / malformed request_id (a bare subject hash names no request)', () => {
    expect(refusal(verify({ requestId: null }))).toBe('no_request_id');
    expect(refusal(verify({ requestId: 'apr_short' }))).toBe('no_request_id');
    expect(refusal(verify({ requestId: `apr_${'A'.repeat(32)}` }))).toBe('no_request_id');
  });

  it('RED: a fabricated id — no such request', () => {
    expect(refusal(verify({ request: null }))).toBe('request_not_found');
    expect(refusal(verify({ request: undefined }))).toBe('request_not_found');
  });

  it('RED: another human\'s request', () => {
    expect(refusal(verify({ request: record({ human_user_id: 'human_2' }) }))).toBe('not_addressed_to_caller');
    expect(refusal(verify({ callerUserId: '' }))).toBe('not_addressed_to_caller');
  });

  it('ADMIT: a request the app resolved with the PHONE\'S envelope id (PE v2 pe_id), sealed under the relay id (2026-10-17)', () => {
    // The app resolves with its own uuid before the batch flushes; the meter seals the act under
    // `pe_m_<hash>`. Either id is this envelope.
    const v = verify({
      request: record({ status: 'satisfied', satisfied_by_pe_id: 'c0ffee00-1234-4abc-8def-0123456789ab', decision: 'approved' }),
      clientPeId: 'c0ffee00-1234-4abc-8def-0123456789ab',
    });
    expect(v.ok && v.verified.claim).toBe('satisfied_by_this_pe');
  });

  it('RED: the client id is not a wildcard — a request another envelope resolved stays resolved', () => {
    expect(refusal(verify({
      request: record({ status: 'satisfied', satisfied_by_pe_id: 'c0ffee00-1234-4abc-8def-0123456789ab', decision: 'approved' }),
      clientPeId: 'deadbeef-1234-4abc-8def-0123456789ab',
    }))).toBe('already_resolved');
    expect(refusal(verify({
      request: record({ status: 'satisfied', satisfied_by_pe_id: 'c0ffee00-1234-4abc-8def-0123456789ab', decision: 'approved' }),
    }))).toBe('already_resolved');
    expect(refusal(verify({
      request: record({ status: 'satisfied', satisfied_by_pe_id: '', decision: 'approved' }),
      clientPeId: '',
    }))).toBe('already_resolved');
  });

  it('RED: another agent, or a subject hash that is not the described action', () => {
    expect(refusal(verify({ approval: { agent_wallet_id: 'wallet_aw_2' } }))).toBe('agent_mismatch');
    expect(refusal(verify({ approval: { subject_hash: `sha256:${'e'.repeat(64)}` } }))).toBe('subject_hash_mismatch');
    expect(refusal(verify({ approval: { subject_hash: null } }))).toBe('subject_hash_mismatch');
  });

  it('RED: expired (by clock or by status) and already resolved (by another PE, or with another decision)', () => {
    expect(refusal(verify({ request: record({ expires_at_ms: NOW }) }))).toBe('expired');
    expect(refusal(verify({ request: record({ status: 'expired' }) }))).toBe('expired');
    expect(refusal(verify({ request: record({ status: 'satisfied', satisfied_by_pe_id: 'pe_other', decision: 'approved' }) }))).toBe('already_resolved');
    expect(refusal(verify({ request: record({ status: 'satisfied', satisfied_by_pe_id: PE, decision: 'rejected' }) }))).toBe('already_resolved');
  });

  it('fix run 2026-10-24: a request sealed by one relay PE can never be sealed by another, whatever pe_id is supplied', () => {
    const satisfiedByClient = { status: 'satisfied', satisfied_by_pe_id: 'c0ffee00-1234-4abc-8def-0123456789ab', decision: 'approved' };
    // Control: unstamped and satisfied by this envelope's client id → sealable once.
    expect(refusal(verify({ request: record(satisfiedByClient), clientPeId: 'c0ffee00-1234-4abc-8def-0123456789ab' }))).toBe('ok');
    // Stamped by an earlier relay PE → refused, even with the same client id (the replay).
    expect(refusal(verify({
      request: record({ ...satisfiedByClient, sealed_by_pe_id: 'pe_m_first' }),
      clientPeId: 'c0ffee00-1234-4abc-8def-0123456789ab',
    }))).toBe('already_sealed');
    // Satisfied by a relay id (the batch claimed it pending) → a later act naming that id is refused.
    expect(refusal(verify({
      request: record({ status: 'satisfied', satisfied_by_pe_id: 'pe_m_first', decision: 'approved', sealed_by_pe_id: 'pe_m_first' }),
      clientPeId: 'pe_m_first',
    }))).toBe('already_sealed');
    // A later act reproducing the SAME relay id (it derives from the client-supplied pe_hash) is
    // refused too: the sealing act reads the request before its own stamp is written.
    expect(refusal(verify({
      request: record({ ...satisfiedByClient, sealed_by_pe_id: PE }),
      clientPeId: 'c0ffee00-1234-4abc-8def-0123456789ab',
    }))).toBe('already_sealed');
    // A stamp on a pending doc (never written that way, but read fail-closed) also refuses.
    expect(refusal(verify({ request: record({ sealed_by_pe_id: 'pe_m_first' }) }))).toBe('already_sealed');
  });

  it('fix run 2026-10-24: a satisfied, unstamped request created before the stamp line is treated as already sealed', () => {
    const legacy = { status: 'satisfied', satisfied_by_pe_id: PE, decision: 'approved' };
    expect(refusal(verify({ request: record({ ...legacy, created_at_ms: HUMAN_APPROVAL_SEAL_STAMP_SINCE_MS - 1 }) }))).toBe('already_sealed');
    expect(refusal(verify({ request: record({ ...legacy, created_at_ms: undefined }) }))).toBe('already_sealed');
    // RED control: the same request created at the stamp line is sealable.
    expect(refusal(verify({ request: record({ ...legacy, created_at_ms: HUMAN_APPROVAL_SEAL_STAMP_SINCE_MS }) }))).toBe('ok');
    // A pending legacy request is still claimable (the stamp is written by that claim).
    expect(refusal(verify({ request: record({ created_at_ms: HUMAN_APPROVAL_SEAL_STAMP_SINCE_MS - 1 }) }))).toBe('ok');
  });

  it('RED (fail-closed): a malformed doc — wrong id, missing fields, unknown status, non-object', () => {
    expect(refusal(verify({ request: record({ request_id: `apr_${'b'.repeat(32)}` }) }))).toBe('malformed_request');
    expect(refusal(verify({ request: record({ human_user_id: undefined }) }))).toBe('malformed_request');
    expect(refusal(verify({ request: record({ expires_at_ms: 'soon' }) }))).toBe('malformed_request');
    expect(refusal(verify({ request: record({ status: 'weird' }) }))).toBe('malformed_request');
    expect(refusal(verify({ request: 'not-an-object' }))).toBe('malformed_request');
    expect(refusal(verify({ request: [record()] }))).toBe('malformed_request');
  });
});

describe('humanApprovalVerifiedFields — mints only on a VERIFIED request, mint-once on the request id', () => {
  const verified = (): VerifiedApprovalRequest => {
    const v = verify();
    if (!v.ok) throw new Error('fixture must verify');
    return v.verified;
  };

  it('ADMIT: lifts the fence and anchors mint-once on the request id', () => {
    const overlay = humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: verified() });
    expect(overlay.durableReplaySource).toBe(ORDINARY_ACCRUAL_REPLAY_SOURCE);
    expect(overlay.economicEvidenceState).toBe('verified');
    expect(overlay.economicCanonicalEventId).toBe(`human_approval:${REQ}`);
    expect(overlay.deviceWitnessedOccurrenceHash).toBe(hashOf(REQ));
    expect(overlay.artifact_hash).toBe(hashOf(REQ));
  });

  it('mint-once is per request: the same request yields the identical anchor', () => {
    expect(humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: verified() }).deviceWitnessedOccurrenceHash)
      .toBe(humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: verified() }).deviceWitnessedOccurrenceHash);
  });

  it('RED: no verified request → EMPTY overlay (record_only) — the retired subject-hash fallback no longer mints', () => {
    expect(humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: null })).toEqual({});
    expect(humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: undefined })).toEqual({});
  });

  it('RED: a different action type gets an EMPTY overlay (no other type moves)', () => {
    expect(humanApprovalVerifiedFields({ actionType: 'ai_conversation', verifiedRequest: verified() })).toEqual({});
    expect(humanApprovalVerifiedFields({ actionType: 'send', verifiedRequest: verified() })).toEqual({});
  });

  it('RED (defense in depth): a forged "verified" object with a malformed id still gets an EMPTY overlay', () => {
    const forged = { requestId: 'apr_nope', claim: 'pending' } as unknown as VerifiedApprovalRequest;
    expect(humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: forged })).toEqual({});
  });
});

describe('gate-written requests — each addressed approver seals once; multi-approver requests mint per approver', () => {
  const GATE = 'gate.example.com';
  const ACTION = `sha256:${'e'.repeat(64)}`;
  const APPROVER_1 = { ref: 'linked_human', wallet_id: 'wallet_h1', user_id: HUMAN, address: `0x${'1'.repeat(40)}` };
  const APPROVER_2 = { ref: 'wallet:wallet_h2', wallet_id: 'wallet_h2', user_id: 'human_2', address: `0x${'2'.repeat(40)}` };
  const gateRecord = (over: Record<string, unknown> = {}): Record<string, unknown> => record({
    kind: 'gate_action',
    gate_domain: GATE,
    action_sha256: ACTION,
    action_description_sha256: ACTION,
    approvers_required: 2,
    approvers: [APPROVER_1, APPROVER_2],
    approvals: [],
    sealed_approvers: {},
    sealed_decisions: {},
    ...over,
  });
  const gateVerify = (over: {
    request?: Record<string, unknown>;
    callerUserId?: string;
    approval?: Partial<{ subject_hash: string | null; decision: 'approved' | 'rejected'; gate_domain: string | null }>;
  } = {}): ApprovalRequestSealVerdict => verifyApprovalRequestForSeal({
    requestId: REQ,
    request: over.request ?? gateRecord(),
    callerUserId: over.callerUserId ?? HUMAN,
    approval: { agent_wallet_id: AGENT, subject_hash: ACTION, decision: 'approved', gate_domain: GATE, ...(over.approval ?? {}) },
    approvalPeId: PE,
    nowMs: NOW,
  });
  const overlayOf = (v: ApprovalRequestSealVerdict) => {
    if (!v.ok) throw new Error(`fixture must verify: ${v.reason}`);
    return humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: v.verified });
  };

  it('ADMIT: each addressed approver (the first, and one reached by a slot) seals as a gate approver', () => {
    for (const caller of [HUMAN, 'human_2']) {
      const v = gateVerify({ callerUserId: caller });
      expect(v.ok && v.verified.claim).toBe('gate_approver');
      expect(v.ok && v.verified.anchorPerApprover).toBe(true);
    }
  });

  it('RED: a human the gate did not address, another domain, another action hash, or no domain is refused', () => {
    expect(refusal(gateVerify({ callerUserId: 'human_3' }))).toBe('not_addressed_to_caller');
    expect(refusal(gateVerify({ approval: { gate_domain: 'other.example.com' } }))).toBe('gate_domain_mismatch');
    expect(refusal(gateVerify({ approval: { gate_domain: null } }))).toBe('gate_domain_mismatch');
    expect(refusal(gateVerify({ approval: { subject_hash: SUBJECT } }))).toBe('subject_hash_mismatch');
    // and an approval naming a gate never answers an agent-described request
    const described = verifyApprovalRequestForSeal({
      requestId: REQ, request: record(), callerUserId: HUMAN,
      approval: { agent_wallet_id: AGENT, subject_hash: SUBJECT, decision: 'approved', gate_domain: GATE },
      approvalPeId: PE, nowMs: NOW,
    });
    expect(refusal(described)).toBe('gate_domain_mismatch');
  });

  it('RED: an approver seals once; a sealed answer must match the signed one; a closed request takes no unsigned seal', () => {
    expect(refusal(gateVerify({ request: gateRecord({ sealed_approvers: { wallet_h1: 'pe_m_prior' } }) }))).toBe('already_sealed');
    // the OTHER approver is unaffected by the first approver's seal
    expect(gateVerify({ callerUserId: 'human_2', request: gateRecord({ sealed_approvers: { wallet_h1: 'pe_m_prior' } }) }).ok).toBe(true);
    const signed = [{ approver_wallet_id: 'wallet_h1', approver_address: APPROVER_1.address, decision: 'rejected', signature: '0x', signed_at_ms: NOW, approval_pe_id: null }];
    expect(refusal(gateVerify({ request: gateRecord({ approvals: signed, status: 'rejected' }) }))).toBe('decision_mismatch');
    expect(gateVerify({ request: gateRecord({ approvals: signed, status: 'rejected' }), approval: { decision: 'rejected' } }).ok).toBe(true);
    expect(refusal(gateVerify({ callerUserId: 'human_2', request: gateRecord({ approvals: signed, status: 'rejected' }) }))).toBe('already_resolved');
    expect(refusal(gateVerify({ request: gateRecord({ expires_at_ms: NOW }) }))).toBe('expired');
    expect(refusal(gateVerify({ request: gateRecord({ approvers: [] }) }))).toBe('malformed_request');
  });

  it('mint-once per approver: two approvers get two anchors, the same approver always the same one', () => {
    const first = overlayOf(gateVerify());
    const second = overlayOf(gateVerify({ callerUserId: 'human_2' }));
    expect(first.economicCanonicalEventId).toBe(`human_approval:${REQ}:wallet_h1`);
    expect(second.economicCanonicalEventId).toBe(`human_approval:${REQ}:wallet_h2`);
    expect(first.deviceWitnessedOccurrenceHash).toBe(hashOf(`${REQ}:wallet_h1`));
    expect(first.deviceWitnessedOccurrenceHash).not.toBe(second.deviceWitnessedOccurrenceHash);
    expect(overlayOf(gateVerify()).deviceWitnessedOccurrenceHash).toBe(first.deviceWitnessedOccurrenceHash);
  });

  it('PIN: a single-approver request (gate-written or described) keeps the request-id anchor byte for byte', () => {
    const PINNED = '76ae1886b713a77f3fc8622bfbc1563d38d692c65ce4f297147b99c4919603b2'; // sha256("human_approval:apr_a…a")
    const gateSingle = overlayOf(gateVerify({ request: gateRecord({ approvers_required: 1, approvers: [APPROVER_1] }) }));
    expect(gateSingle.economicCanonicalEventId).toBe(`human_approval:${REQ}`);
    expect(gateSingle.deviceWitnessedOccurrenceHash).toBe(PINNED);
    expect(overlayOf(verify()).deviceWitnessedOccurrenceHash).toBe(PINNED);
  });

  it('RED (defense in depth): a per-approver anchor with a malformed approver id gets an EMPTY overlay', () => {
    const forged = { requestId: REQ, claim: 'gate_approver', anchorPerApprover: true, approverWalletId: 'bad id' } as unknown as VerifiedApprovalRequest;
    expect(humanApprovalVerifiedFields({ actionType: 'human_approval', verifiedRequest: forged })).toEqual({});
  });
});
