/**
 * Firestore + push for gate-written approval requests. The pure rules live in
 * ./gate-action (the envelope) and ./gate-approval-request (records and outcomes); this is the IO
 * layer the agent and human routers call.
 */
import { FieldPath, FieldValue, type Firestore } from 'firebase-admin/firestore';
import { ethers } from 'ethers';
import type { FetchRequesterKeys } from '../presentation/challenge';
import {
  approverWalletIdOfRef,
  gateApprovalMessage,
  verifyGateAction,
  type GateActionRefusal,
  type GateApproverRef,
} from './gate-action';
import {
  approverForUser,
  buildGateApprovalRequest,
  gateApprovalOutcome,
  gateApprovalSlotId,
  GATE_APPROVAL_SLOT_KIND,
  toApproverFacingGateRequest,
} from './gate-approval-request';
import {
  HUMAN_APPROVAL_REQUESTS_COLLECTION,
  type GateApproval,
  type GateApprover,
  type HumanApprovalRequestRecord,
} from './human-approval-request';
import { approvalSignalRef, pushApprovalRequestToHuman } from './human-approval-request-store';
import { GATE_STAFF_COLLECTION, gateStaffId, gateStaffRows } from '../gates/presenter-domains';

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const SIGNATURE_RE = /^0x[0-9a-fA-F]{130}$/;
const WALLET_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

/** The agent-wallet fields a gate request reads (a structural subset of the agent wallet doc). */
export interface GateRequestingAgent {
  readonly id: string;
  readonly agent_id: string;
  readonly address: string;
  readonly linked_human_wallet_id?: string | null;
  readonly linked_human_user_id?: string | null;
}

export type GateApproverRefusal =
  | 'no_linked_human'
  | 'approver_not_found'
  | 'approver_not_human'
  | 'approver_is_agent'
  | 'duplicate_approver';

export type CreateGateApprovalResult =
  | { readonly ok: true; readonly record: HumanApprovalRequestRecord; readonly created: boolean }
  | { readonly ok: false; readonly status: number; readonly reason: GateActionRefusal | GateApproverRefusal };

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * Resolve each approver ref to a human wallet the relay holds: `linked_human` is the agent's linked
 * human; `wallet:<id>` must be an existing human wallet. Never the agent itself, and never the same
 * human twice (by wallet or by account).
 */
export async function resolveGateApprovers(
  db: Pick<Firestore, 'collection'>,
  agent: GateRequestingAgent,
  refs: readonly GateApproverRef[],
): Promise<{ ok: true; approvers: GateApprover[] } | { ok: false; reason: GateApproverRefusal }> {
  const approvers: GateApprover[] = [];
  for (const ref of refs) {
    let walletId: string;
    if (ref === 'linked_human') {
      walletId = typeof agent.linked_human_wallet_id === 'string' ? agent.linked_human_wallet_id : '';
      if (!walletId || !agent.linked_human_user_id) return { ok: false, reason: 'no_linked_human' };
    } else {
      walletId = approverWalletIdOfRef(ref) ?? '';
      if (!walletId) return { ok: false, reason: 'approver_not_found' };
    }
    if (!WALLET_ID_RE.test(walletId)) return { ok: false, reason: 'approver_not_found' };
    if (walletId === agent.id) return { ok: false, reason: 'approver_is_agent' };
    const snap = await db.collection('wallets').doc(walletId).get();
    const data = snap.exists ? snap.data() : undefined;
    if (!isRecord(data)) return { ok: false, reason: 'approver_not_found' };
    if (data.type !== 'human') return { ok: false, reason: 'approver_not_human' };
    const userId = typeof data.user_id === 'string' ? data.user_id : '';
    const address = typeof data.address === 'string' ? data.address : '';
    if (!userId || !ADDRESS_RE.test(address)) return { ok: false, reason: 'approver_not_human' };
    if (userId === agent.agent_id || address.toLowerCase() === agent.address.toLowerCase()) {
      return { ok: false, reason: 'approver_is_agent' };
    }
    if (ref === 'linked_human' && userId !== agent.linked_human_user_id) return { ok: false, reason: 'no_linked_human' };
    if (approvers.some((a) => a.wallet_id === walletId || a.user_id === userId)) return { ok: false, reason: 'duplicate_approver' };
    approvers.push({ ref, wallet_id: walletId, user_id: userId, address: address.toLowerCase() });
  }
  return { ok: true, approvers };
}

/**
 * Verify the gate action an agent carries, resolve its approvers, and store the request (or return
 * the one already stored for the same action). Pushes to every approver only when it was created.
 */
export async function createGateApprovalRequest(
  deps: { readonly db: Firestore; readonly fetchRequesterKeys: FetchRequesterKeys; readonly nowMs: number },
  input: { readonly agent: GateRequestingAgent; readonly gateAction: unknown },
): Promise<CreateGateApprovalResult> {
  const { db, nowMs } = deps;
  const verdict = await verifyGateAction(input.gateAction, {
    fetchRequesterKeys: deps.fetchRequesterKeys,
    agentWalletId: input.agent.id,
    agentAddress: input.agent.address,
    nowSeconds: Math.floor(nowMs / 1000),
  });
  if (!verdict.ok) {
    const status = verdict.reason === 'agent_mismatch' ? 403 : verdict.reason === 'requester_key_unreachable' ? 502 : 400;
    return { ok: false, status, reason: verdict.reason };
  }
  const resolved = await resolveGateApprovers(db, input.agent, verdict.envelope.approvers.from);
  if (!resolved.ok) return { ok: false, status: resolved.reason === 'no_linked_human' ? 409 : 400, reason: resolved.reason };

  const { record, slots } = buildGateApprovalRequest({
    envelope: verdict.envelope, actionSha256: verdict.action_sha256, approvers: resolved.approvers, nowMs,
  });
  const ref = db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(record.request_id);
  let stored: HumanApprovalRequestRecord = record;
  let created = false;
  await db.runTransaction(async (txn) => {
    const snap = await txn.get(ref);
    if (snap.exists) {
      stored = snap.data() as HumanApprovalRequestRecord;
      created = false;
      return;
    }
    txn.set(ref, record);
    for (const slot of slots) txn.set(db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(slot.request_id), slot);
    for (const approver of resolved.approvers) {
      txn.set(approvalSignalRef(db, approver.user_id), { version: FieldValue.increment(1) }, { merge: true });
    }
    // A person the gate names to approve for someone else's agent approves for the gate: the gate's
    // outcomes about that person's own agents never count (presenter-domains.ts).
    for (const row of gateStaffRows({
      gateDomain: verdict.envelope.gate, approvers: resolved.approvers,
      agentLinkedHumanUserId: input.agent.linked_human_user_id, nowMs,
    })) {
      txn.set(db.collection(GATE_STAFF_COLLECTION).doc(gateStaffId(row.gate_domain, row.user_id)), row);
    }
    stored = record;
    created = true;
  });
  if (stored.kind !== 'gate_action' || stored.agent_wallet_id !== input.agent.id) {
    // The derived id is taken by something that is not this agent's request for this action.
    return { ok: false, status: 409, reason: 'agent_mismatch' };
  }
  if (created) {
    for (const approver of resolved.approvers) await pushApprovalRequestToHuman(db, approver.user_id, record); // best-effort
  }
  return { ok: true, record: stored, created };
}

export type ResolveGateApprovalResult =
  | { readonly ok: true; readonly record: HumanApprovalRequestRecord }
  | { readonly ok: false; readonly status: number; readonly error: string };

/**
 * Record one approver's signed answer. Transactional: only an addressed approver, only a live
 * pending request, once per approver (a repeat of the same answer is idempotent), and the signature
 * must recover to that approver's wallet address. A decision that contradicts the approver's
 * already-sealed approval PE is refused.
 */
export async function resolveGateApproval(
  db: Firestore,
  params: {
    readonly requestId: string;
    readonly humanUserId: string;
    readonly decision: 'approved' | 'rejected';
    readonly signature: unknown;
    readonly approvalPeId: string | null;
    readonly nowMs: number;
  },
): Promise<ResolveGateApprovalResult> {
  const ref = db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(params.requestId);
  let out: ResolveGateApprovalResult = { ok: false, status: 404, error: 'request not found' };
  await db.runTransaction(async (txn) => {
    const snap = await txn.get(ref);
    if (!snap.exists) { out = { ok: false, status: 404, error: 'request not found' }; return; }
    const rec = snap.data() as HumanApprovalRequestRecord;
    if (rec.kind !== 'gate_action' || !rec.gate_domain || !rec.action_sha256) {
      out = { ok: false, status: 400, error: 'not a gate approval request' };
      return;
    }
    const approver = approverForUser(rec, params.humanUserId);
    if (!approver) { out = { ok: false, status: 403, error: 'not your approval request' }; return; }
    const approvals = rec.approvals ?? [];
    const mine = approvals.find((a) => a.approver_wallet_id === approver.wallet_id);
    if (mine) {
      out = mine.decision === params.decision
        ? { ok: true, record: rec }
        : { ok: false, status: 409, error: 'approver already answered' };
      return;
    }
    if (rec.status !== 'pending') { out = { ok: false, status: 409, error: 'approval request already resolved' }; return; }
    if (rec.expires_at_ms <= params.nowMs) { out = { ok: false, status: 409, error: 'approval request expired' }; return; }

    const signature = typeof params.signature === 'string' ? params.signature : '';
    let recovered = '';
    if (SIGNATURE_RE.test(signature)) {
      try {
        recovered = ethers.verifyMessage(gateApprovalMessage({
          gate: rec.gate_domain, actionSha256: rec.action_sha256, requestId: rec.request_id, decision: params.decision,
        }), signature).toLowerCase();
      } catch { recovered = ''; }
    }
    if (recovered !== approver.address) { out = { ok: false, status: 400, error: 'bad_approval_signature' }; return; }
    const sealedDecision = rec.sealed_decisions?.[approver.wallet_id];
    if (sealedDecision !== undefined && sealedDecision !== params.decision) {
      out = { ok: false, status: 409, error: 'decision does not match the sealed approval' };
      return;
    }

    const approval: GateApproval = {
      approver_wallet_id: approver.wallet_id,
      approver_address: approver.address,
      decision: params.decision,
      signature,
      signed_at_ms: params.nowMs,
      approval_pe_id: params.approvalPeId,
    };
    const nextApprovals = [...approvals, approval];
    const outcome = gateApprovalOutcome(nextApprovals, rec.approvers_required ?? 1);
    const updated: HumanApprovalRequestRecord = {
      ...rec,
      approvals: nextApprovals,
      status: outcome,
      decision: outcome === 'pending' ? null : outcome === 'satisfied' ? 'approved' : 'rejected',
      satisfied_by_pe_id: outcome === 'pending' ? rec.satisfied_by_pe_id : (params.approvalPeId ?? rec.satisfied_by_pe_id),
    };
    txn.set(ref, updated);
    // Slots leave their approver's inbox once that approver answered, and every inbox once the
    // request closed.
    (rec.approvers ?? []).forEach((a, index) => {
      // An erased approver's slot went with their account; there is nothing left to update.
      if (index === 0 || a.user_id === ERASED_APPROVER) return;
      const slotStatus = outcome !== 'pending' ? 'closed' : a.wallet_id === approver.wallet_id ? 'answered' : null;
      if (slotStatus === null) return;
      txn.update(db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(gateApprovalSlotId(rec.request_id, index)), { status: slotStatus });
    });
    for (const a of rec.approvers ?? []) {
      if (a.user_id === ERASED_APPROVER) continue;
      txn.set(approvalSignalRef(db, a.user_id), { version: FieldValue.increment(1) }, { merge: true });
    }
    out = { ok: true, record: updated };
  });
  return out;
}

/**
 * Turn one page of a human's pending inbox rows into what the phone reads. A description request
 * keeps its existing shape; a gate request (the request itself, or a slot pointing at it) becomes
 * the approver-facing projection with the gate's signed envelope — and is left out once this
 * approver has answered or the request is no longer pending.
 */
export async function projectHumanApprovalInbox(
  db: Pick<Firestore, 'collection'>,
  userId: string,
  rows: readonly unknown[],
  nowMs: number,
): Promise<Record<string, unknown>[]> {
  const out: Record<string, unknown>[] = [];
  const seen = new Set<string>();
  for (const raw of rows) {
    if (!isRecord(raw)) continue;
    let rec: HumanApprovalRequestRecord | null = null;
    if (raw.kind === GATE_APPROVAL_SLOT_KIND) {
      const parentId = typeof raw.parent_request_id === 'string' ? raw.parent_request_id : '';
      if (!parentId) continue;
      const parent = await db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(parentId).get();
      rec = parent.exists ? (parent.data() as HumanApprovalRequestRecord) : null;
      if (!rec || rec.kind !== 'gate_action') continue;
    } else {
      rec = raw as unknown as HumanApprovalRequestRecord;
    }
    if (rec.kind !== 'gate_action') {
      out.push({
        request_id: rec.request_id,
        agent_wallet_id: rec.agent_wallet_id,
        action_description: rec.action_description, // shown to THIS human so they can approve it
        action_description_sha256: rec.action_description_sha256, // the anchor they sign into the PE
        subject_pe_id: rec.subject_pe_id,
        created_at_ms: rec.created_at_ms,
        expires_at_ms: rec.expires_at_ms,
      });
      continue;
    }
    if (seen.has(rec.request_id)) continue;
    seen.add(rec.request_id);
    const approver = approverForUser(rec, userId);
    if (!approver || rec.status !== 'pending' || rec.expires_at_ms <= nowMs) continue;
    if ((rec.approvals ?? []).some((a) => a.approver_wallet_id === approver.wallet_id)) continue;
    out.push(toApproverFacingGateRequest(rec, approver));
  }
  return out;
}

/** The tombstone an erased approver leaves in a request others still hold. */
export const ERASED_APPROVER = 'erased';

/**
 * Account deletion: strip a person from every gate-written request they were a FURTHER approver on
 * (the request lives on under its first approver). Their approver entry becomes a tombstone; their
 * signed answer, their sealed-approval stamps and any closing PE id that was theirs are removed, so
 * neither the request nor its receipt keeps their wallet, address, signature or PE. Pages through
 * every slot (an agent can name anyone as an approver, so the count is not the person's to bound).
 * Idempotent. A request they were the first approver of is deleted with their records.
 */
export async function eraseApproverFromGateRequests(
  db: Firestore,
  userId: string,
  guard?: (txn: FirebaseFirestore.Transaction) => Promise<void>,
): Promise<number> {
  const PAGE = 200;
  let redacted = 0;
  let after: string | null = null;
  for (;;) {
    let q = db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION)
      .where('human_user_id', '==', userId).where('kind', '==', GATE_APPROVAL_SLOT_KIND)
      .orderBy(FieldPath.documentId()).limit(PAGE);
    if (after !== null) q = q.startAfter(after);
    const slots = await q.get();
    for (const slot of slots.docs) {
      const parentId = (slot.data() as { parent_request_id?: unknown }).parent_request_id;
      if (typeof parentId !== 'string' || parentId.length === 0) continue;
      if (await eraseApproverFromRequest(db, parentId, userId, guard)) redacted += 1;
    }
    if (slots.docs.length < PAGE) return redacted;
    after = slots.docs[slots.docs.length - 1].id;
  }
}

async function eraseApproverFromRequest(
  db: Firestore,
  requestId: string,
  userId: string,
  guard?: (txn: FirebaseFirestore.Transaction) => Promise<void>,
): Promise<boolean> {
  const ref = db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(requestId);
  return db.runTransaction(async (txn) => {
    if (guard) await guard(txn);
    const snap = await txn.get(ref);
    if (!snap.exists) return false;
    const rec = snap.data() as HumanApprovalRequestRecord;
    const approvers = rec.approvers ?? [];
    const gone = new Set(approvers.filter((a) => a.user_id === userId).map((a) => a.wallet_id));
    if (gone.size === 0) return false;
    const theirPeIds = new Set<string>();
    for (const a of rec.approvals ?? []) if (gone.has(a.approver_wallet_id) && a.approval_pe_id) theirPeIds.add(a.approval_pe_id);
    const sealedApprovers = { ...(rec.sealed_approvers ?? {}) } as Record<string, string>;
    const sealedDecisions = { ...(rec.sealed_decisions ?? {}) } as Record<string, unknown>;
    for (const w of gone) {
      if (typeof sealedApprovers[w] === 'string') theirPeIds.add(sealedApprovers[w]);
      delete sealedApprovers[w];
      delete sealedDecisions[w];
    }
    txn.update(ref, {
      approvers: approvers.map((a) => (a.user_id === userId
        ? { ref: ERASED_APPROVER, wallet_id: ERASED_APPROVER, user_id: ERASED_APPROVER, address: ERASED_APPROVER }
        : a)),
      approvals: (rec.approvals ?? []).filter((x) => !gone.has(x.approver_wallet_id)),
      sealed_approvers: sealedApprovers,
      sealed_decisions: sealedDecisions,
      ...(rec.satisfied_by_pe_id && theirPeIds.has(rec.satisfied_by_pe_id) ? { satisfied_by_pe_id: null } : {}),
    });
    return true;
  });
}
