/**
 * GATE APPROVAL RECEIPT — what the gate checks before it runs an approved action.
 *
 * `GET /v1/approvals/:request_id/receipt?action_sha256=<sha256:hex>` is public, but answers only
 * someone who already holds the exact action: the given hash must equal the stored one, and any
 * other request (missing, not gate-written, or a different hash) gets the same 404. The answer is a
 * compact JWS signed with the Provian presentation key (the key served at `/v1/present/jwks`), with
 * header typ `provian-approval-receipt+jwt`, over:
 *
 *   { v:1, kind:'provian-gate-approval-receipt', request_id, gate, action_sha256, required,
 *     approvals:[{approver_address, decision, sig}], satisfied, iat }
 *
 * The gate recomputes `action_sha256` from the action it is about to run, verifies the JWS, then
 * each approval's EIP-191 `sig` against the gate approval message, and counts distinct approving
 * addresses against `required`. Any mismatch blocks.
 */
import crypto from 'crypto';
import { Router, type Request, type Response } from 'express';
import type { Firestore } from 'firebase-admin/firestore';
import { loadPresentationSigningKey, type PresentationSigningKey } from '../presentation/signer';
import { ACTION_SHA256_RE } from './gate-action';
import { HUMAN_APPROVAL_REQUESTS_COLLECTION, type HumanApprovalRequestRecord } from './human-approval-request';
import { APPROVAL_REQUEST_ID_RE } from './human-approval';
import { gateApprovalOutcome } from './gate-approval-request';

export const APPROVAL_RECEIPT_TYP = 'provian-approval-receipt+jwt';
export const APPROVAL_RECEIPT_KIND = 'provian-gate-approval-receipt';

export interface GateApprovalReceiptPayload {
  readonly v: 1;
  readonly kind: typeof APPROVAL_RECEIPT_KIND;
  readonly request_id: string;
  readonly gate: string;
  readonly action_sha256: string;
  readonly required: number;
  readonly approvals: readonly { readonly approver_address: string; readonly decision: 'approved' | 'rejected'; readonly sig: string }[];
  readonly satisfied: boolean;
  readonly iat: number;
}

/** Normalize a caller-supplied action hash (`sha256:` + 64 hex, any case) or null. */
export function normalizeActionSha256(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const lower = raw.trim().toLowerCase();
  return ACTION_SHA256_RE.test(lower) ? lower : null;
}

/**
 * The receipt payload for a stored request, or null when the request is not a gate-written one or
 * the given hash is not its action hash. `satisfied` is recomputed from the signed approvals, never
 * read from a status field.
 */
export function buildGateApprovalReceiptPayload(
  record: unknown,
  requestId: string,
  actionSha256: string,
  nowSeconds: number,
): GateApprovalReceiptPayload | null {
  if (typeof record !== 'object' || record === null || Array.isArray(record)) return null;
  const rec = record as HumanApprovalRequestRecord;
  if (rec.kind !== 'gate_action' || rec.request_id !== requestId) return null;
  if (typeof rec.action_sha256 !== 'string' || rec.action_sha256 !== actionSha256) return null;
  if (typeof rec.gate_domain !== 'string' || rec.gate_domain.length === 0) return null;
  const required = rec.approvers_required === 2 ? 2 : 1;
  const approvals = (rec.approvals ?? []).map((a) => ({
    approver_address: a.approver_address,
    decision: a.decision,
    sig: a.signature,
  }));
  return {
    v: 1,
    kind: APPROVAL_RECEIPT_KIND,
    request_id: rec.request_id,
    gate: rec.gate_domain,
    action_sha256: rec.action_sha256,
    required,
    approvals,
    satisfied: gateApprovalOutcome(rec.approvals ?? [], required) === 'satisfied',
    iat: nowSeconds,
  };
}

/** Compact JWS (EdDSA) over the payload's exact serialized bytes, header `{alg, kid, typ}`. */
export function signGateApprovalReceipt(payload: GateApprovalReceiptPayload, key: PresentationSigningKey): string {
  const header = { alg: 'EdDSA', kid: key.kid, typ: APPROVAL_RECEIPT_TYP };
  const signingInput = `${Buffer.from(JSON.stringify(header), 'utf8').toString('base64url')}.${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url')}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), key.privateKey);
  return `${signingInput}.${signature.toString('base64url')}`;
}

export interface ApprovalReceiptRouterDeps {
  readonly db: Pick<Firestore, 'collection'>;
  readonly env?: NodeJS.ProcessEnv | Record<string, string | undefined>;
  readonly nowMs?: () => number;
}

const NOT_FOUND = { error: 'approval_receipt_not_found' } as const;

/** Mounted at `/v1/approvals` (public). */
export function createApprovalReceiptRouter(deps: ApprovalReceiptRouterDeps): Router {
  const router = Router();
  router.get('/:request_id/receipt', async (req: Request, res: Response): Promise<void> => {
    try {
      res.set('Cache-Control', 'no-store');
      const requestId = req.params.request_id;
      const actionSha256 = normalizeActionSha256(req.query.action_sha256);
      if (!APPROVAL_REQUEST_ID_RE.test(requestId) || actionSha256 === null) {
        res.status(400).json({ error: 'request_id and action_sha256 (sha256:<hex>) are required' });
        return;
      }
      const snap = await deps.db.collection(HUMAN_APPROVAL_REQUESTS_COLLECTION).doc(requestId).get();
      const nowSeconds = Math.floor((deps.nowMs ? deps.nowMs() : Date.now()) / 1000);
      const payload = snap.exists ? buildGateApprovalReceiptPayload(snap.data(), requestId, actionSha256, nowSeconds) : null;
      if (payload === null) { res.status(404).json(NOT_FOUND); return; }
      const key = loadPresentationSigningKey(deps.env ?? process.env);
      if (!key.ok) { res.status(503).json({ error: 'receipt_signing_unavailable', reason: key.reason }); return; }
      res.json({ receipt: signGateApprovalReceipt(payload, key.key) });
    } catch (error) {
      console.error('[ApprovalReceipt] receipt error:', error);
      res.status(500).json({ error: 'Failed to build approval receipt' });
    }
  });
  return router;
}
