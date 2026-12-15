/**
 * Continuity approvals — who may carry a presenter's device continuity forward.
 *
 * Continuity is what a stolen wallet key cannot bring along. A device registered while its owner
 * already has an active device starts `unapproved`, at its own registration. It carries the
 * presenter's continuity only when:
 *   - an already-bound device of the same owner signs for it with its hardware key, or
 *   - the agent's linked human approves it in the app (an EIP-191 signature by the human's wallet).
 * A key rotation restarts every device's clock unless a bound device co-signed the rotation or the
 * linked human approved carrying it.
 *
 * Approvals only ever widen what an honest owner already had: they set a device's origin to an
 * origin the presenter's bound devices already held; they never invent history.
 *
 * Every continuity change is a record-only PE in the agent's own chain, sealed in the same
 * transaction as the change: `device_continuity_bound` (a device bound by a bound device or the
 * linked human) and `continuity_carried` (a key rotation carried).
 */
import { PHONE_DEVICE_KEYS_COLLECTION } from './phone-device-keys';
import crypto from 'crypto';
import { ethers } from 'ethers';
import type { Firestore, Transaction } from 'firebase-admin/firestore';
import { generatePE, type PeGenerationDeps } from '../agent-bank/pe-utils';
import { boundViaOf, continuityOriginMs, PRESENTER_CONTINUITY_EPOCHS_COLLECTION, type DeviceBoundVia, type PresenterContinuityEpochDoc } from './device-continuity';
import { deviceBelongsTo, type DeviceStatementPresenter } from './device-statement';

export const CONTINUITY_APPROVALS_COLLECTION = 'continuity_approval_requests_v1';
export const CONTINUITY_APPROVAL_TTL_MS = 7 * 24 * 3600 * 1000;
const SIGNATURE_MAX_AGE_SECONDS = 300;
const SKEW_SECONDS = 60;
/** The most devices one owner's continuity is resolved over (the device list is bounded far below this). */
const MAX_OWNER_DEVICES = 100;

export function deviceBindMessage(walletId: string, deviceId: string, devicePublicKeyHex: string, iat: number): string {
  return ['provian-device-bind-v1', walletId, deviceId, devicePublicKeyHex.toLowerCase().replace(/^0x/, ''), String(iat)].join('\n');
}

export function rotationCarryMessage(walletId: string, oldAddress: string, newAddress: string, epoch: number): string {
  return ['provian-rotation-carry-v1', walletId, oldAddress.toLowerCase(), newAddress.toLowerCase(), String(epoch)].join('\n');
}

export type ContinuitySubject = { readonly device_id: string } | { readonly epoch: number };

export function continuityApprovalMessage(agentWalletId: string, subject: ContinuitySubject, requestId: string, decision: 'approved' | 'rejected'): string {
  const s = 'device_id' in subject ? `device:${subject.device_id}` : `epoch:${subject.epoch}`;
  return ['provian-continuity-approval-v1', agentWalletId, s, requestId, decision].join('\n');
}

function ownerQuery(db: Pick<Firestore, 'collection'>, presenter: DeviceStatementPresenter) {
  return presenter.kind === 'agent'
    ? db.collection('devices').where('owner_wallet_id', '==', presenter.walletId).where('owner_type', '==', 'agent')
    : db.collection('devices').where('owner_user_id', '==', presenter.peOwnerUserId).where('owner_type', '==', 'human');
}

/**
 * The binding state a NEW device starts in: `registration` when it is the owner's only active device,
 * otherwise `unapproved` (it needs a bound device or the linked human to carry continuity).
 */
export async function initialDeviceBinding(
  db: Pick<Firestore, 'collection'>,
  presenter: DeviceStatementPresenter,
  nowMs: number,
  deviceId: string,
): Promise<{ bound_via: DeviceBoundVia; continuity_origin_ms: number }> {
  // Re-registering the SAME device keeps its binding state; it is never "another" device of its owner.
  const own = await db.collection('devices').doc(deviceId).get();
  if (own.exists) {
    const d = own.data() as Record<string, unknown>;
    if (deviceBelongsTo(d, presenter) && d.status === 'active') {
      return { bound_via: boundViaOf(d), continuity_origin_ms: continuityOriginMs(d) ?? nowMs };
    }
  }
  const owned = await ownerQuery(db, presenter).where('status', '==', 'active').limit(2).get();
  let others = owned.docs.filter((d) => d.id !== deviceId).length;
  // A person's bound phones are their devices too (the phone registry).
  if (presenter.kind === 'human' && others === 0) {
    const phones = await db.collection(PHONE_DEVICE_KEYS_COLLECTION).where('owner_user_id', '==', presenter.peOwnerUserId)
      .where('status', '==', 'active').limit(2).get();
    others = phones.docs.filter((d) => (d.data() as { device_id?: unknown }).device_id !== deviceId).length;
  }
  return { bound_via: others === 0 ? 'registration' : 'unapproved', continuity_origin_ms: nowMs };
}

/**
 * The origin a carried device takes: the earliest origin among the owner's BOUND devices (active or
 * revoked — a replaced machine's history carries to its approved successor), never an unapproved one.
 */
export async function carriedOrigin(
  db: Pick<Firestore, 'collection'>,
  presenter: DeviceStatementPresenter,
  excludeDeviceId: string,
): Promise<number | null> {
  const owned = await ownerQuery(db, presenter).limit(MAX_OWNER_DEVICES).get();
  let earliest: number | null = null;
  for (const d of owned.docs) {
    if (d.id === excludeDeviceId) continue;
    const data = d.data() as Record<string, unknown>;
    if (boundViaOf(data) === 'unapproved') continue;
    const o = continuityOriginMs(data);
    if (o !== null && (earliest === null || o < earliest)) earliest = o;
  }
  return earliest;
}

async function verifyP256Raw(publicKeyHex: string, signatureB64url: string, message: string): Promise<boolean> {
  try {
    const sig = Buffer.from(signatureB64url, 'base64url');
    if (sig.length !== 64) return false;
    const key = await crypto.webcrypto.subtle.importKey('raw', Buffer.from(publicKeyHex.replace(/^0x/, ''), 'hex'),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await crypto.webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(sig), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}

export type BindRefusal =
  | 'device_not_registered' | 'device_not_presenters' | 'device_revoked' | 'device_already_bound'
  | 'approver_not_registered' | 'approver_not_presenters' | 'approver_revoked' | 'approver_not_bound'
  | 'approver_has_no_hardware_key' | 'approval_stale' | 'approval_signature_invalid' | 'same_device';

/** An already-bound hardware device of the same owner approves a new device. */
export async function bindDeviceByExistingDevice(
  deps: PeGenerationDeps,
  presenter: DeviceStatementPresenter,
  input: { deviceId: string; approvingDeviceId: string; signature: string; iat: number; nowMs: number },
): Promise<{ ok: true; bound_via: 'existing_device'; continuity_origin_ms: number } | { ok: false; reason: BindRefusal }> {
  const db = deps.db;
  if (input.deviceId === input.approvingDeviceId) return { ok: false, reason: 'same_device' };
  const nowS = Math.floor(input.nowMs / 1000);
  if (input.iat > nowS + SKEW_SECONDS || nowS - input.iat > SIGNATURE_MAX_AGE_SECONDS) return { ok: false, reason: 'approval_stale' };
  const [devSnap, apSnap] = await Promise.all([
    db.collection('devices').doc(input.deviceId).get(),
    db.collection('devices').doc(input.approvingDeviceId).get(),
  ]);
  if (!devSnap.exists) return { ok: false, reason: 'device_not_registered' };
  if (!apSnap.exists) return { ok: false, reason: 'approver_not_registered' };
  const dev = devSnap.data() as Record<string, unknown>;
  const ap = apSnap.data() as Record<string, unknown>;
  if (!deviceBelongsTo(dev, presenter)) return { ok: false, reason: 'device_not_presenters' };
  if (dev.status !== 'active') return { ok: false, reason: 'device_revoked' };
  if (boundViaOf(dev) !== 'unapproved') return { ok: false, reason: 'device_already_bound' };
  if (!deviceBelongsTo(ap, presenter)) return { ok: false, reason: 'approver_not_presenters' };
  if (ap.status !== 'active') return { ok: false, reason: 'approver_revoked' };
  if (boundViaOf(ap) === 'unapproved') return { ok: false, reason: 'approver_not_bound' };
  if (ap.signing_method !== 'secure_enclave_p256' || typeof ap.signing_public_key !== 'string') return { ok: false, reason: 'approver_has_no_hardware_key' };
  const devKey = typeof dev.signing_public_key === 'string' ? dev.signing_public_key : '';
  const message = deviceBindMessage(presenter.walletId, input.deviceId, devKey, input.iat);
  if (!(await verifyP256Raw(ap.signing_public_key, input.signature, message))) return { ok: false, reason: 'approval_signature_invalid' };
  const apOrigin = continuityOriginMs(ap) ?? input.nowMs;
  const own = continuityOriginMs(dev) ?? input.nowMs;
  const origin = Math.min(apOrigin, own);
  const ref = db.collection('devices').doc(input.deviceId);
  await generatePE(deps, {
    walletId: presenter.walletId,
    agentId: presenter.peOwnerUserId,
    ownerType: presenter.kind,
    actorAddress: null,
    actionType: 'device_continuity_bound',
    metadata: { device_id: input.deviceId, bound_via: 'existing_device', approving_device_id: input.approvingDeviceId },
    durableViaOrdinaryIntake: true,
    timestampOverride: input.nowMs,
    atomicEntityPrecondition: async (txn: Transaction) => {
      const f = ((await txn.get(ref)).data() ?? {}) as Record<string, unknown>;
      if (f.status !== 'active' || boundViaOf(f) !== 'unapproved') throw new Error('device_binding_changed');
    },
    atomicEntityWrite: (txn: Transaction) => {
      txn.update(ref, { bound_via: 'existing_device', continuity_origin_ms: origin, bound_by_device_id: input.approvingDeviceId, bound_at_ms: input.nowMs });
    },
  });
  return { ok: true, bound_via: 'existing_device', continuity_origin_ms: origin };
}

/**
 * Record the epoch a rotation opened. An approved rotation (a bound device co-signed it) keeps the
 * floor in force before it; an unapproved one moves the floor to the rotation.
 */
export async function recordRotationEpoch(
  deps: PeGenerationDeps,
  agent: { walletId: string; agentId: string },
  input: { epoch: number; startedMs: number; carriedVia: 'existing_device' | null },
): Promise<void> {
  const db = deps.db;
  const ref = db.collection(PRESENTER_CONTINUITY_EPOCHS_COLLECTION).doc(agent.walletId);
  let doc: PresenterContinuityEpochDoc | null = null;
  const read = async (txn: Pick<Transaction, 'get'>): Promise<void> => {
    const prev = ((await txn.get(ref)).data() ?? null) as Partial<PresenterContinuityEpochDoc> | null;
    const floorBefore = prev && typeof prev.floor_ms === 'number' ? prev.floor_ms : null;
    doc = {
      epoch: input.epoch,
      started_ms: input.startedMs,
      floor_before_ms: floorBefore,
      floor_ms: input.carriedVia ? floorBefore : input.startedMs,
      ...(input.carriedVia ? { carried_via: input.carriedVia } : {}),
    };
  };
  if (!input.carriedVia) {
    // An uncarried rotation is already the rotation PE; recording its floor is not a separate act.
    await db.runTransaction(async (txn) => { await read(txn); txn.set(ref, doc as never); });
    return;
  }
  await generatePE(deps, {
    walletId: agent.walletId,
    agentId: agent.agentId,
    ownerType: 'agent',
    actorAddress: null,
    actionType: 'continuity_carried',
    metadata: { epoch: input.epoch, via: input.carriedVia },
    durableViaOrdinaryIntake: true,
    timestampOverride: input.startedMs,
    atomicEntityPrecondition: async (txn: Transaction) => { await read(txn); },
    atomicEntityWrite: (txn: Transaction) => { txn.set(ref, doc as never); },
  });
}

/**
 * Whether the linked human can carry `epoch`: only the CURRENT epoch, and only when its record exists
 * (otherwise the rotation moment is unknown). Returns the floor to restore, or null when it cannot.
 */
async function carriableFloor(
  txn: Pick<Transaction, 'get'>,
  db: Pick<Firestore, 'collection'>,
  walletId: string,
  epoch: number,
): Promise<{ floor: number | null } | null> {
  const [e, w] = await Promise.all([
    txn.get(db.collection(PRESENTER_CONTINUITY_EPOCHS_COLLECTION).doc(walletId) as never),
    txn.get(db.collection('agent_wallets').doc(walletId) as never),
  ]) as unknown as [{ data(): unknown }, { data(): unknown }];
  const doc = (e.data() ?? null) as Partial<PresenterContinuityEpochDoc> | null;
  const count = (w.data() as { rotation_count?: unknown } | undefined)?.rotation_count;
  if (!doc || doc.epoch !== epoch || count !== epoch) return null;
  return { floor: doc.floor_before_ms ?? null };
}

/** Verify a bound device's co-signature over a rotation (old key → new key, opening `epoch`). */
export async function verifyRotationCosign(
  db: Pick<Firestore, 'collection'>,
  presenter: DeviceStatementPresenter,
  input: { deviceId: string; signature: string; oldAddress: string; newAddress: string; epoch: number },
): Promise<boolean> {
  const snap = await db.collection('devices').doc(input.deviceId).get();
  if (!snap.exists) return false;
  const d = snap.data() as Record<string, unknown>;
  if (!deviceBelongsTo(d, presenter) || d.status !== 'active' || boundViaOf(d) === 'unapproved') return false;
  if (d.signing_method !== 'secure_enclave_p256' || typeof d.signing_public_key !== 'string') return false;
  return verifyP256Raw(d.signing_public_key, input.signature, rotationCarryMessage(presenter.walletId, input.oldAddress, input.newAddress, input.epoch));
}

export interface ContinuityApprovalRecord {
  readonly request_id: string;
  readonly agent_wallet_id: string;
  readonly human_user_id: string;
  readonly subject: ContinuitySubject;
  readonly status: 'pending' | 'approved' | 'rejected' | 'expired';
  readonly created_at_ms: number;
  readonly expires_at_ms: number;
  readonly resolved_at_ms?: number;
}

/** The agent asks its linked human to carry continuity to a device or through a rotation. */
export async function createContinuityApproval(
  db: Pick<Firestore, 'collection'>,
  input: { agentWalletId: string; humanUserId: string; subject: ContinuitySubject; nowMs: number },
): Promise<ContinuityApprovalRecord> {
  const subjectKey = 'device_id' in input.subject ? `device:${input.subject.device_id}` : `epoch:${input.subject.epoch}`;
  const requestId = `cap_${crypto.createHash('sha256').update(`${input.agentWalletId}|${subjectKey}|${input.nowMs}`).digest('hex').slice(0, 32)}`;
  const record: ContinuityApprovalRecord = {
    request_id: requestId,
    agent_wallet_id: input.agentWalletId,
    human_user_id: input.humanUserId,
    subject: input.subject,
    status: 'pending',
    created_at_ms: input.nowMs,
    expires_at_ms: input.nowMs + CONTINUITY_APPROVAL_TTL_MS,
  };
  await db.collection(CONTINUITY_APPROVALS_COLLECTION).doc(requestId).create(record as never);
  return record;
}

export type ResolveContinuityRefusal = 'not_found' | 'not_addressed' | 'not_pending' | 'expired' | 'signature_invalid' | 'subject_changed';

/** The linked human resolves a continuity approval with an EIP-191 signature by their wallet. */
export async function resolveContinuityApproval(
  deps: PeGenerationDeps,
  input: { requestId: string; humanUserId: string; humanAddress: string; decision: 'approved' | 'rejected'; signature: string; nowMs: number },
): Promise<{ ok: true; record: ContinuityApprovalRecord } | { ok: false; reason: ResolveContinuityRefusal }> {
  const db = deps.db;
  const ref = db.collection(CONTINUITY_APPROVALS_COLLECTION).doc(input.requestId);
  const snap = await ref.get();
  if (!snap.exists) return { ok: false, reason: 'not_found' };
  const rec = snap.data() as ContinuityApprovalRecord;
  if (rec.human_user_id !== input.humanUserId) return { ok: false, reason: 'not_addressed' };
  if (rec.status !== 'pending') return { ok: false, reason: 'not_pending' };
  if (input.nowMs > rec.expires_at_ms) return { ok: false, reason: 'expired' };
  let recovered = '';
  try { recovered = ethers.verifyMessage(continuityApprovalMessage(rec.agent_wallet_id, rec.subject, rec.request_id, input.decision), input.signature).toLowerCase(); } catch { recovered = ''; }
  if (recovered !== input.humanAddress.toLowerCase()) return { ok: false, reason: 'signature_invalid' };
  const agent: DeviceStatementPresenter = { kind: 'agent', walletId: rec.agent_wallet_id, peOwnerUserId: '' };
  let origin: number | null = null;
  if (input.decision === 'approved' && 'device_id' in rec.subject) origin = await carriedOrigin(db, agent, rec.subject.device_id);
  const markPending = async (txn: Pick<Transaction, 'get'>): Promise<void> => {
    const fresh = ((await txn.get(ref as never)) as unknown as { data(): unknown }).data() as ContinuityApprovalRecord;
    if (fresh.status !== 'pending') throw new Error('not_pending');
  };
  try {
    if (input.decision === 'rejected') {
      await db.runTransaction(async (txn) => { await markPending(txn); txn.update(ref, { status: 'rejected', resolved_at_ms: input.nowMs }); });
    } else {
      const walletSnap = await db.collection('agent_wallets').doc(rec.agent_wallet_id).get();
      const walletData = walletSnap.data() as { agent_id?: unknown; linked_human_user_id?: unknown } | undefined;
      const agentId = walletData?.agent_id;
      if (typeof agentId !== 'string' || agentId.length === 0 || walletData?.linked_human_user_id !== input.humanUserId) {
        return { ok: false, reason: 'subject_changed' };
      }
      const assertStillLinkedHuman = async (txn: Pick<Transaction, 'get'>): Promise<void> => {
        const freshWallet = ((await txn.get(db.collection('agent_wallets').doc(rec.agent_wallet_id) as never)) as unknown as { data(): unknown }).data() as
          | { linked_human_user_id?: unknown }
          | undefined;
        if (freshWallet?.linked_human_user_id !== input.humanUserId) throw new Error('subject_changed');
      };
      if ('device_id' in rec.subject) {
        const deviceId = rec.subject.device_id;
        const dref = db.collection('devices').doc(deviceId);
        let newOrigin = input.nowMs;
        await generatePE(deps, {
          walletId: rec.agent_wallet_id, agentId, ownerType: 'agent', actorAddress: null,
          actionType: 'device_continuity_bound',
          metadata: { device_id: deviceId, bound_via: 'linked_human', approval_request_id: rec.request_id },
          durableViaOrdinaryIntake: true,
          timestampOverride: input.nowMs,
          atomicEntityPrecondition: async (txn: Transaction) => {
            await markPending(txn);
            await assertStillLinkedHuman(txn);
            const d = ((await txn.get(dref)).data() ?? {}) as Record<string, unknown>;
            if (!deviceBelongsTo(d, agent) || d.status !== 'active' || boundViaOf(d) !== 'unapproved') throw new Error('subject_changed');
            const own = continuityOriginMs(d) ?? input.nowMs;
            newOrigin = origin !== null ? Math.min(origin, own) : own;
          },
          atomicEntityWrite: (txn: Transaction) => {
            txn.update(dref, { bound_via: 'linked_human', continuity_origin_ms: newOrigin, bound_at_ms: input.nowMs });
            txn.update(ref, { status: 'approved', resolved_at_ms: input.nowMs });
          },
        });
      } else {
        const epoch = rec.subject.epoch;
        const eref = db.collection(PRESENTER_CONTINUITY_EPOCHS_COLLECTION).doc(rec.agent_wallet_id);
        let floor: number | null = null;
        await generatePE(deps, {
          walletId: rec.agent_wallet_id, agentId, ownerType: 'agent', actorAddress: null,
          actionType: 'continuity_carried',
          metadata: { epoch, via: 'linked_human', approval_request_id: rec.request_id },
          durableViaOrdinaryIntake: true,
          timestampOverride: input.nowMs,
          atomicEntityPrecondition: async (txn: Transaction) => {
            await markPending(txn);
            await assertStillLinkedHuman(txn);
            const c = await carriableFloor(txn, db, rec.agent_wallet_id, epoch);
            if (!c) throw new Error('subject_changed');
            floor = c.floor;
          },
          atomicEntityWrite: (txn: Transaction) => {
            txn.update(eref, { floor_ms: floor, carried_via: 'linked_human' });
            txn.update(ref, { status: 'approved', resolved_at_ms: input.nowMs });
          },
        });
      }
    }
  } catch (err) {
    const m = err instanceof Error ? err.message : '';
    if (m === 'not_pending') return { ok: false, reason: 'not_pending' };
    if (m === 'subject_changed') return { ok: false, reason: 'subject_changed' };
    throw err;
  }
  return { ok: true, record: { ...rec, status: input.decision, resolved_at_ms: input.nowMs } };
}
