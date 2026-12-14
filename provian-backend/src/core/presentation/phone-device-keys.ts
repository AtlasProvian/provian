/**
 * Phone device keys — the phone side of device-bound presentations.
 *
 * A phone has no `devices` record: its meter lane runs under the device id its wallet session names.
 * That id is a label the wallet signer chooses, so the binding is built not to inherit anything it
 * cannot prove:
 *   - a phone binds exactly ONE hardware key (its App Attest key on an iPhone, else its registered
 *     P-256 app key), and the whole record is write-once — a later call can neither replace that key
 *     nor add a second one;
 *   - continuity is measured from the binding, and the phone's witnessed share counts only the acts
 *     its meter lane recorded after the binding (`acts_at_bind` is the baseline), so binding a device
 *     id that already has history carries none of it;
 *   - a phone added while the person already has another bound device (a phone or a registered
 *     machine) starts `unapproved`;
 *   - the person can revoke a phone binding; the revocation and its standing-feed event land together.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { firestoreAppAttestKeyStore } from '../hardware/app-attest-keys';
import { readAppOutputKey } from '../pvt/output-signing-keys';
import { METER_DEVICE_TIPS_COLLECTION } from '../meter/meter-store';
import { stageStandingFeedEvent } from '../standing-feed/events';
import type { DeviceBoundVia } from './device-continuity';

export const PHONE_DEVICE_KEYS_COLLECTION = 'phone_device_keys_v1';
const MAX_PHONES = 50;

export interface PhoneDeviceKeyDoc {
  readonly owner_type: 'human';
  readonly owner_user_id: string;
  readonly device_id: string;
  readonly status: 'active' | 'revoked';
  readonly app_attest_key_id?: string;
  readonly app_key_id?: string;
  readonly bound_via: DeviceBoundVia;
  readonly continuity_origin_ms: number;
  /** The device's witnessed acts already on its meter tip when it was bound; never counted. */
  readonly acts_at_bind: number;
  readonly created_at: number;
  readonly revoked_at?: number;
}

export function phoneDeviceDocId(userId: string, deviceId: string): string {
  return `${userId}__${deviceId}`;
}

export type PhoneBindRefusal =
  | 'app_attest_key_not_found'
  | 'app_key_not_found'
  | 'already_bound_to_another_key'
  | 'device_revoked'
  | 'nothing_to_bind'
  | 'one_key_per_phone';

function tipActs(data: Record<string, unknown> | undefined, userId: string): number {
  if (!data || data.actor_id !== userId) return 0;
  const n = data.witnessed_acts;
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

export async function bindPhoneDeviceKey(
  db: Firestore,
  input: { userId: string; deviceId: string; appAttestKeyId?: string; appKeyId?: string; nowMs: number },
): Promise<{ ok: true; doc: PhoneDeviceKeyDoc } | { ok: false; reason: PhoneBindRefusal }> {
  if (!input.appAttestKeyId && !input.appKeyId) return { ok: false, reason: 'nothing_to_bind' };
  if (input.appAttestKeyId && input.appKeyId) return { ok: false, reason: 'one_key_per_phone' };
  if (input.appAttestKeyId) {
    const k = await firestoreAppAttestKeyStore(db).lookup(input.userId, input.appAttestKeyId);
    if (!k) return { ok: false, reason: 'app_attest_key_not_found' };
  }
  if (input.appKeyId) {
    const k = await readAppOutputKey(db, input.appKeyId);
    if (!k || k.actorId !== input.userId) return { ok: false, reason: 'app_key_not_found' };
  }
  const ref = db.collection(PHONE_DEVICE_KEYS_COLLECTION).doc(phoneDeviceDocId(input.userId, input.deviceId));
  const [phones, machines] = await Promise.all([
    db.collection(PHONE_DEVICE_KEYS_COLLECTION).where('owner_user_id', '==', input.userId).limit(MAX_PHONES).get(),
    db.collection('devices').where('owner_user_id', '==', input.userId).where('owner_type', '==', 'human')
      .where('status', '==', 'active').limit(2).get(),
  ]);
  const hasOtherBound = machines.docs.some((d) => d.id !== input.deviceId)
    || phones.docs.some((d) => d.id !== ref.id && (d.data() as Partial<PhoneDeviceKeyDoc>).status === 'active');
  const tipRef = db.collection(METER_DEVICE_TIPS_COLLECTION).doc(input.deviceId);
  return db.runTransaction(async (txn) => {
    const [snap, tip] = await Promise.all([txn.get(ref), txn.get(tipRef)]);
    if (snap.exists) {
      const prev = snap.data() as PhoneDeviceKeyDoc;
      if (prev.status !== 'active') return { ok: false as const, reason: 'device_revoked' as const };
      // Write-once as a whole: the same key again is a no-op; any other key, of either kind, is refused.
      const same = input.appAttestKeyId
        ? prev.app_attest_key_id === input.appAttestKeyId && prev.app_key_id === undefined
        : prev.app_key_id === input.appKeyId && prev.app_attest_key_id === undefined;
      return same ? { ok: true as const, doc: prev } : { ok: false as const, reason: 'already_bound_to_another_key' as const };
    }
    const doc: PhoneDeviceKeyDoc = {
      owner_type: 'human',
      owner_user_id: input.userId,
      device_id: input.deviceId,
      status: 'active',
      ...(input.appAttestKeyId ? { app_attest_key_id: input.appAttestKeyId } : {}),
      ...(input.appKeyId ? { app_key_id: input.appKeyId } : {}),
      bound_via: hasOtherBound ? 'unapproved' : 'registration',
      continuity_origin_ms: input.nowMs,
      acts_at_bind: tipActs(tip.exists ? (tip.data() as Record<string, unknown>) : undefined, input.userId),
      created_at: input.nowMs,
    };
    txn.create(ref, doc as never);
    return { ok: true as const, doc };
  });
}

/**
 * Revoke one of the person's phone bindings (a lost or replaced phone). The binding can never be
 * re-made for that device id; the revocation and its standing-feed event commit together.
 */
export async function revokePhoneDeviceKey(
  db: Firestore,
  input: { userId: string; walletId: string; deviceId: string; nowMs: number },
): Promise<{ ok: true } | { ok: false; reason: 'not_found' | 'already_revoked' }> {
  const ref = db.collection(PHONE_DEVICE_KEYS_COLLECTION).doc(phoneDeviceDocId(input.userId, input.deviceId));
  return db.runTransaction(async (txn) => {
    const snap = await txn.get(ref);
    if (!snap.exists) return { ok: false as const, reason: 'not_found' as const };
    const prev = snap.data() as PhoneDeviceKeyDoc;
    if (prev.owner_user_id !== input.userId) return { ok: false as const, reason: 'not_found' as const };
    if (prev.status !== 'active') return { ok: false as const, reason: 'already_revoked' as const };
    txn.update(ref, { status: 'revoked', revoked_at: input.nowMs } as never);
    // A person's key epoch is always 0.
    stageStandingFeedEvent(txn, db, {
      kind: 'device_revoked',
      presenterWalletId: input.walletId,
      epoch: 0,
      deviceId: input.deviceId,
      atMs: input.nowMs,
      sourceId: `${input.deviceId}|${input.nowMs}`,
    });
    return { ok: true as const };
  });
}

/** The person's phone bindings, for the phone's own list. */
export async function listPhoneDeviceKeys(db: Pick<Firestore, 'collection'>, userId: string): Promise<PhoneDeviceKeyDoc[]> {
  const snap = await db.collection(PHONE_DEVICE_KEYS_COLLECTION).where('owner_user_id', '==', userId).limit(MAX_PHONES).get();
  return snap.docs.map((d) => d.data() as PhoneDeviceKeyDoc).filter((d) => d.owner_user_id === userId);
}

/**
 * A person's ACTIVE phone bindings with their act baselines (for the continuity share). Revoked
 * bindings are excluded in the query, so the row limit bounds active phones only.
 */
export async function phoneDeviceBindingsOf(
  db: Pick<Firestore, 'collection'>,
  userId: string,
): Promise<Array<{ device_id: string; acts_at_bind: number }>> {
  const snap = await db.collection(PHONE_DEVICE_KEYS_COLLECTION)
    .where('owner_user_id', '==', userId).where('status', '==', 'active').limit(MAX_PHONES).get();
  const out: Array<{ device_id: string; acts_at_bind: number }> = [];
  for (const d of snap.docs) {
    const data = d.data() as Partial<PhoneDeviceKeyDoc>;
    if (typeof data.device_id !== 'string' || data.owner_user_id !== userId || data.status !== 'active') continue;
    const base = typeof data.acts_at_bind === 'number' && Number.isFinite(data.acts_at_bind) && data.acts_at_bind > 0 ? Math.floor(data.acts_at_bind) : 0;
    out.push({ device_id: data.device_id, acts_at_bind: base });
  }
  return out;
}
