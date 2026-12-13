/**
 * Phone device keys — the phone side of device-bound presentations.
 *
 * A phone has no `devices` record: its meter lane runs under the device id of its authenticated
 * session. To let a person's own presentations be device-bound, the phone binds that device id to its
 * hardware keys once: its App Attest key (iPhone) and/or its registered P-256 app key (the key it
 * already signs outputs with). The device id comes from the authenticated session, never the body;
 * each binding is write-once, so a key registered later on another phone can never claim this phone's
 * history. A phone added while the person already has a bound phone starts `unapproved`.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { firestoreAppAttestKeyStore } from '../hardware/app-attest-keys';
import { readAppOutputKey } from '../pvt/output-signing-keys';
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
  readonly created_at: number;
}

export function phoneDeviceDocId(userId: string, deviceId: string): string {
  return `${userId}__${deviceId}`;
}

export type PhoneBindRefusal = 'app_attest_key_not_found' | 'app_key_not_found' | 'already_bound_to_another_key' | 'nothing_to_bind';

export async function bindPhoneDeviceKey(
  db: Firestore,
  input: { userId: string; deviceId: string; appAttestKeyId?: string; appKeyId?: string; nowMs: number },
): Promise<{ ok: true; doc: PhoneDeviceKeyDoc } | { ok: false; reason: PhoneBindRefusal }> {
  if (!input.appAttestKeyId && !input.appKeyId) return { ok: false, reason: 'nothing_to_bind' };
  if (input.appAttestKeyId) {
    const k = await firestoreAppAttestKeyStore(db).lookup(input.userId, input.appAttestKeyId);
    if (!k) return { ok: false, reason: 'app_attest_key_not_found' };
  }
  if (input.appKeyId) {
    const k = await readAppOutputKey(db, input.appKeyId);
    if (!k || k.actorId !== input.userId) return { ok: false, reason: 'app_key_not_found' };
  }
  const ref = db.collection(PHONE_DEVICE_KEYS_COLLECTION).doc(phoneDeviceDocId(input.userId, input.deviceId));
  const others = await db.collection(PHONE_DEVICE_KEYS_COLLECTION).where('owner_user_id', '==', input.userId).limit(MAX_PHONES).get();
  const hasOtherPhone = others.docs.some((d) => d.id !== ref.id && (d.data() as Partial<PhoneDeviceKeyDoc>).status === 'active');
  return db.runTransaction(async (txn) => {
    const snap = await txn.get(ref);
    const prev = snap.exists ? (snap.data() as PhoneDeviceKeyDoc) : null;
    if (prev) {
      if ((input.appAttestKeyId && prev.app_attest_key_id && prev.app_attest_key_id !== input.appAttestKeyId)
        || (input.appKeyId && prev.app_key_id && prev.app_key_id !== input.appKeyId)) {
        return { ok: false as const, reason: 'already_bound_to_another_key' as const };
      }
      const next: PhoneDeviceKeyDoc = {
        ...prev,
        ...(input.appAttestKeyId && !prev.app_attest_key_id ? { app_attest_key_id: input.appAttestKeyId } : {}),
        ...(input.appKeyId && !prev.app_key_id ? { app_key_id: input.appKeyId } : {}),
      };
      txn.set(ref, next as never);
      return { ok: true as const, doc: next };
    }
    const doc: PhoneDeviceKeyDoc = {
      owner_type: 'human',
      owner_user_id: input.userId,
      device_id: input.deviceId,
      status: 'active',
      ...(input.appAttestKeyId ? { app_attest_key_id: input.appAttestKeyId } : {}),
      ...(input.appKeyId ? { app_key_id: input.appKeyId } : {}),
      bound_via: hasOtherPhone ? 'unapproved' : 'registration',
      continuity_origin_ms: input.nowMs,
      created_at: input.nowMs,
    };
    txn.create(ref, doc as never);
    return { ok: true as const, doc };
  });
}

/** The ids of a person's bound phones (for the continuity share). */
export async function phoneDeviceIdsOf(db: Pick<Firestore, 'collection'>, userId: string): Promise<string[]> {
  const snap = await db.collection(PHONE_DEVICE_KEYS_COLLECTION).where('owner_user_id', '==', userId).limit(MAX_PHONES).get();
  return snap.docs.map((d) => (d.data() as Partial<PhoneDeviceKeyDoc>).device_id).filter((x): x is string => typeof x === 'string');
}
