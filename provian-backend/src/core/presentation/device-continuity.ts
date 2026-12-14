/**
 * Device continuity — how long a device has witnessed this presenter's work, and what share of it.
 *
 * Computed by the relay at issuance, never supplied by the presenter:
 *   - `witnessed_acts` / `first_witnessed_ms` are kept on the device's meter tip, incremented in the
 *     same transaction that accepts each batch the device witnessed.
 *   - the presenter's total is the sum over its own ACTIVE devices (registered machines and bound
 *     phones). A revoked device's acts leave the denominator: the share is the device's part of the
 *     work the presenter's current devices witnessed.
 *   - the device's continuity starts at `continuity_origin_ms` (its registration, or — when an
 *     already-bound device of the same owner or the linked human approved it — the approver's
 *     origin, carried) and is clipped to the start of the presenter's current key epoch unless that
 *     rotation was approved by a bound device or the linked human.
 *
 * A stolen wallet key and API credentials therefore cannot carry continuity: a device they add
 * starts at its own registration, and a rotation they perform restarts every device's clock.
 */
import type { Firestore } from 'firebase-admin/firestore';
import { METER_DEVICE_TIPS_COLLECTION } from '../meter/meter-store';
import type { DeviceStatementPresenter } from './device-statement';
import { phoneDeviceBindingsOf } from './phone-device-keys';

export const PRESENTER_CONTINUITY_EPOCHS_COLLECTION = 'presenter_continuity_epochs_v1';
export const DEVICE_BOUND_VIA = ['registration', 'existing_device', 'linked_human', 'unapproved'] as const;
export type DeviceBoundVia = (typeof DEVICE_BOUND_VIA)[number];
const DAY_MS = 86_400_000;
/** The most active devices one presenter's share is summed over (the device list is bounded far below this). */
const MAX_PRESENTER_DEVICES = 100;

/**
 * The presenter's current key epoch as the continuity reader sees it. `floor_ms` is the moment before
 * which no device's continuity counts (null: no rotation ever clipped it).
 *
 * Written after each rotation (`recordRotationEpoch`): an approved rotation keeps the floor it had
 * before; an unapproved one moves the floor to the rotation. If that record is missing or behind the
 * wallet's rotation count (a write that failed, a recovery rekey), the reader clips at the wallet's
 * last rotation — the safe side.
 */
export interface PresenterContinuityEpochDoc {
  readonly epoch: number;
  readonly started_ms: number;
  readonly floor_ms: number | null;
  /** The floor in force before this epoch — what an approval of this epoch restores. */
  readonly floor_before_ms: number | null;
  readonly carried_via?: 'existing_device' | 'linked_human';
}

/** Resolve the floor from the wallet's rotation state and the epoch record. Pure; exported for tests. */
export function continuityFloorMs(
  wallet: { rotation_count?: unknown; last_rotated_at?: unknown } | null,
  epochDoc: Partial<PresenterContinuityEpochDoc> | null,
): number | null {
  const count = typeof wallet?.rotation_count === 'number' && Number.isSafeInteger(wallet.rotation_count) ? wallet.rotation_count : 0;
  if (count <= 0) return epochDoc?.floor_ms ?? null;
  if (epochDoc && epochDoc.epoch === count) return typeof epochDoc.floor_ms === 'number' ? epochDoc.floor_ms : null;
  const last = num(wallet?.last_rotated_at);
  // Unknown rotation moment: no continuity is claimed at all (floor = now is applied by the caller).
  return last ?? Number.MAX_SAFE_INTEGER;
}

export interface DeviceContinuity {
  readonly continuity_days: number;
  readonly witnessed_share_bps: number;
  readonly witnessed_acts: number;
  readonly bound_via: DeviceBoundVia;
}

const num = (x: unknown): number | null => (typeof x === 'number' && Number.isFinite(x) ? x : null);

export function boundViaOf(device: Readonly<Record<string, unknown>>): DeviceBoundVia {
  const v = device.bound_via;
  return DEVICE_BOUND_VIA.includes(v as DeviceBoundVia) ? (v as DeviceBoundVia) : 'registration';
}

/** The moment a device's continuity is measured from (before epoch clipping). */
export function continuityOriginMs(device: Readonly<Record<string, unknown>>): number | null {
  return num(device.continuity_origin_ms) ?? num(device.created_at);
}

/** Pure: continuity from the read state. Exported for tests. */
export function computeContinuity(input: {
  readonly device: Readonly<Record<string, unknown>>;
  readonly deviceActs: number;
  readonly presenterActs: number;
  readonly floorMs: number | null;
  readonly nowMs: number;
}): DeviceContinuity {
  const origin = continuityOriginMs(input.device);
  let from = origin ?? input.nowMs;
  if (input.floorMs !== null && input.floorMs > from) from = Math.min(input.floorMs, input.nowMs);
  const days = Math.max(0, Math.floor((input.nowMs - from) / DAY_MS));
  const share = input.presenterActs > 0 ? Math.floor((input.deviceActs * 10_000) / input.presenterActs) : 0;
  return {
    continuity_days: days,
    witnessed_share_bps: Math.min(10_000, Math.max(0, share)),
    witnessed_acts: input.deviceActs,
    bound_via: boundViaOf(input.device),
  };
}

function tipActs(data: Readonly<Record<string, unknown>> | undefined): number {
  const n = num(data?.witnessed_acts);
  return n !== null && n > 0 ? Math.floor(n) : 0;
}

/**
 * Read and compute a device's continuity for the presenter. A read failure throws (the caller
 * refuses the presentation with the burn unconsumed — a continuity that says 0 because a read
 * failed would understate a real device, and one that guessed would overstate a stolen one).
 */
export async function readDeviceContinuity(
  db: Pick<Firestore, 'collection' | 'getAll'>,
  presenter: DeviceStatementPresenter,
  deviceId: string,
  device: Readonly<Record<string, unknown>>,
  nowMs: number,
): Promise<DeviceContinuity> {
  // Active devices only, queried as such so the row limit bounds active devices, never revoked ones.
  const devices = presenter.kind === 'agent'
    ? db.collection('devices').where('owner_wallet_id', '==', presenter.walletId).where('owner_type', '==', 'agent').where('status', '==', 'active')
    : db.collection('devices').where('owner_user_id', '==', presenter.peOwnerUserId).where('owner_type', '==', 'human').where('status', '==', 'active');
  const [owned, epochSnap, walletSnap] = await Promise.all([
    devices.limit(MAX_PRESENTER_DEVICES).get(),
    db.collection(PRESENTER_CONTINUITY_EPOCHS_COLLECTION).doc(presenter.walletId).get(),
    presenter.kind === 'agent' ? db.collection('agent_wallets').doc(presenter.walletId).get() : Promise.resolve(null),
  ]);
  const ids = new Set(owned.docs.filter((d) => (d.data() as { status?: unknown }).status === 'active').map((d) => d.id));
  // A person's phones run their meter lanes under their session device ids (the phone registry). A
  // phone counts only the acts recorded after its binding: its tip's earlier acts are the baseline. A
  // revoked phone binding leaves the denominator like a revoked machine.
  const baseline = new Map<string, number>();
  if (presenter.kind === 'human') {
    for (const p of await phoneDeviceBindingsOf(db, presenter.peOwnerUserId)) {
      ids.add(p.device_id);
      baseline.set(p.device_id, p.acts_at_bind);
    }
  }
  ids.add(deviceId);
  const tipRefs = [...ids].map((id) => db.collection(METER_DEVICE_TIPS_COLLECTION).doc(id));
  const tips = await db.getAll(...tipRefs);
  let presenterActs = 0;
  let deviceActs = 0;
  for (const t of tips) {
    const data = t.exists ? (t.data() as Record<string, unknown>) : undefined;
    // A person's device id is a label their wallet session chose: a tip counts only when its meter
    // chain is the presenter's own.
    if (presenter.kind === 'human' && data?.actor_id !== presenter.peOwnerUserId) continue;
    const acts = Math.max(0, tipActs(data) - (baseline.get(t.id) ?? 0));
    presenterActs += acts;
    if (t.id === deviceId) deviceActs = acts;
  }
  const epochDoc = epochSnap.exists ? (epochSnap.data() as Partial<PresenterContinuityEpochDoc>) : null;
  const wallet = walletSnap && walletSnap.exists ? (walletSnap.data() as { rotation_count?: unknown; last_rotated_at?: unknown }) : null;
  return computeContinuity({ device, deviceActs, presenterActs, floorMs: continuityFloorMs(wallet, epochDoc), nowMs });
}
