/**
 * Device continuity — how long a device has witnessed this presenter's work, and what share of it.
 *
 * Computed by the relay at issuance, never supplied by the presenter:
 *   - `witnessed_acts` / `first_witnessed_ms` are kept on the device's meter tip, incremented in the
 *     same transaction that accepts each batch the device witnessed.
 *   - the presenter's total is the sum over its own registered devices (bounded by the device list).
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

export const PRESENTER_CONTINUITY_EPOCHS_COLLECTION = 'presenter_continuity_epochs_v1';
export const DEVICE_BOUND_VIA = ['registration', 'existing_device', 'linked_human', 'unapproved'] as const;
export type DeviceBoundVia = (typeof DEVICE_BOUND_VIA)[number];
const DAY_MS = 86_400_000;
/** The most devices one presenter's share is summed over (the device list is bounded far below this). */
const MAX_PRESENTER_DEVICES = 100;

export interface PresenterContinuityEpoch {
  readonly epoch: number;
  readonly started_ms: number;
  /** True when the rotation that opened this epoch was approved by a bound device or the linked human. */
  readonly carried: boolean;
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
  readonly epoch: PresenterContinuityEpoch | null;
  readonly nowMs: number;
}): DeviceContinuity {
  const origin = continuityOriginMs(input.device);
  let from = origin ?? input.nowMs;
  if (input.epoch && !input.epoch.carried && input.epoch.started_ms > from) from = input.epoch.started_ms;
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
  const devices = presenter.kind === 'agent'
    ? db.collection('devices').where('owner_wallet_id', '==', presenter.walletId).where('owner_type', '==', 'agent')
    : db.collection('devices').where('owner_user_id', '==', presenter.peOwnerUserId).where('owner_type', '==', 'human');
  const [owned, epochSnap] = await Promise.all([
    devices.limit(MAX_PRESENTER_DEVICES).get(),
    db.collection(PRESENTER_CONTINUITY_EPOCHS_COLLECTION).doc(presenter.walletId).get(),
  ]);
  const ids = new Set(owned.docs.map((d) => d.id));
  ids.add(deviceId);
  const tipRefs = [...ids].map((id) => db.collection(METER_DEVICE_TIPS_COLLECTION).doc(id));
  const tips = await db.getAll(...tipRefs);
  let presenterActs = 0;
  let deviceActs = 0;
  for (const t of tips) {
    const acts = tipActs(t.exists ? (t.data() as Record<string, unknown>) : undefined);
    presenterActs += acts;
    if (t.id === deviceId) deviceActs = acts;
  }
  const e = epochSnap.exists ? (epochSnap.data() as Record<string, unknown>) : null;
  const epoch: PresenterContinuityEpoch | null = e && num(e.epoch) !== null && num(e.started_ms) !== null
    ? { epoch: num(e.epoch)!, started_ms: num(e.started_ms)!, carried: e.carried === true }
    : null;
  return computeContinuity({ device, deviceActs, presenterActs, epoch, nowMs });
}
