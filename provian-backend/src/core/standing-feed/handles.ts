/**
 * Standing-feed handles — how a public feed names a presenter without naming anyone.
 *
 * Every presentation carries the presenter's current `standing_handle` (and, when device-bound, the
 * device's `device_ref`). A feed entry names only those values. They are keyed MACs under a
 * relay-held secret, so they reveal nothing on their own: only a gate that actually received a
 * presentation carrying a handle can match an entry to it. A key rotation opens a new epoch and so a
 * new handle; the rotation entry is published under the OLD handle, which is exactly the handle the
 * gates holding sessions under the old key know.
 */
import crypto from 'crypto';

export const STANDING_HANDLE_SECRET_ENV = 'STANDING_FEED_HANDLE_SECRET';
const MIN_SECRET_BYTES = 32;

export function loadStandingHandleSecret(env: Record<string, string | undefined> = process.env): Buffer | null {
  const raw = env[STANDING_HANDLE_SECRET_ENV];
  if (typeof raw !== 'string' || !/^[0-9a-fA-F]+$/.test(raw) || raw.length < MIN_SECRET_BYTES * 2 || raw.length % 2 !== 0) return null;
  return Buffer.from(raw, 'hex');
}

function mac(secret: Buffer, input: string): string {
  return crypto.createHmac('sha256', secret).update(input, 'utf8').digest('base64url');
}

/** The presenter's handle for one key epoch. `sub` is the presenter wallet id. */
export function presenterHandle(secret: Buffer, sub: string, epoch: number): string {
  return mac(secret, `provian-standing-handle-v1|presenter|${sub}|${epoch}`);
}

/** A device's reference (stable across the presenter's epochs: revocation ends that device everywhere). */
export function deviceRef(secret: Buffer, deviceId: string): string {
  return mac(secret, `provian-standing-handle-v1|device|${deviceId}`);
}
