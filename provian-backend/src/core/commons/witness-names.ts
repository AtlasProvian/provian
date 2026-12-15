/**
 * Witness names — a record's witness or signer by its owner's PUBLIC profile name.
 *
 * A disclosure request or a disclosed record names a witness by a 64-hex signer key (the sha256 of
 * the key that signed a hardware report) or by a registered device id. When the one owner of that
 * key or device has a public Commons profile, the phone shows the profile's display name instead of
 * a shortened key.
 *
 * Exposes the public display name and nothing else: no address, no wallet id, no user id, and
 * nothing that says which ids share an owner beyond what the public names themselves show. An id
 * whose owner is unknown, ambiguous (more than one owner claims it), has no profile, or whose
 * profile is not public (inactive, hidden, a test account) is simply absent from the answer.
 *
 * Owners are found through:
 *   - a registered machine: `devices/{device_id}` (a person's own device names the person's profile,
 *     an agent's names the agent's), or its registered TPM key's `hardware_key_spki_sha256`;
 *   - a phone: `phone_device_keys_v1` by device id;
 *   - an App Attest key: `app_attest_keys_v1` by `signer_key_sha256`, its owner from the key's
 *     owner record.
 */
import { createHash } from 'node:crypto';
import { COMMONS_COLLECTIONS } from './types';
import { isExcludedFromPublicDisplay, isHiddenPrelaunchTest } from './public-visibility';
import { isAgentWalletHidden, isHiddenAccount, loadHiddenAccountsFor } from './hidden-accounts';
import { isTestPlatformWallet } from '../pvt/genesis-award-state-machine';

/** The most ids one call may ask about. */
export const WITNESS_NAMES_MAX_IDS = 20;
/** The longest name returned (a longer stored name is cut, never refused). */
export const WITNESS_NAME_MAX_CHARS = 80;
const ID_RE = /^[A-Za-z0-9:._-]{1,128}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const FORBIDDEN_IDS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype', '.', '..']);
const OWNER_SCAN_LIMIT = 5;

type Snap = { readonly exists: boolean; data(): Record<string, unknown> | undefined };
type QuerySnap = { readonly docs: readonly { readonly id: string; data(): Record<string, unknown> }[] };
interface Query { where(field: string, op: '==', value: unknown): Query; limit(n: number): Query; get(): Promise<QuerySnap> }
/** The Firestore surface the resolver reads. */
export interface WitnessNamesDb {
  collection(name: string): {
    doc(id: string): { get(): Promise<Snap> };
    where(field: string, op: '==', value: unknown): Query;
  };
}

export interface WitnessNamesDeps {
  readonly db: WitnessNamesDb;
  /** Whether a profile is off public display (test seam; production reads the hidden-account markers). */
  readonly isHidden?: (profileId: string, profile: Record<string, unknown>) => Promise<boolean>;
}

/** The ids of a request body, or null when it is not 1..20 well-formed ids. */
export function parseWitnessNameIds(body: unknown): string[] | null {
  if (typeof body !== 'object' || body === null) return null;
  const raw = (body as { ids?: unknown }).ids;
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > WITNESS_NAMES_MAX_IDS) return null;
  const out: string[] = [];
  for (const id of raw) {
    if (typeof id !== 'string' || !ID_RE.test(id) || FORBIDDEN_IDS.has(id)) return null;
    if (!out.includes(id)) out.push(id);
  }
  return out;
}

function str(v: unknown): string | null {
  return typeof v === 'string' && v.length > 0 ? v : null;
}

/** The profile id a device record's owner is listed under: a person's user id, an agent's wallet id. */
function deviceOwnerProfile(d: Record<string, unknown>): string | null {
  if (d.owner_type === 'human') return str(d.owner_user_id);
  if (d.owner_type === 'agent') return str(d.owner_wallet_id);
  return null;
}

async function ownersOf(db: WitnessNamesDb, id: string): Promise<Set<string>> {
  const owners = new Set<string>();
  const device = await db.collection('devices').doc(id).get();
  if (device.exists) {
    const o = deviceOwnerProfile(device.data() ?? {});
    if (o) owners.add(o);
  }
  const phones = await db.collection('phone_device_keys_v1').where('device_id', '==', id).limit(OWNER_SCAN_LIMIT).get();
  for (const p of phones.docs) {
    const d = p.data();
    if (d.owner_type === 'human' && str(d.owner_user_id)) owners.add(d.owner_user_id as string);
  }
  if (HEX64_RE.test(id)) {
    const tpm = await db.collection('devices').where('hardware_key_spki_sha256', '==', id).limit(OWNER_SCAN_LIMIT).get();
    for (const t of tpm.docs) {
      const o = deviceOwnerProfile(t.data());
      if (o) owners.add(o);
    }
    const keys = await db.collection('app_attest_keys_v1').where('signer_key_sha256', '==', id).limit(OWNER_SCAN_LIMIT).get();
    for (const k of keys.docs) {
      const d = k.data();
      const keyId = str(d.key_id);
      if (!keyId || d.disabled_at_ms !== undefined) continue;
      // The key's owner record names the one account the key is bound to.
      const ownerDoc = await db.collection('app_attest_key_owner_v1').doc(createHash('sha256').update(keyId, 'utf8').digest('hex')).get();
      const owner = ownerDoc.exists ? ownerDoc.data() ?? {} : null;
      const userId = owner !== null ? (owner.key_id === keyId ? str(owner.user_id) : null) : str(d.user_id);
      if (userId) owners.add(userId);
    }
  }
  return owners;
}

/** Whether a profile is off public display: a hidden or test marker on it or on the account's wallets. */
async function defaultIsHidden(db: WitnessNamesDb, profileId: string, profile: Record<string, unknown>): Promise<boolean> {
  if (isExcludedFromPublicDisplay(profile) || isHiddenPrelaunchTest(profile)) return true;
  const full = db as unknown as import('firebase-admin/firestore').Firestore;
  if (profile.participant_type === 'agent') {
    const agent = await full.collection('agent_wallets').doc(profileId).get();
    if (!agent.exists || isTestPlatformWallet(agent.data())) return true;
    return isAgentWalletHidden(full, profileId, { agent });
  }
  return isHiddenAccount(await loadHiddenAccountsFor(full, [profileId]), profileId);
}

/** The public display name of a profile, or null when it has none or is not public. */
async function publicName(deps: WitnessNamesDeps, profileId: string): Promise<string | null> {
  const snap = await deps.db.collection(COMMONS_COLLECTIONS.PROFILES).doc(profileId).get();
  if (!snap.exists) return null;
  const profile = snap.data() ?? {};
  if (profile.status !== 'active') return null;
  const name = typeof profile.display_name === 'string' ? profile.display_name.trim() : '';
  if (name.length === 0) return null;
  const hidden = deps.isHidden ? await deps.isHidden(profileId, profile) : await defaultIsHidden(deps.db, profileId, profile);
  if (hidden) return null;
  return [...name].slice(0, WITNESS_NAME_MAX_CHARS).join('');
}

/**
 * The public profile name for each id whose one owner has a public profile. Every other id is
 * absent. A read failure throws (the caller answers 503): a name is never guessed.
 */
export async function resolveWitnessNames(deps: WitnessNamesDeps, ids: readonly string[]): Promise<Record<string, string>> {
  const names = new Map<string, string>();
  for (const id of ids.slice(0, WITNESS_NAMES_MAX_IDS)) {
    const owners = await ownersOf(deps.db, id);
    // Unknown or claimed by more than one owner: no name (an id is a label a phone can choose).
    if (owners.size !== 1) continue;
    const name = await publicName(deps, [...owners][0] as string);
    if (name !== null) names.set(id, name);
  }
  return Object.fromEntries(names);
}
