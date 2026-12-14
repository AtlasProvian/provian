/**
 * Device-bound presentations — the device statement.
 *
 * A presentation proves possession of the presenter's wallet key. That key is a file on the
 * presenter's machine, so on its own it proves only that whoever holds the file signed. A device
 * statement adds a fresh signature from the secure hardware of a device that witnessed the
 * presenter's own work, committed to the exact presentation binding (which already commits the
 * requester, the challenge, the moment, the burn and the presenter key). Copying the wallet key to
 * another machine does not copy the device's hardware key.
 *
 * Signed message: `provian-device-statement-v1\n<canonicalJson(core)>` where `core` is the
 * statement without its scheme-specific proof. Schemes:
 *   - `secure_enclave_p256` — a registered device's P-256 signing key (Mac Secure Enclave through
 *     provian-se-sign, or an Android hardware key). Raw 64-byte r||s over the message, base64url.
 *   - `android_key` — the same signature, by a device whose key attestation was verified at
 *     registration (required).
 *   - `apple_app_attest` — an App Attest assertion whose clientDataHash = sha256(message), by the
 *     App Attest key bound to this device.
 *   - `tpm2_quote` — a TPM quote whose qualifying data = sha256(message), by the attestation key
 *     registered for this device.
 *   - `tpm_p256` — a non-exportable P-256 key created inside the machine's TPM (Windows' platform
 *     key provider, or tpm2-tools on Linux) and registered for this device. Raw r||s like the Mac
 *     key. No certificate chain vouches for it, so it is `asserted`, never `attested`.
 *
 * Non-exportability is stated as proven only where an attestation proves it: Android key
 * attestation at a hardware security level, App Attest, a TPM key chained to a pinned root. A Mac
 * Secure Enclave key without MDM-backed attestation is `asserted` — never `attested`.
 *
 * Unknown = block: any field that does not verify refuses the presentation before the burn is
 * consumed. A presentation WITHOUT a statement is issued and says plainly it is not device-bound.
 */
import crypto from 'crypto';
import type { Firestore } from 'firebase-admin/firestore';
import { canonicalJson } from './disclosure-request';
import { verifyTpm2Quote } from '../hardware/tpm2';
import { verifyAppleAppAttestAssertion } from '../hardware/apple-app-attest-assertion';
import { appleAssertionDepsFor } from '../hardware/app-attest-register';
import { firestoreAppAttestKeyStore } from '../hardware/app-attest-keys';
import type { HardwareVerifyContext } from '../hardware/types';
import { PHONE_DEVICE_KEYS_COLLECTION, phoneDeviceDocId } from './phone-device-keys';
import { readAppOutputKey } from '../pvt/output-signing-keys';

export const DEVICE_STATEMENT_TAG = 'provian-device-statement-v1';
export const DEVICE_STATEMENT_VERSION = 1;
export const DEVICE_STATEMENT_SCHEMES = ['secure_enclave_p256', 'android_key', 'apple_app_attest', 'tpm2_quote', 'tpm_p256'] as const;
export type DeviceStatementScheme = (typeof DEVICE_STATEMENT_SCHEMES)[number];
export const SESSION_CONTENT_VALUES = ['clean', 'tainted', 'unknown'] as const;
export type SessionContent = (typeof SESSION_CONTENT_VALUES)[number];
/** Android key-attestation security levels that place the key in secure hardware. */
const ANDROID_HARDWARE_LEVELS = new Set(['TrustedEnvironment', 'StrongBox', 'trusted_environment', 'strongbox', 'TEE']);
/** A statement older than this (or dated ahead by more than the skew) is not fresh. */
export const DEVICE_STATEMENT_MAX_AGE_SECONDS = 300;
const SKEW_SECONDS = 60;

/** What the observer reports about the session behind this action (never the agent's own claim). */
export interface DeviceStatementSession {
  /** sha256 hex of the observer's session identifier (the identifier itself never leaves the device). */
  readonly ref_sha256: string;
  readonly content: SessionContent;
  /** Origins the session read, and how many of them were not witnessed. */
  readonly origins_seen: number;
  readonly origins_unwitnessed: number;
}

/** The signed core of a statement. */
export interface DeviceStatementCore {
  readonly v: 1;
  readonly device_id: string;
  readonly scheme: DeviceStatementScheme;
  /** sha256 hex of the exact presentation binding string the presenter signed. */
  readonly binding_sha256: string;
  readonly iat: number;
  readonly session?: DeviceStatementSession;
}

export interface DeviceStatement extends DeviceStatementCore {
  /** secure_enclave_p256 / android_key: base64url raw r||s. */
  readonly signature?: string;
  readonly app_attest?: { readonly key_id: string; readonly assertion: string };
  readonly tpm?: { readonly quote: string; readonly signature: string; readonly ak_public: string };
}

/** The verified hardware facts a statement establishes (continuity is added separately). */
export interface VerifiedDeviceStatement {
  readonly device_id: string;
  readonly scheme: DeviceStatementScheme;
  readonly non_exportability: 'attested' | 'asserted';
  readonly session: DeviceStatementSession | null;
  readonly device: Readonly<Record<string, unknown>>;
}

export type DeviceStatementRefusal =
  | 'device_statement_malformed'
  | 'device_statement_binding_mismatch'
  | 'device_statement_stale'
  | 'device_not_registered'
  | 'device_revoked'
  | 'device_not_presenters'
  | 'device_key_mismatch'
  | 'device_statement_signature_invalid'
  | 'device_hardware_key_not_registered';

export function deviceStatementCore(s: DeviceStatementCore): DeviceStatementCore {
  return {
    v: 1,
    device_id: s.device_id,
    scheme: s.scheme,
    binding_sha256: s.binding_sha256,
    iat: s.iat,
    ...(s.session ? { session: {
      ref_sha256: s.session.ref_sha256,
      content: s.session.content,
      origins_seen: s.session.origins_seen,
      origins_unwitnessed: s.session.origins_unwitnessed,
    } } : {}),
  };
}

/** The exact bytes the device signs (and whose sha256 is the App Attest / TPM nonce). */
export function deviceStatementMessage(s: DeviceStatementCore): string {
  return `${DEVICE_STATEMENT_TAG}\n${canonicalJson(deviceStatementCore(s))}`;
}

export function bindingSha256(binding: string): string {
  return crypto.createHash('sha256').update(binding, 'utf8').digest('hex');
}

const HEX64 = /^[0-9a-f]{64}$/;
const isNonNegInt = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0;
const isStr = (x: unknown, max = 8192): x is string => typeof x === 'string' && x.length > 0 && x.length <= max;

function parseSession(raw: unknown): DeviceStatementSession | null | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'object' || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.ref_sha256 !== 'string' || !HEX64.test(r.ref_sha256)) return null;
  if (!SESSION_CONTENT_VALUES.includes(r.content as SessionContent)) return null;
  if (!isNonNegInt(r.origins_seen) || !isNonNegInt(r.origins_unwitnessed) || r.origins_unwitnessed > r.origins_seen) return null;
  // `clean` with an unwitnessed origin is a contradiction — refuse it rather than pick a side.
  if (r.content === 'clean' && r.origins_unwitnessed > 0) return null;
  return { ref_sha256: r.ref_sha256, content: r.content as SessionContent, origins_seen: r.origins_seen, origins_unwitnessed: r.origins_unwitnessed };
}

/** Parse an untrusted statement. Null = malformed (refused, never ignored). */
export function parseDeviceStatement(raw: unknown): DeviceStatement | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (r.v !== DEVICE_STATEMENT_VERSION) return null;
  if (!isStr(r.device_id, 128)) return null;
  if (!DEVICE_STATEMENT_SCHEMES.includes(r.scheme as DeviceStatementScheme)) return null;
  if (typeof r.binding_sha256 !== 'string' || !HEX64.test(r.binding_sha256)) return null;
  if (!isNonNegInt(r.iat)) return null;
  const session = parseSession(r.session);
  if (session === null) return null;
  const scheme = r.scheme as DeviceStatementScheme;
  const base: DeviceStatementCore = {
    v: 1, device_id: r.device_id, scheme, binding_sha256: r.binding_sha256, iat: r.iat,
    ...(session ? { session } : {}),
  };
  if (scheme === 'secure_enclave_p256' || scheme === 'android_key' || scheme === 'tpm_p256') {
    if (!isStr(r.signature, 256)) return null;
    return { ...base, signature: r.signature };
  }
  if (scheme === 'apple_app_attest') {
    const a = r.app_attest as Record<string, unknown> | undefined;
    if (!a || !isStr(a.key_id, 256) || !isStr(a.assertion)) return null;
    return { ...base, app_attest: { key_id: a.key_id, assertion: a.assertion } };
  }
  const t = r.tpm as Record<string, unknown> | undefined;
  if (!t || !isStr(t.quote) || !isStr(t.signature) || !isStr(t.ak_public)) return null;
  return { ...base, tpm: { quote: t.quote, signature: t.signature, ak_public: t.ak_public } };
}

async function verifyP256Raw(publicKeyHex: string, signatureB64url: string, message: string): Promise<boolean> {
  try {
    const sig = Buffer.from(signatureB64url, 'base64url');
    if (sig.length !== 64) return false;
    const subtle = crypto.webcrypto.subtle;
    const key = await subtle.importKey('raw', Buffer.from(publicKeyHex.replace(/^0x/, ''), 'hex'),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(sig), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}

export interface DeviceStatementPresenter {
  readonly kind: 'agent' | 'human';
  readonly walletId: string;
  /** The human's user id (device docs record a human owner by user id). */
  readonly peOwnerUserId: string;
}

export interface VerifyDeviceStatementDeps {
  readonly db: Pick<Firestore, 'collection'>;
  readonly nowSeconds: number;
  /** Test seam: hardware verification context overrides (pinned roots, App Attest app id). */
  readonly hardware?: Partial<Pick<HardwareVerifyContext, 'rootsOverride' | 'appleAppId' | 'appleAssertion'>>;
  /** Verify the statement for preflight without consuming an App Attest assertion. */
  readonly proofPreflight?: boolean;
}

/** Does this registered device belong to the presenter? */
export function deviceBelongsTo(device: Readonly<Record<string, unknown>>, presenter: DeviceStatementPresenter): boolean {
  if (presenter.kind === 'agent') return device.owner_type === 'agent' && device.owner_wallet_id === presenter.walletId;
  return device.owner_type === 'human' && device.owner_user_id === presenter.peOwnerUserId;
}

/**
 * Verify a statement against the binding the relay itself computed. Every refusal is named; the
 * caller refuses the presentation before the burn is consumed.
 */
export async function verifyDeviceStatement(
  deps: VerifyDeviceStatementDeps,
  presenter: DeviceStatementPresenter,
  statement: DeviceStatement,
  binding: string,
): Promise<{ ok: true; verified: VerifiedDeviceStatement } | { ok: false; reason: DeviceStatementRefusal }> {
  if (statement.binding_sha256 !== bindingSha256(binding)) return { ok: false, reason: 'device_statement_binding_mismatch' };
  if (statement.iat > deps.nowSeconds + SKEW_SECONDS || deps.nowSeconds - statement.iat > DEVICE_STATEMENT_MAX_AGE_SECONDS) {
    return { ok: false, reason: 'device_statement_stale' };
  }
  const snap = await deps.db.collection('devices').doc(statement.device_id).get();
  let device: Record<string, unknown>;
  let phone = false;
  if (snap.exists) {
    device = (snap.data() ?? {}) as Record<string, unknown>;
  } else if (presenter.kind === 'human') {
    // A phone: its device id is bound to its hardware keys in the phone registry (write-once).
    const p = await deps.db.collection(PHONE_DEVICE_KEYS_COLLECTION).doc(phoneDeviceDocId(presenter.peOwnerUserId, statement.device_id)).get();
    if (!p.exists) return { ok: false, reason: 'device_not_registered' };
    device = (p.data() ?? {}) as Record<string, unknown>;
    phone = true;
  } else {
    return { ok: false, reason: 'device_not_registered' };
  }
  if (device.status !== 'active') return { ok: false, reason: 'device_revoked' };
  if (!deviceBelongsTo(device, presenter)) return { ok: false, reason: 'device_not_presenters' };
  const message = deviceStatementMessage(statement);
  if (phone && (statement.scheme === 'secure_enclave_p256' || statement.scheme === 'android_key')) {
    // The phone's registered P-256 app key. Nothing on file proves THIS key cannot leave the phone's
    // hardware (the wallet-level attestation does not bind its chain to this key), so a phone app key
    // is always stated `asserted`; only App Attest (below) or a key attestation verified for the exact
    // key at device registration earns `attested`.
    if (typeof device.app_key_id !== 'string') return { ok: false, reason: 'device_hardware_key_not_registered' };
    const key = await readAppOutputKey(deps.db as Firestore, device.app_key_id);
    if (!key || key.actorId !== presenter.peOwnerUserId) return { ok: false, reason: 'device_key_mismatch' };
    const attested = false;
    const hex = key.publicKey.replace(/^0x/, '');
    if (!(await verifyP256Raw(hex.length === 128 ? `04${hex}` : hex, statement.signature ?? '', message))) {
      return { ok: false, reason: 'device_statement_signature_invalid' };
    }
    return { ok: true, verified: { device_id: statement.device_id, scheme: statement.scheme, non_exportability: attested ? 'attested' : 'asserted', session: statement.session ?? null, device } };
  }
  const nonce = crypto.createHash('sha256').update(message, 'utf8').digest();

  const evidence = device.attestation_evidence as { method?: unknown; security_level?: unknown } | undefined;
  const androidAttested = evidence?.method === 'android_key_attestation'
    && typeof evidence.security_level === 'string' && ANDROID_HARDWARE_LEVELS.has(evidence.security_level);

  if (statement.scheme === 'tpm_p256') {
    // A TPM-resident key this device registered with `POST /v1/devices/me/hardware-key`. Nothing
    // chains it to a pinned root, so it is asserted.
    const hk = device.hardware_key as { scheme?: unknown; public_key?: unknown } | undefined;
    if (hk?.scheme !== 'tpm_p256' || typeof hk.public_key !== 'string') return { ok: false, reason: 'device_hardware_key_not_registered' };
    if (!(await verifyP256Raw(hk.public_key, statement.signature ?? '', message))) {
      return { ok: false, reason: 'device_statement_signature_invalid' };
    }
    return { ok: true, verified: { device_id: statement.device_id, scheme: 'tpm_p256', non_exportability: 'asserted', session: statement.session ?? null, device } };
  }

  if (statement.scheme === 'secure_enclave_p256' || statement.scheme === 'android_key') {
    // The device's signing key, or — for a device that authenticates by bearer — the statement-only
    // Secure Enclave key it registered with `POST /v1/devices/me/hardware-key`.
    const hk = device.hardware_key as { scheme?: unknown; public_key?: unknown } | undefined;
    const key = device.signing_method === 'secure_enclave_p256' && typeof device.signing_public_key === 'string'
      ? device.signing_public_key
      : statement.scheme === 'secure_enclave_p256' && hk?.scheme === 'secure_enclave_p256' && typeof hk.public_key === 'string'
        ? hk.public_key
        : null;
    if (key === null) return { ok: false, reason: 'device_key_mismatch' };
    if (statement.scheme === 'android_key' && (!androidAttested || device.signing_method !== 'secure_enclave_p256')) return { ok: false, reason: 'device_key_mismatch' };
    if (!(await verifyP256Raw(key, statement.signature ?? '', message))) {
      return { ok: false, reason: 'device_statement_signature_invalid' };
    }
    return { ok: true, verified: {
      device_id: statement.device_id, scheme: statement.scheme,
      // Only a key attestation proves the key cannot leave the hardware. A Mac Secure Enclave key
      // without MDM-backed attestation is asserted, never attested.
      non_exportability: androidAttested ? 'attested' : 'asserted',
      session: statement.session ?? null, device,
    } };
  }

  if (statement.scheme === 'apple_app_attest') {
    if (presenter.kind !== 'human') return { ok: false, reason: 'device_key_mismatch' };
    const keyId = statement.app_attest!.key_id;
    // The App Attest key must be the one bound to THIS device (bound once, at registration).
    if (device.app_attest_key_id !== keyId) return { ok: false, reason: 'device_hardware_key_not_registered' };
    const nowMs = deps.nowSeconds * 1000;
    const assertionDeps = deps.hardware?.appleAssertion ??
      appleAssertionDepsFor(firestoreAppAttestKeyStore(deps.db as Firestore), presenter.peOwnerUserId, nowMs);
    const verdict = await verifyAppleAppAttestAssertion(
      { scheme: 'apple_app_attest', key_id: keyId, assertion: statement.app_attest!.assertion },
      {
        bindingNonce: nonce, actorKeyFingerprints: new Set(), nowMs,
        appleAppId: deps.hardware?.appleAppId !== undefined ? deps.hardware.appleAppId : (process.env.APPLE_APP_ATTEST_APP_ID ?? null),
      },
      // The assertion still has to verify and be newer than the stored counter.
      // Only production issuance advances the counter, so it can use the same proof.
      deps.proofPreflight ? { ...assertionDeps, advance: async () => true } : assertionDeps,
    );
    if (!verdict.admitted) return { ok: false, reason: 'device_statement_signature_invalid' };
    return { ok: true, verified: { device_id: statement.device_id, scheme: 'apple_app_attest', non_exportability: 'attested', session: statement.session ?? null, device } };
  }

  // tpm2_quote: the attestation key registered for this device, chained to a pinned root.
  const registeredAk = (device.hardware_key as { scheme?: unknown; ak_spki_sha256?: unknown } | undefined);
  if (!registeredAk || registeredAk.scheme !== 'tpm2_quote' || typeof registeredAk.ak_spki_sha256 !== 'string') {
    return { ok: false, reason: 'device_hardware_key_not_registered' };
  }
  const tpm = statement.tpm!;
  const verdict = verifyTpm2Quote(
    { scheme: 'tpm2_quote', quote: tpm.quote, signature: tpm.signature, ak_public: tpm.ak_public,
      ak_cert_chain: Array.isArray(device.hardware_key_chain) ? (device.hardware_key_chain as string[]) : [] },
    { bindingNonce: nonce, actorKeyFingerprints: new Set(), nowMs: deps.nowSeconds * 1000,
      ...(deps.hardware?.rootsOverride ? { rootsOverride: deps.hardware.rootsOverride } : {}) },
  );
  if (!verdict.admitted) return { ok: false, reason: 'device_statement_signature_invalid' };
  if (verdict.fields?.signer_key_sha256 !== registeredAk.ak_spki_sha256) return { ok: false, reason: 'device_key_mismatch' };
  return { ok: true, verified: { device_id: statement.device_id, scheme: 'tpm2_quote', non_exportability: 'attested', session: statement.session ?? null, device } };
}
