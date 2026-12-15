/**
 * Continuity approvals, rotation epochs, phone device keys and TPM device statements — with RED controls.
 *
 * - a second device starts unapproved; re-registering the same device keeps its state;
 * - only an already-bound hardware device of the same owner, with a fresh signature, binds a new one;
 * - only the linked human's wallet signature resolves a continuity approval, and only for them;
 * - an unapproved rotation moves the floor; an approved one (bound-device co-sign or the linked
 *   human) restores the floor in force before it;
 * - a phone's device id binds to one key per kind, once; another person's key never binds;
 * - a TPM statement verifies only under the attestation key registered for that device.
 */
import crypto, { X509Certificate, type webcrypto } from 'crypto';
import * as x509 from '@peculiar/x509';
import { describe, it, expect, beforeEach, beforeAll, jest } from '@jest/globals';
import type { Transaction } from 'firebase-admin/firestore';

const sealed: Array<{ actionType: string; metadata: Record<string, unknown>; walletId: string }> = [];
jest.mock('../agent-bank/pe-utils', () => ({
  generatePE: async (deps: { db: import('firebase-admin/firestore').Firestore }, params: {
    actionType: string; metadata: Record<string, unknown>; walletId: string;
    atomicEntityPrecondition?: (txn: Transaction) => Promise<void>;
    atomicEntityWrite?: (txn: Transaction, peId: string) => void;
  }) => {
    const peId = `pe_test_${sealed.length + 1}`;
    await deps.db.runTransaction(async (txn) => {
      await params.atomicEntityPrecondition?.(txn);
      params.atomicEntityWrite?.(txn, peId);
    });
    sealed.push({ actionType: params.actionType, metadata: params.metadata, walletId: params.walletId });
    return { peId, peHash: 'n', prevHash: 'p' };
  },
}));
import { ethers } from 'ethers';
import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore, type FakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import {
  bindDeviceByExistingDevice,
  continuityApprovalMessage,
  createContinuityApproval,
  deviceBindMessage,
  initialDeviceBinding,
  recordRotationEpoch,
  resolveContinuityApproval,
  rotationCarryMessage,
  verifyRotationCosign,
} from './continuity-approvals';
import { computeContinuity, continuityFloorMs, PRESENTER_CONTINUITY_EPOCHS_COLLECTION, readDeviceContinuity } from './device-continuity';
import { deviceStatementMessage, verifyDeviceStatement, type DeviceStatementCore } from './device-statement';
import { bindPhoneDeviceKey, PHONE_DEVICE_KEYS_COLLECTION, revokePhoneDeviceKey } from './phone-device-keys';
import { METER_DEVICE_TIPS_COLLECTION } from '../meter/meter-store';
import { STANDING_FEED_EVENTS_COLLECTION } from '../standing-feed/events';
import { APP_OUTPUT_KEYS_COLLECTION } from '../pvt/output-signing-keys';
import { appOutputKeyId } from '../meter/output-signature';

const NOW = 1_900_000_000_000;
const AGENT = { kind: 'agent' as const, walletId: 'aw1', peOwnerUserId: 'agent1' };

function p256() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const hex = '04' + Buffer.from(jwk.x, 'base64url').toString('hex').padStart(64, '0') + Buffer.from(jwk.y, 'base64url').toString('hex').padStart(64, '0');
  return { hex, sign: (m: string) => crypto.sign('sha256', Buffer.from(m, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url') };
}

let fake: FakeFirestore;
let db: Firestore;
const put = (path: string, data: Record<string, unknown>) => fake.store.set(path, data);
const get = (path: string) => fake.store.get(path);

let deps: { db: Firestore; peBuffer: never; recordPEAccrual: never };
beforeEach(() => {
  fake = createFakeFirestore(); db = fake as unknown as Firestore; sealed.length = 0;
  deps = { db, peBuffer: {} as never, recordPEAccrual: (async () => undefined) as never };
  put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 0 });
});

describe('initial binding at registration', () => {
  it('the first device binds at registration; a second starts unapproved; the same device keeps its state', async () => {
    expect(await initialDeviceBinding(db, AGENT, NOW, 'dev_a')).toEqual({ bound_via: 'registration', continuity_origin_ms: NOW });
    put('devices/dev_a', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', bound_via: 'registration', continuity_origin_ms: NOW - 5 });
    expect((await initialDeviceBinding(db, AGENT, NOW, 'dev_b')).bound_via).toBe('unapproved');
    expect(await initialDeviceBinding(db, AGENT, NOW, 'dev_a')).toEqual({ bound_via: 'registration', continuity_origin_ms: NOW - 5 });
  });
});

describe('a bound device approves a new one', () => {
  let approver: ReturnType<typeof p256>;
  let fresh: ReturnType<typeof p256>;
  beforeEach(() => {
    approver = p256(); fresh = p256();
    put('devices/dev_a', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', bound_via: 'registration', continuity_origin_ms: NOW - 100_000, signing_method: 'secure_enclave_p256', signing_public_key: approver.hex });
    put('devices/dev_b', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', bound_via: 'unapproved', continuity_origin_ms: NOW, created_at: NOW, signing_method: 'secure_enclave_p256', signing_public_key: fresh.hex });
  });
  const iat = Math.floor(NOW / 1000);
  const sig = (k = approver, wallet = 'aw1') => k.sign(deviceBindMessage(wallet, 'dev_b', fresh.hex, iat));

  it("binds and carries the approver's origin", async () => {
    const r = await bindDeviceByExistingDevice(deps, AGENT, { deviceId: 'dev_b', approvingDeviceId: 'dev_a', signature: sig(), iat, nowMs: NOW });
    expect(r).toEqual({ ok: true, bound_via: 'existing_device', continuity_origin_ms: NOW - 100_000 });
    expect(get('devices/dev_b')).toMatchObject({ bound_via: 'existing_device', continuity_origin_ms: NOW - 100_000, bound_by_device_id: 'dev_a' });
    expect(sealed).toEqual([{ actionType: 'device_continuity_bound', walletId: 'aw1', metadata: { device_id: 'dev_b', bound_via: 'existing_device', approving_device_id: 'dev_a' } }]);
  });
  it('RED: an unapproved approver cannot bind', async () => {
    put('devices/dev_a', { ...get('devices/dev_a'), bound_via: 'unapproved' });
    expect(await bindDeviceByExistingDevice(deps, AGENT, { deviceId: 'dev_b', approvingDeviceId: 'dev_a', signature: sig(), iat, nowMs: NOW })).toEqual({ ok: false, reason: 'approver_not_bound' });
  });
  it('RED: a signature by the new device itself (or any key but the approver) is refused', async () => {
    expect(await bindDeviceByExistingDevice(deps, AGENT, { deviceId: 'dev_b', approvingDeviceId: 'dev_a', signature: sig(fresh), iat, nowMs: NOW })).toEqual({ ok: false, reason: 'approval_signature_invalid' });
  });
  it("RED: another owner's device cannot approve", async () => {
    put('devices/dev_a', { ...get('devices/dev_a'), owner_wallet_id: 'aw2' });
    expect(await bindDeviceByExistingDevice(deps, AGENT, { deviceId: 'dev_b', approvingDeviceId: 'dev_a', signature: sig(), iat, nowMs: NOW })).toEqual({ ok: false, reason: 'approver_not_presenters' });
  });
  it('RED: a stale approval is refused', async () => {
    expect(await bindDeviceByExistingDevice(deps, AGENT, { deviceId: 'dev_b', approvingDeviceId: 'dev_a', signature: sig(), iat: iat - 3600, nowMs: NOW })).toEqual({ ok: false, reason: 'approval_stale' });
  });
  it('RED: a device already bound is not re-bound', async () => {
    put('devices/dev_b', { ...get('devices/dev_b'), bound_via: 'registration' });
    expect(await bindDeviceByExistingDevice(deps, AGENT, { deviceId: 'dev_b', approvingDeviceId: 'dev_a', signature: sig(), iat, nowMs: NOW })).toEqual({ ok: false, reason: 'device_already_bound' });
  });

  it('a bound device co-signs a rotation; RED: an unapproved device or a wrong epoch does not', async () => {
    const m = rotationCarryMessage('aw1', '0x' + '1'.repeat(40), '0x' + '2'.repeat(40), 3);
    expect(await verifyRotationCosign(db, AGENT, { deviceId: 'dev_a', signature: approver.sign(m), oldAddress: '0x' + '1'.repeat(40), newAddress: '0x' + '2'.repeat(40), epoch: 3 })).toBe(true);
    expect(await verifyRotationCosign(db, AGENT, { deviceId: 'dev_a', signature: approver.sign(m), oldAddress: '0x' + '1'.repeat(40), newAddress: '0x' + '2'.repeat(40), epoch: 4 })).toBe(false);
    expect(await verifyRotationCosign(db, AGENT, { deviceId: 'dev_b', signature: fresh.sign(m), oldAddress: '0x' + '1'.repeat(40), newAddress: '0x' + '2'.repeat(40), epoch: 3 })).toBe(false);
  });
});

describe('the linked human carries continuity', () => {
  const human = ethers.Wallet.createRandom();
  const stranger = ethers.Wallet.createRandom();
  beforeEach(() => {
    put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 0, linked_human_user_id: 'u1' });
    put('devices/dev_a', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'revoked', bound_via: 'registration', continuity_origin_ms: NOW - 500_000 });
    put('devices/dev_b', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', bound_via: 'unapproved', continuity_origin_ms: NOW, created_at: NOW });
  });

  it("approves a replacement device, which carries the replaced machine's origin", async () => {
    const rec = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { device_id: 'dev_b' }, nowMs: NOW });
    const signature = await human.signMessage(continuityApprovalMessage('aw1', { device_id: 'dev_b' }, rec.request_id, 'approved'));
    const r = await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature, nowMs: NOW + 1 });
    expect(r.ok).toBe(true);
    expect(get('devices/dev_b')).toMatchObject({ bound_via: 'linked_human', continuity_origin_ms: NOW - 500_000 });
    expect(sealed.map((x) => x.actionType)).toEqual(['device_continuity_bound']);
  });
  it("RED: a signature by anyone but the linked human's wallet is refused, and nothing changes", async () => {
    const rec = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { device_id: 'dev_b' }, nowMs: NOW });
    const signature = await stranger.signMessage(continuityApprovalMessage('aw1', { device_id: 'dev_b' }, rec.request_id, 'approved'));
    expect(await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature, nowMs: NOW + 1 }))
      .toEqual({ ok: false, reason: 'signature_invalid' });
    expect(get('devices/dev_b')).toMatchObject({ bound_via: 'unapproved' });
    expect(sealed).toEqual([]);
  });
  it('RED: another person cannot resolve it', async () => {
    const rec = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { device_id: 'dev_b' }, nowMs: NOW });
    const signature = await stranger.signMessage(continuityApprovalMessage('aw1', { device_id: 'dev_b' }, rec.request_id, 'approved'));
    expect(await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u2', humanAddress: stranger.address, decision: 'approved', signature, nowMs: NOW + 1 }))
      .toEqual({ ok: false, reason: 'not_addressed' });
  });
  it('RED: a rejection signature cannot be replayed as an approval', async () => {
    const rec = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { device_id: 'dev_b' }, nowMs: NOW });
    const signature = await human.signMessage(continuityApprovalMessage('aw1', { device_id: 'dev_b' }, rec.request_id, 'rejected'));
    expect(await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature, nowMs: NOW + 1 }))
      .toEqual({ ok: false, reason: 'signature_invalid' });
  });

  it('an unapproved rotation moves the floor; the linked human carrying it restores the earlier floor', async () => {
    put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 1, last_rotated_at: NOW, linked_human_user_id: 'u1' });
    await recordRotationEpoch(deps, { walletId: 'aw1', agentId: 'agent1' }, { epoch: 1, startedMs: NOW, carriedVia: null });
    expect(sealed).toEqual([]);
    expect(continuityFloorMs(get('agent_wallets/aw1') ?? null, get(`${PRESENTER_CONTINUITY_EPOCHS_COLLECTION}/aw1`) ?? null)).toBe(NOW);
    const rec = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { epoch: 1 }, nowMs: NOW });
    const signature = await human.signMessage(continuityApprovalMessage('aw1', { epoch: 1 }, rec.request_id, 'approved'));
    expect((await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature, nowMs: NOW + 1 })).ok).toBe(true);
    expect(continuityFloorMs(get('agent_wallets/aw1') ?? null, get(`${PRESENTER_CONTINUITY_EPOCHS_COLLECTION}/aw1`) ?? null)).toBeNull();
    expect(sealed.map((x) => x.actionType)).toEqual(['continuity_carried']);
  });
  it('a co-signed rotation keeps the floor; RED: carrying an epoch that is no longer current does nothing', async () => {
    put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 1, last_rotated_at: NOW, linked_human_user_id: 'u1' });
    await recordRotationEpoch(deps, { walletId: 'aw1', agentId: 'agent1' }, { epoch: 1, startedMs: NOW, carriedVia: 'existing_device' });
    expect(sealed.map((x) => x.actionType)).toEqual(['continuity_carried']);
    expect(continuityFloorMs(get('agent_wallets/aw1') ?? null, get(`${PRESENTER_CONTINUITY_EPOCHS_COLLECTION}/aw1`) ?? null)).toBeNull();
    put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 2, last_rotated_at: NOW + 10, linked_human_user_id: 'u1' });
    await recordRotationEpoch(deps, { walletId: 'aw1', agentId: 'agent1' }, { epoch: 2, startedMs: NOW + 10, carriedVia: null });
    const stale = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { epoch: 1 }, nowMs: NOW + 20 });
    const human = ethers.Wallet.createRandom();
    const sig = await human.signMessage(continuityApprovalMessage('aw1', { epoch: 1 }, stale.request_id, 'approved'));
    expect(await resolveContinuityApproval(deps, { requestId: stale.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature: sig, nowMs: NOW + 21 }))
      .toEqual({ ok: false, reason: 'subject_changed' });
    expect(continuityFloorMs(get('agent_wallets/aw1') ?? null, get(`${PRESENTER_CONTINUITY_EPOCHS_COLLECTION}/aw1`) ?? null)).toBe(NOW + 10);
  });

  it('RED (M-5): an unlinked or replaced former human cannot approve a pending continuity request', async () => {
    const rec = await createContinuityApproval(db, { agentWalletId: 'aw1', humanUserId: 'u1', subject: { device_id: 'dev_b' }, nowMs: NOW });
    const sig = await human.signMessage(continuityApprovalMessage('aw1', { device_id: 'dev_b' }, rec.request_id, 'approved'));
    put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 0, linked_human_user_id: null });
    expect(await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature: sig, nowMs: NOW + 1 }))
      .toEqual({ ok: false, reason: 'subject_changed' });
    put('agent_wallets/aw1', { agent_id: 'agent1', rotation_count: 0, linked_human_user_id: 'u2' });
    expect(await resolveContinuityApproval(deps, { requestId: rec.request_id, humanUserId: 'u1', humanAddress: human.address, decision: 'approved', signature: sig, nowMs: NOW + 2 }))
      .toEqual({ ok: false, reason: 'subject_changed' });
    expect(get('devices/dev_b')).toMatchObject({ bound_via: 'unapproved' });
    expect(sealed).toEqual([]);
  });
});

describe('phone device keys', () => {
  function seedAppKey(userId: string) {
    const k = p256();
    const id = appOutputKeyId(k.hex);
    put(`${APP_OUTPUT_KEYS_COLLECTION}/${id}`, { schema_version: 'app-output-key/v1', key_id: id, public_key: k.hex, owner_user_id: userId, status: 'active', created_at_ms: NOW });
    return { ...k, id };
  }
  it('binds the session device id to the app key once; a second phone starts unapproved', async () => {
    const k = seedAppKey('u1');
    const r = await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW });
    expect(r.ok && r.doc.bound_via).toBe('registration');
    const k2 = seedAppKey('u1');
    const r2 = await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone2', appKeyId: k2.id, nowMs: NOW });
    expect(r2.ok && r2.doc.bound_via).toBe('unapproved');
  });
  it('RED: a different key cannot take over a bound phone; RED: another person’s key never binds', async () => {
    const k = seedAppKey('u1');
    await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW });
    const other = seedAppKey('u1');
    expect(await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: other.id, nowMs: NOW })).toEqual({ ok: false, reason: 'already_bound_to_another_key' });
    const theirs = seedAppKey('u2');
    expect(await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone3', appKeyId: theirs.id, nowMs: NOW })).toEqual({ ok: false, reason: 'app_key_not_found' });
  });
  it('a phone statement verifies under its bound key and is stated asserted (RED: a wallet-level attestation never makes it attested)', async () => {
    const k = seedAppKey('u1');
    await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW });
    const human = { kind: 'human' as const, walletId: 'w1', peOwnerUserId: 'u1' };
    const binding = 'binding';
    const core: DeviceStatementCore = { v: 1, device_id: 'phone1', scheme: 'android_key', binding_sha256: crypto.createHash('sha256').update(binding).digest('hex'), iat: Math.floor(NOW / 1000) };
    const st = { ...core, signature: k.sign(deviceStatementMessage(core)) };
    put('wallets/u1', { attested_security_level: 'hardware' });
    const ok = await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, human, st, binding);
    expect(ok.ok && ok.verified.non_exportability).toBe('asserted');
    // RED: a signature by another key is refused.
    const other = p256();
    expect(await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, human, { ...core, signature: other.sign(deviceStatementMessage(core)) }, binding))
      .toEqual({ ok: false, reason: 'device_statement_signature_invalid' });
    const ios: DeviceStatementCore = { ...core, scheme: 'secure_enclave_p256' };
    const asserted = await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, human, { ...ios, signature: k.sign(deviceStatementMessage(ios)) }, binding);
    expect(asserted.ok && asserted.verified.non_exportability).toBe('asserted');
    // RED: an agent cannot present a phone registry entry.
    expect((await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, AGENT, st, binding)).ok).toBe(false);
    expect(fake.store.has(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`)).toBe(true);
  });
});

describe('phone bindings carry nothing they cannot prove', () => {
  const HUMAN = { kind: 'human' as const, walletId: 'w1', peOwnerUserId: 'u1' };
  function seedKey(userId: string) {
    const k = p256();
    const id = appOutputKeyId(k.hex);
    put(`${APP_OUTPUT_KEYS_COLLECTION}/${id}`, { schema_version: 'app-output-key/v1', key_id: id, public_key: k.hex, owner_user_id: userId, status: 'active', created_at_ms: NOW });
    return { ...k, id };
  }
  it('RED: a second key cannot be added to a phone bound with one (no field filling, either kind)', async () => {
    put(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`, { owner_type: 'human', owner_user_id: 'u1', device_id: 'phone1', status: 'active', app_attest_key_id: 'aa1', bound_via: 'registration', continuity_origin_ms: NOW - 400 * 86_400_000, acts_at_bind: 0, created_at: NOW });
    const attacker = seedKey('u1');
    expect(await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: attacker.id, nowMs: NOW }))
      .toEqual({ ok: false, reason: 'already_bound_to_another_key' });
    expect(get(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`)?.app_key_id).toBeUndefined();
    expect(await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone9', appKeyId: attacker.id, appAttestKeyId: 'aa2', nowMs: NOW }))
      .toEqual({ ok: false, reason: 'one_key_per_phone' });
    // The same key again is a no-op, not a refusal.
    const own = seedKey('u1');
    await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone2', appKeyId: own.id, nowMs: NOW });
    expect((await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone2', appKeyId: own.id, nowMs: NOW + 5 })).ok).toBe(true);
  });
  it('RED: binding a device id that already has history carries none of it; a foreign meter chain never counts', async () => {
    put(`${METER_DEVICE_TIPS_COLLECTION}/phone1`, { device_id: 'phone1', actor_id: 'u1', witnessed_acts: 40, first_witnessed_ms: NOW - 400 * 86_400_000 });
    const k = seedKey('u1');
    const r = await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW });
    expect(r.ok && r.doc.acts_at_bind).toBe(40);
    expect(r.ok && r.doc.continuity_origin_ms).toBe(NOW);
    const doc = get(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`) as Record<string, unknown>;
    let c = await readDeviceContinuity(db, HUMAN, 'phone1', doc, NOW + 3 * 86_400_000);
    expect(c.witnessed_acts).toBe(0);
    expect(c.continuity_days).toBe(3);
    put(`${METER_DEVICE_TIPS_COLLECTION}/phone1`, { device_id: 'phone1', actor_id: 'u1', witnessed_acts: 50 });
    // A registered machine of the person whose tip carries ANOTHER actor's chain.
    put('devices/mac1', { owner_type: 'human', owner_user_id: 'u1', status: 'active' });
    put(`${METER_DEVICE_TIPS_COLLECTION}/mac1`, { device_id: 'mac1', actor_id: 'u2', witnessed_acts: 1000 });
    c = await readDeviceContinuity(db, HUMAN, 'phone1', doc, NOW + 3 * 86_400_000);
    expect(c.witnessed_acts).toBe(10);
    expect(c.witnessed_share_bps).toBe(10_000);
  });
  it('a person can revoke a phone; it can never state or re-bind again, and the feed learns of it', async () => {
    const prev = process.env.STANDING_FEED_HANDLE_SECRET;
    process.env.STANDING_FEED_HANDLE_SECRET = 'a'.repeat(64);
    try {
      const k = seedKey('u1');
      await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW });
      expect(await revokePhoneDeviceKey(db, { userId: 'u2', walletId: 'w2', deviceId: 'phone1', nowMs: NOW })).toEqual({ ok: false, reason: 'not_found' });
      expect(await revokePhoneDeviceKey(db, { userId: 'u1', walletId: 'w1', deviceId: 'phone1', nowMs: NOW + 1 })).toEqual({ ok: true });
      expect(get(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`)?.status).toBe('revoked');
      const events = [...fake.store.entries()].filter(([path, d]) => path.startsWith(`${STANDING_FEED_EVENTS_COLLECTION}/`) && (d as { kind?: unknown }).kind === 'device_revoked');
      expect(events).toHaveLength(1);
      const core: DeviceStatementCore = { v: 1, device_id: 'phone1', scheme: 'android_key', binding_sha256: crypto.createHash('sha256').update('b').digest('hex'), iat: Math.floor(NOW / 1000) };
      expect(await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, HUMAN, { ...core, signature: k.sign(deviceStatementMessage(core)) }, 'b'))
        .toEqual({ ok: false, reason: 'device_revoked' });
      expect(await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW + 2 })).toEqual({ ok: false, reason: 'device_revoked' });
      expect(await revokePhoneDeviceKey(db, { userId: 'u1', walletId: 'w1', deviceId: 'phone1', nowMs: NOW + 3 })).toEqual({ ok: false, reason: 'already_revoked' });
    } finally {
      if (prev === undefined) delete process.env.STANDING_FEED_HANDLE_SECRET; else process.env.STANDING_FEED_HANDLE_SECRET = prev;
    }
  });
  it('RED: the two device registries see each other — a phone after a machine, or a machine after a phone, starts unapproved', async () => {
    put('devices/mac1', { owner_type: 'human', owner_user_id: 'u1', status: 'active', bound_via: 'registration' });
    const k = seedKey('u1');
    const r = await bindPhoneDeviceKey(db, { userId: 'u1', deviceId: 'phone1', appKeyId: k.id, nowMs: NOW });
    expect(r.ok && r.doc.bound_via).toBe('unapproved');
    fake.store.delete('devices/mac1');
    expect((await initialDeviceBinding(db, HUMAN, NOW, 'mac2')).bound_via).toBe('unapproved');
    expect((await initialDeviceBinding(db, { kind: 'human', walletId: 'w3', peOwnerUserId: 'u3' }, NOW, 'mac3')).bound_via).toBe('registration');
  });
});

describe('a statement-only Secure Enclave key on a bearer device', () => {
  it('verifies an agent statement under the registered key, stated asserted; RED: no key, another key, or android_key', async () => {
    const k = p256();
    put('devices/dev_bearer', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', signing_method: 'bearer',
      hardware_key: { scheme: 'secure_enclave_p256', public_key: k.hex, registered_at_ms: NOW } });
    const core: DeviceStatementCore = { v: 1, device_id: 'dev_bearer', scheme: 'secure_enclave_p256', binding_sha256: crypto.createHash('sha256').update('b').digest('hex'), iat: Math.floor(NOW / 1000) };
    const ok = await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, AGENT, { ...core, signature: k.sign(deviceStatementMessage(core)) }, 'b');
    expect(ok.ok && ok.verified.non_exportability).toBe('asserted');
    const other = p256();
    expect(await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, AGENT, { ...core, signature: other.sign(deviceStatementMessage(core)) }, 'b'))
      .toEqual({ ok: false, reason: 'device_statement_signature_invalid' });
    const android: DeviceStatementCore = { ...core, scheme: 'android_key' };
    expect(await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, AGENT, { ...android, signature: k.sign(deviceStatementMessage(android)) }, 'b'))
      .toEqual({ ok: false, reason: 'device_key_mismatch' });
    put('devices/dev_bearer', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', signing_method: 'bearer' });
    expect(await verifyDeviceStatement({ db, nowSeconds: Math.floor(NOW / 1000) }, AGENT, { ...core, signature: k.sign(deviceStatementMessage(core)) }, 'b'))
      .toEqual({ ok: false, reason: 'device_key_mismatch' });
  });
});

describe('TPM device statements', () => {
  type TestKey = { node: crypto.KeyObject; web: webcrypto.CryptoKeyPair };
  let root: X509Certificate; let leaf: X509Certificate; let akKey: TestKey;
  const alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256', publicExponent: new Uint8Array([1, 0, 1]), modulusLength: 2048 };
  async function genKey(): Promise<TestKey> {
    const web = await crypto.webcrypto.subtle.generateKey(alg, true, ['sign', 'verify']) as webcrypto.CryptoKeyPair;
    const pkcs8 = Buffer.from(await crypto.webcrypto.subtle.exportKey('pkcs8', web.privateKey));
    return { node: crypto.createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }), web };
  }
  beforeAll(async () => {
    x509.cryptoProvider.set(crypto.webcrypto as unknown as Parameters<typeof x509.cryptoProvider.set>[0]);
    const rootKey = await genKey(); akKey = await genKey();
    const r = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: '01', name: 'CN=test AK root', notBefore: new Date(Date.now() - 86_400_000), notAfter: new Date(NOW + 86_400_000 * 365), keys: rootKey.web, signingAlgorithm: alg,
      extensions: [new x509.BasicConstraintsExtension(true, undefined, true), new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign, true)] });
    root = new X509Certificate(Buffer.from(r.rawData));
    const l = await x509.X509CertificateGenerator.create({ serialNumber: '02', subject: 'CN=ak', issuer: r.subject, notBefore: new Date(Date.now() - 86_400_000), notAfter: new Date(NOW + 86_400_000 * 365), publicKey: akKey.web.publicKey, signingKey: rootKey.web.privateKey, signingAlgorithm: alg });
    leaf = new X509Certificate(Buffer.from(l.rawData));
  });
  const tpm2b = (b: Buffer): Buffer => Buffer.concat([Buffer.from([(b.length >> 8) & 0xff, b.length & 0xff]), b]);
  function quote(nonce: Buffer): Buffer {
    const clock = Buffer.alloc(17); clock.writeBigUInt64BE(123n, 0); clock.writeUInt32BE(1, 8); clock[16] = 1;
    const fw = Buffer.alloc(8);
    const sel = Buffer.concat([Buffer.from([0, 0, 0, 1]), Buffer.from([0x00, 0x0b, 3, 0x07, 0x00, 0x00])]);
    return Buffer.concat([Buffer.from([0xff, 0x54, 0x43, 0x47]), Buffer.from([0x80, 0x18]), tpm2b(Buffer.alloc(0)), tpm2b(nonce), clock, fw, sel, tpm2b(Buffer.alloc(32, 7))]);
  }
  const sigOf = (q: Buffer) => Buffer.concat([Buffer.from([0x00, 0x14, 0x00, 0x0b]), tpm2b(crypto.sign('sha256', q, { key: akKey.node, padding: crypto.constants.RSA_PKCS1_PADDING }))]);
  function akPublic(): Buffer {
    const n = Buffer.from((crypto.createPublicKey(akKey.node).export({ format: 'jwk' }) as { n: string }).n, 'base64url');
    const params = Buffer.concat([tpm2b(Buffer.alloc(0)), Buffer.from([0x00, 0x10]), Buffer.from([0x00, 0x14, 0x00, 0x0b]), Buffer.from([0x08, 0x00]), Buffer.from([0, 0, 0, 0])]);
    return Buffer.concat([Buffer.from([0x00, 0x01, 0x00, 0x0b, 0x00, 0x05, 0x00, 0x72]), params, tpm2b(n)]);
  }

  it('verifies under the registered attestation key; RED: an unregistered or different key is refused', async () => {
    const spki = crypto.createHash('sha256').update(crypto.createPublicKey(akKey.node).export({ type: 'spki', format: 'der' })).digest('hex');
    put('devices/dev_t', { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', signing_method: 'bearer', hardware_key_chain: [leaf.toString()] });
    const binding = 'tpm-binding';
    const core: DeviceStatementCore = { v: 1, device_id: 'dev_t', scheme: 'tpm2_quote', binding_sha256: crypto.createHash('sha256').update(binding).digest('hex'), iat: Math.floor(NOW / 1000) };
    const nonce = crypto.createHash('sha256').update(deviceStatementMessage(core)).digest();
    const q = quote(nonce);
    const st = { ...core, tpm: { quote: q.toString('base64'), signature: sigOf(q).toString('base64'), ak_public: akPublic().toString('base64') } };
    const deps = { db, nowSeconds: Math.floor(NOW / 1000), hardware: { rootsOverride: { tpm2_quote: [root] } } };
    expect(await verifyDeviceStatement(deps, AGENT, st, binding)).toEqual({ ok: false, reason: 'device_hardware_key_not_registered' });
    put('devices/dev_t', { ...get('devices/dev_t'), hardware_key: { scheme: 'tpm2_quote', ak_spki_sha256: 'f'.repeat(64) } });
    expect(await verifyDeviceStatement(deps, AGENT, st, binding)).toEqual({ ok: false, reason: 'device_key_mismatch' });
    put('devices/dev_t', { ...get('devices/dev_t'), hardware_key: { scheme: 'tpm2_quote', ak_spki_sha256: spki } });
    const ok = await verifyDeviceStatement(deps, AGENT, st, binding);
    expect(ok.ok && ok.verified.non_exportability).toBe('attested');
    // RED: a quote over another binding.
    const other = await verifyDeviceStatement(deps, AGENT, { ...st, binding_sha256: 'a'.repeat(64) }, binding);
    expect(other).toEqual({ ok: false, reason: 'device_statement_binding_mismatch' });
  });
});

describe('the witnessed share counts active devices only', () => {
  const HUMAN = { kind: 'human' as const, walletId: 'w1', peOwnerUserId: 'u1' };
  const devA = { owner_type: 'agent', owner_wallet_id: 'aw1', status: 'active', bound_via: 'registration', continuity_origin_ms: NOW - 10 * 86_400_000 };
  it('current device 30 acts + a revoked sibling 70 acts reads 10,000 bps; RED: the all-status denominator read 3,000', async () => {
    put('devices/dev_a', devA);
    put('devices/dev_b', { ...devA, status: 'revoked' });
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_a`, { device_id: 'dev_a', witnessed_acts: 30 });
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_b`, { device_id: 'dev_b', witnessed_acts: 70 });
    const c = await readDeviceContinuity(db, AGENT, 'dev_a', devA, NOW);
    expect(c.witnessed_acts).toBe(30);
    expect(c.witnessed_share_bps).toBe(10_000);
    // RED control: the old denominator summed every owned row, revoked included (30 + 70).
    const allStatus = computeContinuity({ device: devA, deviceActs: 30, presenterActs: 100, floorMs: null, nowMs: NOW });
    expect(allStatus.witnessed_share_bps).toBe(3_000);
    expect(c.witnessed_share_bps).not.toBe(allStatus.witnessed_share_bps);
  });
  it('RED: a second ACTIVE sibling still counts in the denominator', async () => {
    put('devices/dev_a', devA);
    put('devices/dev_b', { ...devA, status: 'revoked' });
    put('devices/dev_c', devA);
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_a`, { device_id: 'dev_a', witnessed_acts: 30 });
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_b`, { device_id: 'dev_b', witnessed_acts: 70 });
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_c`, { device_id: 'dev_c', witnessed_acts: 70 });
    const c = await readDeviceContinuity(db, AGENT, 'dev_a', devA, NOW);
    expect(c.witnessed_share_bps).toBe(3_000);
  });
  it('the row limit bounds active devices: 100 revoked siblings never crowd out an active one', async () => {
    put('devices/dev_a', devA);
    for (let i = 0; i < 100; i++) put(`devices/dev_r${String(i).padStart(3, '0')}`, { ...devA, status: 'revoked' });
    put('devices/dev_z', devA);
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_a`, { device_id: 'dev_a', witnessed_acts: 30 });
    put(`${METER_DEVICE_TIPS_COLLECTION}/dev_z`, { device_id: 'dev_z', witnessed_acts: 70 });
    const c = await readDeviceContinuity(db, AGENT, 'dev_a', devA, NOW);
    // dev_z sorts after the 100 revoked rows; an all-status limited query would have missed it (10,000).
    expect(c.witnessed_share_bps).toBe(3_000);
  });
  it('a person: a revoked phone binding leaves the denominator; RED: an active one stays', async () => {
    const mac = { owner_type: 'human', owner_user_id: 'u1', status: 'active', bound_via: 'registration', continuity_origin_ms: NOW - 86_400_000 };
    put('devices/mac1', mac);
    put(`${METER_DEVICE_TIPS_COLLECTION}/mac1`, { device_id: 'mac1', actor_id: 'u1', witnessed_acts: 30 });
    put(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`, { owner_type: 'human', owner_user_id: 'u1', device_id: 'phone1', status: 'revoked', app_key_id: 'k', bound_via: 'unapproved', continuity_origin_ms: NOW, acts_at_bind: 0, created_at: NOW });
    put(`${METER_DEVICE_TIPS_COLLECTION}/phone1`, { device_id: 'phone1', actor_id: 'u1', witnessed_acts: 70 });
    expect((await readDeviceContinuity(db, HUMAN, 'mac1', mac, NOW)).witnessed_share_bps).toBe(10_000);
    put(`${PHONE_DEVICE_KEYS_COLLECTION}/u1__phone1`, { owner_type: 'human', owner_user_id: 'u1', device_id: 'phone1', status: 'active', app_key_id: 'k', bound_via: 'unapproved', continuity_origin_ms: NOW, acts_at_bind: 0, created_at: NOW });
    expect((await readDeviceContinuity(db, HUMAN, 'mac1', mac, NOW)).witnessed_share_bps).toBe(3_000);
  });
});
