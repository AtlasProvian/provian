/**
 * Device continuity routes.
 *
 * Agent (agent API key):
 *   POST /v1/agent/wallet/:wallet_id/devices/:device_id/bind
 *        { approving_device_id, signature, iat } — an already-bound hardware device approves a new one.
 *   POST /v1/agent/wallet/:wallet_id/continuity-approval
 *        { device_id } | { epoch } — ask the linked human to carry continuity to a device / through a rotation.
 * Person (wallet auth, mounted under /v1/wallet):
 *   GET  /v1/wallet/continuity-approvals
 *   POST /v1/wallet/continuity-approvals/:request_id/resolve { decision, signature }
 * Device (device auth, mounted under /v1/devices):
 *   POST /v1/devices/me/hardware-key — register a TPM attestation key for this device, once.
 *
 * An agent credential alone never carries continuity: binding needs a bound device's hardware
 * signature or the linked human's wallet signature.
 */
import { p256PointToSpkiSha256 } from '../core/hardware/admit';
import { Router, type Request, type Response } from 'express';
import type { Firestore } from 'firebase-admin/firestore';
import crypto from 'crypto';
import { createAgentAuthMiddleware } from './middleware/agent-auth';
import { createDeviceAuthMiddleware } from './middleware/device-auth';
import {
  bindDeviceByExistingDevice,
  CONTINUITY_APPROVALS_COLLECTION,
  createContinuityApproval,
  resolveContinuityApproval,
  type ContinuityApprovalRecord,
  type ContinuitySubject,
} from '../core/presentation/continuity-approvals';
import { resolveHumanWallet } from '../core/presentation/principal';
import { bindPhoneDeviceKey, listPhoneDeviceKeys, revokePhoneDeviceKey } from '../core/presentation/phone-device-keys';
import { verifyTpm2Quote } from '../core/hardware/tpm2';
import { sendPush, pruneUserTokens } from '../core/notifications/pushDispatcher';
import type { PeGenerationDeps } from '../core/agent-bank/pe-utils';

const DEVICE_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

export const HARDWARE_KEY_REGISTRATION_TAG = 'provian-device-hardware-key-v1';

/** Verify a raw r||s (base64url) P-256 signature over a message (ECDSA, SHA-256). */
async function verifyP256RawMessage(publicKeyHex: string, signatureB64url: string, message: string): Promise<boolean> {
  try {
    const sig = Buffer.from(signatureB64url, 'base64url');
    if (sig.length !== 64) return false;
    const key = await crypto.webcrypto.subtle.importKey('raw', Buffer.from(publicKeyHex, 'hex'), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await crypto.webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, new Uint8Array(sig), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}

/** The nonce a TPM quote registering a device's attestation key must carry. */
export function hardwareKeyRegistrationNonce(deviceId: string): Buffer {
  return crypto.createHash('sha256').update(`${HARDWARE_KEY_REGISTRATION_TAG}\n${deviceId}`, 'utf8').digest();
}

async function pushContinuityApproval(db: Firestore, humanUserId: string, record: ContinuityApprovalRecord): Promise<void> {
  try {
    const userSnap = await db.collection('users').doc(humanUserId).get();
    const tokens = (userSnap.exists ? (userSnap.data()?.fcm_tokens as string[] | undefined) : undefined) ?? [];
    if (tokens.length === 0) return;
    const result = await sendPush(tokens, {
      tokenLanguages: userSnap.data()?.push_languages,
      title: 'Device approval requested',
      body: 'Your agent is asking you to approve a device or key change. Tap to review.',
      data: { type: 'continuity_approval_request', request_id: record.request_id, agent_wallet_id: record.agent_wallet_id },
    });
    await pruneUserTokens(db, humanUserId, result.invalidTokens);
  } catch (err) {
    console.error('[Continuity] push failed (non-fatal):', err);
  }
}

export function createAgentContinuityRouter(deps: PeGenerationDeps): Router {
  const { db } = deps;
  const router = Router();
  const authenticateAgent = createAgentAuthMiddleware(db);

  router.post('/:wallet_id/devices/:device_id/bind', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const wallet = req.agentWallet;
      if (!wallet || wallet.id !== req.params.wallet_id) { res.status(403).json({ error: 'Access denied - wallet_id mismatch' }); return; }
      const b = (req.body ?? {}) as Record<string, unknown>;
      if (!DEVICE_ID_RE.test(req.params.device_id) || typeof b.approving_device_id !== 'string' || !DEVICE_ID_RE.test(b.approving_device_id)
        || typeof b.signature !== 'string' || typeof b.iat !== 'number' || !Number.isSafeInteger(b.iat)) {
        res.status(400).json({ error: 'approving_device_id, signature and iat are required' });
        return;
      }
      const r = await bindDeviceByExistingDevice(deps, { kind: 'agent', walletId: wallet.id, peOwnerUserId: wallet.agent_id ?? '' }, {
        deviceId: req.params.device_id, approvingDeviceId: b.approving_device_id, signature: b.signature, iat: b.iat, nowMs: Date.now(),
      });
      if (!r.ok) {
        const status = r.reason.endsWith('not_presenters') ? 403 : r.reason.endsWith('not_registered') ? 404 : 400;
        res.status(status).json({ error: 'device_bind_refused', reason: r.reason });
        return;
      }
      res.json({ device_id: req.params.device_id, bound_via: r.bound_via, continuity_origin_ms: r.continuity_origin_ms });
    } catch (error) {
      console.error('[Continuity] bind error:', error);
      res.status(500).json({ error: 'Failed to bind device' });
    }
  });

  router.post('/:wallet_id/continuity-approval', authenticateAgent, async (req: Request, res: Response) => {
    try {
      const wallet = req.agentWallet;
      if (!wallet || wallet.id !== req.params.wallet_id) { res.status(403).json({ error: 'Access denied - wallet_id mismatch' }); return; }
      const human = typeof wallet.linked_human_user_id === 'string' ? wallet.linked_human_user_id : null;
      if (!human) { res.status(409).json({ error: 'link_a_human_first', message: 'Only a linked human can approve carrying continuity.' }); return; }
      const b = (req.body ?? {}) as Record<string, unknown>;
      let subject: ContinuitySubject;
      if (typeof b.device_id === 'string' && DEVICE_ID_RE.test(b.device_id) && b.epoch === undefined) {
        const d = await db.collection('devices').doc(b.device_id).get();
        const data = d.exists ? (d.data() as Record<string, unknown>) : null;
        if (!data || data.owner_type !== 'agent' || data.owner_wallet_id !== wallet.id) { res.status(404).json({ error: 'device_not_found' }); return; }
        if (data.status !== 'active' || data.bound_via !== 'unapproved') { res.status(409).json({ error: 'device_not_awaiting_approval' }); return; }
        subject = { device_id: b.device_id };
      } else if (typeof b.epoch === 'number' && Number.isSafeInteger(b.epoch) && b.epoch > 0 && b.device_id === undefined) {
        if (wallet.rotation_count !== b.epoch) { res.status(409).json({ error: 'epoch_not_current' }); return; }
        subject = { epoch: b.epoch };
      } else {
        res.status(400).json({ error: 'exactly one of device_id or epoch is required' });
        return;
      }
      const record = await createContinuityApproval(db, { agentWalletId: wallet.id, humanUserId: human, subject, nowMs: Date.now() });
      await pushContinuityApproval(db, human, record);
      res.status(201).json({ request_id: record.request_id, status: record.status, subject: record.subject, expires_at_ms: record.expires_at_ms });
    } catch (error) {
      console.error('[Continuity] approval request error:', error);
      res.status(500).json({ error: 'Failed to request approval' });
    }
  });

  return router;
}

/** Mounted under `/v1/wallet` behind the wallet `authenticate` middleware. */
export function createHumanContinuityRouter(deps: PeGenerationDeps): Router {
  const { db } = deps;
  const router = Router();

  router.get('/continuity-approvals', async (req: Request, res: Response) => {
    try {
      const userId = req.user?.id;
      if (!userId) { res.status(401).json({ error: 'Authentication required' }); return; }
      const now = Date.now();
      const snap = await db.collection(CONTINUITY_APPROVALS_COLLECTION)
        .where('human_user_id', '==', userId).where('status', '==', 'pending').limit(50).get();
      const requests = snap.docs.map((d) => d.data() as ContinuityApprovalRecord).filter((r) => r.expires_at_ms > now);
      const out = [];
      for (const r of requests) {
        let device: Record<string, unknown> | null = null;
        if ('device_id' in r.subject) {
          const d = await db.collection('devices').doc(r.subject.device_id).get();
          const data = d.exists ? (d.data() as Record<string, unknown>) : {};
          device = { device_id: r.subject.device_id, device_name: data.device_name ?? null, platform: data.platform ?? null, registered_at_ms: data.created_at ?? null };
        }
        out.push({ request_id: r.request_id, agent_wallet_id: r.agent_wallet_id, subject: r.subject, device, created_at_ms: r.created_at_ms, expires_at_ms: r.expires_at_ms });
      }
      res.set('Cache-Control', 'no-store').json({ requests: out });
    } catch (error) {
      console.error('[Continuity] list error:', error);
      res.status(500).json({ error: 'Failed to list continuity approvals' });
    }
  });

  // The phone binds its session device id to its hardware keys, once (device id from the session, never the body).
  router.post('/device-keys/bind', async (req: Request, res: Response) => {
    try {
      const userId = req.user?.id;
      const deviceId = req.user?.device_id;
      if (!userId || !deviceId) { res.status(401).json({ error: 'Authentication required' }); return; }
      const b = (req.body ?? {}) as Record<string, unknown>;
      const appAttestKeyId = typeof b.app_attest_key_id === 'string' && b.app_attest_key_id.length <= 256 ? b.app_attest_key_id : undefined;
      const appKeyId = typeof b.app_key_id === 'string' && b.app_key_id.length <= 128 ? b.app_key_id : undefined;
      const r = await bindPhoneDeviceKey(db, { userId, deviceId, appAttestKeyId, appKeyId, nowMs: Date.now() });
      if (!r.ok) { res.status(r.reason === 'already_bound_to_another_key' || r.reason === 'device_revoked' ? 409 : 400).json({ error: 'device_key_bind_refused', reason: r.reason }); return; }
      res.json({ device_id: deviceId, bound_via: r.doc.bound_via, app_attest_key_id: r.doc.app_attest_key_id ?? null, app_key_id: r.doc.app_key_id ?? null });
    } catch (error) {
      console.error('[Continuity] phone key bind error:', error);
      res.status(500).json({ error: 'Failed to bind device keys' });
    }
  });

  // The person's phone bindings (the phone's own device list).
  router.get('/device-keys', async (req: Request, res: Response) => {
    try {
      const userId = req.user?.id;
      if (!userId) { res.status(401).json({ error: 'Authentication required' }); return; }
      const rows = await listPhoneDeviceKeys(db, userId);
      res.set('Cache-Control', 'no-store').json({
        current_device_id: req.user?.device_id ?? null,
        phones: rows.map((d) => ({
          device_id: d.device_id,
          status: d.status,
          key_kind: d.app_attest_key_id ? 'app_attest' : 'app_key',
          bound_via: d.bound_via,
          bound_at_ms: d.created_at,
          ...(typeof d.revoked_at === 'number' ? { revoked_at_ms: d.revoked_at } : {}),
        })),
      });
    } catch (error) {
      console.error('[Continuity] phone key list error:', error);
      res.status(500).json({ error: 'Failed to list device keys' });
    }
  });

  // Revoke one of the person's phone bindings (a lost or replaced phone). Permanent for that device id.
  router.post('/device-keys/:device_id/revoke', async (req: Request, res: Response) => {
    try {
      const userId = req.user?.id;
      if (!userId) { res.status(401).json({ error: 'Authentication required' }); return; }
      const deviceId = req.params.device_id;
      if (typeof deviceId !== 'string' || !DEVICE_ID_RE.test(deviceId)) { res.status(400).json({ error: 'invalid device_id' }); return; }
      const human = await resolveHumanWallet(db, userId);
      if (!human.ok) { res.status(human.status).json({ error: human.error }); return; }
      const r = await revokePhoneDeviceKey(db, { userId, walletId: human.walletId, deviceId, nowMs: Date.now() });
      if (!r.ok) { res.status(r.reason === 'not_found' ? 404 : 409).json({ error: 'device_key_revoke_refused', reason: r.reason }); return; }
      res.json({ device_id: deviceId, status: 'revoked' });
    } catch (error) {
      console.error('[Continuity] phone key revoke error:', error);
      res.status(500).json({ error: 'Failed to revoke device key' });
    }
  });

  router.post('/continuity-approvals/:request_id/resolve', async (req: Request, res: Response) => {
    try {
      const userId = req.user?.id;
      if (!userId) { res.status(401).json({ error: 'Authentication required' }); return; }
      const decision = req.body?.decision;
      const signature = req.body?.signature;
      if ((decision !== 'approved' && decision !== 'rejected') || typeof signature !== 'string') {
        res.status(400).json({ error: 'decision (approved|rejected) and signature are required' });
        return;
      }
      const human = await resolveHumanWallet(db, userId);
      if (!human.ok) { res.status(human.status).json({ error: human.error }); return; }
      const r = await resolveContinuityApproval(deps, {
        requestId: req.params.request_id, humanUserId: userId, humanAddress: human.address, decision, signature, nowMs: Date.now(),
      });
      if (!r.ok) {
        const status = r.reason === 'not_found' ? 404 : r.reason === 'not_addressed' ? 403 : r.reason === 'signature_invalid' ? 400 : 409;
        res.status(status).json({ error: 'continuity_approval_refused', reason: r.reason });
        return;
      }
      res.json({ request_id: r.record.request_id, status: r.record.status });
    } catch (error) {
      console.error('[Continuity] resolve error:', error);
      res.status(500).json({ error: 'Failed to resolve continuity approval' });
    }
  });

  return router;
}

/** Mounted under `/v1/devices`. Registers a TPM attestation key for the authenticated device, once. */
export function createDeviceHardwareKeyRouter(deps: { db: Firestore }): Router {
  const { db } = deps;
  const router = Router();
  const authenticateDevice = createDeviceAuthMiddleware(db);
  router.post('/me/hardware-key', authenticateDevice, async (req: Request, res: Response) => {
    try {
      const device = req.device;
      if (!device) { res.status(401).json({ error: 'Device authentication required' }); return; }
      const b = (req.body ?? {}) as Record<string, unknown>;
      if (b.scheme === 'secure_enclave_p256' || b.scheme === 'tpm_p256') {
        // A statement-only key for a device that authenticates by bearer — a Mac Secure Enclave key or
        // a key created inside the machine's TPM: proven by a signature over the same registration
        // nonce, one key per device, for good.
        const scheme = b.scheme;
        const pub = typeof b.public_key === 'string' ? b.public_key.replace(/^0x/, '').toLowerCase() : '';
        if (!/^04[0-9a-f]{128}$/.test(pub) || typeof b.signature !== 'string') {
          res.status(400).json({ error: `scheme ${scheme} with public_key (uncompressed hex) and signature is required` });
          return;
        }
        if (!(await verifyP256RawMessage(pub, b.signature, `${HARDWARE_KEY_REGISTRATION_TAG}\n${device.device_id}`))) {
          res.status(400).json({ error: 'hardware_key_not_verified', reason: 'signature_invalid' });
          return;
        }
        const ref = db.collection('devices').doc(device.device_id);
        const outcome = await db.runTransaction(async (txn) => {
          const d = ((await txn.get(ref)).data() ?? {}) as Record<string, unknown>;
          if (d.status !== 'active') return 'device_revoked';
          if (d.hardware_key !== undefined || d.signing_method === 'secure_enclave_p256') return 'hardware_key_already_registered';
          const fingerprint = scheme === 'tpm_p256' ? p256PointToSpkiSha256(pub) : null;
          txn.update(ref, {
            hardware_key: { scheme, public_key: pub, registered_at_ms: Date.now() },
            ...(fingerprint !== null ? { hardware_key_spki_sha256: fingerprint } : {}),
          });
          return 'ok';
        });
        if (outcome !== 'ok') { res.status(409).json({ error: outcome }); return; }
        res.status(201).json({ device_id: device.device_id, hardware_key: { scheme, public_key: pub } });
        return;
      }
      if (b.scheme !== 'tpm2_quote' || typeof b.quote !== 'string' || typeof b.signature !== 'string' || typeof b.ak_public !== 'string'
        || !Array.isArray(b.ak_cert_chain) || !b.ak_cert_chain.every((c) => typeof c === 'string') || b.ak_cert_chain.length === 0 || b.ak_cert_chain.length > 8) {
        res.status(400).json({ error: 'scheme tpm2_quote with quote, signature, ak_public and ak_cert_chain is required' });
        return;
      }
      const verdict = verifyTpm2Quote(
        { scheme: 'tpm2_quote', quote: b.quote, signature: b.signature, ak_public: b.ak_public, ak_cert_chain: b.ak_cert_chain as string[] },
        { bindingNonce: hardwareKeyRegistrationNonce(device.device_id), actorKeyFingerprints: new Set(), nowMs: Date.now() },
      );
      if (!verdict.admitted || typeof verdict.fields?.signer_key_sha256 !== 'string') {
        res.status(400).json({ error: 'hardware_key_not_verified', reason: verdict.reason });
        return;
      }
      const ref = db.collection('devices').doc(device.device_id);
      const outcome = await db.runTransaction(async (txn) => {
        const d = ((await txn.get(ref)).data() ?? {}) as Record<string, unknown>;
        if (d.status !== 'active') return 'device_revoked';
        if (d.hardware_key !== undefined) return 'hardware_key_already_registered';
        txn.update(ref, {
          hardware_key: { scheme: 'tpm2_quote', ak_spki_sha256: verdict.fields!.signer_key_sha256, registered_at_ms: Date.now() },
          // A top-level copy, so a record witnessed by this key can name the device's owner
          // (`POST /v1/wallet/witness-names`): only top-level fields are lookup-indexed.
          hardware_key_spki_sha256: verdict.fields!.signer_key_sha256,
          hardware_key_chain: b.ak_cert_chain,
        });
        return 'ok';
      });
      if (outcome !== 'ok') { res.status(409).json({ error: outcome }); return; }
      res.status(201).json({ device_id: device.device_id, hardware_key: { scheme: 'tpm2_quote', ak_spki_sha256: verdict.fields.signer_key_sha256 } });
    } catch (error) {
      console.error('[Continuity] hardware key error:', error);
      res.status(500).json({ error: 'Failed to register hardware key' });
    }
  });
  return router;
}
