/**
 * Gate-written approvals, relay side: the envelope verifier, the request store (create, inbox,
 * signed answers), the per-approver seal, and the public receipt.
 *
 * Every refusal is shown RED against a fixture that is first shown GREEN, so no check here passes
 * vacuously: the valid envelope verifies, a single approval of a 1-of-1 satisfies, the right hash
 * reads a receipt that verifies under the presentation key.
 */
import { GATE_STAFF_COLLECTION, gateStaffId } from '../gates/presenter-domains';
import crypto from 'crypto';
import express from 'express';
import request from 'supertest';
import { ethers } from 'ethers';
import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore, type FakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import {
  gateActionSha256,
  gateActionSigningString,
  gateApprovalMessage,
  signGateAction,
  verifyGateAction,
  GATE_ACTION_TEXT_MAX,
  type GateActionEnvelope,
} from './gate-action';
import { createGateApprovalRequest, eraseApproverFromGateRequests, projectHumanApprovalInbox, resolveGateApproval } from './gate-approval-request-store';
import { gateApprovalRequestId, gateApprovalSlotId } from './gate-approval-request';
import { HUMAN_APPROVAL_REQUESTS_COLLECTION, toAgentFacingRequest, type HumanApprovalRequestRecord } from './human-approval-request';
import { resolveApprovalRequest } from './human-approval-request-store';
import { createApprovalSealHooks } from '../pvt/human-approval-seal';
import { parseHumanApprovalMetadata } from './human-approval';
import { createApprovalReceiptRouter, APPROVAL_RECEIPT_TYP } from './gate-approval-receipt';

const NOW_S = 1_795_000_000;
const NOW_MS = NOW_S * 1000;
const GATE = 'gate.example.com';
const KID = 'gate-key-1';
const AGENT_ID = 'wallet_aw_gate';
const AGENT_ADDRESS = `0x${'a'.repeat(40)}`;

const gateKey = crypto.generateKeyPairSync('ed25519');
const otherKey = crypto.generateKeyPairSync('ed25519');
const jwkOf = (k: crypto.KeyObject, kid = KID) => ({ kty: 'OKP', crv: 'Ed25519', x: k.export({ format: 'jwk' }).x as string, kid });
const fetchKeys = async (domain: string) => {
  if (domain !== GATE) throw new Error('unreachable');
  return [jwkOf(gateKey.publicKey)];
};

const human1 = ethers.Wallet.createRandom();
const human2 = ethers.Wallet.createRandom();
const stranger = ethers.Wallet.createRandom();

type Fields = Omit<GateActionEnvelope, 'sig' | 'v' | 'kind'>;
const baseFields = (over: Partial<Fields> = {}): Fields => ({
  gate: GATE,
  kid: KID,
  action_class: 'payment.send',
  text: 'Send 25 USDC to the vendor account ending 4411',
  fields: { amount: '25', currency: 'USDC', recurring: false, count: 1 },
  agent: { wallet_id: AGENT_ID, address: AGENT_ADDRESS },
  approvers: { required: 1, from: ['linked_human'] },
  nonce: 'nonce_0123456789abcdef',
  iat: NOW_S - 10,
  exp: NOW_S + 3600,
  ...over,
});
const signed = (over: Partial<Fields> = {}, key: crypto.KeyObject = gateKey.privateKey): GateActionEnvelope => signGateAction(baseFields(over), key);
const verify = (raw: unknown, over: { agentWalletId?: string; agentAddress?: string; nowSeconds?: number } = {}) => verifyGateAction(raw, {
  fetchRequesterKeys: fetchKeys,
  agentWalletId: over.agentWalletId ?? AGENT_ID,
  agentAddress: over.agentAddress ?? AGENT_ADDRESS,
  nowSeconds: over.nowSeconds ?? NOW_S,
});
const reason = (v: { ok: boolean; reason?: string }): string => (v.ok ? 'ok' : v.reason ?? '?');

describe('verifyGateAction — a gate-signed action naming this agent, within its window', () => {
  it('GREEN control: a valid envelope verifies and its hash is the canonical action hash', async () => {
    const env = signed();
    const v = await verify(env);
    expect(v.ok).toBe(true);
    expect(v.ok && v.action_sha256).toBe(gateActionSha256(env));
    expect(v.ok && v.action_sha256).toMatch(/^sha256:[0-9a-f]{64}$/);
    // the signing string is the tag line + canonical JSON of the envelope without sig
    expect(gateActionSigningString(env).startsWith('provian-gate-action-v1\n{"action_class":"payment.send",')).toBe(true);
    // a JSON-string carrier verifies identically
    expect((await verify(JSON.stringify(env))).ok).toBe(true);
  });

  it('RED: a bad domain signature (another key, or any field altered after signing) is refused', async () => {
    expect(reason(await verify(signed({}, otherKey.privateKey)))).toBe('bad_signature');
    expect(reason(await verify({ ...signed(), text: 'Send 2500 USDC to the vendor account ending 4411' }))).toBe('bad_signature');
    expect(reason(await verify({ ...signed(), fields: { amount: '2500', currency: 'USDC', recurring: false, count: 1 } }))).toBe('bad_signature');
    expect(reason(await verify(signed({ kid: 'unknown-kid' })))).toBe('key_not_found');
    expect(reason(await verify(signed({ gate: 'elsewhere.example.com' })))).toBe('requester_key_unreachable');
  });

  it('RED: an envelope naming another agent (wallet id or address) is refused', async () => {
    expect(reason(await verify(signed(), { agentWalletId: 'wallet_aw_other' }))).toBe('agent_mismatch');
    expect(reason(await verify(signed(), { agentAddress: `0x${'b'.repeat(40)}` }))).toBe('agent_mismatch');
    // address case is not identity
    expect((await verify(signed(), { agentAddress: AGENT_ADDRESS.toUpperCase().replace('0X', '0x') })).ok).toBe(true);
  });

  it('RED: expired, not yet valid, or a window over 7 days', async () => {
    expect(reason(await verify(signed(), { nowSeconds: NOW_S + 3600 }))).toBe('expired');
    expect(reason(await verify(signed({ iat: NOW_S + 600, exp: NOW_S + 3600 })))).toBe('not_yet_valid');
    expect(reason(await verify(signed({ iat: NOW_S - 10, exp: NOW_S - 10 + 7 * 24 * 3600 + 1 })))).toBe('bad_window');
    expect(reason(await verify(signed({ exp: NOW_S - 10 })))).toBe('bad_window');
  });

  it('RED: approvers — duplicate, required above the list, over four, unknown ref shape', async () => {
    expect(reason(await verify(signed({ approvers: { required: 1, from: ['linked_human', 'linked_human'] } })))).toBe('duplicate_approver');
    expect(reason(await verify(signed({ approvers: { required: 2, from: ['linked_human'] } })))).toBe('bad_approvers');
    const five = ['linked_human', 'wallet:w1', 'wallet:w2', 'wallet:w3', 'wallet:w4'] as Fields['approvers']['from'];
    expect(reason(await verify(signed({ approvers: { required: 1, from: five } })))).toBe('bad_approvers');
    expect(reason(await verify({ ...signed(), approvers: { required: 1, from: ['agent'] } }))).toBe('bad_approvers');
    expect(reason(await verify({ ...signed(), approvers: { required: 3, from: ['linked_human'] } }))).toBe('bad_approvers');
  });

  it('RED: bounds and shape — text, fields, unknown keys, version', async () => {
    expect(reason(await verify(signed({ text: 'x'.repeat(GATE_ACTION_TEXT_MAX + 1) })))).toBe('bad_text');
    expect((await verify(signed({ text: 'x'.repeat(GATE_ACTION_TEXT_MAX) }))).ok).toBe(true);
    const many: Record<string, string> = {};
    for (let i = 0; i < 33; i += 1) many[`k${i}`] = 'v';
    expect(reason(await verify(signed({ fields: many })))).toBe('bad_fields');
    expect(reason(await verify(signed({ fields: { memo: 'm'.repeat(513) } })))).toBe('bad_fields');
    expect(reason(await verify({ ...signed(), fields: { nested: { a: 1 } } }))).toBe('bad_fields');
    expect(reason(await verify({ ...signed(), fields: JSON.parse('{"__proto__":"x"}') }))).toBe('bad_fields');
    expect(reason(await verify({ ...signed(), extra: 'agent text' }))).toBe('malformed');
    expect(reason(await verify({ ...signed(), v: 2 }))).toBe('unsupported_version');
    expect(reason(await verify({ ...signed(), kind: 'provian-challenge' }))).toBe('malformed');
    expect(reason(await verify('not json'))).toBe('malformed');
  });
});

// ---------------------------------------------------------------------------------------------
// The store: create, inbox, signed answers, seals.

interface World {
  fake: FakeFirestore;
  db: Firestore;
  agent: { id: string; agent_id: string; address: string; linked_human_wallet_id: string | null; linked_human_user_id: string | null };
}

function world(): World {
  process.env.RELAY_SIGNING_KEY ??= 'gate-approval-fixture-key';
  const fake = createFakeFirestore();
  fake.store.set('wallets/wallet_h1', { type: 'human', user_id: 'human_1', address: human1.address });
  fake.store.set('wallets/wallet_h2', { type: 'human', user_id: 'human_2', address: human2.address });
  fake.store.set('wallets/wallet_agentish', { type: 'agent', user_id: 'agent_user', address: stranger.address });
  return {
    fake,
    db: fake as unknown as Firestore,
    agent: { id: AGENT_ID, agent_id: 'agent_ext_1', address: AGENT_ADDRESS, linked_human_wallet_id: 'wallet_h1', linked_human_user_id: 'human_1' },
  };
}

const twoOfTwo = (): Partial<Fields> => ({ approvers: { required: 2, from: ['linked_human', 'wallet:wallet_h2'] } });
const create = (w: World, env: unknown) => createGateApprovalRequest(
  { db: w.db, fetchRequesterKeys: fetchKeys, nowMs: NOW_MS }, { agent: w.agent, gateAction: env },
);
const stored = (w: World, id: string) => w.fake.store.get(`${HUMAN_APPROVAL_REQUESTS_COLLECTION}/${id}`) as HumanApprovalRequestRecord | undefined;

async function sign(wallet: ethers.HDNodeWallet, rec: HumanApprovalRequestRecord, decision: 'approved' | 'rejected'): Promise<string> {
  return wallet.signMessage(gateApprovalMessage({ gate: rec.gate_domain ?? '', actionSha256: rec.action_sha256 ?? '', requestId: rec.request_id, decision }));
}
const answer = (w: World, rec: HumanApprovalRequestRecord, userId: string, decision: 'approved' | 'rejected', signature: string, nowMs = NOW_MS) =>
  resolveGateApproval(w.db, { requestId: rec.request_id, humanUserId: userId, decision, signature, approvalPeId: null, nowMs });

async function createdOrThrow(w: World, over: Partial<Fields> = {}): Promise<HumanApprovalRequestRecord> {
  const out = await create(w, signed(over));
  if (!out.ok) throw new Error(`fixture must create: ${out.reason}`);
  return out.record;
}

describe('createGateApprovalRequest — verify, resolve approvers, store once', () => {
  it('GREEN control: a 2-of-2 request is stored with the verbatim envelope, its hash, and a slot for the second approver', async () => {
    const w = world();
    const env = signed(twoOfTwo());
    const out = await create(w, env);
    expect(out.ok && out.created).toBe(true);
    const rec = stored(w, gateApprovalRequestId(gateActionSha256(env)))!;
    expect(rec).toMatchObject({
      kind: 'gate_action', gate_domain: GATE, action_sha256: gateActionSha256(env), action_description_sha256: gateActionSha256(env),
      approvers_required: 2, human_user_id: 'human_1', status: 'pending', expires_at_ms: env.exp * 1000,
    });
    expect(rec.gate_action).toEqual(env);
    expect(rec.approvers?.map((a) => [a.wallet_id, a.user_id, a.address])).toEqual([
      ['wallet_h1', 'human_1', human1.address.toLowerCase()], ['wallet_h2', 'human_2', human2.address.toLowerCase()],
    ]);
    expect(w.fake.store.get(`${HUMAN_APPROVAL_REQUESTS_COLLECTION}/${gateApprovalSlotId(rec.request_id, 1)}`))
      .toMatchObject({ kind: 'gate_action_slot', parent_request_id: rec.request_id, human_user_id: 'human_2', status: 'pending' });
    // carrying the same action again returns the one request
    const again = await create(w, env);
    expect(again.ok && again.created).toBe(false);
    expect(again.ok && again.record.request_id).toBe(rec.request_id);
  });

  it('the gate records who approves for it: the further approver, never the agent\'s own linked human', async () => {
    const w = world();
    await createdOrThrow(w, twoOfTwo());
    expect(w.fake.store.get(`${GATE_STAFF_COLLECTION}/${gateStaffId(GATE, 'human_2')}`)).toEqual({ gate_domain: GATE, user_id: 'human_2', wallet_id: 'wallet_h2', last_named_at_ms: NOW_MS });
    // RED: the linked human approving this agent's own action is not recorded as gate staff.
    expect(w.fake.store.get(`${GATE_STAFF_COLLECTION}/${gateStaffId(GATE, 'human_1')}`)).toBeUndefined();
    // RED: a refused envelope records no one.
    const w2 = world();
    const bad = { ...signed(twoOfTwo()), text: 'altered after signing' };
    expect((await create(w2, bad)).ok).toBe(false);
    expect([...w2.fake.store.keys()].some((k) => k.startsWith(`${GATE_STAFF_COLLECTION}/`))).toBe(false);
  });

  it('the agent-facing projection never carries the gate text', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const agentView = toAgentFacingRequest(rec);
    expect(agentView).toMatchObject({ kind: 'gate_action', gate_domain: GATE, action_sha256: rec.action_sha256, required: 2, approvals: 0, status: 'pending' });
    expect(JSON.stringify(agentView)).not.toContain('vendor account');
  });

  it('RED: approver resolution — not a human wallet, the agent itself, the same human twice, no linked human, unknown wallet', async () => {
    const w = world();
    const refused = async (from: Fields['approvers']['from'], agentOver: Partial<World['agent']> = {}) => {
      const out = await createGateApprovalRequest({ db: w.db, fetchRequesterKeys: fetchKeys, nowMs: NOW_MS },
        { agent: { ...w.agent, ...agentOver }, gateAction: signed({ approvers: { required: 1, from } }) });
      return out.ok ? 'ok' : out.reason;
    };
    expect(await refused(['wallet:wallet_agentish'])).toBe('approver_not_human');
    expect(await refused([`wallet:${AGENT_ID}`])).toBe('approver_is_agent');
    expect(await refused(['linked_human', 'wallet:wallet_h1'])).toBe('duplicate_approver');
    expect(await refused(['linked_human'], { linked_human_wallet_id: null, linked_human_user_id: null })).toBe('no_linked_human');
    expect(await refused(['wallet:wallet_missing'])).toBe('approver_not_found');
    expect(await refused(['wallet:wallet_h2'])).toBe('ok');
  });

  it('RED: a refused envelope stores nothing', async () => {
    const w = world();
    const out = await create(w, signed({}, otherKey.privateKey));
    expect(out).toEqual({ ok: false, status: 400, reason: 'bad_signature' });
    const mismatch = await createGateApprovalRequest({ db: w.db, fetchRequesterKeys: fetchKeys, nowMs: NOW_MS },
      { agent: { ...w.agent, id: 'wallet_aw_other' }, gateAction: signed() });
    expect(mismatch).toEqual({ ok: false, status: 403, reason: 'agent_mismatch' });
    expect([...w.fake.store.keys()].some((k) => k.startsWith(HUMAN_APPROVAL_REQUESTS_COLLECTION))).toBe(false);
  });
});

describe('resolveGateApproval — signed answers, once per approver, outcome by count', () => {
  it('GREEN control: 1-of-1 is satisfied by its approver\'s signed approval', async () => {
    const w = world();
    const rec = await createdOrThrow(w);
    const out = await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'approved'));
    expect(out.ok && out.record.status).toBe('satisfied');
    expect(out.ok && out.record.decision).toBe('approved');
  });

  it('RED: 2-of-2 is NOT satisfied by one approval; the second distinct approver satisfies it', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const first = await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'approved'));
    expect(first.ok && first.record.status).toBe('pending');
    // the same approver repeating the answer is idempotent and adds nothing
    const repeat = await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'approved'));
    expect(repeat.ok && repeat.record.approvals?.length).toBe(1);
    expect(repeat.ok && repeat.record.status).toBe('pending');
    const second = await answer(w, rec, 'human_2', 'approved', await sign(human2, rec, 'approved'));
    expect(second.ok && second.record.status).toBe('satisfied');
    expect(stored(w, rec.request_id)?.status).toBe('satisfied');
    expect((w.fake.store.get(`${HUMAN_APPROVAL_REQUESTS_COLLECTION}/${gateApprovalSlotId(rec.request_id, 1)}`) as { status: string }).status).toBe('closed');
  });

  it('RED: after a further approver deletes their account, the remaining approver still closes the request (no erased slot is written)', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const slot = `${HUMAN_APPROVAL_REQUESTS_COLLECTION}/${gateApprovalSlotId(rec.request_id, 1)}`;
    expect(await eraseApproverFromGateRequests(w.db, 'human_2')).toBe(1);
    w.fake.store.delete(slot); // the account deletion removes the person's slot with their records
    const out = await answer(w, rec, 'human_1', 'rejected', await sign(human1, rec, 'rejected'));
    expect(out.ok && out.record.status).toBe('rejected');
    expect(w.fake.store.has(slot)).toBe(false);
  });

  it('RED: a rejection from any approver rejects the request', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'approved'));
    const out = await answer(w, rec, 'human_2', 'rejected', await sign(human2, rec, 'rejected'));
    expect(out.ok && out.record.status).toBe('rejected');
    expect(out.ok && out.record.decision).toBe('rejected');
  });

  it('RED: a wrong EIP-191 signature — another wallet, another decision, another request — is refused', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const bad = { ok: false, status: 400, error: 'bad_approval_signature' };
    expect(await answer(w, rec, 'human_1', 'approved', await sign(stranger, rec, 'approved'))).toEqual(bad);
    expect(await answer(w, rec, 'human_1', 'approved', await sign(human2, rec, 'approved'))).toEqual(bad);
    expect(await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'rejected'))).toEqual(bad);
    expect(await answer(w, rec, 'human_1', 'approved', await sign(human1, { ...rec, request_id: `apr_${'0'.repeat(32)}` }, 'approved'))).toEqual(bad);
    expect(await answer(w, rec, 'human_1', 'approved', 'not-a-signature')).toEqual(bad);
    expect(stored(w, rec.request_id)?.approvals).toEqual([]);
  });

  it('RED: a human the gate did not address, a contradicting second answer, an expired request', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    expect(await answer(w, rec, 'human_3', 'approved', await sign(stranger, rec, 'approved')))
      .toEqual({ ok: false, status: 403, error: 'not your approval request' });
    await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'approved'));
    expect(await answer(w, rec, 'human_1', 'rejected', await sign(human1, rec, 'rejected')))
      .toEqual({ ok: false, status: 409, error: 'approver already answered' });
    expect(await answer(w, rec, 'human_2', 'approved', await sign(human2, rec, 'approved'), rec.expires_at_ms))
      .toEqual({ ok: false, status: 409, error: 'approval request expired' });
  });

  it('RED: the unsigned resolve path refuses a gate-written request', async () => {
    const w = world();
    const rec = await createdOrThrow(w);
    expect(await resolveApprovalRequest(w.db, { requestId: rec.request_id, humanUserId: 'human_1', approvalPeId: 'pe_1', decision: 'approved', nowMs: NOW_MS }))
      .toEqual({ ok: false, status: 400, error: 'gate approval requires a signed answer' });
  });
});

describe('projectHumanApprovalInbox — each approver sees the gate envelope until they answer', () => {
  it('both approvers see the signed envelope and domain (the second through the slot); an answered approver no longer does', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const slot = w.fake.store.get(`${HUMAN_APPROVAL_REQUESTS_COLLECTION}/${gateApprovalSlotId(rec.request_id, 1)}`);
    const first = await projectHumanApprovalInbox(w.db, 'human_1', [stored(w, rec.request_id)], NOW_MS);
    const second = await projectHumanApprovalInbox(w.db, 'human_2', [slot], NOW_MS);
    for (const [view, wallet] of [[first, 'wallet_h1'], [second, 'wallet_h2']] as const) {
      expect(view).toHaveLength(1);
      expect(view[0]).toMatchObject({ kind: 'gate_action', gate_domain: GATE, gate_action: rec.gate_action, action_sha256: rec.action_sha256, approver_wallet_id: wallet, required: 2 });
    }
    // RED: a stranger handed the row sees nothing; an answered approver's inbox drops it
    expect(await projectHumanApprovalInbox(w.db, 'human_3', [stored(w, rec.request_id), slot], NOW_MS)).toEqual([]);
    await answer(w, rec, 'human_1', 'approved', await sign(human1, rec, 'approved'));
    expect(await projectHumanApprovalInbox(w.db, 'human_1', [stored(w, rec.request_id)], NOW_MS)).toEqual([]);
    expect(await projectHumanApprovalInbox(w.db, 'human_2', [slot], NOW_MS)).toHaveLength(1);
  });
});

describe('approval seal — per approver, once each', () => {
  const sealOnce = async (w: World, rec: HumanApprovalRequestRecord, userId: string, peId: string) => {
    const approval = parseHumanApprovalMetadata({
      agent_wallet_id: AGENT_ID, decision: 'approved', subject_hash: rec.action_sha256, request_id: rec.request_id, gate_domain: GATE,
    });
    const hooks = createApprovalSealHooks({ db: w.db, approval, callerUserId: userId, approvalPeId: peId, nowMs: NOW_MS });
    await w.fake.runTransaction(async (txn) => {
      await hooks.precondition?.(txn as unknown as FirebaseFirestore.Transaction);
      hooks.secondaryWrite(txn as unknown as FirebaseFirestore.Transaction);
    });
    return hooks;
  };

  it('two approvers each seal and mint once on their own anchor; neither twice', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const a1 = await sealOnce(w, rec, 'human_1', 'pe_m_1');
    const a2 = await sealOnce(w, rec, 'human_2', 'pe_m_2');
    const h1 = a1.accrualFields('human_approval').deviceWitnessedOccurrenceHash;
    const h2 = a2.accrualFields('human_approval').deviceWitnessedOccurrenceHash;
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h2).toMatch(/^[0-9a-f]{64}$/);
    expect(h1).not.toBe(h2);
    expect(stored(w, rec.request_id)?.sealed_approvers).toEqual({ wallet_h1: 'pe_m_1', wallet_h2: 'pe_m_2' });
    expect(stored(w, rec.request_id)?.sealed_decisions).toEqual({ wallet_h1: 'approved', wallet_h2: 'approved' });
    // RED: the same approver sealing again records without minting
    const again = await sealOnce(w, rec, 'human_1', 'pe_m_3');
    expect(again.verdict()).toEqual({ ok: false, reason: 'already_sealed' });
    expect(again.accrualFields('human_approval')).toEqual({});
    // the status still moves only with signed answers
    expect(stored(w, rec.request_id)?.status).toBe('pending');
    // and a later signed answer must carry the sealed decision
    expect(await answer(w, rec, 'human_1', 'rejected', await sign(human1, rec, 'rejected')))
      .toEqual({ ok: false, status: 409, error: 'decision does not match the sealed approval' });
  });
});

describe('GET /v1/approvals/:request_id/receipt — public, only to a holder of the exact action', () => {
  const presentationKey = crypto.generateKeyPairSync('ed25519');
  const jwk = presentationKey.privateKey.export({ format: 'jwk' });
  const env = { ATTESTATION_SIGNING_KEY: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', kid: 'pres-1', x: jwk.x, d: jwk.d }) };
  const appFor = (w: World) => {
    const app = express();
    app.use('/v1/approvals', createApprovalReceiptRouter({ db: w.db, env, nowMs: () => NOW_MS }));
    return app;
  };

  it('GREEN control: the right hash reads a JWS that verifies under the presentation key, with every signed answer', async () => {
    const w = world();
    const rec = await createdOrThrow(w, twoOfTwo());
    const sig1 = await sign(human1, rec, 'approved');
    await answer(w, rec, 'human_1', 'approved', sig1);
    const res = await request(appFor(w)).get(`/v1/approvals/${rec.request_id}/receipt`).query({ action_sha256: rec.action_sha256 });
    expect(res.status).toBe(200);
    const [h, p, s] = (res.body.receipt as string).split('.');
    expect(crypto.verify(null, Buffer.from(`${h}.${p}`), presentationKey.publicKey, Buffer.from(s, 'base64url'))).toBe(true);
    expect(JSON.parse(Buffer.from(h, 'base64url').toString())).toEqual({ alg: 'EdDSA', kid: 'pres-1', typ: APPROVAL_RECEIPT_TYP });
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
    expect(payload).toEqual({
      v: 1, kind: 'provian-gate-approval-receipt', request_id: rec.request_id, gate: GATE, action_sha256: rec.action_sha256,
      required: 2, approvals: [{ approver_address: human1.address.toLowerCase(), decision: 'approved', sig: sig1 }], satisfied: false, iat: NOW_S,
    });
    // what the gate does with it: each sig recovers to its approver over the approval message
    expect(ethers.verifyMessage(gateApprovalMessage({ gate: GATE, actionSha256: payload.action_sha256, requestId: payload.request_id, decision: 'approved' }), sig1).toLowerCase())
      .toBe(payload.approvals[0].approver_address);
    await answer(w, rec, 'human_2', 'approved', await sign(human2, rec, 'approved'));
    const done = await request(appFor(w)).get(`/v1/approvals/${rec.request_id}/receipt`).query({ action_sha256: rec.action_sha256 });
    expect(JSON.parse(Buffer.from((done.body.receipt as string).split('.')[1], 'base64url').toString()).satisfied).toBe(true);
  });

  it('RED: a wrong hash, an unknown request, or a described (non-gate) request is refused alike', async () => {
    const w = world();
    const rec = await createdOrThrow(w);
    const wrong = `sha256:${'0'.repeat(64)}`;
    for (const [id, hash] of [[rec.request_id, wrong], [`apr_${'f'.repeat(32)}`, rec.action_sha256 as string]]) {
      const res = await request(appFor(w)).get(`/v1/approvals/${id}/receipt`).query({ action_sha256: hash });
      expect(res.status).toBe(404);
      expect(res.body).toEqual({ error: 'approval_receipt_not_found' });
    }
    w.fake.store.set(`${HUMAN_APPROVAL_REQUESTS_COLLECTION}/apr_${'d'.repeat(32)}`, { ...stored(w, rec.request_id), request_id: `apr_${'d'.repeat(32)}`, kind: undefined });
    expect((await request(appFor(w)).get(`/v1/approvals/apr_${'d'.repeat(32)}/receipt`).query({ action_sha256: rec.action_sha256 })).status).toBe(404);
    expect((await request(appFor(w)).get(`/v1/approvals/${rec.request_id}/receipt`)).status).toBe(400);
  });
});
