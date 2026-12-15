/**
 * Gate-written approvals — the phone's re-verification, pinned to the relay's own output
 * (`provian-backend/src/core/pe/gate-action.ts`, signed with the shared test key), plus the
 * continuity approval message. Every guard ships its RED control.
 */
import { describe, it, expect } from 'vitest';
import { ed25519 } from '@noble/curves/ed25519';
import { hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ethers } from 'ethers';
import {
    buildGateApprovalAnswer, gateActionSha256, gateActionSigningString, gateApprovalMessage, parseGateAction,
    gateCheckCouldNotReach, verifyApprovalDescriptionDigest, verifyGateActionOnDevice, type GateActionCheck,
} from './gateAction';
import { fetchRequesterKeysHttps } from '../presentation/challengeEnvelope';
import en from '../../i18n/locales/en.json';
import { continuityApprovalMessage } from './continuityApproval';
import { canContestOutcome, contestStatementLength, contestStatementSendable, outcomeLabelKey, CONTEST_INPUT_MAX_UNITS } from './gateOutcomes';
import type { RequesterJwk } from '../presentation/challengeEnvelope';

const TEST_SEED_HEX = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const KEYS: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg', kid: 'k1' }];
const fetchKeys = async (): Promise<RequesterJwk[]> => KEYS;

// ── Relay output, verbatim ──
const ENV = {
    v: 1, kind: 'provian-gate-action', gate: 'gate.example.com', kid: 'k1', action_class: 'payment.send',
    text: 'Send 25 USDC to Acme Ltd for invoice 1042.',
    fields: { amount: '25', currency: 'USDC', invoice: 1042, recurring: false },
    agent: { wallet_id: 'aw_test1', address: '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5' },
    approvers: { required: 2, from: ['linked_human', 'wallet:hw_second'] },
    nonce: 'nonce_0123456789abcdef', iat: 1790000000, exp: 1790003600,
    sig: 'uRGA1Itr6YGul1aBMDkj_-O0lOagUoJGykTWEebOoJxO7AA0JQ_NzqI5Pl3A9UiDKOAfpulQ_KDxSDicDfcLBw',
} as const;
const SIGNING = 'provian-gate-action-v1\n{"action_class":"payment.send","agent":{"address":"0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5","wallet_id":"aw_test1"},"approvers":{"from":["linked_human","wallet:hw_second"],"required":2},"exp":1790003600,"fields":{"amount":"25","currency":"USDC","invoice":1042,"recurring":false},"gate":"gate.example.com","iat":1790000000,"kid":"k1","kind":"provian-gate-action","nonce":"nonce_0123456789abcdef","text":"Send 25 USDC to Acme Ltd for invoice 1042.","v":1}';
const ACTION_SHA = 'sha256:bad8e46729221ab6311a6330966cbd4445055537e411470f3666a917a867e0e1';
const REQ_ID = `apr_${'0'.repeat(32)}`;
const APPROVAL_MSG = `provian-gate-approval-v1\ngate.example.com\n${ACTION_SHA}\n${REQ_ID}\napproved`;
const NOW = 1790000100;

const base = { gateAction: ENV, relayActionSha256: ACTION_SHA, relayGateDomain: 'gate.example.com', agentWalletId: 'aw_test1', fetchRequesterKeys: fetchKeys, nowSeconds: NOW };

function resign(fields: Record<string, unknown>): Record<string, unknown> {
    const { sig: _s, ...rest } = { ...ENV, ...fields };
    const sig = ed25519.sign(utf8ToBytes(gateActionSigningString(rest as Parameters<typeof gateActionSigningString>[0])), hexToBytes(TEST_SEED_HEX));
    let b = '';
    const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    let i = 0;
    for (; i + 2 < sig.length; i += 3) { const n = (sig[i] << 16) | (sig[i + 1] << 8) | sig[i + 2]; b += A[(n >> 18) & 63] + A[(n >> 12) & 63] + A[(n >> 6) & 63] + A[n & 63]; }
    const n = sig[i] << 16; b += A[(n >> 18) & 63] + A[(n >> 12) & 63];
    return { ...rest, sig: b };
}

describe('gate action — cross-package pin (relay output)', () => {
    it('signing string, action hash and approval message are byte-identical to the relay', () => {
        const env = parseGateAction(ENV);
        expect(env).not.toBeNull();
        expect(gateActionSigningString(env!)).toBe(SIGNING);
        expect(gateActionSha256(env!)).toBe(ACTION_SHA);
        expect(gateApprovalMessage('gate.example.com', ACTION_SHA, REQ_ID, 'approved')).toBe(APPROVAL_MSG);
    });

    it('re-signing with the test key reproduces the relay signature exactly', () => {
        expect(resign({}).sig).toBe(ENV.sig);
    });
});

describe('verifyGateActionOnDevice', () => {
    it('the relay-signed envelope verifies on the phone', async () => {
        const r = await verifyGateActionOnDevice(base);
        expect(r.ok).toBe(true);
        if (r.ok) {
            expect(r.actionSha256).toBe(ACTION_SHA);
            expect(r.envelope.text).toBe(ENV.text);
        }
    });

    it('RED: tampered text (signature no longer covers it) is bad_signature', async () => {
        expect(await verifyGateActionOnDevice({ ...base, gateAction: { ...ENV, text: 'Send 2500 USDC to Mallory.' } }))
            .toEqual({ ok: false, reason: 'bad_signature' });
    });

    it('RED: a tampered field is bad_signature', async () => {
        expect(await verifyGateActionOnDevice({ ...base, gateAction: { ...ENV, fields: { ...ENV.fields, amount: '2500' } } }))
            .toEqual({ ok: false, reason: 'bad_signature' });
    });

    it('RED: a signature by another key is bad_signature; an unknown kid is key_not_found; no key is unreachable', async () => {
        const otherKey: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: 'A'.repeat(43), kid: 'k1' }];
        expect(await verifyGateActionOnDevice({ ...base, fetchRequesterKeys: async () => otherKey })).toMatchObject({ ok: false });
        expect(await verifyGateActionOnDevice({ ...base, fetchRequesterKeys: async () => [{ ...KEYS[0], kid: 'k2' }] }))
            .toEqual({ ok: false, reason: 'key_not_found' });
        expect(await verifyGateActionOnDevice({ ...base, fetchRequesterKeys: async () => { throw new Error('offline'); } }))
            .toEqual({ ok: false, reason: 'requester_key_unreachable' });
    });

    it('RED: the relay naming a different action hash is action_hash_mismatch (the phone computes its own)', async () => {
        expect(await verifyGateActionOnDevice({ ...base, relayActionSha256: `sha256:${'0'.repeat(64)}` }))
            .toEqual({ ok: false, reason: 'action_hash_mismatch' });
        expect(await verifyGateActionOnDevice({ ...base, relayActionSha256: '' }))
            .toEqual({ ok: false, reason: 'action_hash_mismatch' });
    });

    it('RED: a different domain or agent than the request names is refused', async () => {
        expect(await verifyGateActionOnDevice({ ...base, relayGateDomain: 'other.example.com' })).toEqual({ ok: false, reason: 'gate_mismatch' });
        expect(await verifyGateActionOnDevice({ ...base, agentWalletId: 'aw_other' })).toEqual({ ok: false, reason: 'agent_mismatch' });
    });

    it('RED: an expired action, a malformed envelope, or an extra key is refused', async () => {
        expect(await verifyGateActionOnDevice({ ...base, nowSeconds: ENV.exp })).toEqual({ ok: false, reason: 'expired' });
        expect(await verifyGateActionOnDevice({ ...base, gateAction: null })).toEqual({ ok: false, reason: 'malformed' });
        expect(await verifyGateActionOnDevice({ ...base, gateAction: { ...ENV, note: 'agent text' } })).toEqual({ ok: false, reason: 'malformed' });
        expect(await verifyGateActionOnDevice({ ...base, gateAction: { ...ENV, fields: { __proto__x: 1, constructor: 'x' } } })).toEqual({ ok: false, reason: 'malformed' });
    });

    it('a re-signed envelope with different content verifies only with its own hash', async () => {
        const changed = resign({ text: 'Send 30 USDC to Acme Ltd for invoice 1043.' });
        const own = gateActionSha256(parseGateAction(changed)!);
        expect((await verifyGateActionOnDevice({ ...base, gateAction: changed, relayActionSha256: own })).ok).toBe(true);
        expect(await verifyGateActionOnDevice({ ...base, gateAction: changed })).toEqual({ ok: false, reason: 'action_hash_mismatch' });
    });
});

describe('a gate key the phone could not fetch', () => {
    it('a key fetch that fails or times out is "could not reach", not a failed signature', async () => {
        const offline = await verifyGateActionOnDevice({ ...base, fetchRequesterKeys: async () => { throw new Error('offline'); } });
        expect(gateCheckCouldNotReach(offline)).toBe(true);
        // A gate still cold-starting: the real fetcher with a fetch that never answers, under a short timeout.
        const hanging = await verifyGateActionOnDevice({
            ...base,
            fetchRequesterKeys: (d) => fetchRequesterKeysHttps(d, { timeoutMs: 20, fetchImpl: () => new Promise(() => undefined) }),
        });
        expect(hanging).toEqual({ ok: false, reason: 'requester_key_unreachable' });
        expect(gateCheckCouldNotReach(hanging)).toBe(true);
    });

    it('RED: a forged, unknown-key or expired request is never offered a retry as unreachable', async () => {
        const forged = await verifyGateActionOnDevice({ ...base, gateAction: { ...ENV, text: `${ENV.text} ` } });
        const unknownKid = await verifyGateActionOnDevice({ ...base, fetchRequesterKeys: async () => [{ ...KEYS[0], kid: 'k2' }] });
        const expired = await verifyGateActionOnDevice({ ...base, nowSeconds: ENV.exp });
        const good = await verifyGateActionOnDevice(base);
        for (const c of [forged, unknownKid, expired, good]) expect(gateCheckCouldNotReach(c)).toBe(false);
        expect(forged).toEqual({ ok: false, reason: 'bad_signature' });
        expect(good.ok).toBe(true);
    });

    it('the unreachable copy says the gate was not reached and that nothing was decided', () => {
        const inbox = (en as unknown as { trustLayer: { approvalInbox: Record<string, string> } }).trustLayer.approvalInbox;
        expect(inbox.gateUnreachable).toContain('{{domain}}');
        expect(inbox.gateUnreachableBody).toContain('{{domain}}');
        expect(inbox.gateUnreachableBody).not.toMatch(/signature/i);
        expect(inbox.gateRetry.length).toBeGreaterThan(0);
        // RED control: the forged-request copy is the one that names the signature.
        expect(inbox.gateUnverifiedBody).toMatch(/signature/i);
    });
});

describe('buildGateApprovalAnswer', () => {
    const verified = async (): Promise<GateActionCheck> => verifyGateActionOnDevice(base);

    it('approving binds the phone-computed hash and domain; the wallet signature recovers', async () => {
        const check = await verified();
        const a = buildGateApprovalAnswer({ requestId: REQ_ID, agentWalletId: 'aw_test1', check, relayActionSha256: ACTION_SHA, relayGateDomain: 'gate.example.com', decision: 'approved' });
        expect(a.message).toBe(APPROVAL_MSG);
        expect(a.metadata).toEqual({ agent_wallet_id: 'aw_test1', decision: 'approved', subject_pe_id: null, subject_hash: ACTION_SHA, request_id: REQ_ID, gate_domain: 'gate.example.com' });
        const w = ethers.Wallet.createRandom();
        expect(ethers.verifyMessage(a.message, await w.signMessage(a.message))).toBe(w.address);
    });

    it('RED: approving an unverified request throws; it can only be rejected', async () => {
        const bad: GateActionCheck = { ok: false, reason: 'bad_signature' };
        expect(() => buildGateApprovalAnswer({ requestId: REQ_ID, agentWalletId: 'aw_test1', check: bad, relayActionSha256: ACTION_SHA, relayGateDomain: 'gate.example.com', decision: 'approved' }))
            .toThrow('gate_action_not_verified');
        expect(() => buildGateApprovalAnswer({ requestId: REQ_ID, agentWalletId: 'aw_test1', check: null, relayActionSha256: ACTION_SHA, relayGateDomain: 'gate.example.com', decision: 'approved' }))
            .toThrow('gate_action_not_verified');
        const rej = buildGateApprovalAnswer({ requestId: REQ_ID, agentWalletId: 'aw_test1', check: bad, relayActionSha256: ACTION_SHA, relayGateDomain: 'gate.example.com', decision: 'rejected' });
        expect(rej.message).toBe(APPROVAL_MSG.replace(/approved$/, 'rejected'));
    });
});

describe('continuity approval message (relay output)', () => {
    it('is byte-identical to the relay for a device and an epoch', () => {
        expect(continuityApprovalMessage('aw_test1', { device_id: 'dev_abc' }, 'cap_1', 'approved'))
            .toBe('provian-continuity-approval-v1\naw_test1\ndevice:dev_abc\ncap_1\napproved');
        expect(continuityApprovalMessage('aw_test1', { epoch: 3 }, 'cap_2', 'rejected'))
            .toBe('provian-continuity-approval-v1\naw_test1\nepoch:3\ncap_2\nrejected');
    });
});

describe('gate outcomes display rules', () => {
    it('any outcome not yet contested or withdrawn can be contested, a favorable one too (RED: contested / withdrawn)', () => {
        const row = (group: 'adverse' | 'favorable', extra: { contested?: boolean; withdrawn?: boolean } = {}) =>
            ({ group, contested: extra.contested ?? false, ...(extra.withdrawn ? { withdrawn: true } : {}) });
        expect(canContestOutcome(row('adverse'))).toBe(true);
        expect(canContestOutcome(row('favorable'))).toBe(true);
        expect(canContestOutcome(row('adverse', { contested: true }))).toBe(false);
        expect(canContestOutcome(row('favorable', { contested: true }))).toBe(false);
        expect(canContestOutcome(row('favorable', { withdrawn: true }))).toBe(false);
    });

    it('a statement is counted in code points, the relay\'s way: 2,000 emoji fit (RED: 2,001 letters do not)', () => {
        const emoji = '😀'.repeat(2000);
        expect(emoji.length).toBe(4000);
        expect(contestStatementLength(emoji)).toBe(2000);
        expect(contestStatementSendable(emoji)).toBe(true);
        expect(CONTEST_INPUT_MAX_UNITS).toBeGreaterThanOrEqual(emoji.length);
        expect(contestStatementLength('a'.repeat(2001))).toBe(2001);
        expect(contestStatementSendable('a'.repeat(2001))).toBe(false);
        expect(contestStatementSendable('  \n ')).toBe(false);
        expect(contestStatementLength('  hi  ')).toBe(2);
    });

    it('known outcomes have labels; an unknown one shows as recorded', () => {
        expect(outcomeLabelKey('violated_policy')).toBe('gateOutcomes.outcome.violated_policy');
        expect(outcomeLabelKey('something_new')).toBeNull();
    });

    it('M-15: verifies plain-text approval action_description against its sha256 digest on-device', async () => {
        const { sha256 } = await import('@noble/hashes/sha256');
        const { bytesToHex } = await import('@noble/hashes/utils');
        const desc = 'Read today calendar events';
        const validDigest = `sha256:${bytesToHex(sha256(utf8ToBytes(desc)))}`;
        expect(verifyApprovalDescriptionDigest(desc, validDigest)).toBe(true);
        expect(verifyApprovalDescriptionDigest('Transfer 500 USDC to attacker', validDigest)).toBe(false);
        expect(verifyApprovalDescriptionDigest(desc, 'not-a-digest')).toBe(false);
    });
});
