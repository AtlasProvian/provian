/**
 * Gate-written approvals — the phone's own check of the gate's signature.
 *
 * A gate that wants a person to approve an action writes the action itself and signs it with its
 * domain key (the Ed25519 key it publishes at `https://<gate>/.well-known/provian-requester.json`).
 * The relay already checked that signature, but the phone does not take the relay's word for it:
 * before showing the request it fetches the gate's key, re-verifies the signature over
 * `provian-gate-action-v1\n` + canonicalJson(envelope without `sig`), recomputes the action hash and
 * requires it to equal the hash the relay gave. Only then does it show the gate's own text and
 * fields under the verified domain — never agent-written text. Anything that does not verify is
 * refused (the person can only reject it).
 *
 * Byte-for-byte mirror of the relay (`provian-backend/src/core/pe/gate-action.ts`); the pinned
 * vectors in `gateAction.test.ts` are the relay's own output. RN-safe: @noble only.
 */
import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { canonicalJson } from '../presentation/disclosureRequest';
import { base64UrlToBytes, type FetchRequesterKeys, type RequesterJwk } from '../presentation/challengeEnvelope';

export const GATE_ACTION_KIND = 'provian-gate-action';
export const GATE_ACTION_SIGNING_TAG = 'provian-gate-action-v1';
export const GATE_APPROVAL_SIGNING_TAG = 'provian-gate-approval-v1';
export const GATE_ACTION_TEXT_MAX = 2000;
const GATE_ACTION_FIELDS_MAX = 32;
const GATE_ACTION_FIELD_STRING_MAX = 512;
const GATE_ACTION_APPROVERS_MAX = 4;
const GATE_ACTION_MAX_WINDOW_SECONDS = 7 * 24 * 3600;

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const KID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const ACTION_CLASS_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/;
const FIELD_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const WALLET_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const APPROVER_WALLET_RE = /^wallet:[A-Za-z0-9_-]{1,128}$/;
const ACTION_SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const ENVELOPE_KEYS: ReadonlySet<string> = new Set([
    'v', 'kind', 'gate', 'kid', 'action_class', 'text', 'fields', 'agent', 'approvers', 'nonce', 'iat', 'exp', 'sig',
]);

export type GateActionFieldValue = string | number | boolean;

export interface GateActionEnvelope {
    readonly v: 1;
    readonly kind: typeof GATE_ACTION_KIND;
    readonly gate: string;
    readonly kid: string;
    readonly action_class: string;
    readonly text: string;
    readonly fields: Readonly<Record<string, GateActionFieldValue>>;
    readonly agent: { readonly wallet_id: string; readonly address: string };
    readonly approvers: { readonly required: 1 | 2; readonly from: readonly string[] };
    readonly nonce: string;
    readonly iat: number;
    readonly exp: number;
    readonly sig: string;
}

export type GateActionCheckFailure =
    | 'malformed'
    | 'requester_key_unreachable'
    | 'key_not_found'
    | 'bad_signature'
    | 'action_hash_mismatch'
    | 'gate_mismatch'
    | 'agent_mismatch'
    | 'expired';

export type GateActionCheck =
    | { readonly ok: true; readonly envelope: GateActionEnvelope; readonly actionSha256: string }
    | { readonly ok: false; readonly reason: GateActionCheckFailure };

/**
 * True when the phone could not fetch the gate's published key: the request is unverified, not shown
 * to be forged, so the inbox offers to try again rather than reporting a failed signature.
 */
export function gateCheckCouldNotReach(check: GateActionCheck): boolean {
    return check.ok !== true && check.reason === 'requester_key_unreachable';
}

function isRecord(v: unknown): v is Record<string, unknown> {
    return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function parseFields(raw: unknown): Record<string, GateActionFieldValue> | null {
    if (!isRecord(raw)) return null;
    const keys = Object.keys(raw);
    if (keys.length > GATE_ACTION_FIELDS_MAX) return null;
    const out: Record<string, GateActionFieldValue> = {};
    for (const key of keys) {
        if (!FIELD_KEY_RE.test(key) || FORBIDDEN_KEYS.has(key)) return null;
        const value = raw[key];
        if (typeof value === 'string') {
            if (value.length > GATE_ACTION_FIELD_STRING_MAX) return null;
        } else if (typeof value === 'number') {
            if (!Number.isFinite(value)) return null;
        } else if (typeof value !== 'boolean') {
            return null;
        }
        out[key] = value;
    }
    return out;
}

/** Structural parse of an untrusted gate action (the relay's exact shape rules). Null = malformed. */
export function parseGateAction(raw: unknown): GateActionEnvelope | null {
    if (!isRecord(raw)) return null;
    for (const key of Object.keys(raw)) if (!ENVELOPE_KEYS.has(key)) return null;
    const o = raw;
    if (o.kind !== GATE_ACTION_KIND || o.v !== 1) return null;
    if (typeof o.gate !== 'string' || !DOMAIN_RE.test(o.gate)) return null;
    if (typeof o.kid !== 'string' || !KID_RE.test(o.kid)) return null;
    if (typeof o.action_class !== 'string' || !ACTION_CLASS_RE.test(o.action_class)) return null;
    if (typeof o.text !== 'string' || o.text.trim().length === 0 || o.text.length > GATE_ACTION_TEXT_MAX) return null;
    const fields = parseFields(o.fields);
    if (fields === null) return null;
    const agent = o.agent;
    if (!isRecord(agent) || Object.keys(agent).some((k) => k !== 'wallet_id' && k !== 'address')
        || typeof agent.wallet_id !== 'string' || !WALLET_ID_RE.test(agent.wallet_id)
        || typeof agent.address !== 'string' || !ADDRESS_RE.test(agent.address)) return null;
    const approvers = o.approvers;
    if (!isRecord(approvers) || Object.keys(approvers).some((k) => k !== 'required' && k !== 'from')) return null;
    const required = approvers.required;
    if (required !== 1 && required !== 2) return null;
    const from = approvers.from;
    if (!Array.isArray(from) || from.length === 0 || from.length > GATE_ACTION_APPROVERS_MAX || from.length < required) return null;
    const refs: string[] = [];
    for (const entry of from) {
        if (entry !== 'linked_human' && !(typeof entry === 'string' && APPROVER_WALLET_RE.test(entry))) return null;
        refs.push(entry as string);
    }
    if (new Set(refs).size !== refs.length) return null;
    if (typeof o.nonce !== 'string' || !NONCE_RE.test(o.nonce)) return null;
    const iat = o.iat;
    const exp = o.exp;
    if (typeof iat !== 'number' || typeof exp !== 'number' || !Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)
        || iat <= 0 || exp <= iat || exp - iat > GATE_ACTION_MAX_WINDOW_SECONDS) return null;
    if (typeof o.sig !== 'string' || !BASE64URL_RE.test(o.sig)) return null;
    return {
        v: 1, kind: GATE_ACTION_KIND, gate: o.gate, kid: o.kid, action_class: o.action_class, text: o.text, fields,
        agent: { wallet_id: agent.wallet_id, address: agent.address },
        approvers: { required, from: refs }, nonce: o.nonce, iat, exp, sig: o.sig,
    };
}

/** The exact bytes the gate signs: the tag line, then the canonical envelope without `sig`. */
export function gateActionSigningString(env: Omit<GateActionEnvelope, 'sig'> & { readonly sig?: string }): string {
    const { sig: _sig, ...unsigned } = env;
    return `${GATE_ACTION_SIGNING_TAG}\n${canonicalJson(unsigned)}`;
}

/** `sha256:<hex>` over the action's identity — the hash every approval, PE and receipt binds to. */
export function gateActionSha256(env: Pick<GateActionEnvelope,
    'gate' | 'action_class' | 'text' | 'fields' | 'agent' | 'approvers' | 'nonce' | 'iat' | 'exp'>): string {
    const subject = {
        gate: env.gate, action_class: env.action_class, text: env.text, fields: env.fields, agent: env.agent,
        approvers: env.approvers, nonce: env.nonce, iat: env.iat, exp: env.exp,
    };
    return `sha256:${bytesToHex(sha256(utf8ToBytes(canonicalJson(subject))))}`;
}

/** The EIP-191 message the person's wallet signs to answer a gate action. */
export function gateApprovalMessage(gate: string, actionSha256: string, requestId: string, decision: 'approved' | 'rejected'): string {
    return `${GATE_APPROVAL_SIGNING_TAG}\n${gate}\n${actionSha256}\n${requestId}\n${decision}`;
}

function verifyEd25519(message: string, sigB64url: string, key: RequesterJwk): boolean {
    if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string') return false;
    const sig = base64UrlToBytes(sigB64url);
    const pub = base64UrlToBytes(key.x);
    if (!sig || sig.length !== 64 || !pub || pub.length !== 32) return false;
    try {
        return ed25519.verify(sig, utf8ToBytes(message), pub, { zip215: false });
    } catch {
        return false;
    }
}

/**
 * Re-verify a gate-written request on the phone: the envelope's shape, the gate's signature under
 * its published key, the action hash against the relay's, the gate domain and the agent against
 * the request, and the window. Every failure is a named refusal; nothing unverified is shown.
 */
export async function verifyGateActionOnDevice(input: {
    readonly gateAction: unknown;
    readonly relayActionSha256: string;
    readonly relayGateDomain: string | null;
    readonly agentWalletId: string;
    readonly fetchRequesterKeys: FetchRequesterKeys;
    readonly nowSeconds?: number;
}): Promise<GateActionCheck> {
    const env = parseGateAction(input.gateAction);
    if (env === null) return { ok: false, reason: 'malformed' };
    let keys: readonly RequesterJwk[];
    try { keys = await input.fetchRequesterKeys(env.gate); } catch { return { ok: false, reason: 'requester_key_unreachable' }; }
    const key = keys.find((k) => isRecord(k) && k.kid === env.kid);
    if (!key) return { ok: false, reason: 'key_not_found' };
    if (!verifyEd25519(gateActionSigningString(env), env.sig, key)) return { ok: false, reason: 'bad_signature' };
    const actionSha256 = gateActionSha256(env);
    if (!ACTION_SHA256_RE.test(input.relayActionSha256) || actionSha256 !== input.relayActionSha256) {
        return { ok: false, reason: 'action_hash_mismatch' };
    }
    if (input.relayGateDomain !== null && input.relayGateDomain !== env.gate) return { ok: false, reason: 'gate_mismatch' };
    if (env.agent.wallet_id !== input.agentWalletId) return { ok: false, reason: 'agent_mismatch' };
    const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
    if (now >= env.exp) return { ok: false, reason: 'expired' };
    return { ok: true, envelope: env, actionSha256 };
}

/** What the phone signs and seals for one answer to a gate-written request. */
export interface GateApprovalAnswer {
    readonly message: string;
    readonly metadata: {
        readonly agent_wallet_id: string;
        readonly decision: 'approved' | 'rejected';
        readonly subject_pe_id: null;
        readonly subject_hash: string;
        readonly request_id: string;
        readonly gate_domain: string;
    };
}

/**
 * Build the EIP-191 message and the human_approval metadata for an answer. Approving requires the
 * phone's own verification to have passed, and binds the hash and domain the PHONE computed. A
 * request that did not verify can only be rejected; the rejection answers the relay's own record
 * of the request (its hash and domain), which is what the relay checks the signature against.
 */
/** Recompute sha256:<hex> of a plain-text approval description and compare to the relay-supplied anchor. */
export function verifyApprovalDescriptionDigest(description: string, expectedSha256: string): boolean {
    if (typeof description !== 'string' || typeof expectedSha256 !== 'string') return false;
    if (!ACTION_SHA256_RE.test(expectedSha256)) return false;
    const computed = `sha256:${bytesToHex(sha256(utf8ToBytes(description)))}`;
    return computed === expectedSha256.toLowerCase();
}

export function buildGateApprovalAnswer(input: {
    readonly requestId: string;
    readonly agentWalletId: string;
    readonly check: GateActionCheck | null;
    readonly relayActionSha256: string;
    readonly relayGateDomain: string | null;
    readonly decision: 'approved' | 'rejected';
}): GateApprovalAnswer {
    let gate: string;
    let actionSha256: string;
    if (input.check?.ok === true) {
        gate = input.check.envelope.gate;
        actionSha256 = input.check.actionSha256;
    } else {
        if (input.decision === 'approved') throw new Error('gate_action_not_verified');
        if (input.relayGateDomain === null || !DOMAIN_RE.test(input.relayGateDomain) || !ACTION_SHA256_RE.test(input.relayActionSha256)) {
            throw new Error('gate_action_malformed');
        }
        gate = input.relayGateDomain;
        actionSha256 = input.relayActionSha256;
    }
    return {
        message: gateApprovalMessage(gate, actionSha256, input.requestId, input.decision),
        metadata: {
            agent_wallet_id: input.agentWalletId,
            decision: input.decision,
            subject_pe_id: null,
            subject_hash: actionSha256,
            request_id: input.requestId,
            gate_domain: gate,
        },
    };
}
