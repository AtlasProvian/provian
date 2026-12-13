/**
 * GATE ACTION ENVELOPE — an approval request written by the gate, not the agent.
 *
 * A gate that wants a human to approve an action before it runs writes the action itself and signs
 * it with its domain key (the Ed25519 key it already publishes at
 * `https://<gate>/.well-known/provian-requester.json`). The agent only carries the envelope to the
 * relay. The relay verifies the domain signature, that the envelope names THIS agent, the window,
 * and the approver list; the phone re-verifies the domain signature itself and shows the gate's own
 * text and fields with the verified domain — never agent-written text.
 *
 * Wire shape:
 *   { v:1, kind:'provian-gate-action', gate, kid, action_class, text, fields,
 *     agent:{wallet_id, address}, approvers:{required:1|2, from:['linked_human'|'wallet:<id>',...]},
 *     nonce, iat, exp, sig }
 * Signing message: `provian-gate-action-v1\n` + canonicalJson(envelope without `sig`).
 * action_sha256 = `sha256:` + hex sha256(canonicalJson({gate, action_class, text, fields, agent,
 * approvers, nonce, iat, exp})) — the hash every approval, PE and receipt binds to, and the one the
 * gate recomputes from the action it is about to run.
 *
 * Unknown = block: every check fails closed to a named refusal, and an envelope carrying any key
 * outside the shape is refused.
 */
import crypto from 'crypto';
import { canonicalJson } from '../presentation/disclosure-request';
import type { FetchRequesterKeys, RequesterJwk } from '../presentation/challenge';

export const GATE_ACTION_KIND = 'provian-gate-action';
export const GATE_ACTION_VERSION = 1 as const;
export const GATE_ACTION_SIGNING_TAG = 'provian-gate-action-v1';
export const GATE_APPROVAL_SIGNING_TAG = 'provian-gate-approval-v1';

export const GATE_ACTION_TEXT_MAX = 2000;
export const GATE_ACTION_FIELDS_MAX = 32;
export const GATE_ACTION_FIELD_STRING_MAX = 512;
export const GATE_ACTION_APPROVERS_MAX = 4;
/** The longest window a gate may give an action (seconds). */
export const GATE_ACTION_MAX_WINDOW_SECONDS = 7 * 24 * 3600;
/** Clock skew tolerated on `iat` (an envelope issued slightly in the relay's future). */
export const GATE_ACTION_CLOCK_SKEW_SECONDS = 60;

const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const KID_RE = /^[A-Za-z0-9_.:-]{1,128}$/;
const ACTION_CLASS_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/;
const FIELD_KEY_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const FORBIDDEN_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype']);
const WALLET_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const APPROVER_WALLET_RE = /^wallet:([A-Za-z0-9_-]{1,128})$/;
const ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'v', 'kind', 'gate', 'kid', 'action_class', 'text', 'fields', 'agent', 'approvers', 'nonce', 'iat', 'exp', 'sig',
]);
export const ACTION_SHA256_RE = /^sha256:[0-9a-f]{64}$/;

export type GateActionFieldValue = string | number | boolean;
export type GateApproverRef = 'linked_human' | `wallet:${string}`;

export interface GateActionEnvelope {
  readonly v: typeof GATE_ACTION_VERSION;
  readonly kind: typeof GATE_ACTION_KIND;
  readonly gate: string;
  readonly kid: string;
  readonly action_class: string;
  readonly text: string;
  readonly fields: Readonly<Record<string, GateActionFieldValue>>;
  readonly agent: { readonly wallet_id: string; readonly address: string };
  readonly approvers: { readonly required: 1 | 2; readonly from: readonly GateApproverRef[] };
  readonly nonce: string;
  readonly iat: number;
  readonly exp: number;
  readonly sig: string;
}

export type GateActionRefusal =
  | 'malformed'
  | 'unsupported_version'
  | 'bad_gate'
  | 'bad_kid'
  | 'bad_action_class'
  | 'bad_text'
  | 'bad_fields'
  | 'bad_agent'
  | 'bad_approvers'
  | 'duplicate_approver'
  | 'bad_nonce'
  | 'bad_window'
  | 'not_yet_valid'
  | 'expired'
  | 'agent_mismatch'
  | 'requester_key_unreachable'
  | 'key_not_found'
  | 'bad_signature';

export type GateActionParse =
  | { readonly ok: true; readonly envelope: GateActionEnvelope }
  | { readonly ok: false; readonly reason: GateActionRefusal };

export type GateActionVerdict =
  | { readonly ok: true; readonly envelope: GateActionEnvelope; readonly action_sha256: string }
  | { readonly ok: false; readonly reason: GateActionRefusal };

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function hasOnlyKeys(o: Record<string, unknown>, allowed: readonly string[]): boolean {
  return Object.keys(o).every((k) => allowed.includes(k));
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

/**
 * Structural parse of an untrusted gate action (object or JSON string). No signature, agent or
 * clock check — {@link verifyGateAction} does those. Every field is re-built from its checked value.
 */
export function parseGateAction(raw: unknown): GateActionParse {
  let obj: unknown = raw;
  if (typeof raw === 'string') {
    try { obj = JSON.parse(raw); } catch { return { ok: false, reason: 'malformed' }; }
  }
  if (!isRecord(obj)) return { ok: false, reason: 'malformed' };
  for (const key of Object.keys(obj)) if (!ENVELOPE_KEYS.has(key)) return { ok: false, reason: 'malformed' };
  if (obj.kind !== GATE_ACTION_KIND) return { ok: false, reason: 'malformed' };
  if (obj.v !== GATE_ACTION_VERSION) return { ok: false, reason: 'unsupported_version' };
  if (typeof obj.gate !== 'string' || !DOMAIN_RE.test(obj.gate)) return { ok: false, reason: 'bad_gate' };
  if (typeof obj.kid !== 'string' || !KID_RE.test(obj.kid)) return { ok: false, reason: 'bad_kid' };
  if (typeof obj.action_class !== 'string' || !ACTION_CLASS_RE.test(obj.action_class)) return { ok: false, reason: 'bad_action_class' };
  if (typeof obj.text !== 'string' || obj.text.trim().length === 0 || obj.text.length > GATE_ACTION_TEXT_MAX) {
    return { ok: false, reason: 'bad_text' };
  }
  const fields = parseFields(obj.fields);
  if (fields === null) return { ok: false, reason: 'bad_fields' };

  const agent = obj.agent;
  if (!isRecord(agent) || !hasOnlyKeys(agent, ['wallet_id', 'address'])
    || typeof agent.wallet_id !== 'string' || !WALLET_ID_RE.test(agent.wallet_id)
    || typeof agent.address !== 'string' || !ADDRESS_RE.test(agent.address)) {
    return { ok: false, reason: 'bad_agent' };
  }

  const approvers = obj.approvers;
  if (!isRecord(approvers) || !hasOnlyKeys(approvers, ['required', 'from'])) return { ok: false, reason: 'bad_approvers' };
  const required = approvers.required;
  if (required !== 1 && required !== 2) return { ok: false, reason: 'bad_approvers' };
  const from = approvers.from;
  if (!Array.isArray(from) || from.length === 0 || from.length > GATE_ACTION_APPROVERS_MAX || from.length < required) {
    return { ok: false, reason: 'bad_approvers' };
  }
  const refs: GateApproverRef[] = [];
  for (const entry of from) {
    if (entry === 'linked_human') refs.push('linked_human');
    else if (typeof entry === 'string' && APPROVER_WALLET_RE.test(entry)) refs.push(entry as `wallet:${string}`);
    else return { ok: false, reason: 'bad_approvers' };
  }
  if (new Set(refs).size !== refs.length) return { ok: false, reason: 'duplicate_approver' };

  if (typeof obj.nonce !== 'string' || !NONCE_RE.test(obj.nonce)) return { ok: false, reason: 'bad_nonce' };
  const iat = obj.iat;
  const exp = obj.exp;
  if (typeof iat !== 'number' || typeof exp !== 'number' || !Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)
    || iat <= 0 || exp <= iat || exp - iat > GATE_ACTION_MAX_WINDOW_SECONDS) {
    return { ok: false, reason: 'bad_window' };
  }
  if (typeof obj.sig !== 'string' || !BASE64URL_RE.test(obj.sig)) return { ok: false, reason: 'bad_signature' };

  return {
    ok: true,
    envelope: {
      v: GATE_ACTION_VERSION,
      kind: GATE_ACTION_KIND,
      gate: obj.gate,
      kid: obj.kid,
      action_class: obj.action_class,
      text: obj.text,
      fields,
      agent: { wallet_id: agent.wallet_id, address: agent.address },
      approvers: { required, from: refs },
      nonce: obj.nonce,
      iat,
      exp,
      sig: obj.sig,
    },
  };
}

/** The exact bytes the gate signs: the tag line, then the canonical envelope without `sig`. */
export function gateActionSigningString(env: Omit<GateActionEnvelope, 'sig'> & { readonly sig?: string }): string {
  const { sig: _sig, ...unsigned } = env;
  return `${GATE_ACTION_SIGNING_TAG}\n${canonicalJson(unsigned)}`;
}

/** `sha256:<hex>` over the action's identity — the hash approvals, PEs and receipts bind to. */
export function gateActionSha256(env: Pick<GateActionEnvelope,
  'gate' | 'action_class' | 'text' | 'fields' | 'agent' | 'approvers' | 'nonce' | 'iat' | 'exp'>): string {
  const subject = {
    gate: env.gate,
    action_class: env.action_class,
    text: env.text,
    fields: env.fields,
    agent: env.agent,
    approvers: env.approvers,
    nonce: env.nonce,
    iat: env.iat,
    exp: env.exp,
  };
  return `sha256:${crypto.createHash('sha256').update(canonicalJson(subject), 'utf8').digest('hex')}`;
}

/** The EIP-191 message an approver's wallet signs to answer a gate action. */
export function gateApprovalMessage(input: {
  readonly gate: string;
  readonly actionSha256: string;
  readonly requestId: string;
  readonly decision: 'approved' | 'rejected';
}): string {
  return `${GATE_APPROVAL_SIGNING_TAG}\n${input.gate}\n${input.actionSha256}\n${input.requestId}\n${input.decision}`;
}

function verifyEd25519(message: string, sigB64url: string, key: RequesterJwk): boolean {
  if (!BASE64URL_RE.test(sigB64url)) return false;
  if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string') return false;
  const sig = Buffer.from(sigB64url, 'base64url');
  if (sig.length !== 64) return false;
  try {
    const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' });
    return crypto.verify(null, Buffer.from(message, 'utf8'), pub, sig);
  } catch {
    return false;
  }
}

/**
 * Full verification of a gate action carried by an agent: structure, the window against the clock,
 * that it names THIS agent (wallet id and address), and the domain signature under the gate's
 * published key. The signature is checked before the clock and agent so a forged envelope is always
 * `bad_signature`, never a hint about which field was wrong.
 */
export async function verifyGateAction(
  raw: unknown,
  opts: {
    readonly fetchRequesterKeys: FetchRequesterKeys;
    readonly agentWalletId: string;
    readonly agentAddress: string;
    readonly nowSeconds: number;
  },
): Promise<GateActionVerdict> {
  const parsed = parseGateAction(raw);
  if (!parsed.ok) return parsed;
  const env = parsed.envelope;

  let keys: readonly RequesterJwk[];
  try { keys = await opts.fetchRequesterKeys(env.gate); } catch { return { ok: false, reason: 'requester_key_unreachable' }; }
  const key = keys.find((k) => isRecord(k) && k.kid === env.kid);
  if (!key) return { ok: false, reason: 'key_not_found' };
  if (!verifyEd25519(gateActionSigningString(env), env.sig, key)) return { ok: false, reason: 'bad_signature' };

  if (env.iat > opts.nowSeconds + GATE_ACTION_CLOCK_SKEW_SECONDS) return { ok: false, reason: 'not_yet_valid' };
  if (opts.nowSeconds >= env.exp) return { ok: false, reason: 'expired' };
  if (env.agent.wallet_id !== opts.agentWalletId
    || env.agent.address.toLowerCase() !== opts.agentAddress.toLowerCase()) {
    return { ok: false, reason: 'agent_mismatch' };
  }
  return { ok: true, envelope: env, action_sha256: gateActionSha256(env) };
}

/** Sign a gate action with a domain's Ed25519 private key (the reference gate's half; tests use it). */
export function signGateAction(
  fields: Omit<GateActionEnvelope, 'sig' | 'v' | 'kind'>,
  privateKey: crypto.KeyObject,
): GateActionEnvelope {
  const unsigned: Omit<GateActionEnvelope, 'sig'> = { v: GATE_ACTION_VERSION, kind: GATE_ACTION_KIND, ...fields };
  const sig = crypto.sign(null, Buffer.from(gateActionSigningString(unsigned), 'utf8'), privateKey).toString('base64url');
  return { ...unsigned, sig };
}

/** The wallet id named by a `wallet:<id>` approver ref, or null for `linked_human`. */
export function approverWalletIdOfRef(ref: GateApproverRef): string | null {
  const m = APPROVER_WALLET_RE.exec(ref);
  return m ? m[1] : null;
}
