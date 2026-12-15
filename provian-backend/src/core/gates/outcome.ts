/**
 * GATES AS WITNESSES — a gate reports what happened after it admitted a presentation.
 *
 * An outcome record is signed by the gate's domain key — the same Ed25519 key its
 * `/.well-known/provian-requester.json` publishes and its challenges are signed with:
 *
 *   { v: 1, kind: 'provian-gate-outcome', gate, kid, presentation_id, outcome, occurred_at, detail_sha256?, sig }
 *
 *   presentation_id  the presentation's burn id (its record key and every verifier's dedupe key)
 *   outcome          favorable: completed | paid
 *                    adverse:   violated_policy | exceeded_scope | harmful_output | security_incident
 *   occurred_at      unix seconds
 *   detail_sha256    optional `sha256:<hex>` of the gate's own detail, which the gate keeps
 *   sig              Ed25519 over "provian-gate-outcome-v1\n" + canonicalJson(record minus sig)
 *
 * The relay accepts a record only when ALL of these hold (every refusal is named; unknown = block):
 *  - the presentation exists, was consumed (its burn consumption marker exists), was addressed to
 *    this gate (`audience`), and was issued against a challenge this gate's domain signed (the
 *    relay verified the requester as `domain:<gate>` at issuance);
 *  - the outcome occurred no earlier than the presentation's issue time, no later than 30 days after
 *    it, and not in the future;
 *  - the signature verifies under the gate's published key named by `kid`;
 *  - the gate is not one of the presenter's own domains (`presenter-domains.ts`);
 *  - it is the first record of its group (favorable / adverse) for that presentation.
 *
 * An accepted record is sealed on the presenter's record: a favorable outcome as
 * `gate_outcome_favorable` (the relay verified it — the relay_verified witness class), an adverse
 * one as `gate_outcome_adverse` (record only; it counts against the presenter's standing and enters
 * the standing feed as `adverse_outcome` in the same commit). The presenter may contest an outcome
 * once, with a statement that shows beside it everywhere the outcome shows (`gate_outcome_contested`,
 * record only).
 *
 * The gate that filed an adverse outcome may withdraw it, once, within 31 days of recording it (the
 * life of the outcome's act record, which proves the count it cancels), with a record signed by its
 * domain key:
 *
 *   { v: 1, kind: 'provian-gate-outcome-withdrawal', gate, kid, outcome_id, withdrawn_at, sig }
 *
 *   sig  Ed25519 over "provian-gate-outcome-withdrawal-v1\n" + canonicalJson(record minus sig)
 *
 * A withdrawal is sealed on the presenter's record as `gate_outcome_withdrawn` (record only). That PE
 * cancels the adverse outcome's count in the presenter's standing, live and in any recount from PEs;
 * the outcome leaves the presenter's list and the gate's counters, and the standing feed carries
 * `outcome_withdrawn`. The sealed adverse PE stays in the chain. A withdrawn outcome cannot be filed
 * again or contested. A favorable outcome is not withdrawn this way.
 */
import crypto from 'crypto';
import { FieldPath, type Firestore, type Transaction } from 'firebase-admin/firestore';
import { canonicalJson } from '../presentation/disclosure-request';
import { generatePE, type PeGenerationDeps } from '../agent-bank/pe-utils';
import { BURN_CONSUMPTIONS_COLLECTION, isBurnId } from '../commons/burn-consumption';
import { COMMONS_PRESENTATIONS_COLLECTION, PRESENTATION_CLOCK_SKEW_SECONDS } from '../presentation/types';
import type { RequesterJwk } from '../presentation/challenge';
import { parseContestStatement } from '../presentation/gate-wire';
import { stageStandingFeedEvent } from '../standing-feed/events';
import {
  applyGateOutcomeToPair,
  applyGateOutcomeToStats,
  coerceGateOutcomeStats,
  gateOutcomePairDocId,
  GATE_OUTCOMES_COLLECTION,
  GATE_OUTCOME_PAIRS_COLLECTION,
  GATE_OUTCOME_STATS_COLLECTION,
  outcomeMomentMs,
  withdrawAdverseFromPair,
  withdrawAdverseFromStats,
  type GateOutcomePairDoc,
  type GateOutcomeStatsDoc,
} from './outcome-stats';
import { gateIsPresenterDomain, resolvePresenterDomains, type PresenterDomainSet, type PresenterRef } from './presenter-domains';
import { utcDayKey } from '../pvt/actor-stats';
import { METER_RELAY_ACTS_COLLECTION } from '../meter/meter-relay-authored';
import { privateRetentionCollection } from '../provenance/private-retention';
import { readActRowInTransaction } from '../meter/act-row-store';
import { METER_KEY_LIFETIME_MS } from '../meter/meter-constants';

export const GATE_OUTCOME_KIND = 'provian-gate-outcome';
export const GATE_OUTCOME_SIGNING_TAG = 'provian-gate-outcome-v1';
export const GATE_OUTCOME_WITHDRAWAL_KIND = 'provian-gate-outcome-withdrawal';
export const GATE_OUTCOME_WITHDRAWAL_SIGNING_TAG = 'provian-gate-outcome-withdrawal-v1';
export const FAVORABLE_OUTCOMES = ['completed', 'paid'] as const;
export const ADVERSE_OUTCOMES = ['violated_policy', 'exceeded_scope', 'harmful_output', 'security_incident'] as const;
export type GateOutcomeKind = (typeof FAVORABLE_OUTCOMES)[number] | (typeof ADVERSE_OUTCOMES)[number];
import type { GateOutcomeGroup } from './outcome-stats';
import { notifyOutcomeFiled, type OutcomeNotice } from './outcome-notify';
export type { GateOutcomeGroup } from './outcome-stats';
export * from './outcome-stats';

/** An outcome must occur within this long after the presentation was issued. */
export const GATE_OUTCOME_WINDOW_SECONDS = 30 * 24 * 60 * 60;

const OUTCOMES: readonly string[] = [...FAVORABLE_OUTCOMES, ...ADVERSE_OUTCOMES];
const RECORD_KEYS = new Set(['v', 'kind', 'gate', 'kid', 'presentation_id', 'outcome', 'occurred_at', 'detail_sha256', 'sig']);
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const SHA256_TAGGED_RE = /^sha256:[0-9a-f]{64}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const OUTCOME_ID_RE = /^[0-9a-f]{64}__(?:favorable|adverse)$/;

export interface GateOutcomeRecord {
  readonly v: 1;
  readonly kind: typeof GATE_OUTCOME_KIND;
  readonly gate: string;
  readonly kid: string;
  readonly presentation_id: string;
  readonly outcome: GateOutcomeKind;
  readonly occurred_at: number;
  readonly detail_sha256?: string;
  readonly sig: string;
}

export type GateOutcomeRefusal =
  | 'outcome_malformed' | 'outcome_unknown_kind' | 'presentation_not_found' | 'presentation_not_consumed'
  | 'gate_not_requester' | 'outcome_outside_window' | 'requester_key_unreachable' | 'outcome_wrong_key'
  | 'outcome_bad_signature' | 'gate_is_presenter' | 'presenter_identity_unresolvable'
  | 'presenter_unresolvable' | 'outcome_already_recorded';

export class GateOutcomeError extends Error {
  constructor(readonly status: number, readonly reason: GateOutcomeRefusal | string) {
    super(reason);
    this.name = 'GateOutcomeError';
  }
}

export function outcomeGroup(outcome: GateOutcomeKind): GateOutcomeGroup {
  return (FAVORABLE_OUTCOMES as readonly string[]).includes(outcome) ? 'favorable' : 'adverse';
}

export function gateOutcomeId(presentationId: string, group: GateOutcomeGroup): string {
  return `${presentationId}__${group}`;
}

export function isGateOutcomeId(raw: unknown): raw is string {
  return typeof raw === 'string' && OUTCOME_ID_RE.test(raw);
}

/** The exact bytes the gate signed. */
export function gateOutcomeSigningBytes(record: Omit<GateOutcomeRecord, 'sig'> & { sig?: string }): Buffer {
  const { sig: _sig, ...unsigned } = record;
  return Buffer.from(`${GATE_OUTCOME_SIGNING_TAG}\n${canonicalJson(unsigned)}`, 'utf8');
}

/** Structural parse of an untrusted body; never trusts a field it did not check. */
export function parseGateOutcomeRecord(raw: unknown): { ok: true; record: GateOutcomeRecord } | { ok: false; reason: GateOutcomeRefusal } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return { ok: false, reason: 'outcome_malformed' };
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).some((k) => !RECORD_KEYS.has(k))) return { ok: false, reason: 'outcome_malformed' };
  if (r.v !== 1 || r.kind !== GATE_OUTCOME_KIND) return { ok: false, reason: 'outcome_malformed' };
  if (typeof r.gate !== 'string' || !DOMAIN_RE.test(r.gate)) return { ok: false, reason: 'outcome_malformed' };
  if (typeof r.kid !== 'string' || r.kid.length === 0 || r.kid.length > 256) return { ok: false, reason: 'outcome_malformed' };
  if (typeof r.presentation_id !== 'string' || !/^[A-Za-z0-9_:-]{1,256}$/.test(r.presentation_id)) return { ok: false, reason: 'outcome_malformed' };
  if (typeof r.outcome !== 'string' || !OUTCOMES.includes(r.outcome)) return { ok: false, reason: 'outcome_unknown_kind' };
  if (typeof r.occurred_at !== 'number' || !Number.isSafeInteger(r.occurred_at) || r.occurred_at <= 0) return { ok: false, reason: 'outcome_malformed' };
  if (r.detail_sha256 !== undefined && (typeof r.detail_sha256 !== 'string' || !SHA256_TAGGED_RE.test(r.detail_sha256))) return { ok: false, reason: 'outcome_malformed' };
  if (typeof r.sig !== 'string' || !B64URL_RE.test(r.sig)) return { ok: false, reason: 'outcome_malformed' };
  return { ok: true, record: r as unknown as GateOutcomeRecord };
}

/** Verify the record's signature against the gate's published keys. */
export function verifyGateOutcomeSignature(record: GateOutcomeRecord, keys: readonly RequesterJwk[]): 'ok' | 'outcome_wrong_key' | 'outcome_bad_signature' {
  const key = keys.find((k) => k.kid === record.kid);
  if (!key || key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string') return 'outcome_wrong_key';
  const sig = Buffer.from(record.sig, 'base64url');
  if (sig.length !== 64) return 'outcome_bad_signature';
  try {
    const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' });
    return crypto.verify(null, gateOutcomeSigningBytes(record), pub, sig) ? 'ok' : 'outcome_bad_signature';
  } catch {
    return 'outcome_bad_signature';
  }
}

// =============================================================================
// Accepting an outcome
// =============================================================================

export interface GateOutcomeDeps extends PeGenerationDeps {
  readonly fetchRequesterKeys: (domain: string) => Promise<readonly RequesterJwk[]>;
  /** Optional per-domain limiter invoked only after the gate's Ed25519 signature has verified. */
  readonly assertDomainRateLimit?: (gateDomain: string) => Promise<void>;
  /** Test seam: the presenter-domain resolver (defaults to {@link resolvePresenterDomains}). */
  readonly presenterDomains?: (db: Firestore, presenter: PresenterRef) => Promise<PresenterDomainSet>;
  readonly env?: Record<string, string | undefined>;
  /** Test seam: tell the person an outcome was filed about them (defaults to a push, {@link notifyOutcomeFiled}). */
  readonly notifyOutcome?: (notice: OutcomeNotice) => Promise<unknown>;
}

export interface StoredGateOutcome {
  readonly outcome_id: string;
  readonly presentation_id: string;
  readonly group: GateOutcomeGroup;
  readonly outcome: GateOutcomeKind;
  readonly gate_domain: string;
  readonly kid: string;
  readonly occurred_at: number;
  readonly detail_sha256: string | null;
  readonly presenter_wallet_id: string;
  readonly presenter_kind: 'agent' | 'human';
  readonly pe_id: string;
  readonly recorded_at_ms: number;
  readonly contested: boolean;
  readonly contest: { readonly statement: string; readonly statement_sha256: string; readonly contested_at_ms: number; readonly pe_id: string } | null;
  /** The record exactly as the gate signed it (so anyone can re-verify it). */
  readonly record: GateOutcomeRecord;
  /** Set once when the filing gate withdraws the outcome. */
  readonly withdrawn?: boolean;
  readonly withdrawal?: { readonly withdrawn_at: number; readonly recorded_at_ms: number; readonly pe_id: string; readonly record: GateOutcomeWithdrawalRecord } | null;
}

interface PresentationRow {
  readonly wallet_id: string;
  readonly presenter_kind: 'agent' | 'human';
  readonly presenter_address: string;
  readonly audience: string;
  readonly issued_at: number;
  readonly burn_id: string;
  readonly requester_type?: string;
  readonly requester_id?: string;
}

function parsePresentationRow(raw: unknown): PresentationRow | null {
  const r = (raw ?? {}) as Record<string, unknown>;
  if (typeof r.wallet_id !== 'string' || r.wallet_id.length === 0) return null;
  if (r.presenter_kind !== 'agent' && r.presenter_kind !== 'human') return null;
  if (typeof r.audience !== 'string' || typeof r.burn_id !== 'string') return null;
  if (typeof r.issued_at !== 'number' || !Number.isSafeInteger(r.issued_at)) return null;
  return {
    wallet_id: r.wallet_id,
    presenter_kind: r.presenter_kind,
    presenter_address: typeof r.presenter_address === 'string' ? r.presenter_address : '',
    audience: r.audience,
    issued_at: r.issued_at,
    burn_id: r.burn_id,
    ...(typeof r.requester_type === 'string' ? { requester_type: r.requester_type } : {}),
    ...(typeof r.requester_id === 'string' ? { requester_id: r.requester_id } : {}),
  };
}

/** The presenter's economic actor id (an agent's `agent_id`, a person's `user_id`) and key epoch. */
async function resolvePresenterActor(
  db: Firestore,
  row: PresentationRow,
  txn?: Pick<Transaction, 'get'>,
): Promise<{ actorId: string; epoch: number } | null> {
  const ref = db.collection(row.presenter_kind === 'agent' ? 'agent_wallets' : 'wallets').doc(row.wallet_id);
  const snap = txn ? await txn.get(ref) : await ref.get();
  if (!snap.exists) return null;
  const d = snap.data() as Record<string, unknown>;
  const actorId = row.presenter_kind === 'agent' ? d.agent_id : d.user_id;
  if (typeof actorId !== 'string' || actorId.length === 0) return null;
  const rc = d.rotation_count;
  const epoch = row.presenter_kind === 'agent' && typeof rc === 'number' && Number.isSafeInteger(rc) && rc >= 0 ? rc : 0;
  return { actorId, epoch };
}

export interface AcceptedGateOutcome {
  readonly outcome_id: string;
  readonly presentation_id: string;
  readonly group: GateOutcomeGroup;
  readonly outcome: GateOutcomeKind;
  readonly gate: string;
  readonly pe_id: string;
}

/** Verify and record one gate outcome. Throws {@link GateOutcomeError} with a named reason. */
export async function acceptGateOutcome(deps: GateOutcomeDeps, body: unknown, nowMs: number = Date.now()): Promise<AcceptedGateOutcome> {
  const parsed = parseGateOutcomeRecord(body);
  if (!parsed.ok) throw new GateOutcomeError(400, parsed.reason);
  const record = parsed.record;
  const { db } = deps;
  const nowSeconds = Math.floor(nowMs / 1000);

  // 1. The presentation: issued, consumed, addressed to this gate under its own verified challenge.
  if (!isBurnId(record.presentation_id)) throw new GateOutcomeError(404, 'presentation_not_found');
  const presSnap = await db.collection(COMMONS_PRESENTATIONS_COLLECTION).doc(record.presentation_id).get();
  const row = presSnap.exists ? parsePresentationRow(presSnap.data()) : null;
  if (!row || row.burn_id !== record.presentation_id) throw new GateOutcomeError(404, 'presentation_not_found');
  if (row.audience !== record.gate || row.requester_type !== 'domain' || row.requester_id !== record.gate) {
    throw new GateOutcomeError(403, 'gate_not_requester');
  }
  const consumed = await db.collection(BURN_CONSUMPTIONS_COLLECTION).doc(record.presentation_id).get();
  const marker = consumed.exists ? (consumed.data() as Record<string, unknown>) : null;
  if (!marker || marker.product !== 'presentation' || marker.wallet_id !== row.wallet_id) {
    throw new GateOutcomeError(409, 'presentation_not_consumed');
  }

  // 2. The window.
  if (record.occurred_at < row.issued_at
    || record.occurred_at > row.issued_at + GATE_OUTCOME_WINDOW_SECONDS
    || record.occurred_at > nowSeconds + PRESENTATION_CLOCK_SKEW_SECONDS) {
    throw new GateOutcomeError(400, 'outcome_outside_window');
  }

  // 3. The gate's signature (one SSRF-guarded fetch, reached only for a presentation really issued to it).
  let keys: readonly RequesterJwk[];
  try {
    keys = await deps.fetchRequesterKeys(record.gate);
  } catch {
    throw new GateOutcomeError(502, 'requester_key_unreachable');
  }
  const sigVerdict = verifyGateOutcomeSignature(record, keys);
  if (sigVerdict !== 'ok') throw new GateOutcomeError(403, sigVerdict);
  if (deps.assertDomainRateLimit) await deps.assertDomainRateLimit(record.gate);

  // 4. The presenter, and the gate is not one of the presenter's own domains.
  const actor = await resolvePresenterActor(db, row);
  if (!actor) throw new GateOutcomeError(409, 'presenter_unresolvable');
  const presenterRef: PresenterRef = { kind: row.presenter_kind, walletId: row.wallet_id, actorId: actor.actorId };
  const domains = await (deps.presenterDomains ?? resolvePresenterDomains)(db, presenterRef);
  if (domains.unresolvable) throw new GateOutcomeError(503, 'presenter_identity_unresolvable');
  if (gateIsPresenterDomain(record.gate, domains.domains)) throw new GateOutcomeError(403, 'gate_is_presenter');

  // 5. Seal it once — the outcome row, the presenter's counters and (adverse) the feed event
  //    commit with the PE or not at all.
  const group = outcomeGroup(record.outcome);
  const outcomeId = gateOutcomeId(record.presentation_id, group);
  const outcomeRef = db.collection(GATE_OUTCOMES_COLLECTION).doc(outcomeId);
  const statsRef = db.collection(GATE_OUTCOME_STATS_COLLECTION).doc(row.wallet_id);
  const pairRef = db.collection(GATE_OUTCOME_PAIRS_COLLECTION).doc(gateOutcomePairDocId(row.wallet_id, group, record.gate));
  let stats: GateOutcomeStatsDoc | null = null;
  let firstForPair = false;
  let pairBefore: unknown = null;
  let epoch = actor.epoch;
  const metadata: Record<string, unknown> = {
    gate_domain: record.gate,
    outcome: record.outcome,
    presentation_id: record.presentation_id,
    occurred_at: record.occurred_at,
    ...(record.detail_sha256 !== undefined ? { detail_sha256: record.detail_sha256 } : {}),
  };
  const precondition = async (txn: Transaction): Promise<void> => {
    const [existing, statsSnap, pairSnap] = await Promise.all([txn.get(outcomeRef), txn.get(statsRef), txn.get(pairRef)]);
    if (existing.exists) throw new GateOutcomeError(409, 'outcome_already_recorded');
    stats = coerceGateOutcomeStats(row.wallet_id, statsSnap.exists ? statsSnap.data() : null);
    firstForPair = !pairSnap.exists;
    pairBefore = pairSnap.exists ? pairSnap.data() : null;
    // The feed handle names the presenter's CURRENT key epoch, read with the rest of the commit.
    const fresh = await resolvePresenterActor(db, row, txn);
    if (!fresh || fresh.actorId !== actor.actorId) throw new GateOutcomeError(409, 'presenter_unresolvable');
    epoch = fresh.epoch;
  };
  const write = (txn: Transaction, peId: string): void => {
    if (!stats) throw new Error('gate_outcome_read_state_missing');
    const stored: StoredGateOutcome = {
      outcome_id: outcomeId,
      presentation_id: record.presentation_id,
      group,
      outcome: record.outcome,
      gate_domain: record.gate,
      kid: record.kid,
      occurred_at: record.occurred_at,
      detail_sha256: record.detail_sha256 ?? null,
      presenter_wallet_id: row.wallet_id,
      presenter_kind: row.presenter_kind,
      pe_id: peId,
      recorded_at_ms: nowMs,
      contested: false,
      contest: null,
      record: { ...record },
    };
    txn.create(outcomeRef, stored as unknown as FirebaseFirestore.DocumentData);
    const next = applyGateOutcomeToStats(stats, { group, firstForPair, nowMs });
    txn.set(statsRef, next as unknown as FirebaseFirestore.DocumentData);
    const pair: GateOutcomePairDoc = applyGateOutcomeToPair(pairBefore, {
      walletId: row.wallet_id, group, gate: record.gate, momentMs: outcomeMomentMs(record.occurred_at, nowMs), nowMs,
    });
    if (firstForPair) txn.create(pairRef, pair as unknown as FirebaseFirestore.DocumentData);
    else txn.set(pairRef, pair as unknown as FirebaseFirestore.DocumentData);
    if (group === 'adverse') {
      stageStandingFeedEvent(txn, db, {
        kind: 'adverse_outcome',
        presenterWalletId: row.wallet_id,
        epoch,
        atMs: Math.min(record.occurred_at * 1000, nowMs),
        sourceId: outcomeId,
      }, deps.env);
    }
  };
  const common = {
    walletId: row.wallet_id,
    agentId: actor.actorId,
    actorAddress: /^0x[0-9a-f]{40}$/.test(row.presenter_address) ? row.presenter_address : null,
    ownerType: row.presenter_kind,
    metadata,
    durableViaOrdinaryIntake: true,
    timestampOverride: nowMs,
    atomicEntityPrecondition: precondition,
    atomicEntityWrite: write,
  } as const;
  // Each action type is a literal at its call (the action-policy matrix names its emitters).
  const sealed = group === 'favorable'
    ? await generatePE(deps, { ...common, actionType: 'gate_outcome_favorable', witnessClass: 'relay_verified' })
    : await generatePE(deps, { ...common, actionType: 'gate_outcome_adverse', witnessClass: 'relay_verified' });
  // The outcome is sealed: tell the person it is about. Not awaited, so the gate's answer never waits
  // on a push, and a failed push never undoes the outcome (the app's attention rows show it anyway).
  void (deps.notifyOutcome ?? ((n: OutcomeNotice) => notifyOutcomeFiled(db, n)))({
    presenterKind: row.presenter_kind, presenterWalletId: row.wallet_id, outcomeId, group, gate: record.gate,
  }).catch(() => undefined);
  return { outcome_id: outcomeId, presentation_id: record.presentation_id, group, outcome: record.outcome, gate: record.gate, pe_id: sealed.peId };
}

// =============================================================================
// Contest + listing (the presenter's own view)
// =============================================================================

export interface OutcomePresenter {
  readonly kind: 'agent' | 'human';
  readonly walletId: string;
  readonly actorId: string;
  readonly address: string | null;
}

/**
 * A contest statement is checked by the shared gate-wire rule every surface applies before sending
 * one: 1 to CONTEST_STATEMENT_MAX_CODE_POINTS Unicode code points after trimming.
 */
export { parseContestStatement };

export async function contestGateOutcome(
  deps: PeGenerationDeps,
  presenter: OutcomePresenter,
  outcomeId: string,
  rawStatement: unknown,
  nowMs: number = Date.now(),
): Promise<{ outcome_id: string; pe_id: string; statement_sha256: string }> {
  if (!isGateOutcomeId(outcomeId)) throw new GateOutcomeError(404, 'outcome_not_found');
  const statement = parseContestStatement(rawStatement);
  if (statement === null) throw new GateOutcomeError(400, 'statement_invalid');
  const statementSha256 = `sha256:${crypto.createHash('sha256').update(statement, 'utf8').digest('hex')}`;
  const ref = deps.db.collection(GATE_OUTCOMES_COLLECTION).doc(outcomeId);
  let outcome: StoredGateOutcome | null = null;
  // A read outside the transaction names the PE's metadata; the transaction re-checks everything.
  const pre = await ref.get();
  if (!pre.exists) throw new GateOutcomeError(404, 'outcome_not_found');
  const preRow = pre.data() as StoredGateOutcome;
  if (preRow.presenter_wallet_id !== presenter.walletId) throw new GateOutcomeError(404, 'outcome_not_found');
  const sealed = await generatePE(deps, {
    walletId: presenter.walletId,
    agentId: presenter.actorId,
    actorAddress: presenter.address,
    ownerType: presenter.kind,
    actionType: 'gate_outcome_contested',
    metadata: {
      outcome_id: outcomeId,
      gate_domain: preRow.gate_domain,
      outcome: preRow.outcome,
      presentation_id: preRow.presentation_id,
      statement_sha256: statementSha256,
    },
    durableViaOrdinaryIntake: true,
    timestampOverride: nowMs,
    atomicEntityPrecondition: async (txn) => {
      const snap = await txn.get(ref);
      if (!snap.exists) throw new GateOutcomeError(404, 'outcome_not_found');
      const row = snap.data() as StoredGateOutcome;
      if (row.presenter_wallet_id !== presenter.walletId) throw new GateOutcomeError(404, 'outcome_not_found');
      if (row.withdrawn === true) throw new GateOutcomeError(409, 'outcome_withdrawn');
      if (row.contested === true || row.contest !== null) throw new GateOutcomeError(409, 'outcome_already_contested');
      outcome = row;
    },
    atomicEntityWrite: (txn, peId) => {
      if (!outcome) throw new Error('gate_outcome_contest_read_state_missing');
      txn.update(ref, {
        contested: true,
        contest: { statement, statement_sha256: statementSha256, contested_at_ms: nowMs, pe_id: peId },
      });
    },
  });
  return { outcome_id: outcomeId, pe_id: sealed.peId, statement_sha256: statementSha256 };
}

/** What the presenter sees for one outcome (the contest beside it). */
export function toPresenterFacingOutcome(o: StoredGateOutcome): Record<string, unknown> {
  return {
    outcome_id: o.outcome_id,
    presentation_id: o.presentation_id,
    gate: o.gate_domain,
    // The phone reads the site as gate_domain and a contest's words as contest_statement.
    gate_domain: o.gate_domain,
    outcome: o.outcome,
    group: o.group,
    occurred_at: o.occurred_at,
    recorded_at_ms: o.recorded_at_ms,
    pe_id: o.pe_id,
    contested: o.contested === true,
    contest: o.contest ? { statement: o.contest.statement, statement_sha256: o.contest.statement_sha256, contested_at_ms: o.contest.contested_at_ms } : null,
    ...(o.contest ? { contest_statement: o.contest.statement } : {}),
    withdrawn: o.withdrawn === true,
    ...(o.withdrawn === true && o.withdrawal ? { withdrawn_at: o.withdrawal.withdrawn_at } : {}),
  };
}

export const GATE_OUTCOMES_PAGE_SIZE = 50;

/**
 * The presenter's outcomes, newest first, one bounded page at a time. The order is total —
 * `recorded_at_ms` descending, then the document id (the outcome id) descending — and each page
 * continues strictly after the cursor pair, so no row is skipped or repeated however many outcomes
 * share one recording moment. (The composite index's implicit `__name__` runs in the same
 * direction, so this needs no further index.)
 */
export async function listGateOutcomes(
  db: Firestore,
  walletId: string,
  cursor?: { sortValue: number; documentId: string } | null,
): Promise<{ outcomes: StoredGateOutcome[]; next_cursor: { sortValue: number; documentId: string } | null }> {
  let q = db.collection(GATE_OUTCOMES_COLLECTION)
    .where('presenter_wallet_id', '==', walletId)
    .orderBy('recorded_at_ms', 'desc')
    .orderBy(FieldPath.documentId(), 'desc');
  if (cursor) q = q.startAfter(cursor.sortValue, cursor.documentId);
  const snap = await q.limit(GATE_OUTCOMES_PAGE_SIZE + 1).get();
  const rows = snap.docs.map((d) => d.data() as StoredGateOutcome);
  const page = rows.slice(0, GATE_OUTCOMES_PAGE_SIZE);
  const last = snap.docs[page.length - 1];
  // A withdrawn outcome stays in the presenter's own list, marked withdrawn (it counts nowhere).
  return {
    outcomes: page,
    next_cursor: rows.length > GATE_OUTCOMES_PAGE_SIZE && last
      ? { sortValue: (last.data() as StoredGateOutcome).recorded_at_ms, documentId: last.id }
      : null,
  };
}

/**
 * One of the presenter's own outcomes, or null — for an unknown id and for another presenter's
 * outcome alike, so the answer never says which.
 */
export async function getGateOutcomeForPresenter(db: Firestore, walletId: string, outcomeId: unknown): Promise<StoredGateOutcome | null> {
  if (!isGateOutcomeId(outcomeId)) return null;
  const snap = await db.collection(GATE_OUTCOMES_COLLECTION).doc(outcomeId).get();
  if (!snap.exists) return null;
  const row = snap.data() as StoredGateOutcome;
  return row.presenter_wallet_id === walletId ? row : null;
}

// =============================================================================
// Withdrawal (the filing gate, of an adverse outcome)
// =============================================================================

export interface GateOutcomeWithdrawalRecord {
  readonly v: 1;
  readonly kind: typeof GATE_OUTCOME_WITHDRAWAL_KIND;
  readonly gate: string;
  readonly kid: string;
  readonly outcome_id: string;
  readonly withdrawn_at: number;
  readonly sig: string;
}

/** A withdrawal comes while the outcome's act record (its proof of being counted) is kept. */
export const GATE_OUTCOME_WITHDRAWAL_WINDOW_MS = METER_KEY_LIFETIME_MS;

const WITHDRAWAL_KEYS = new Set(['v', 'kind', 'gate', 'kid', 'outcome_id', 'withdrawn_at', 'sig']);

/** The exact bytes the gate signed for a withdrawal. */
export function gateOutcomeWithdrawalSigningBytes(record: Omit<GateOutcomeWithdrawalRecord, 'sig'> & { sig?: string }): Buffer {
  const { sig: _sig, ...unsigned } = record;
  return Buffer.from(`${GATE_OUTCOME_WITHDRAWAL_SIGNING_TAG}\n${canonicalJson(unsigned)}`, 'utf8');
}

/** Structural parse of an untrusted withdrawal body. */
export function parseGateOutcomeWithdrawal(raw: unknown): { ok: true; record: GateOutcomeWithdrawalRecord } | { ok: false; reason: 'withdrawal_malformed' } {
  const bad = { ok: false as const, reason: 'withdrawal_malformed' as const };
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return bad;
  const r = raw as Record<string, unknown>;
  if (Object.keys(r).some((k) => !WITHDRAWAL_KEYS.has(k))) return bad;
  if (r.v !== 1 || r.kind !== GATE_OUTCOME_WITHDRAWAL_KIND) return bad;
  if (typeof r.gate !== 'string' || !DOMAIN_RE.test(r.gate)) return bad;
  if (typeof r.kid !== 'string' || r.kid.length === 0 || r.kid.length > 256) return bad;
  if (!isGateOutcomeId(r.outcome_id)) return bad;
  if (typeof r.withdrawn_at !== 'number' || !Number.isSafeInteger(r.withdrawn_at) || r.withdrawn_at <= 0) return bad;
  if (typeof r.sig !== 'string' || !B64URL_RE.test(r.sig)) return bad;
  return { ok: true, record: r as unknown as GateOutcomeWithdrawalRecord };
}

/** Verify a withdrawal's signature against the gate's published keys. */
export function verifyGateOutcomeWithdrawalSignature(record: GateOutcomeWithdrawalRecord, keys: readonly RequesterJwk[]): 'ok' | 'outcome_wrong_key' | 'outcome_bad_signature' {
  const key = keys.find((k) => k.kid === record.kid);
  if (!key || key.kty !== 'OKP' || key.crv !== 'Ed25519' || typeof key.x !== 'string') return 'outcome_wrong_key';
  const sig = Buffer.from(record.sig, 'base64url');
  if (sig.length !== 64) return 'outcome_bad_signature';
  try {
    const pub = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: key.x }, format: 'jwk' });
    return crypto.verify(null, gateOutcomeWithdrawalSigningBytes(record), pub, sig) ? 'ok' : 'outcome_bad_signature';
  } catch {
    return 'outcome_bad_signature';
  }
}

export interface WithdrawnGateOutcome {
  readonly outcome_id: string;
  readonly gate: string;
  readonly pe_id: string;
}

/** Verify and record a gate's withdrawal of its own adverse outcome. Throws {@link GateOutcomeError}. */
export async function withdrawGateOutcome(deps: GateOutcomeDeps, body: unknown, nowMs: number = Date.now()): Promise<WithdrawnGateOutcome> {
  const parsed = parseGateOutcomeWithdrawal(body);
  if (!parsed.ok) throw new GateOutcomeError(400, parsed.reason);
  const record = parsed.record;
  const { db } = deps;
  const nowSeconds = Math.floor(nowMs / 1000);
  const outcomeRef = db.collection(GATE_OUTCOMES_COLLECTION).doc(record.outcome_id);

  // 1. The outcome, filed by this gate, adverse, not yet withdrawn.
  const pre = await outcomeRef.get();
  if (!pre.exists) throw new GateOutcomeError(404, 'outcome_not_found');
  const preRow = pre.data() as StoredGateOutcome;
  if (preRow.gate_domain !== record.gate) throw new GateOutcomeError(403, 'gate_not_filer');
  if (preRow.group !== 'adverse') throw new GateOutcomeError(409, 'withdrawal_adverse_only');
  if (preRow.withdrawn === true) throw new GateOutcomeError(409, 'outcome_already_withdrawn');
  if (record.withdrawn_at < preRow.occurred_at || record.withdrawn_at > nowSeconds + PRESENTATION_CLOCK_SKEW_SECONDS
    || nowMs >= preRow.recorded_at_ms + GATE_OUTCOME_WITHDRAWAL_WINDOW_MS) {
    throw new GateOutcomeError(400, 'withdrawal_outside_window');
  }

  // 2. The gate's signature.
  let keys: readonly RequesterJwk[];
  try {
    keys = await deps.fetchRequesterKeys(record.gate);
  } catch {
    throw new GateOutcomeError(502, 'requester_key_unreachable');
  }
  const sigVerdict = verifyGateOutcomeWithdrawalSignature(record, keys);
  if (sigVerdict !== 'ok') throw new GateOutcomeError(403, sigVerdict);
  if (deps.assertDomainRateLimit) await deps.assertDomainRateLimit(record.gate);

  // 3. The presenter (the PE is sealed on its record).
  const presenterRow: PresentationRow = {
    wallet_id: preRow.presenter_wallet_id, presenter_kind: preRow.presenter_kind, presenter_address: '',
    audience: preRow.gate_domain, issued_at: 0, burn_id: preRow.presentation_id,
  };
  const presSnap = await db.collection(COMMONS_PRESENTATIONS_COLLECTION).doc(preRow.presentation_id).get();
  const presRow = presSnap.exists ? parsePresentationRow(presSnap.data()) : null;
  const actor = await resolvePresenterActor(db, presenterRow);
  if (!actor) throw new GateOutcomeError(409, 'presenter_unresolvable');
  const address = presRow && /^0x[0-9a-f]{40}$/.test(presRow.presenter_address) ? presRow.presenter_address : null;

  const statsRef = db.collection(GATE_OUTCOME_STATS_COLLECTION).doc(preRow.presenter_wallet_id);
  const pairRef = db.collection(GATE_OUTCOME_PAIRS_COLLECTION).doc(gateOutcomePairDocId(preRow.presenter_wallet_id, 'adverse', record.gate));
  const othersQuery = db.collection(GATE_OUTCOMES_COLLECTION)
    .where('presenter_wallet_id', '==', preRow.presenter_wallet_id)
    .where('gate_domain', '==', record.gate)
    .where('group', '==', 'adverse');
  let nextStats: GateOutcomeStatsDoc | null = null;
  let nextPair: GateOutcomePairDoc | null = null;
  let epoch = actor.epoch;
  // A relay act waits in its intake row until it is priced; the commit that counts it in Standing
  // deletes that row in the same transaction.
  const pendingRef = privateRetentionCollection(db, METER_RELAY_ACTS_COLLECTION).doc(preRow.pe_id);
  const precondition = async (txn: Transaction): Promise<void> => {
    const [snap, statsSnap, others, pendingSnap, actRow, pairSnap] = await Promise.all([
      txn.get(outcomeRef), txn.get(statsRef), txn.get(othersQuery), txn.get(pendingRef), readActRowInTransaction(db, txn, preRow.pe_id),
      txn.get(pairRef),
    ]);
    if (!snap.exists) throw new GateOutcomeError(404, 'outcome_not_found');
    const row = snap.data() as StoredGateOutcome;
    if (row.gate_domain !== record.gate || row.group !== 'adverse') throw new GateOutcomeError(409, 'outcome_changed');
    if (row.withdrawn === true) throw new GateOutcomeError(409, 'outcome_already_withdrawn');
    // The withdrawal cancels a count Standing already holds. While the outcome still waits to be
    // priced it is refused so the gate retries. Counted is proven by the act's priced row, which
    // the commit that counts it creates (31 days); with neither, the count is unknown and the
    // withdrawal is refused rather than cancel some other outcome's count.
    if (pendingSnap.exists) throw new GateOutcomeError(409, 'outcome_not_yet_counted');
    if (actRow === null) throw new GateOutcomeError(409, 'outcome_count_unknown');
    const remainingMoments = others.docs
      .map((d) => d.data() as StoredGateOutcome)
      .filter((o) => o.outcome_id !== row.outcome_id && o.withdrawn !== true)
      .map((o) => outcomeMomentMs(o.occurred_at, o.recorded_at_ms));
    nextStats = withdrawAdverseFromStats(coerceGateOutcomeStats(row.presenter_wallet_id, statsSnap.exists ? statsSnap.data() : null), remainingMoments, nowMs);
    nextPair = withdrawAdverseFromPair(pairSnap.exists ? pairSnap.data() : null, {
      walletId: row.presenter_wallet_id, gate: record.gate, remainingMoments, nowMs,
    });
    const fresh = await resolvePresenterActor(db, presenterRow, txn);
    if (!fresh || fresh.actorId !== actor.actorId) throw new GateOutcomeError(409, 'presenter_unresolvable');
    epoch = fresh.epoch;
  };
  const write = (txn: Transaction, peId: string): void => {
    if (!nextStats) throw new Error('gate_outcome_withdrawal_read_state_missing');
    txn.update(outcomeRef, {
      withdrawn: true,
      withdrawal: { withdrawn_at: record.withdrawn_at, recorded_at_ms: nowMs, pe_id: peId, record: { ...record } },
    });
    txn.set(statsRef, nextStats as unknown as FirebaseFirestore.DocumentData);
    // The gate's latest remaining report moves its window place back; with none left it leaves them.
    if (nextPair === null) txn.delete(pairRef);
    else txn.set(pairRef, nextPair as unknown as FirebaseFirestore.DocumentData);
    stageStandingFeedEvent(txn, db, {
      kind: 'outcome_withdrawn',
      presenterWalletId: preRow.presenter_wallet_id,
      epoch,
      atMs: nowMs,
      sourceId: record.outcome_id,
    }, deps.env);
  };
  const sealed = await generatePE(deps, {
    walletId: preRow.presenter_wallet_id,
    agentId: actor.actorId,
    actorAddress: address,
    ownerType: preRow.presenter_kind,
    actionType: 'gate_outcome_withdrawn',
    witnessClass: 'relay_verified',
    metadata: {
      outcome_id: record.outcome_id,
      gate_domain: record.gate,
      outcome: preRow.outcome,
      presentation_id: preRow.presentation_id,
      withdrawn_at: record.withdrawn_at,
      // What the withdrawal cancels in the presenter's standing (live and in any recount).
      withdrawn_pe_id: preRow.pe_id,
      withdrawn_action_type: 'gate_outcome_adverse',
      withdrawn_day: utcDayKey(preRow.recorded_at_ms),
    },
    durableViaOrdinaryIntake: true,
    timestampOverride: nowMs,
    atomicEntityPrecondition: precondition,
    atomicEntityWrite: write,
  });
  return { outcome_id: record.outcome_id, gate: record.gate, pe_id: sealed.peId };
}
