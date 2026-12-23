/**
 * Plain words for the reputation vocabulary: every field a requester can ask about, every predicate
 * as a sentence. One table, used by every screen that shows a field or a predicate (the present
 * screen, the requester screens, a thread request), so "continuity.active_days gte 30" always reads
 * "Active: at least 30 days".
 *
 * Fields come in three shapes: a fixed name (`continuity.active_days`), the same name with a window
 * (`work.total_30d`, the last 30 days), and a pattern (`work.<family>.<witness class>`,
 * `share.issuer.<fingerprint>`, `standing.<adverse type>`). A field this build has no words for
 * falls back to its own name, never to nothing. Every string is an i18n key under `vocab`.
 */
import type { TFunction } from 'i18next';
import type { PredicateRequest } from './humanPresentation';

/** How a field's number reads. `keyProtection` and `sessionContent` are the issuance-time levels. */
export type FieldUnit = 'count' | 'days' | 'bps' | 'usd' | 'flag' | 'time' | 'level' | 'keyProtection' | 'sessionContent';

interface FieldSpec { readonly key: string; readonly unit: FieldUnit }

/** The fixed fields: label key (under `vocab.field`) and unit. */
export const FIXED_FIELDS: Readonly<Record<string, FieldSpec>> = {
    'continuity.first_seen_ms': { key: 'firstSeen', unit: 'time' },
    'continuity.last_seen_ms': { key: 'lastSeen', unit: 'time' },
    'continuity.chain_depth': { key: 'chainDepth', unit: 'count' },
    'continuity.active_days': { key: 'activeDays', unit: 'days' },
    'continuity.streak_days': { key: 'streakDays', unit: 'days' },
    'continuity.registered_devices': { key: 'registeredDevices', unit: 'count' },
    'continuity.highest_attestation_rank': { key: 'attestationRank', unit: 'level' },
    'work.total': { key: 'workTotal', unit: 'count' },
    'work.external_events': { key: 'workExternalEvents', unit: 'count' },
    'work.witnessed': { key: 'workWitnessed', unit: 'count' },
    'work.hardware_rooted': { key: 'workHardware', unit: 'count' },
    'work.witnessed_compute_tokens': { key: 'computeTokens', unit: 'count' },
    'coupling.independent_origins_cited': { key: 'originsCited', unit: 'count' },
    'coupling.distinct_owners': { key: 'distinctOwners', unit: 'count' },
    'coupling.independent_owners': { key: 'independentOwners', unit: 'count' },
    'consumption.independent_parties': { key: 'consumedByParties', unit: 'count' },
    'consumption.edges': { key: 'consumptionEdges', unit: 'count' },
    'consumption.ring_excluded': { key: 'ringExcluded', unit: 'count' },
    'money.witnessed_financial': { key: 'moneyFinancial', unit: 'count' },
    'money.witnessed_inbound': { key: 'moneyInbound', unit: 'count' },
    'money.repeat_payers': { key: 'repeatPayers', unit: 'count' },
    'money.independent_payers': { key: 'independentPayers', unit: 'count' },
    'money.escrows_completed_as_provider': { key: 'escrowsCompleted', unit: 'count' },
    'money.promises_fulfilled': { key: 'promisesFulfilled', unit: 'count' },
    'money.promises_defaulted': { key: 'promisesDefaulted', unit: 'count' },
    'money.promise_fulfillment_rate_bps': { key: 'promiseRate', unit: 'bps' },
    'money.witnessed_payment_volume_usd': { key: 'paymentVolume', unit: 'usd' },
    'standing.adverse_events': { key: 'adverseEvents', unit: 'count' },
    'standing.bond_active': { key: 'bondActive', unit: 'flag' },
    'standing.open_bond_claims_against': { key: 'openBondClaims', unit: 'count' },
    'standing.invalidation_active': { key: 'invalidationActive', unit: 'flag' },
    'standing.adverse_gate_outcomes': { key: 'adverseGateOutcomes', unit: 'count' },
    'standing.contested_gate_outcomes': { key: 'contestedGateOutcomes', unit: 'count' },
    'outcomes.favorable_gates': { key: 'favorableGates', unit: 'count' },
    'outcomes.adverse_gates': { key: 'adverseGates', unit: 'count' },
    'accountability.human_beneficiary': { key: 'humanBeneficiary', unit: 'flag' },
    'accountability.linked_agents': { key: 'linkedAgents', unit: 'count' },
    'accountability.human_directed_turn_share_bps': { key: 'humanDirectedShare', unit: 'bps' },
    'accountability.supervised_turns': { key: 'supervisedTurns', unit: 'count' },
    'accountability.human_approvals_cited': { key: 'approvalsCited', unit: 'count' },
    'accountability.human_approvals_given': { key: 'approvalsGiven', unit: 'count' },
    'composition.model_families': { key: 'modelFamilies', unit: 'count' },
    'composition.environment_classes': { key: 'environmentClasses', unit: 'count' },
    'composition.attested_regions': { key: 'attestedRegions', unit: 'count' },
    'composition.measurements': { key: 'measurements', unit: 'count' },
    'composition.attested_issuers': { key: 'attestedIssuers', unit: 'count' },
    'presentations.produced': { key: 'presentationsProduced', unit: 'count' },
    'presentations.produced_recent': { key: 'presentationsRecent', unit: 'count' },
    'actor.is_agent': { key: 'isAgent', unit: 'flag' },
};

/**
 * The facts the relay adds when the person presents, from the device statement and the session
 * report (the list is `ISSUANCE_TIME_FIELDS` in `presentationContents.ts`). Not in the served
 * schema's field list, but a requester can ask about each of them, so each has its words.
 */
export const ISSUANCE_TIME_FIELD_SPECS: Readonly<Record<string, FieldSpec>> = {
    'device.bound': { key: 'deviceBound', unit: 'flag' },
    'device.continuity_days': { key: 'deviceContinuity', unit: 'days' },
    'device.witnessed_share_bps': { key: 'deviceShare', unit: 'bps' },
    'device.non_exportability': { key: 'deviceKey', unit: 'keyProtection' },
    'session.content': { key: 'sessionContent', unit: 'sessionContent' },
};

/** The words of each issuance-time level (0, 1, 2), under `vocab.keyProtection` / `vocab.sessionContent`. */
const LEVEL_WORDS: Readonly<Partial<Record<FieldUnit, readonly string[]>>> = {
    keyProtection: ['none', 'asserted', 'attested'],
    sessionContent: ['unknown', 'tainted', 'clean'],
};

/** The adverse record types counted under `standing.<type>` that have their own words. */
export const ADVERSE_TYPE_KEYS: Readonly<Record<string, string>> = {
    bond_expired_processed: 'bondExpired',
    promise_broken: 'promiseBroken',
    promise_defaulted: 'promiseDefaulted',
    pvt_reputation_slashed: 'reputationSlashed',
    reputation_slashed: 'reputationSlashed',
    gate_outcome_adverse: 'adverseGateOutcomes',
};

/** Witness classes (from the protocol's evidence classes). */
export const WITNESS_CLASS_KEYS: Readonly<Record<string, string>> = {
    hardware_rooted: 'hardwareRooted',
    chain_witnessed: 'chainWitnessed',
    forge_witnessed: 'forgeWitnessed',
    relay_verified: 'relayVerified',
    device_tier: 'deviceTier',
    actor_declared: 'actorDeclared',
};

/**
 * The pinned hardware issuer roots by sha256 fingerprint, named as people know them. Bound by test
 * to the served PE schema's `hardware.schemes`, so a new root without words fails the suite.
 */
export const ISSUER_ROOT_NAMES: Readonly<Record<string, string>> = {
    '594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2': 'Google Cloud TPM',
    '1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932': 'Apple App Attest',
    '641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b': 'AWS Nitro Enclaves',
    '102bf659d5419614c9d8e6aecebc80454eb26b1df6a769ac720b9a690b167b48': 'NVIDIA confidential computing',
};

const WINDOW_RE = /^(.*)_(30|90|365)d$/;
/** The fixed fields that also come windowed (`_30d|_90d|_365d`). */
const WINDOWED = new Set([
    'work.total', 'work.external_events', 'work.witnessed', 'work.hardware_rooted', 'work.witnessed_compute_tokens', 'continuity.active_days',
    'money.witnessed_financial', 'money.witnessed_inbound', 'money.independent_payers', 'money.repeat_payers', 'money.promises_fulfilled',
    'money.promises_defaulted', 'money.promise_fulfillment_rate_bps', 'money.witnessed_payment_volume_usd',
    'standing.adverse_events', 'outcomes.favorable_gates', 'outcomes.adverse_gates', 'presentations.produced',
]);

function shortHex(s: string): string {
    return s.length > 14 ? `${s.slice(0, 6)}…${s.slice(-4)}` : s;
}

/** An identifier (action family, model family, environment, region) as words: underscores become spaces. */
function words(id: string): string {
    return id.replace(/[_:-]+/g, ' ').trim();
}

/** A pinned issuer root by name, else its short fingerprint. */
export function issuerName(fingerprint: string): string {
    return ISSUER_ROOT_NAMES[fingerprint.toLowerCase()] ?? shortHex(fingerprint);
}

export interface FieldDescription {
    /** The field in plain words (window included). */
    readonly label: string;
    readonly unit: FieldUnit;
    /** The flag's two readings (only for unit `flag`). */
    readonly yes?: string;
    readonly no?: string;
    /** False when this build had no words for the field and fell back to its name. */
    readonly known: boolean;
}

function withWindow(t: TFunction, label: string, days: string | null): string {
    return days === null ? label : t('vocab.window', { label, days });
}

/** A vocabulary field in plain words. */
export function describeField(t: TFunction, field: string): FieldDescription {
    let base = field;
    let days: string | null = null;
    const m = WINDOW_RE.exec(field);
    if (m && WINDOWED.has(m[1] as string)) { base = m[1] as string; days = m[2] as string; }
    const fixed = FIXED_FIELDS[base] ?? (days === null ? ISSUANCE_TIME_FIELD_SPECS[field] : undefined);
    if (fixed) {
        const label = withWindow(t, t(`vocab.field.${fixed.key}`), days);
        return fixed.unit === 'flag'
            ? { label, unit: 'flag', yes: t(`vocab.flag.${fixed.key}Yes`), no: t(`vocab.flag.${fixed.key}No`), known: true }
            : { label, unit: fixed.unit, known: true };
    }
    // Patterns. A windowed share (`share.witness_30d.<class>`) carries its window in the middle segment.
    const parts = field.split('.');
    const group = parts[0];
    if (group === 'standing' && parts.length === 2) {
        const typeKey = ADVERSE_TYPE_KEYS[parts[1] as string];
        return { label: typeKey ? t(`vocab.adverse.${typeKey}`) : t('vocab.pattern.adverseType', { type: words(parts[1] as string) }), unit: 'count', known: typeKey !== undefined };
    }
    if (group === 'work' && parts.length === 3) {
        const cls = WITNESS_CLASS_KEYS[parts[2] as string];
        return { label: t('vocab.pattern.workFamily', { family: words(parts[1] as string), witness: cls ? t(`vocab.class.${cls}`) : words(parts[2] as string) }), unit: 'count', known: cls !== undefined };
    }
    if (group === 'composition' && parts.length === 3) {
        const value = parts[2] as string;
        switch (parts[1]) {
            case 'model': return { label: t('vocab.pattern.compositionModel', { name: words(value) }), unit: 'count', known: true };
            case 'env': return { label: t('vocab.pattern.compositionEnv', { name: words(value) }), unit: 'count', known: true };
            case 'region': return { label: t('vocab.pattern.compositionRegion', { name: value }), unit: 'count', known: true };
            case 'measurement': return { label: t('vocab.pattern.compositionMeasurement', { name: shortHex(value) }), unit: 'count', known: true };
            case 'issuer': return { label: t('vocab.pattern.compositionIssuer', { name: issuerName(value) }), unit: 'count', known: true };
            default: break;
        }
    }
    if (group === 'share' && parts.length === 3) {
        const sm = /^(witness|model|env|region|measurement|issuer)(?:_(30|90|365)d)?$/.exec(parts[1] as string);
        if (sm) {
            const value = parts[2] as string;
            const kind = sm[1] as string;
            const name = kind === 'witness' ? (WITNESS_CLASS_KEYS[value] ? t(`vocab.class.${WITNESS_CLASS_KEYS[value]}`) : words(value))
                : kind === 'issuer' ? issuerName(value) : kind === 'measurement' ? shortHex(value) : kind === 'region' ? value : words(value);
            const key = `vocab.pattern.share${kind.charAt(0).toUpperCase()}${kind.slice(1)}`;
            return { label: withWindow(t, t(key, { name }), sm[2] ?? null), unit: 'bps', known: true };
        }
    }
    return { label: field, unit: 'count', known: false };
}

/** A number in the field's unit, as words ("30 days", "12.5%", "$1,000", "Jan 3, 2026"). */
export function formatFieldValue(t: TFunction, unit: FieldUnit, value: number, locale?: string): string {
    switch (unit) {
        case 'days': return t('vocab.days', { count: value });
        case 'bps': return `${(value / 100).toLocaleString(locale, { maximumFractionDigits: 2 })}%`;
        case 'usd': return value.toLocaleString(locale, { style: 'currency', currency: 'USD', maximumFractionDigits: 0 });
        case 'time': return new Date(value).toLocaleDateString(locale);
        case 'level': return t('vocab.level', { n: value });
        case 'flag': return value === 1 ? t('vocab.yes') : value === 0 ? t('vocab.no') : String(value);
        case 'keyProtection':
        case 'sessionContent': {
            const word = Number.isInteger(value) ? LEVEL_WORDS[unit]?.[value] : undefined;
            return word !== undefined ? t(`vocab.${unit}.${word}`) : value.toLocaleString(locale);
        }
        default: return value.toLocaleString(locale);
    }
}

/**
 * A predicate as one sentence: "Active: at least 30 days", "Adverse events: none", "Has an active
 * bond: no". A flag asked as 1 or 0 reads as its own yes / no wording.
 */
export function describePredicateSentence(t: TFunction, p: PredicateRequest, locale?: string): string {
    const f = describeField(t, p.field);
    const set = p.op === 'in' ? [...(p.set ?? [])] : p.op === 'eq' && typeof p.threshold === 'number' ? [p.threshold] : null;
    if (f.unit === 'flag' && set !== null && set.length === 1 && (set[0] === 0 || set[0] === 1)) {
        return set[0] === 1 ? (f.yes as string) : (f.no as string);
    }
    // A flag asked as at least 1 / at most 0 is the same yes / no question.
    if (f.unit === 'flag' && set === null && typeof p.threshold === 'number') {
        if ((p.op === 'gte' && p.threshold === 1) || (p.op === 'gt' && p.threshold === 0)) return f.yes as string;
        if ((p.op === 'lte' && p.threshold === 0) || (p.op === 'lt' && p.threshold === 1)) return f.no as string;
    }
    // A level (key protection, session content) asked as one value reads as that value.
    if (f.unit === 'keyProtection' || f.unit === 'sessionContent') {
        if (set !== null) {
            const values = set.map((v) => formatFieldValue(t, f.unit, v, locale));
            return values.length === 1 ? t('vocab.op.is', { label: f.label, value: values[0] }) : t('vocab.op.in', { label: f.label, values: values.join(', ') });
        }
        return t(`vocab.op.${p.op}`, { label: f.label, value: formatFieldValue(t, f.unit, p.threshold ?? 0, locale) });
    }
    // "At most 0" (or "under 1") of a count is "none".
    if (set === null && f.unit === 'count' && ((p.op === 'lte' && p.threshold === 0) || (p.op === 'lt' && p.threshold === 1))) {
        return t('vocab.op.none', { label: f.label });
    }
    if (set !== null && set.length === 1 && set[0] === 0) return t('vocab.op.none', { label: f.label });
    if (set !== null) {
        const values = set.map((v) => formatFieldValue(t, f.unit, v, locale));
        return values.length === 1 ? t('vocab.op.eq', { label: f.label, value: values[0] }) : t('vocab.op.in', { label: f.label, values: values.join(', ') });
    }
    const value = formatFieldValue(t, f.unit, p.threshold ?? 0, locale);
    const op = f.unit === 'time' ? `${p.op}Time` : p.op;
    return t(`vocab.op.${op}`, { label: f.label, value });
}
