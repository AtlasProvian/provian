/**
 * WHAT A REPUTATION PRESENTATION CARRIES — the one list the presenter's privacy summary is written
 * from, and the list the relay's issued payload is checked against.
 *
 * Carried byte for byte by the phone and web app (`src/core/presentation/presentationContents.ts`)
 * and the relay (`provian-backend/src/core/presentation/presentation-contents.ts`); a parity check
 * refuses any difference. Pure, no imports: it runs under Hermes, Node and the browser alike.
 *
 * {@link presentationContents} lists, from the request and the person's own choices, every kind of
 * information the signed payload will carry:
 *   - `answers`         the yes / no to each question the requester named;
 *   - `standing`        the Standing facts, which every reputation presentation carries;
 *   - `figures`         the extra raw numbers the person switched on, by field name;
 *   - `records`         the requester-named record requests: records disclosed, requests declined;
 *   - `identity`        the presenter's wallet address and Provian wallet id;
 *   - `proof`           the wallet key's signature over the presentation and the burn reference;
 *   - `device`          the device facts: bound or not and, when bound, a reference to the device,
 *                       how long it has witnessed the presenter's work, its share of that work, how
 *                       it joined and whether its key is proven to stay in hardware (`bound: null`
 *                       when the screen cannot know before presenting whether a statement rides);
 *   - `session`         what an observer reported about the work session behind the presentation;
 *   - `standing_handle` a stable handle a requester can use to follow the presenter's standing;
 *   - `request_key`     the thumbprint of the key that signs the presenter's later requests.
 *
 * {@link contentsOfPayload} reads the same list back from an issued payload. Every payload field is
 * named in {@link PAYLOAD_FIELD_CONTENT} (or is part of the request itself: the requester, the
 * challenge, the validity window); a field it does not name is reported as uncovered, so a field
 * added to the payload without a line in the summary cannot ship unnoticed.
 *
 * The list covers the share-only disclosure the phone and web app use: every raw number not
 * switched on is withheld, whatever appears in the record after the screen loaded.
 */

export const STANDING_PREFIX = 'standing.';

/** The facts the relay adds at issuance from the device statement and the session report. */
export const ISSUANCE_TIME_FIELDS: readonly string[] = [
  'device.bound',
  'device.continuity_days',
  'device.witnessed_share_bps',
  'device.non_exportability',
  'session.content',
];

export type PresentationContentKind =
  | 'answers'
  | 'standing'
  | 'figures'
  | 'records'
  | 'identity'
  | 'proof'
  | 'device'
  | 'session'
  | 'standing_handle'
  | 'request_key';

export type PresentationContent =
  | { readonly kind: 'answers'; readonly count: number }
  | { readonly kind: 'standing' }
  | { readonly kind: 'figures'; readonly fields: readonly string[] }
  | { readonly kind: 'records'; readonly disclosed: number; readonly declined: number }
  | { readonly kind: 'identity' }
  | { readonly kind: 'proof' }
  | { readonly kind: 'device'; readonly bound: boolean | null }
  | { readonly kind: 'session' }
  | { readonly kind: 'standing_handle' }
  | { readonly kind: 'request_key' };

export interface PresentationContentsInput {
  /** The field of each question the requester named. */
  readonly predicateFields: readonly string[];
  /** The raw numbers the person switched on (Standing and answered fields are dropped here). */
  readonly shared: readonly string[];
  /** One entry per record request the challenge named: the election and the records it carries. */
  readonly disclosures: readonly { readonly election: 'disclosed' | 'declined'; readonly records: number }[];
  /** Whether a device statement rides: true, false, or null when it is not known before presenting. */
  readonly deviceStatement: boolean | null;
  /** Whether the device statement carries an observer's session report. */
  readonly sessionReport: boolean;
  /** Whether the relay attaches a standing handle. */
  readonly standingHandle: boolean;
  /** Whether a request-signing key is bound. */
  readonly requestKey: boolean;
}

/** The extra raw numbers a presentation carries, sorted and de-duplicated. */
export function electedFigures(shared: readonly string[], predicateFields: readonly string[]): string[] {
  const answered = new Set(predicateFields);
  return [...new Set(shared)].filter((f) => !f.startsWith(STANDING_PREFIX) && !answered.has(f)).sort();
}

/** Everything a reputation presentation will carry, in the order a summary names it. */
export function presentationContents(input: PresentationContentsInput): PresentationContent[] {
  const out: PresentationContent[] = [];
  if (input.predicateFields.length > 0) out.push({ kind: 'answers', count: input.predicateFields.length });
  out.push({ kind: 'standing' });
  const figures = electedFigures(input.shared, input.predicateFields);
  if (figures.length > 0) out.push({ kind: 'figures', fields: figures });
  if (input.disclosures.length > 0) {
    let disclosed = 0;
    let declined = 0;
    for (const d of input.disclosures) {
      if (d.election === 'disclosed') disclosed += Math.max(0, Math.floor(d.records));
      else declined += 1;
    }
    out.push({ kind: 'records', disclosed, declined });
  }
  out.push({ kind: 'identity' });
  out.push({ kind: 'proof' });
  out.push({ kind: 'device', bound: input.deviceStatement });
  if (input.deviceStatement !== false && input.sessionReport) out.push({ kind: 'session' });
  if (input.standingHandle) out.push({ kind: 'standing_handle' });
  if (input.requestKey) out.push({ kind: 'request_key' });
  return out;
}

/**
 * Where each top-level payload field belongs. `request` is the requester's own request echoed back
 * and the presentation's validity window (who asked, their challenge, when it was made and when it
 * expires); `reputation` is read field by field by {@link contentsOfPayload}.
 */
export const PAYLOAD_FIELD_CONTENT: Readonly<Record<string, PresentationContentKind | 'request' | 'reputation'>> = {
  v: 'request',
  tier: 'request',
  iss: 'request',
  aud: 'request',
  chal: 'request',
  iat: 'request',
  exp: 'request',
  jti: 'request',
  chal_exp: 'request',
  requester: 'request',
  sub: 'identity',
  presenter_address: 'identity',
  burn_id: 'proof',
  presenter_pop: 'proof',
  reputation: 'reputation',
  disclosures: 'records',
  device: 'device',
  session_content: 'session',
  standing_handle: 'standing_handle',
  request_key_thumbprint: 'request_key',
};

/** The fields of the `reputation` block. */
export const REPUTATION_FIELD_CONTENT: Readonly<Record<string, 'facts' | 'answers' | 'figures' | 'request'>> = {
  facts: 'facts',
  predicates: 'answers',
  shared: 'figures',
  // The fields the presenter withheld by name: a list of names, empty in share-only disclosure.
  redacted: 'request',
};

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** What an issued reputation payload carries, and any field this module does not cover. */
export function contentsOfPayload(payload: unknown): { contents: PresentationContent[]; uncovered: string[] } {
  const uncovered: string[] = [];
  if (!isRecord(payload)) return { contents: [], uncovered: ['payload'] };
  for (const k of Object.keys(payload)) if (!(k in PAYLOAD_FIELD_CONTENT)) uncovered.push(k);
  const rep = isRecord(payload.reputation) ? payload.reputation : {};
  for (const k of Object.keys(rep)) if (!(k in REPUTATION_FIELD_CONTENT)) uncovered.push(`reputation.${k}`);

  const out: PresentationContent[] = [];
  const predicates = Array.isArray(rep.predicates) ? rep.predicates : [];
  if (predicates.length > 0) out.push({ kind: 'answers', count: predicates.length });
  const facts = isRecord(rep.facts) ? rep.facts : {};
  const standing = Object.keys(facts).some((f) => f.startsWith(STANDING_PREFIX));
  if (standing) out.push({ kind: 'standing' });
  const named = Array.isArray(rep.shared) ? rep.shared.filter((f): f is string => typeof f === 'string') : [];
  const figures = [...new Set([...Object.keys(facts).filter((f) => !f.startsWith(STANDING_PREFIX)), ...named])].sort();
  if (figures.length > 0) out.push({ kind: 'figures', fields: figures });
  if (Array.isArray(payload.disclosures) && payload.disclosures.length > 0) {
    let disclosed = 0;
    let declined = 0;
    for (const d of payload.disclosures) {
      if (!isRecord(d)) continue;
      if (d.election === 'disclosed') disclosed += Array.isArray(d.records) ? d.records.length : 0;
      else declined += 1;
    }
    out.push({ kind: 'records', disclosed, declined });
  }
  if (typeof payload.sub === 'string' || typeof payload.presenter_address === 'string') out.push({ kind: 'identity' });
  if (typeof payload.burn_id === 'string' || payload.presenter_pop !== undefined) out.push({ kind: 'proof' });
  if (isRecord(payload.device)) out.push({ kind: 'device', bound: payload.device.bound === true });
  // `unknown` states nothing about the session: no report rode.
  if (typeof payload.session_content === 'string' && payload.session_content !== 'unknown') out.push({ kind: 'session' });
  if (typeof payload.standing_handle === 'string') out.push({ kind: 'standing_handle' });
  if (typeof payload.request_key_thumbprint === 'string') out.push({ kind: 'request_key' });
  return { contents: out, uncovered };
}

/** A canonical string for a contents list (order-free), for comparing two lists exactly. */
export function contentsKey(contents: readonly PresentationContent[]): string {
  return contents.map((c) => JSON.stringify(c)).sort().join('\n');
}
