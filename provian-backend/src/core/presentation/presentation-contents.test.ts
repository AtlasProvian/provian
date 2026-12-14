/**
 * The presenter's privacy summary is written from `presentationContents`; this suite builds the
 * FINAL payload with the real issuance path (`producePresentationFromRequest`) and checks that the
 * list names exactly what the payload carries: every carried kind is listed, nothing listed is
 * absent, and every payload field is covered by the module.
 *
 * RED controls in the same suite: a list that leaves out an elected figure does not match the
 * payload, and a payload field the module does not name is reported uncovered.
 */
import crypto from 'crypto';
import { describe, it, expect, beforeEach } from '@jest/globals';
import { ethers } from 'ethers';

import { presentationBindingString, claimsDigest, type PresenterPop } from './types';
import { canonicalReputationDirective, type DisclosureDirective } from './disclosure';
import { STANDING_ALWAYS_PRESENT_FIELDS } from './vocabulary-fields';
import { bindingSha256, deviceStatementMessage, type DeviceStatementCore } from './device-statement';
import { jwkThumbprint } from './request-key';
import { gateMomentFacts, producePresentationFromRequest, type PresenterPrincipal } from './service';
import {
  contentsKey,
  contentsOfPayload,
  ISSUANCE_TIME_FIELDS,
  presentationContents,
  type PresentationContentsInput,
} from './presentation-contents';

function makeEd25519Env(withHandleSecret: boolean) {
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  const priv = privateKey.export({ format: 'jwk' }) as { x: string; d: string };
  return {
    ATTESTATION_SIGNING_KEY: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', kid: 'k1', x: priv.x, d: priv.d }),
    ...(withHandleSecret ? { STANDING_FEED_HANDLE_SECRET: 'ab'.repeat(32) } : {}),
  } as Record<string, string>;
}
function makeAgentSigner() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const pubkeyHex = Buffer.from(jwk.x, 'base64url').toString('hex').padStart(64, '0') + Buffer.from(jwk.y, 'base64url').toString('hex').padStart(64, '0');
  const address = ethers.computeAddress(`0x04${pubkeyHex}`).toLowerCase();
  return { pubkeyHex, address, sign: (msg: string) => { const s = crypto.createSign('SHA256'); s.update(msg); return s.sign(privateKey, 'hex'); } };
}
function makeDeviceKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const hex = '04' + Buffer.from(jwk.x, 'base64url').toString('hex').padStart(64, '0') + Buffer.from(jwk.y, 'base64url').toString('hex').padStart(64, '0');
  return { publicKeyHex: hex, sign: (msg: string) => crypto.sign('sha256', Buffer.from(msg, 'utf8'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url') };
}
function makeRequestKey() {
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string };
  return { kty: 'OKP' as const, crv: 'Ed25519' as const, x: jwk.x };
}

type Row = Record<string, unknown>;
type Store = Map<string, Map<string, Row>>;
function coll(store: Store, name: string): Map<string, Row> {
  let c = store.get(name);
  if (!c) { c = new Map(); store.set(name, c); }
  return c;
}
class FakeDocRef {
  constructor(private store: Store, readonly collection: string, readonly id: string) {}
  async get() { const row = coll(this.store, this.collection).get(this.id); return { exists: row !== undefined, id: this.id, data: () => (row ? { ...row } : undefined) }; }
  set(data: Row): void { coll(this.store, this.collection).set(this.id, { ...data }); }
  create(data: Row): void {
    const c = coll(this.store, this.collection);
    if (c.has(this.id)) { const e = new Error('ALREADY_EXISTS') as Error & { code: number }; e.code = 6; throw e; }
    c.set(this.id, { ...data });
  }
}
class FakeQuery {
  constructor(private store: Store, private collection: string, private constraints: [string, unknown][] = [], private lim = Infinity) {}
  where(f: string, _op: string, v: unknown): FakeQuery { return new FakeQuery(this.store, this.collection, [...this.constraints, [f, v]], this.lim); }
  limit(n: number): FakeQuery { return new FakeQuery(this.store, this.collection, this.constraints, n); }
  orderBy(): FakeQuery { return this; }
  private rows() { let rows = [...coll(this.store, this.collection).entries()]; for (const [f, v] of this.constraints) rows = rows.filter(([, d]) => d[f] === v); return rows.slice(0, this.lim); }
  async get() { const rows = this.rows(); return { empty: rows.length === 0, size: rows.length, docs: rows.map(([id, d]) => ({ id, data: () => ({ ...d }) })) }; }
}
function makeDb(store: Store) {
  return {
    collection: (name: string) => ({
      doc: (id: string) => new FakeDocRef(store, name, id),
      where: (f: string, op: string, v: unknown) => new FakeQuery(store, name).where(f, op, v),
    }),
    getAll: async (...refs: FakeDocRef[]) => Promise.all(refs.map((r) => r.get())),
    runTransaction: async (fn: (txn: unknown) => Promise<unknown>) =>
      fn({ get: (r: FakeDocRef) => r.get(), create: (r: FakeDocRef, d: Row) => r.create(d), set: (r: FakeDocRef, d: Row) => r.set(d) }),
  } as unknown as import('firebase-admin/firestore').Firestore;
}

const BURN = 'b'.repeat(64);
const FLOOR_15 = (15n * 10n ** 18n).toString();
const CHAL = 'c'.repeat(64);
const DAY = 86_400_000;
const STANDING_ZERO = Object.fromEntries(STANDING_ALWAYS_PRESENT_FIELDS.map((f) => [f, 0]));
const VOCAB = { 'work.total': 10, 'continuity.active_days': 12, 'money.independent_payers': 3, ...STANDING_ZERO };

let store: Store;
let agent: ReturnType<typeof makeAgentSigner>;
let device: ReturnType<typeof makeDeviceKey>;
let now: number;

interface Case {
  readonly name: string;
  readonly directive: DisclosureDirective;
  readonly statement: boolean;
  readonly session?: DeviceStatementCore['session'];
  readonly requestKey: boolean;
  readonly handleSecret: boolean;
}

async function issue(c: Case): Promise<Record<string, unknown>> {
  coll(store, 'pvt_burn_records').set(BURN, { tx_hash: '0x1', chain: 'base', wallet_id: 'aw1', burner_address: agent.address, amount_atomic: FLOOR_15, status: 'recorded', verified: true });
  if (c.statement) {
    coll(store, 'devices').set('dev_1', {
      owner_type: 'agent', owner_wallet_id: 'aw1', owner_user_id: 'agent1', status: 'active',
      signing_method: 'secure_enclave_p256', signing_public_key: device.publicKeyHex, created_at: now * 1000 - 40 * DAY,
    });
    coll(store, 'meter_device_tips_v1').set('dev_1', { device_id: 'dev_1', actor_id: 'agent1', witnessed_acts: 30 });
  }
  const rk = c.requestKey ? makeRequestKey() : undefined;
  const iat = now;
  const exp = now + 300;
  const binding = presentationBindingString({
    tier: 'reputation', presenter_address: agent.address, aud: 'gate.example', chal: CHAL, iat, exp, jti: 'j1', burn_id: BURN,
    claims_digest: claimsDigest({ tier: 'reputation', reputation_directive: canonicalReputationDirective(c.directive) }),
    ...(rk ? { request_key_thumbprint: jwkThumbprint(rk) } : {}),
  });
  const pop: PresenterPop = { scheme: 'ecdsa_sha256_secp256k1', signature: agent.sign(binding), pubkey: agent.pubkeyHex };
  const body: Record<string, unknown> = {
    tier: 'reputation', burn_id: BURN, audience: 'gate.example', challenge: CHAL, iat, exp, jti: 'j1', pop,
    disclosure: canonicalReputationDirective(c.directive),
  };
  if (rk) body.request_key = { jwk: rk };
  if (c.statement) {
    const core: DeviceStatementCore = {
      v: 1, device_id: 'dev_1', scheme: 'secure_enclave_p256', binding_sha256: bindingSha256(binding), iat: now,
      ...(c.session ? { session: c.session } : {}),
    };
    body.device_statement = { ...core, signature: device.sign(deviceStatementMessage(core)) };
  }
  const principal: PresenterPrincipal = { kind: 'agent', walletId: 'aw1', address: agent.address, peOwnerUserId: 'agent1', publicKeyHex: agent.pubkeyHex, standing: {} };
  const deps = { db: makeDb(store), env: makeEd25519Env(c.handleSecret), vocabulary: async () => VOCAB } as never;
  const r = await producePresentationFromRequest(deps, principal, body);
  if (!r.ok) throw new Error(`issuance refused: ${r.error}`);
  return r.presentation.payload as unknown as Record<string, unknown>;
}

/** The summary's list for a case, from the same elections the request was built from. */
function listed(c: Case): PresentationContentsInput {
  return {
    predicateFields: (c.directive.predicates ?? []).map((p) => p.field),
    shared: c.directive.share ?? [],
    disclosures: [],
    deviceStatement: c.statement,
    sessionReport: c.session !== undefined && c.session.content !== 'unknown',
    standingHandle: c.handleSecret,
    requestKey: c.requestKey,
  };
}

/** The check: every carried kind is listed, nothing listed is absent, no payload field uncovered. */
function assertListMatchesPayload(input: PresentationContentsInput, payload: unknown): void {
  const read = contentsOfPayload(payload);
  if (read.uncovered.length > 0) throw new Error(`payload fields not covered by the summary: ${read.uncovered.join(', ')}`);
  const want = contentsKey(presentationContents(input));
  const got = contentsKey(read.contents);
  if (want !== got) throw new Error(`summary list differs from the payload\nlisted:\n${want}\ncarried:\n${got}`);
}

const ASK = [{ field: 'work.total', op: 'gte' as const, threshold: 1 }, { field: 'money.independent_payers', op: 'gte' as const, threshold: 2 }];
const CASES: readonly Case[] = [
  { name: 'default: answers and standing, no device, standing handle', directive: { redact: [], predicates: ASK, share: [] }, statement: false, requestKey: false, handleSecret: true },
  { name: 'an extra figure switched on in Details', directive: { redact: [], predicates: ASK, share: ['continuity.active_days'] }, statement: false, requestKey: false, handleSecret: true },
  { name: 'a device statement rides (no session report)', directive: { redact: [], predicates: ASK, share: [] }, statement: true, requestKey: false, handleSecret: true },
  { name: 'a device statement with a session report', directive: { redact: [], predicates: ASK, share: [] }, statement: true, session: { ref_sha256: 'd'.repeat(64), content: 'clean', origins_seen: 3, origins_unwitnessed: 0 }, requestKey: false, handleSecret: true },
  { name: 'a request key is bound', directive: { redact: [], predicates: ASK, share: [] }, statement: false, requestKey: true, handleSecret: true },
  { name: 'no questions and no standing handle', directive: { redact: [], predicates: [], share: [] }, statement: false, requestKey: false, handleSecret: false },
];

beforeEach(() => {
  store = new Map();
  agent = makeAgentSigner();
  device = makeDeviceKey();
  now = Math.floor(Date.now() / 1000);
});

describe('the summary list names exactly what the issued payload carries', () => {
  it.each(CASES.map((c) => [c.name, c] as const))('%s', async (_name, c) => {
    const payload = await issue(c);
    const read = contentsOfPayload(payload);
    // Never a pass over an empty population: the payload carries at least standing, identity, proof and device.
    expect(read.contents.length).toBeGreaterThanOrEqual(4);
    expect(() => assertListMatchesPayload(listed(c), payload)).not.toThrow();
  });

  it('the elected figure is carried and listed by its field name', async () => {
    const payload = await issue(CASES[1]);
    const figures = presentationContents(listed(CASES[1])).find((x) => x.kind === 'figures');
    expect(figures).toEqual({ kind: 'figures', fields: ['continuity.active_days'] });
    const rep = payload.reputation as { facts: Record<string, number> };
    expect(rep.facts['continuity.active_days']).toBe(12);
  });

  it('RED: a list that leaves out the elected figure does not match the payload', async () => {
    const payload = await issue(CASES[1]);
    expect(() => assertListMatchesPayload({ ...listed(CASES[1]), shared: [] }, payload)).toThrow(/differs/);
  });

  it('RED: a list that leaves out the device statement does not match the payload', async () => {
    const payload = await issue(CASES[2]);
    expect(() => assertListMatchesPayload({ ...listed(CASES[2]), deviceStatement: false }, payload)).toThrow(/differs/);
  });

  it('RED: a payload field the module does not cover fails', async () => {
    const payload = await issue(CASES[0]);
    expect(() => assertListMatchesPayload(listed(CASES[0]), { ...payload, presenter_phone_model: 'x' })).toThrow(/not covered.*presenter_phone_model/);
    const rep = payload.reputation as Record<string, unknown>;
    expect(contentsOfPayload({ ...payload, reputation: { ...rep, raw_history: [] } }).uncovered).toEqual(['reputation.raw_history']);
  });
});

describe('the issuance-time facts are the ones the relay adds', () => {
  it('ISSUANCE_TIME_FIELDS names exactly the moment facts, bound or not', () => {
    const unbound = Object.keys(gateMomentFacts({ device: { bound: false }, session_content: 'unknown' })).sort();
    const bound = Object.keys(gateMomentFacts({
      device: { bound: true, scheme: 'tpm2_quote', non_exportability: 'attested', continuity_days: 1, witnessed_share_bps: 1, bound_via: 'registration' },
      session_content: 'clean',
    })).sort();
    expect(unbound.length).toBeGreaterThan(0);
    expect([...ISSUANCE_TIME_FIELDS].sort()).toEqual(unbound);
    expect([...ISSUANCE_TIME_FIELDS].sort()).toEqual(bound);
  });

  it('RED: a list missing one moment fact does not match', () => {
    const facts = Object.keys(gateMomentFacts({ device: { bound: false }, session_content: 'unknown' })).sort();
    expect(ISSUANCE_TIME_FIELDS.slice(1).sort()).not.toEqual(facts);
  });
});
