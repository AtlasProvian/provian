/**
 * Standing-feed publisher: sequencing, chaining, signing, and the failure modes that must leave
 * nothing sequenced. Every guard has an in-suite RED control.
 */
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { Firestore } from 'firebase-admin/firestore';
import { createFakeFirestore } from '../pvt/__test-helpers__/fake-firestore';
import { canonicalJson } from '../presentation/disclosure-request';
import { buildStandingFeedEvent, STANDING_FEED_EVENTS_COLLECTION } from './events';
import { deviceRef, presenterHandle, STANDING_HANDLE_SECRET_ENV } from './handles';
import {
  FEED_GENESIS_PREV,
  publishStandingFeed,
  sha256Tagged,
  StandingFeedPublishError,
  STANDING_FEED_HEAD_DOC,
  STANDING_FEED_ISSUER,
  STANDING_FEED_LEASE_DOC,
  STANDING_FEED_STATE_COLLECTION,
  STANDING_FEED_TYP,
} from './publisher';
import { FEED_HEAD_PATH, feedSegmentPath, isStandingFeedPath, LocalDirectoryStandingFeedSink, R2StandingFeedSink, resolveStandingFeedSink, type FeedFetch, type StandingFeedSink } from './sink';
import { sha256Hex, signSigV4 } from './sigv4';

const SECRET = 'ab'.repeat(32);
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const privJwk = privateKey.export({ format: 'jwk' }) as { x: string; d: string };
const ENV = {
  ATTESTATION_SIGNING_KEY: JSON.stringify({ kty: 'OKP', crv: 'Ed25519', kid: 'feed-test', x: privJwk.x, d: privJwk.d }),
  [STANDING_HANDLE_SECRET_ENV]: SECRET,
};
const NOW = 1_800_000_000_000;

class MemorySink implements StandingFeedSink {
  readonly files = new Map<string, string>();
  failOn: RegExp | null = null;
  async put(p: string, body: string): Promise<void> {
    if (!isStandingFeedPath(p)) throw new Error('path refused');
    if (this.failOn && this.failOn.test(p)) throw new Error('sink down');
    this.files.set(p, body);
  }
}

function verifyJws(jws: string): Record<string, unknown> {
  const [h, p, s] = jws.split('.');
  const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8')) as Record<string, unknown>;
  expect(header).toEqual({ alg: 'EdDSA', kid: 'feed-test', typ: STANDING_FEED_TYP });
  expect(crypto.verify(null, Buffer.from(`${h}.${p}`), publicKey, Buffer.from(s, 'base64url'))).toBe(true);
  return JSON.parse(Buffer.from(p, 'base64url').toString('utf8')) as Record<string, unknown>;
}

function stage(db: ReturnType<typeof createFakeFirestore>, input: { kind: 'key_rotated' | 'device_revoked' | 'adverse_event' | 'adverse_outcome'; wallet: string; source: string; atMs: number; deviceId?: string }): string {
  const built = buildStandingFeedEvent({ kind: input.kind, presenterWalletId: input.wallet, epoch: 0, atMs: input.atMs, sourceId: input.source, ...(input.deviceId ? { deviceId: input.deviceId } : {}) }, ENV)!;
  db.store.set(`${STANDING_FEED_EVENTS_COLLECTION}/${built.id}`, { ...built.doc });
  return built.id;
}

const run = (db: ReturnType<typeof createFakeFirestore>, sink: StandingFeedSink, extra: Partial<Parameters<typeof publishStandingFeed>[0]> = {}) =>
  publishStandingFeed({ db: db as unknown as Firestore, sink, env: ENV, nowMs: () => NOW, ...extra });

describe('standing feed publisher', () => {
  it('a never-written feed publishes its empty first segment and a signed head', async () => {
    const db = createFakeFirestore();
    const sink = new MemorySink();
    const r = await run(db, sink);
    expect(r).toMatchObject({ status: 'idle', sequenced: 0, latest_seq: 0, segment: 1 });
    expect(feedSegmentPath(1)).toBe('feed/v1/segments/000000000001.json');
    const seg = verifyJws(sink.files.get(feedSegmentPath(1))!);
    expect(seg).toEqual({ v: 1, iss: STANDING_FEED_ISSUER, segment: 1, entries: [], prev_segment_sha256: null });
    const head = verifyJws(sink.files.get(FEED_HEAD_PATH)!);
    expect(head).toEqual({ v: 1, iss: STANDING_FEED_ISSUER, latest_seq: 0, latest_segment: 1, segment_sha256: sha256Tagged(seg), generated_at: NOW / 1000, next_by: NOW / 1000 + 300 });
  });

  it('sequences staged events into a chained, signed segment, and the next run chains on', async () => {
    const db = createFakeFirestore();
    const sink = new MemorySink();
    await run(db, sink); // the empty first segment
    const a = stage(db, { kind: 'key_rotated', wallet: 'w1', source: 'rot-1', atMs: NOW - 3000 });
    stage(db, { kind: 'device_revoked', wallet: 'w1', source: 'dev-1', atMs: NOW - 2000, deviceId: 'd1' });
    const r1 = await run(db, sink);
    expect(r1).toMatchObject({ status: 'published', sequenced: 2, latest_seq: 2, segment: 1 });
    const seg1 = verifyJws(sink.files.get(feedSegmentPath(1))!) as { entries: Array<Record<string, unknown>>; prev_segment_sha256: unknown };
    // The first segment with entries replaces the empty one and has no predecessor.
    expect(seg1.prev_segment_sha256).toBeNull();
    expect(seg1.entries).toHaveLength(2);
    expect(seg1.entries[0]).toEqual({ seq: 1, at: (NOW - 3000) / 1000, handle: presenterHandle(Buffer.from(SECRET, 'hex'), 'w1', 0), kind: 'key_rotated', prev: FEED_GENESIS_PREV });
    expect(seg1.entries[1]).toMatchObject({ seq: 2, kind: 'device_revoked', device_ref: deviceRef(Buffer.from(SECRET, 'hex'), 'd1') });
    // prev = sha256 over the canonical JSON of the previous entry, computed independently here.
    expect(seg1.entries[1].prev).toBe(`sha256:${crypto.createHash('sha256').update(canonicalJson(seg1.entries[0])).digest('hex')}`);
    expect(db.store.get(`${STANDING_FEED_EVENTS_COLLECTION}/${a}`)).toMatchObject({ sequenced: true, seq: 1, segment: 1 });

    stage(db, { kind: 'adverse_event', wallet: 'w2', source: 'pe_x', atMs: NOW - 1000 });
    const r2 = await run(db, sink);
    expect(r2).toMatchObject({ status: 'published', sequenced: 1, latest_seq: 3, segment: 3 });
    const seg3 = verifyJws(sink.files.get(feedSegmentPath(3))!) as { entries: Array<Record<string, unknown>>; prev_segment_sha256: unknown };
    expect(seg3.prev_segment_sha256).toBe(sha256Tagged(seg1));
    expect(seg3.entries[0]).toMatchObject({ seq: 3, prev: sha256Tagged(seg1.entries[1]) });
    const head = verifyJws(sink.files.get(FEED_HEAD_PATH)!);
    expect(head).toMatchObject({ latest_seq: 3, latest_segment: 3, segment_sha256: sha256Tagged(seg3) });
    // An idle run rewrites only the head (fresh generated_at), never a segment.
    const before = sink.files.get(feedSegmentPath(3));
    await publishStandingFeed({ db: db as unknown as Firestore, sink, env: ENV, nowMs: () => NOW + 60_000 });
    expect(sink.files.get(feedSegmentPath(3))).toBe(before);
    expect(verifyJws(sink.files.get(FEED_HEAD_PATH)!)).toMatchObject({ latest_seq: 3, generated_at: NOW / 1000 + 60 });
  });

  it('RED: a sink failure on the segment leaves every event unsequenced — no gap, no re-sequence', async () => {
    const db = createFakeFirestore();
    const sink = new MemorySink();
    const id = stage(db, { kind: 'adverse_event', wallet: 'w1', source: 'pe_1', atMs: NOW });
    sink.failOn = /segments/;
    await expect(run(db, sink)).rejects.toThrow('sink down');
    expect(db.store.get(`${STANDING_FEED_EVENTS_COLLECTION}/${id}`)).toMatchObject({ sequenced: false });
    expect(db.store.get(`${STANDING_FEED_STATE_COLLECTION}/${STANDING_FEED_HEAD_DOC}`)).toBeUndefined();
    // The lease was released: the next run proceeds and assigns seq 1.
    sink.failOn = null;
    expect(await run(db, sink)).toMatchObject({ status: 'published', latest_seq: 1 });
  });

  it('RED: a malformed staged event or head state blocks the run with nothing sequenced', async () => {
    const db = createFakeFirestore();
    const sink = new MemorySink();
    const good = stage(db, { kind: 'adverse_event', wallet: 'w1', source: 'pe_1', atMs: NOW });
    db.store.set(`${STANDING_FEED_EVENTS_COLLECTION}/bad`, { kind: 'surprise', handle: 'h', at_ms: NOW, sequenced: false });
    await expect(run(db, sink)).rejects.toBeInstanceOf(StandingFeedPublishError);
    expect(db.store.get(`${STANDING_FEED_EVENTS_COLLECTION}/${good}`)).toMatchObject({ sequenced: false });
    db.store.delete(`${STANDING_FEED_EVENTS_COLLECTION}/bad`);
    db.store.set(`${STANDING_FEED_STATE_COLLECTION}/${STANDING_FEED_HEAD_DOC}`, { latest_seq: 5, latest_segment: 1, latest_entry_sha256: null, segment_sha256: null });
    await expect(run(db, sink)).rejects.toThrow('standing_feed_head_state_invalid');
  });

  it('RED: no signing key refuses; a live lease held by another run does nothing', async () => {
    const db = createFakeFirestore();
    const sink = new MemorySink();
    await expect(publishStandingFeed({ db: db as unknown as Firestore, sink, env: {}, nowMs: () => NOW })).rejects.toThrow('standing_feed_signing_key_unavailable');
    db.store.set(`${STANDING_FEED_STATE_COLLECTION}/${STANDING_FEED_LEASE_DOC}`, { holder: 'other', expires_at_ms: NOW + 1000 });
    expect(await run(db, sink)).toEqual({ status: 'busy' });
    expect(sink.files.size).toBe(0);
  });

  it('sinks: only feed paths are written; no sink named and no dir = no sink', async () => {
    expect(isStandingFeedPath('feed/v1/head.json')).toBe(true);
    expect(isStandingFeedPath('feed/v1/segments/000000000042.json')).toBe(true);
    expect(isStandingFeedPath('feed/v1/segments/42.json')).toBe(false);
    expect(isStandingFeedPath('../etc/passwd')).toBe(false);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'feed-'));
    const local = new LocalDirectoryStandingFeedSink(dir);
    await local.put(FEED_HEAD_PATH, 'x.y.z');
    expect(fs.readFileSync(path.join(dir, FEED_HEAD_PATH), 'utf8')).toBe('x.y.z');
    await expect(local.put('feed/v1/../../escape.json', 'x')).rejects.toThrow('refused');
    expect(await resolveStandingFeedSink({})).toBeNull();
    expect(await resolveStandingFeedSink({ STANDING_FEED_SINK_DIR: dir })).toBeInstanceOf(LocalDirectoryStandingFeedSink);
    // RED: an unknown sink name refuses rather than falling back to the directory.
    await expect(resolveStandingFeedSink({ STANDING_FEED_SINK: 'gcs', STANDING_FEED_SINK_DIR: dir })).rejects.toThrow('standing feed sink unknown');
    fs.rmSync(dir, { recursive: true, force: true });
  });
});

describe('the Cloudflare R2 sink', () => {
  const R2_ENV = {
    STANDING_FEED_SINK: 'r2',
    STANDING_FEED_R2_ACCOUNT_ID: '0123456789abcdef0123456789abcdef',
    STANDING_FEED_R2_BUCKET: 'provian-standing-feed',
    STANDING_FEED_R2_ACCESS_KEY_ID: 'a'.repeat(32),
    STANDING_FEED_R2_SECRET_ACCESS_KEY: 'b'.repeat(64),
  };
  const CONFIG = { accountId: R2_ENV.STANDING_FEED_R2_ACCOUNT_ID, bucket: R2_ENV.STANDING_FEED_R2_BUCKET, accessKeyId: 'a'.repeat(32), secretAccessKey: 'b'.repeat(64) };
  type Sent = { url: string; method: string; headers: Record<string, string>; body: string; redirect: string };
  const recorder = (status: (url: string) => number = () => 200) => {
    const sent: Sent[] = [];
    const fetchImpl: FeedFetch = async (url, init) => {
      sent.push({ url, method: init.method, headers: init.headers, body: init.body, redirect: init.redirect });
      return { status: status(url), text: async () => '' };
    };
    return { sent, fetchImpl };
  };

  it('each put is one signed PUT to the R2 object URL with the feed file content type and cache life', async () => {
    const { sent, fetchImpl } = recorder();
    const sink = await resolveStandingFeedSink({ ...R2_ENV, STANDING_FEED_SINK_DIR: '/tmp/x' }, fetchImpl);
    expect(sink).toBeInstanceOf(R2StandingFeedSink);
    await sink!.put(FEED_HEAD_PATH, 'h.e.ad');
    await sink!.put(feedSegmentPath(1), 's.e.g');
    await sink!.put(feedSegmentPath(201), 's.e.g2');
    const base = 'https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/provian-standing-feed/';
    expect(sent.map((r) => [r.method, r.url, r.body, r.redirect, r.headers['content-type'], r.headers['cache-control']])).toEqual([
      ['PUT', `${base}feed/v1/head.json`, 'h.e.ad', 'error', 'application/json', 'public, max-age=30, no-transform'],
      ['PUT', `${base}feed/v1/segments/000000000001.json`, 's.e.g', 'error', 'application/json', 'public, max-age=0, no-transform'],
      ['PUT', `${base}feed/v1/segments/000000000201.json`, 's.e.g2', 'error', 'application/json', 'public, max-age=300, no-transform'],
    ]);
    const signedHeaderList = 'cache-control;content-type;host;x-amz-content-sha256;x-amz-date';
    for (const r of sent) {
      expect(Object.keys(r.headers).sort()).toEqual(['authorization', 'cache-control', 'content-type', 'x-amz-content-sha256', 'x-amz-date']);
      expect(r.headers['x-amz-content-sha256']).toBe(sha256Hex(r.body));
      expect(r.headers['x-amz-date']).toMatch(/^\d{8}T\d{6}Z$/);
      const day = r.headers['x-amz-date'].slice(0, 8);
      expect(r.headers.authorization.startsWith(`AWS4-HMAC-SHA256 Credential=${'a'.repeat(32)}/${day}/auto/s3/aws4_request, SignedHeaders=${signedHeaderList}, Signature=`)).toBe(true);
      // The signature covers this exact request: re-signed from what was sent, it matches.
      const { authorization, ...signedHeaders } = r.headers;
      const input = { method: 'PUT', url: r.url, headers: signedHeaders, payloadSha256: sha256Hex(r.body), region: 'auto', service: 's3', amzDate: r.headers['x-amz-date'] };
      expect(signSigV4(input, { accessKeyId: CONFIG.accessKeyId, secretAccessKey: CONFIG.secretAccessKey }).authorization).toBe(authorization);
      // RED: the same request signed with another secret does not match.
      expect(signSigV4(input, { accessKeyId: CONFIG.accessKeyId, secretAccessKey: 'c'.repeat(64) }).authorization).not.toBe(authorization);
    }
  });

  it('RED: any other path, or a missing or malformed setting, writes nothing and refuses', async () => {
    const { sent, fetchImpl } = recorder();
    const sink = await resolveStandingFeedSink(R2_ENV, fetchImpl);
    await expect(sink!.put('feed/v1/../../index.html', 'x')).rejects.toThrow('refused');
    await expect(sink!.put('index.html', 'x')).rejects.toThrow('refused');
    for (const name of ['STANDING_FEED_R2_ACCOUNT_ID', 'STANDING_FEED_R2_BUCKET', 'STANDING_FEED_R2_ACCESS_KEY_ID', 'STANDING_FEED_R2_SECRET_ACCESS_KEY']) {
      await expect(resolveStandingFeedSink({ ...R2_ENV, [name]: '' }, fetchImpl)).rejects.toThrow(name);
    }
    await expect(resolveStandingFeedSink({ ...R2_ENV, STANDING_FEED_R2_ACCOUNT_ID: 'evil.example.com/x' }, fetchImpl)).rejects.toThrow('not an account id');
    await expect(resolveStandingFeedSink({ ...R2_ENV, STANDING_FEED_R2_BUCKET: 'Bad_Bucket' }, fetchImpl)).rejects.toThrow('not a bucket name');
    expect(sent).toHaveLength(0);
  });

  it('a failed write throws: a non-2xx answer or a network failure', async () => {
    const bad = recorder(() => 403);
    await expect(new R2StandingFeedSink(CONFIG, bad.fetchImpl).put(FEED_HEAD_PATH, 'x')).rejects.toThrow('http_403');
    const down = new R2StandingFeedSink(CONFIG, async () => { throw new Error('connect ECONNREFUSED'); });
    await expect(down.put(FEED_HEAD_PATH, 'x')).rejects.toThrow('standing feed write failed');
  });

  it('RED: an R2 write failure on the segment leaves every event unsequenced and releases the lease', async () => {
    const db = createFakeFirestore();
    let failing = true;
    const { sent, fetchImpl } = recorder((url) => (failing && url.includes('/segments/') ? 500 : 200));
    const sink = (await resolveStandingFeedSink(R2_ENV, fetchImpl))!;
    const id = stage(db, { kind: 'adverse_event', wallet: 'w1', source: 'pe_1', atMs: NOW });
    await expect(run(db, sink)).rejects.toThrow('http_500');
    expect(db.store.get(`${STANDING_FEED_EVENTS_COLLECTION}/${id}`)).toMatchObject({ sequenced: false });
    expect(db.store.get(`${STANDING_FEED_STATE_COLLECTION}/${STANDING_FEED_HEAD_DOC}`)).toBeUndefined();
    failing = false;
    expect(await run(db, sink)).toMatchObject({ status: 'published', latest_seq: 1 });
    expect(sent.some((r) => r.url.endsWith('/feed/v1/head.json'))).toBe(true);
  });

  it('RED (L-2): losing the lease before writing head.json aborts without overwriting the head and uses If-None-Match on immutable segments', async () => {
    const db = createFakeFirestore();
    const putCalls: Array<{ path: string; opts: unknown }> = [];
    let expireLeaseBeforeHead = false;
    const sink: StandingFeedSink = {
      async put(p, _body, opts) {
        putCalls.push({ path: p, opts });
        if (expireLeaseBeforeHead && p.includes('/segments/000000000002')) {
          db.store.set(`${STANDING_FEED_STATE_COLLECTION}/${STANDING_FEED_LEASE_DOC}`, { holder: 'other-worker', expires_at_ms: NOW + 60_000 });
        }
      },
    };
    await run(db, sink); // bootstrap empty segment 1 (ifNoneMatch: '*')
    stage(db, { kind: 'adverse_event', wallet: 'w1', source: 'pe_1', atMs: NOW });
    await run(db, sink); // seq 1 replaces segment 1
    stage(db, { kind: 'adverse_event', wallet: 'w1', source: 'pe_2', atMs: NOW + 1 });
    expireLeaseBeforeHead = true;
    await expect(run(db, sink, { holder: 'worker-a' })).rejects.toThrow('standing_feed_lease_lost');
    expect(putCalls.filter((c) => c.path.includes('/segments/000000000002'))[0]?.opts).toEqual({ ifNoneMatch: '*' });
    expect(putCalls.filter((c) => c.path === FEED_HEAD_PATH)).toHaveLength(2);
  });
});
