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
import { BucketStandingFeedSink, FEED_HEAD_PATH, feedSegmentPath, isStandingFeedPath, LocalDirectoryStandingFeedSink, resolveStandingFeedSink, type FeedBucket, type StandingFeedSink } from './sink';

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

  it('sinks: only feed paths are written; no bucket and no dir = no sink', async () => {
    expect(isStandingFeedPath('feed/v1/head.json')).toBe(true);
    expect(isStandingFeedPath('feed/v1/segments/000000000042.json')).toBe(true);
    expect(isStandingFeedPath('feed/v1/segments/42.json')).toBe(false);
    expect(isStandingFeedPath('../etc/passwd')).toBe(false);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'feed-'));
    const local = new LocalDirectoryStandingFeedSink(dir);
    await local.put(FEED_HEAD_PATH, 'x.y.z');
    expect(fs.readFileSync(path.join(dir, FEED_HEAD_PATH), 'utf8')).toBe('x.y.z');
    await expect(local.put('feed/v1/../../escape.json', 'x')).rejects.toThrow('refused');
    const noBucket = async (): Promise<FeedBucket> => { throw new Error('no bucket expected'); };
    expect(await resolveStandingFeedSink({}, noBucket)).toBeNull();
    expect(await resolveStandingFeedSink({ STANDING_FEED_SINK_DIR: dir }, noBucket)).toBeInstanceOf(LocalDirectoryStandingFeedSink);
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('the bucket sink writes each feed file whole, the head with a short cache life; RED: any other path writes nothing', async () => {
    const saved: Array<{ path: string; body: string; contentType: string; cacheControl: string }> = [];
    const bucket: FeedBucket = { async save(p, body, o) { saved.push({ path: p, body, ...o }); } };
    const asked: string[] = [];
    const sink = await resolveStandingFeedSink({ STANDING_FEED_BUCKET: 'provian-ai-standing-feed', STANDING_FEED_SINK_DIR: '/tmp/x' },
      async (name) => { asked.push(name); return bucket; });
    expect(sink).toBeInstanceOf(BucketStandingFeedSink);
    expect(asked).toEqual(['provian-ai-standing-feed']);
    await sink!.put(FEED_HEAD_PATH, 'h.e.ad');
    await sink!.put(feedSegmentPath(1), 's.e.g');
    await sink!.put(feedSegmentPath(201), 's.e.g2');
    // The first segment can be replaced (the empty segment of a feed with no events), so it is never
    // kept; a later segment is written once.
    expect(saved).toEqual([
      { path: 'feed/v1/head.json', body: 'h.e.ad', contentType: 'application/json', cacheControl: 'public, max-age=30, no-transform' },
      { path: 'feed/v1/segments/000000000001.json', body: 's.e.g', contentType: 'application/json', cacheControl: 'public, max-age=0, no-transform' },
      { path: 'feed/v1/segments/000000000201.json', body: 's.e.g2', contentType: 'application/json', cacheControl: 'public, max-age=300, no-transform' },
    ]);
    await expect(sink!.put('feed/v1/../../index.html', 'x')).rejects.toThrow('refused');
    await expect(sink!.put('index.html', 'x')).rejects.toThrow('refused');
    expect(saved).toHaveLength(3);
  });
});
