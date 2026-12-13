/**
 * Standing-feed sinks — where the publisher writes the feed's static files.
 *
 * The feed is a set of static files a CDN serves; gates poll the CDN, never the relay. The
 * publisher writes through this interface. Two implementations exist:
 *
 * - {@link LocalDirectoryStandingFeedSink}: a local directory (`STANDING_FEED_SINK_DIR`). Every
 *   write is atomic (temporary file + rename), so a reader never sees half a file.
 * - {@link BucketStandingFeedSink}: a public Cloud Storage bucket (`STANDING_FEED_BUCKET`), written
 *   through the relay's own service account. Each write replaces one object whole.
 *
 * Only the two file shapes the feed defines may be written (`feed/v1/head.json` and
 * `feed/v1/segments/<first seq>.json`); any other path is refused, so a caller can never write
 * outside the feed's tree.
 */
import fs from 'fs';
import path from 'path';

export const STANDING_FEED_SINK_DIR_ENV = 'STANDING_FEED_SINK_DIR';
export const FEED_HEAD_PATH = 'feed/v1/head.json';
/** A segment's file name is its first sequence number, zero-padded to 12 digits. */
export const feedSegmentPath = (firstSeq: number): string => `feed/v1/segments/${String(firstSeq).padStart(12, '0')}.json`;

const FEED_PATH_RE = /^feed\/v1\/(?:head|segments\/[0-9]{12})\.json$/;

/** True only for the feed's own file paths. */
export function isStandingFeedPath(p: string): boolean {
  return typeof p === 'string' && FEED_PATH_RE.test(p);
}

export interface StandingFeedSink {
  /** Write (or replace) one feed file. Throws on any failure; never half-writes. */
  put(relativePath: string, body: string): Promise<void>;
}

export class LocalDirectoryStandingFeedSink implements StandingFeedSink {
  constructor(private readonly root: string) {
    if (!path.isAbsolute(root)) throw new Error('standing feed sink directory must be an absolute path');
  }

  async put(relativePath: string, body: string): Promise<void> {
    if (!isStandingFeedPath(relativePath)) throw new Error(`standing feed path refused: ${relativePath}`);
    const target = path.join(this.root, relativePath);
    await fs.promises.mkdir(path.dirname(target), { recursive: true });
    const tmp = `${target}.${process.pid}.${Date.now()}.tmp`;
    await fs.promises.writeFile(tmp, body, { encoding: 'utf8', mode: 0o644 });
    await fs.promises.rename(tmp, target);
  }
}

/** The bucket the feed is published to; its objects are public and served from Google's edge. */
export const STANDING_FEED_BUCKET_ENV = 'STANDING_FEED_BUCKET';

/**
 * Seconds a reader (or Google's edge cache) may keep each file. The head is rewritten every run, so
 * it is short; a segment after the first is written once, so it may be kept longer; the first
 * segment is not kept at all (see put). A gate's staleness limit is far above both.
 */
export const FEED_HEAD_MAX_AGE_SECONDS = 30;
export const FEED_SEGMENT_MAX_AGE_SECONDS = 300;

/** The one call the sink makes on a bucket: write one object whole (never resumable, never partial). */
export interface FeedBucket {
  save(objectPath: string, body: string, options: { contentType: string; cacheControl: string }): Promise<void>;
}

const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,61}[a-z0-9]$/;

/** A Cloud Storage bucket sink: each put is a single whole-object write. */
export class BucketStandingFeedSink implements StandingFeedSink {
  constructor(private readonly bucket: FeedBucket) {}

  async put(relativePath: string, body: string): Promise<void> {
    if (!isStandingFeedPath(relativePath)) throw new Error(`standing feed path refused: ${relativePath}`);
    // The head is rewritten every run. The first segment is the one file replaced after it is first
    // written (the empty segment of a feed with no events yet), so it is never kept; every later
    // segment is written once.
    const maxAge = relativePath === FEED_HEAD_PATH ? FEED_HEAD_MAX_AGE_SECONDS
      : relativePath === feedSegmentPath(1) ? 0 : FEED_SEGMENT_MAX_AGE_SECONDS;
    await this.bucket.save(relativePath, body, { contentType: 'application/json', cacheControl: `public, max-age=${maxAge}, no-transform` });
  }
}

/** The bucket through the relay's own service account (firebase-admin's storage client). */
export async function gcsFeedBucket(bucketName: string): Promise<FeedBucket> {
  if (!BUCKET_NAME_RE.test(bucketName)) throw new Error('standing feed bucket name is not a bucket name');
  const { getStorage } = await import('firebase-admin/storage');
  const bucket = getStorage().bucket(bucketName);
  return {
    async save(objectPath, body, options) {
      await bucket.file(objectPath).save(body, {
        resumable: false,
        contentType: options.contentType,
        metadata: { cacheControl: options.cacheControl },
      });
    },
  };
}

/**
 * The configured sink, or null when none is configured (the publisher then refuses to run). A
 * bucket wins over a directory; a bucket name that is not one refuses rather than falling back.
 */
export async function resolveStandingFeedSink(
  env: Record<string, string | undefined> = process.env,
  bucketFor: (name: string) => Promise<FeedBucket> = gcsFeedBucket,
): Promise<StandingFeedSink | null> {
  const bucket = env[STANDING_FEED_BUCKET_ENV]?.trim();
  if (bucket) return new BucketStandingFeedSink(await bucketFor(bucket));
  const dir = env[STANDING_FEED_SINK_DIR_ENV];
  if (typeof dir !== 'string' || dir.trim().length === 0) return null;
  return new LocalDirectoryStandingFeedSink(dir.trim());
}
