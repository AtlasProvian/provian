/**
 * Standing-feed sinks — where the publisher writes the feed's static files.
 *
 * The feed is a set of static files a CDN serves; gates poll the CDN, never the relay. The
 * publisher writes through this interface. Two implementations exist:
 *
 * - {@link LocalDirectoryStandingFeedSink}: a local directory (`STANDING_FEED_SINK_DIR`). Every
 *   write is atomic (temporary file + rename), so a reader never sees half a file.
 * - {@link ObjectStoreStandingFeedSink}: an R2/S3-compatible bucket. It is NOT enabled: it holds
 *   its configuration and refuses every write until it is deliberately wired, and nothing resolves
 *   to it today.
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

/** Configuration an object-store sink would need. */
export interface ObjectStoreSinkConfig {
  readonly endpoint: string;
  readonly bucket: string;
}

/**
 * An R2/S3-compatible bucket sink. NOT ENABLED: every write is refused. Publishing the feed to a
 * bucket waits for its release; this class exists so that wiring is one change, not a design.
 */
export class ObjectStoreStandingFeedSink implements StandingFeedSink {
  constructor(readonly config: ObjectStoreSinkConfig) {}

  async put(relativePath: string): Promise<void> {
    if (!isStandingFeedPath(relativePath)) throw new Error(`standing feed path refused: ${relativePath}`);
    throw new Error('standing_feed_object_store_sink_not_enabled');
  }
}

/** The configured sink, or null when none is configured (the publisher then refuses to run). */
export function resolveStandingFeedSink(env: Record<string, string | undefined> = process.env): StandingFeedSink | null {
  const dir = env[STANDING_FEED_SINK_DIR_ENV];
  if (typeof dir !== 'string' || dir.trim().length === 0) return null;
  return new LocalDirectoryStandingFeedSink(dir.trim());
}
