import { createHash } from 'crypto';
import type { OutputDigest } from '../output-digests';
import { execFileSync } from '../quiet-child';

/**
 * The replay bound on a commit witness. The hook runs
 * report-pe in the background IMMEDIATELY after `git commit` returns, so the
 * committer timestamp of the commit it witnesses is seconds old. Ten minutes
 * absorbs a loaded machine, a slow chained repo hook, and a cold Node start,
 * while refusing the replay the review found: `git checkout <old sha>` then
 * invoking the hook over existing history (other authors' commits included).
 * This is a freshness bound on WHICH commit a witness may name, not an economic
 * threshold — it changes no price, weight, or count.
 */
export const COMMIT_WITNESS_FRESHNESS_MS = 10 * 60_000;
/** Tolerated committer-clock lead over now (a clock step between commit and hook). */
export const COMMIT_WITNESS_FUTURE_SKEW_MS = 60_000;

/** How far back HEAD's reflog is scanned for the commit entry (a hook fires seconds after it). */
export const COMMIT_WITNESS_REFLOG_SCAN = 200;
/** A reflog subject git writes when THIS repository creates a commit. */
export const COMMIT_REFLOG_SUBJECT = /^commit(?: \((?:initial|amend|merge)\))?: /;

/** What git says about the commit a hook invocation names. */
export interface CommitWitnessFacts {
  /** Full lowercase sha when the name resolves to a commit object in this repo, else null. */
  readonly resolvedSha: string | null;
  /**
   * This box MADE the commit: it appears in HEAD's reflog as a `commit` entry
   * (`commit:`, `commit (initial):`, `commit (amend):`, `commit (merge):`). Git
   * writes that entry before post-commit runs, it survives a branch switch or
   * pull that races the backgrounded hook, and a commit that only arrived here
   * (pull, fetch + merge, checkout of history) never carries one.
   */
  readonly madeOnThisBox: boolean;
  /** The resolved commit's COMMITTER time (ms), or null when unreadable. */
  readonly committerTimeMs: number | null;
}

export type CommitWitnessVerdict =
  | { readonly ok: true; readonly commitSha: string }
  | { readonly ok: false; readonly reason: string };

/**
 * PURE. A hook invocation witnesses a commit only when the commit exists in this
 * repository, this box's reflog records making it, and it was committed within
 * COMMIT_WITNESS_FRESHNESS_MS of now (and not more than
 * COMMIT_WITNESS_FUTURE_SKEW_MS in the future).
 */
export function evaluateCommitWitness(facts: CommitWitnessFacts, nowMs: number): CommitWitnessVerdict {
  if (facts.resolvedSha === null) return { ok: false, reason: 'the named commit does not exist in this repository' };
  if (!facts.madeOnThisBox) return { ok: false, reason: 'the named commit was not made in this repository on this box (no commit entry in its reflog)' };
  if (facts.committerTimeMs === null || !Number.isFinite(facts.committerTimeMs)) {
    return { ok: false, reason: 'the named commit has no readable committer time' };
  }
  const ageMs = nowMs - facts.committerTimeMs;
  if (ageMs > COMMIT_WITNESS_FRESHNESS_MS) {
    return { ok: false, reason: `the named commit was committed ${Math.round(ageMs / 1000)}s ago; a hook witnesses only a commit made in the last ${COMMIT_WITNESS_FRESHNESS_MS / 60_000} minutes` };
  }
  if (-ageMs > COMMIT_WITNESS_FUTURE_SKEW_MS) {
    return { ok: false, reason: 'the named commit\'s committer time is in the future' };
  }
  return { ok: true, commitSha: facts.resolvedSha };
}

/** Device-local replay key shared by both existing Git witnesses. No path,
 * client, branch, time, subject or patch content participates in identity. */
const FULL_OBJECT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
export function gitCommitKey(sha: string): string {
  if (!FULL_OBJECT.test(sha)) throw new Error('Expected a resolved commit object');
  return 'git_commit_' + sha;
}

export interface LocalCommit { sha: string; parent: string }

/**
 * The watcher covers a hook only while watching this repository. Reconstruct
 * the exact intervening local commits, never an inferred count or imported
 * range. Each step must be a fresh creation in the existing HEAD reflog
 * window, with the previous object as first parent. A checkout, gap, reset,
 * rewrite, or a locally unproved parent cannot establish this run.
 */
export function localCommitSequence(text: string, before: string, tip: string, now: number): LocalCommit[] {
  if (!FULL_OBJECT.test(before) || !FULL_OBJECT.test(tip) || before.length !== tip.length ||
      before === tip || !Number.isSafeInteger(now)) return [];
  const steps: LocalCommit[] = [];
  let expected = tip;
  for (const line of text.split('\n')) {
    const [sha, parents, seconds, action] = line.split('\t', 4);
    // A checkout can race the poll after a commit. It proves no creation
    // itself. Ignore only leading checkout records, then require the exact
    // changed tip and the complete verified run back to our observed base.
    if (!steps.length && action?.startsWith('checkout: ')) continue;
    if (sha !== expected || !parents || !/^\d+$/.test(seconds) || !action?.startsWith('commit: ')) return [];
    const parent = parents.split(' ')[0];
    if (!FULL_OBJECT.test(parent) || parent.length !== sha.length || steps.length >= COMMIT_WITNESS_REFLOG_SCAN) return [];
    if (!evaluateCommitWitness({ resolvedSha: sha, madeOnThisBox: COMMIT_REFLOG_SUBJECT.test(action),
      committerTimeMs: Number(seconds) * 1000 }, now).ok) return [];
    steps.push({ sha, parent });
    if (parent === before) return steps.reverse();
    expected = parent;
  }
  return [];
}

/** Runs only on a ref change, never an additional background scan. */
export function readLocalCommits(root: string, before: string, tip: string): LocalCommit[] {
  if (!FULL_OBJECT.test(before) || !FULL_OBJECT.test(tip)) return [];
  const log = execFileSync('git', ['-C', root, 'log', '-g', '--format=%H%x09%P%x09%ct%x09%gs',
    '-n', String(COMMIT_WITNESS_REFLOG_SCAN), 'HEAD'], {
    encoding: 'utf-8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'],
    env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1' },
  });
  return localCommitSequence(log, before, tip, Date.now());
}

/** Read only immutable Git objects. A name is never an argument to a shell,
 * an output identifier, or a path opened in the working tree. */
export function gitCommitOutputs(root: string, sha: string): OutputDigest[] {
  if (!FULL_OBJECT.test(sha)) throw Error('Expected a resolved commit object');
  const outputs: OutputDigest[] = [{ kind: 'commit', hash: 'git:' + sha }];
  try {
    // NUL boundaries preserve spaces, tabs and quoted names. Renames are
    // represented as a deletion (no blob) and a creation (the new blob).
    const names = execFileSync('git', ['-C', root, 'show', '--no-ext-diff', '--no-textconv',
      '--format=', '--no-renames', '--name-only', '-z', sha], {
      encoding: 'buffer', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'],
      env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1' },
    });
    for (const file of new TextDecoder('utf-8', { fatal: true }).decode(names).split('\0').filter(Boolean).slice(0, 20)) {
      const digest = fileContentDigestAtCommit(root, sha, file);
      if (digest) outputs.push({ hash: digest, kind: 'file' });
    }
  } catch { /* No guessing from the current working tree. The verified commit remains. */ }
  return outputs;
}

/** SHA-256 of the actual stored blob, excluding unreadable or >8 MiB objects. */
export function fileContentDigestAtCommit(repoRoot: string, commit: string, filePath: string): string | null {
  try {
    if (!FULL_OBJECT.test(commit) || !filePath) return null;
    const bytes = execFileSync('git', ['-C', repoRoot, 'cat-file', 'blob', commit + ':' + filePath], {
      encoding: 'buffer', timeout: 5000, maxBuffer: 8 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
      env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1' },
    });
    return 'sha256:' + createHash('sha256').update(bytes).digest('hex');
  } catch { return null; }
}
