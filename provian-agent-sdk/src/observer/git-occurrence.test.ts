import { describe, expect, it } from 'vitest';
import { localCommitSequence, gitCommitKey, COMMIT_WITNESS_FRESHNESS_MS } from './git-occurrence';

const now = 1_800_000_000_000;
const [a,b,c,d] = ['a','b','c','d'].map(x => x.repeat(40));
const line = (id: string, parent: string, action = 'commit: same', at = now) =>
  [id, parent, at/1000, action].join('\t');
const local = (...rows: string[]) => localCommitSequence(rows.join('\n'), a, c, now);

describe('independent repository effect', () => {
  it('keeps two equally timed, identically named local commits in creation order', () => {
    expect(local(line(c,b),line(b,a))).toEqual([{sha:b,parent:a},{sha:c,parent:b}]);
    expect(gitCommitKey(c)).not.toBe(gitCommitKey(b));
    expect(gitCommitKey(c)).toMatch(/^[A-Za-z0-9_-]{16,128}$/);
    expect(gitCommitKey('e'.repeat(64))).toHaveLength(75);
    for (const invalid of ['HEAD','',c.slice(0,8),c+'x',c+';']) expect(() => gitCommitKey(invalid)).toThrow();
  });
  it('sees local commits behind a subsequent checkout but never treats checkout as a commit', () => {
    expect(local(line(d,c,'checkout: another branch'),line(c,a))).toEqual([{sha:c,parent:a}]);
    expect(local(line(c,a,'checkout: same tip'),line(c,b),line(b,a))).toHaveLength(2);
    expect(local(line(c,a,'checkout: same tip'),line(d,a))).toEqual([]);
  });
  it('refuses an incomplete run, nonlocal movement or expired evidence', () => {
    expect(local(line(c,b))).toEqual([]);
    expect(local(line(c,b),line(d,a))).toEqual([]);
    expect(local(line(c,b),line(b,a,'commit: test',now-COMMIT_WITNESS_FRESHNESS_MS-1000))).toEqual([]);
    expect(local(line(c,a,'commit: test',now+120_000))).toEqual([]);
    for (const action of ['pull: Fast-forward','reset: moving','checkout: switch','rebase: apply','commit (amend): same'])
      expect(local(line(c,a,action))).toEqual([]);
    expect(local(line(c,b),line(b,a,'reset: skipped'))).toEqual([]);
    expect(local(line('HEAD',a))).toEqual([]);
  });
});
