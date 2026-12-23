import { describe, expect, it } from 'vitest';
import {
  CHALLENGE_ENVELOPE_MAX_BYTES, CHALLENGE_LINK_MAX_LEN, CONTEST_STATEMENT_MAX_CODE_POINTS,
  challengeEnvelopeWithinLimit, parseContestStatement, readReturnAnswer, utf8ByteLength,
} from './gate-wire';
import { parseChallengeEnvelope } from './challenge';
import { challengeLink, parseChallengeLink } from './challenge-link';
import { PREDICATE_SET_MAX } from './presentation';
import { DISCLOSURE_REQUESTS_MAX, DISCLOSURE_FIELDS_MAX, DISCLOSURE_FIELD_PATH_MAX_DEPTH } from './disclosure-request';

describe('the gate wire', () => {
  it('reads a JSON decision on a 2xx, and a 2xx with no decision as received, never acceptance', () => {
    const allow = readReturnAnswer(200, JSON.stringify({ decision: 'allow', reasons: ['ok'] }));
    expect(allow).toMatchObject({ delivered: true, decision: 'allow', reasons: ['ok'], repeat: false });
    // RED control: a 204 and a 200 with no decision are received, not allow.
    expect(readReturnAnswer(204, '')).toMatchObject({ delivered: true, decision: 'received', reasons: [] });
    for (const status of [204, 205]) {
      expect(readReturnAnswer(status, '{"decision":"allow"}')).toMatchObject({ delivered: true, decision: 'received' });
    }
    expect(readReturnAnswer(200, '{"ok":true}')).toMatchObject({ delivered: true, decision: 'received' });
    expect(readReturnAnswer(200, 'thanks')).toMatchObject({ delivered: true, decision: 'received' });
  });

  it.each([200, 409])('requires consistent evidence of allow on a %i', (status) => {
    const read = (body: object) => readReturnAnswer(status, JSON.stringify(body));
    const delivery = { delivered: true, repeat: status === 409 };
    for (const body of [{ allowed: true }, { decision: 'allow' }, { decision: 'allow', allowed: true }]) {
      expect(read(body)).toMatchObject({ ...delivery, decision: 'allow' });
    }
    for (const body of [{ decision: 'block', allowed: true }, { decision: 'allow', allowed: false }]) {
      expect(read(body)).toMatchObject({ ...delivery, decision: 'block', body });
    }
    for (const body of [{ decision: 'pending', allowed: true }, { decision: 'allow', allowed: 'false' }]) {
      expect(read(body)).toMatchObject({ ...delivery, decision: 'received', body });
    }
  });

  it('reads any 403 as a refusal: JSON, plain text or empty', () => {
    expect(readReturnAnswer(403, JSON.stringify({ decision: 'block', reasons: ['too new'] })))
      .toMatchObject({ delivered: true, decision: 'block', reasons: ['too new'] });
    expect(readReturnAnswer(403, 'Not admitted: record too short\nmore detail'))
      .toMatchObject({ delivered: true, decision: 'block', reasons: ['Not admitted: record too short'] });
    expect(readReturnAnswer(403, '')).toMatchObject({ delivered: true, decision: 'block', reasons: [] });
    // A 403 never reads as allow, even when its body claims it.
    expect(readReturnAnswer(403, '{"decision":"allow"}')).toMatchObject({ decision: 'block' });
  });

  it('reads a 409 as the earlier answer, and refuses redirects and other statuses', () => {
    expect(readReturnAnswer(409, '{"already_decided":true,"decision":"allow"}')).toMatchObject({ delivered: true, decision: 'allow', repeat: true });
    expect(readReturnAnswer(409, 'already')).toMatchObject({ delivered: true, decision: 'received', repeat: true });
    expect(readReturnAnswer(302, '')).toEqual({ delivered: false, status: 302, error: 'redirect_refused' });
    expect(readReturnAnswer(500, '{"decision":"allow"}')).toEqual({ delivered: false, status: 500, error: 'http_500' });
    expect(readReturnAnswer(401, 'no')).toEqual({ delivered: false, status: 401, error: 'http_401' });
  });

  it('names an oversized answer the same way on every path', () => {
    expect(readReturnAnswer(200, null)).toEqual({ delivered: false, status: 200, error: 'answer_too_large' });
    expect(readReturnAnswer(403, null)).toEqual({ delivered: false, status: 403, error: 'answer_too_large' });
  });

  it('keeps at most six reasons of 500 characters', () => {
    const many = Array.from({ length: 9 }, (_, i) => `${i}`.repeat(600));
    const r = readReturnAnswer(403, JSON.stringify({ reasons: many }));
    expect(r.delivered && r.reasons.length).toBe(6);
    expect(r.delivered && r.reasons.every((x) => x.length === 500)).toBe(true);
  });

  it('counts UTF-8 bytes and bounds envelopes, with a RED control just past the limit', () => {
    expect(utf8ByteLength('a')).toBe(1);
    expect(utf8ByteLength('é')).toBe(2);
    expect(utf8ByteLength('€')).toBe(3);
    expect(utf8ByteLength('😀')).toBe(4);
    const pad = (n: number) => ({ v: 1, x: 'a'.repeat(n) });
    const base = JSON.stringify(pad(0)).length;
    expect(challengeEnvelopeWithinLimit(pad(CHALLENGE_ENVELOPE_MAX_BYTES - base))).toBe(true);
    expect(challengeEnvelopeWithinLimit(pad(CHALLENGE_ENVELOPE_MAX_BYTES - base + 1))).toBe(false);
    // The largest envelope, base64url-encoded behind the longer of the two link prefixes, fits a link.
    expect('https://app.provian.ai/present#c='.length + Math.ceil(CHALLENGE_ENVELOPE_MAX_BYTES * 4 / 3)).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
  });

  it('counts a contest statement in code points after trimming, the relay rule', () => {
    expect(parseContestStatement('  hi  ')).toBe('hi');
    expect(parseContestStatement('   ')).toBeNull();
    expect(parseContestStatement(5)).toBeNull();
    expect(parseContestStatement('a'.repeat(CONTEST_STATEMENT_MAX_CODE_POINTS))).not.toBeNull();
    // RED: 2,001 letters is refused.
    expect(parseContestStatement('a'.repeat(CONTEST_STATEMENT_MAX_CODE_POINTS + 1))).toBeNull();
    // 2,000 emoji are 4,000 UTF-16 units and still within the limit; 2,001 are not.
    expect(parseContestStatement('😀'.repeat(CONTEST_STATEMENT_MAX_CODE_POINTS))).not.toBeNull();
    expect(parseContestStatement('😀'.repeat(CONTEST_STATEMENT_MAX_CODE_POINTS + 1))).toBeNull();
  });
});

describe('the largest valid challenge fits every reader', () => {

  /** Every field at its longest: 64 questions of 64 of the longest numbers, 16 record requests of 32 six-level fields. */
  function largestEnvelope(): Record<string, unknown> {
    const num = (i: number) => -1.7976931348623157e308 + i * 1e292;
    const predicates = Array.from({ length: PREDICATE_SET_MAX }, (_, i) => ({
      field: `f${String(i).padStart(3, '0')}`.padEnd(128, 'x'), op: 'in',
      set: Array.from({ length: PREDICATE_SET_MAX }, (_, n) => num(n)),
    }));
    // A field path is at most 256 characters of at most six segments.
    const seg = (r: number, f: number, d: number) => `${r}_${f}_${d}_`.padEnd(d === DISCLOSURE_FIELD_PATH_MAX_DEPTH - 1 ? 46 : 41, 'y');
    const disclosures = Array.from({ length: DISCLOSURE_REQUESTS_MAX }, (_, r) => ({
      kind: 'witness', issuer: `i${r}`.padEnd(128, 'z'), signer: `s${r}`.padEnd(128, 'w'), limit: 50,
      fields: Array.from({ length: DISCLOSURE_FIELDS_MAX }, (_, f) => Array.from({ length: DISCLOSURE_FIELD_PATH_MAX_DEPTH }, (_, d) => seg(r, f, d)).join('.')),
      content: ['artifacts', 'description', 'fact_tier', 'intent'],
    }));
    return { v: 1, audience: 'a'.repeat(512), challenge: 'c'.repeat(512), predicates, disclosures, issuedAt: 1790000000, expiresAt: 1790000900 };
  }

  it('parses, stays within the envelope limit and round-trips its link', () => {
    const env = parseChallengeEnvelope(largestEnvelope());
    expect(env).not.toBeNull();
    const bytes = utf8ByteLength(JSON.stringify(env));
    expect(bytes).toBeGreaterThan(200 * 1024); // the construction really is large
    expect(bytes).toBeLessThanOrEqual(CHALLENGE_ENVELOPE_MAX_BYTES);
    const link = challengeLink(env!);
    expect(link.length).toBeLessThanOrEqual(CHALLENGE_LINK_MAX_LEN);
    expect(parseChallengeLink(link)).toEqual(env);
  });

  it('RED: an envelope past the limit is refused by the parser and its link by the reader', () => {
    // A field the parser carries through unbounded (the requester block) pushes it over.
    const over = { ...largestEnvelope(), requester: { type: 'domain', id: 'gate.example.com', kid: 'k'.repeat(CHALLENGE_ENVELOPE_MAX_BYTES) } };
    expect(challengeEnvelopeWithinLimit(over)).toBe(false);
    expect(parseChallengeEnvelope(over)).toBeNull();
    const link = 'https://provian.ai/present#c=' + Buffer.from(JSON.stringify(over), 'utf8').toString('base64url');
    expect(parseChallengeLink(link)).toBeNull();
  });
});
