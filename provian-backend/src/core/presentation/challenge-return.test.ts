/**
 * The `return=` challenge line on the relay: the same pinned vector every package carries, and the
 * refusals of a return address off the requester's own domain.
 */
import { describe, it, expect } from '@jest/globals';
import { challengeSigningString, parseChallengeEnvelope, verifyChallengeEnvelope, isChallengeReturnUrl, type ChallengeEnvelope, type RequesterJwk } from './challenge';
import { CHALLENGE_ENVELOPE_MAX_BYTES, utf8ByteLength } from './gate-wire';

// The RFC 8032 test key of seed 00..1f (the SDK's pinned SEED_KEY), published as kid k1.
const DOMAIN_KEYS: RequesterJwk[] = [{ kty: 'OKP', crv: 'Ed25519', x: 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg', kid: 'k1' }];

// ── Return address (`return=`), pinned identically in every package ───────────────────────────
const RETURN_SIGNING_STRING = 'provian-challenge-v1\naud=gate.example.com\nchal=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\niat=1790000000\nexp=1790000900\nreq=domain:gate.example.com\nkid=k1\npresenter=\npredicates=4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\nreturn=https://gate.example.com/gates/onboarding/decide';
const RETURN_ENVELOPE = {
  v: 1,
  audience: 'gate.example.com',
  challenge: 'a'.repeat(64),
  issuedAt: 1790000000,
  expiresAt: 1790000900,
  requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' },
  return: 'https://gate.example.com/gates/onboarding/decide',
  sig: 'wCKhi7R6guyvFGbWMAq6y8qVlZglo7ci5P87VYSI-rM1qYPJJnSg8F53mi7rrPvhM-OXbeqc7OzUuwfiZ2blDA',
} as const;

describe('pinned vectors: return= challenge line', () => {
  const opts = (count?: { n: number }) => ({ fetchRequesterKeys: async () => { if (count) count.n++; return DOMAIN_KEYS; }, nowSeconds: 1790000100 });

  it('the return= line is byte-identical across packages and the pinned envelope verifies', async () => {
    const e = RETURN_ENVELOPE;
    expect(challengeSigningString({ audience: e.audience, challenge: e.challenge, issuedAt: e.issuedAt, expiresAt: e.expiresAt, requester: e.requester, return: e.return })).toBe(RETURN_SIGNING_STRING);
    const parsed = parseChallengeEnvelope(JSON.stringify(RETURN_ENVELOPE)) as ChallengeEnvelope;
    expect(parsed.return).toBe(e.return);
    expect((await verifyChallengeEnvelope(parsed, opts())).status).toBe('verified');
  });

  it('RED: a moved or stripped return address breaks the signature', async () => {
    const { return: _drop, ...stripped } = RETURN_ENVELOPE;
    expect(await verifyChallengeEnvelope(stripped as unknown as ChallengeEnvelope, opts())).toMatchObject({ status: 'invalid', reason: 'bad_signature' });
    const moved = { ...RETURN_ENVELOPE, return: 'https://gate.example.com/gates/other/decide' };
    expect(await verifyChallengeEnvelope(moved as unknown as ChallengeEnvelope, opts())).toMatchObject({ status: 'invalid', reason: 'bad_signature' });
  });

  it('RED: a return address off the requester domain is refused before any key fetch; unsigned cannot carry one', async () => {
    const count = { n: 0 };
    for (const bad of ['https://evil.example.com/x', 'https://gate.example.com.evil.com/x', 'https://gate.example.com@evil.com/x', 'https://gate.example.com:8443/x', 'http://gate.example.com/x', 'https://gate.example.com/x#f']) {
      expect(await verifyChallengeEnvelope({ ...RETURN_ENVELOPE, return: bad } as unknown as ChallengeEnvelope, opts(count))).toMatchObject({ status: 'invalid', reason: 'bad_return' });
    }
    expect(count.n).toBe(0);
    expect(parseChallengeEnvelope({ audience: 'gate.example.com', challenge: 'a'.repeat(64), return: 'https://gate.example.com/x' })).toBeNull();
  });
});

describe('isChallengeReturnUrl', () => {
  it('takes a path and query on the exact domain only', () => {
    expect(isChallengeReturnUrl('https://gate.example.com/gates/a/decide?s=1', 'gate.example.com')).toBe(true);
    expect(isChallengeReturnUrl('https://gate.example.com', 'gate.example.com')).toBe(false);
    expect(isChallengeReturnUrl(7, 'gate.example.com')).toBe(false);
  });
});

describe('the shared challenge size limit', () => {
  // An envelope padded through a field the parser carries as-is, to an exact UTF-8 size.
  const sized = (bytes: number, pad = 'x'): Record<string, unknown> => {
    const base = { audience: 'gate.example.com', challenge: 'a'.repeat(64), presenter: '' };
    const room = bytes - utf8ByteLength(JSON.stringify(base));
    const unit = utf8ByteLength(pad);
    const env = { ...base, presenter: pad.repeat(Math.floor(room / unit)) + 'x'.repeat(room % unit) };
    expect(utf8ByteLength(JSON.stringify(env))).toBe(bytes);
    return env;
  };
  it('an envelope of exactly CHALLENGE_ENVELOPE_MAX_BYTES parses; RED: one byte more is refused, as object or JSON', () => {
    expect(parseChallengeEnvelope(sized(CHALLENGE_ENVELOPE_MAX_BYTES))).not.toBeNull();
    expect(parseChallengeEnvelope(JSON.stringify(sized(CHALLENGE_ENVELOPE_MAX_BYTES)))).not.toBeNull();
    expect(parseChallengeEnvelope(sized(CHALLENGE_ENVELOPE_MAX_BYTES + 1))).toBeNull();
    expect(parseChallengeEnvelope(JSON.stringify(sized(CHALLENGE_ENVELOPE_MAX_BYTES + 1)))).toBeNull();
  });
  it('RED: the limit counts UTF-8 bytes, not UTF-16 units (multi-byte padding over the limit is refused)', () => {
    const over = sized(CHALLENGE_ENVELOPE_MAX_BYTES + 2, '\u00e9');
    expect(JSON.stringify(over).length).toBeLessThan(CHALLENGE_ENVELOPE_MAX_BYTES);
    expect(parseChallengeEnvelope(over)).toBeNull();
    expect(parseChallengeEnvelope(sized(CHALLENGE_ENVELOPE_MAX_BYTES, '\u00e9'))).not.toBeNull();
  });
});
