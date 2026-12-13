/**
 * The compact presentation token — `{ tier, provian_jws }` — decodes to the payload its JWS signs.
 */
import { describe, it, expect } from '@jest/globals';
import { compactPresentationToken, decodePresentationToken } from './types';

const b64 = (o: unknown): string => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
const payload = { v: 2, tier: 'reputation', aud: 'gate.example', chal: 'c'.repeat(32) };
const jws = `${b64({ alg: 'EdDSA', typ: 'provian-presentation+jwt', kid: 'k' })}.${b64(payload)}.sig`;
const full = b64({ tier: 'reputation', payload, provian_jws: jws });

describe('compact presentation token', () => {
  it('drops the duplicate payload and decodes back to the payload the JWS carries', () => {
    const compact = compactPresentationToken(full);
    expect(compact.length).toBeLessThan(full.length);
    expect(JSON.parse(Buffer.from(compact, 'base64url').toString())).toEqual({ tier: 'reputation', provian_jws: jws });
    expect(decodePresentationToken(compact)).toEqual({ tier: 'reputation', provian_jws: jws, payload });
  });
  it('RED: a compact token whose JWS is not three parts, or whose payload is not an object, is malformed', () => {
    expect(decodePresentationToken(b64({ tier: 'reputation', provian_jws: 'a.b' }))).toBeNull();
    expect(decodePresentationToken(b64({ tier: 'reputation', provian_jws: `x.${b64([1])}.y` }))).toBeNull();
  });
  it('keeps the disclosure proofs, which the JWS does not carry', () => {
    const proofs = [{ pe_id: 'pe_1', envelope_hash: 'ab'.repeat(32) }];
    const compact = compactPresentationToken(b64({ tier: 'reputation', payload, provian_jws: jws, disclosure_proofs: proofs }));
    expect(decodePresentationToken(compact)).toEqual({ tier: 'reputation', provian_jws: jws, disclosure_proofs: proofs, payload });
  });
  it('a pe_fact token is left as it is', () => {
    const pe = b64({ tier: 'pe_fact', payload: { v: 1 } });
    expect(compactPresentationToken(pe)).toBe(pe);
  });
});
