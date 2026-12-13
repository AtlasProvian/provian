/**
 * Request-bound presentations — the presenter's request-signing key.
 *
 * A presentation may commit an Ed25519 request-signing key (the algorithm Web Bot Auth uses) so the
 * presentation can ride inside an HTTP Message Signature: the presenter's proof of possession signs
 * the key's RFC 7638 JWK thumbprint into the binding (`rkey=` line), and the payload states it as
 * `request_key_thumbprint` under Provian's signature. A gate then accepts a request only when its
 * signature verifies under a key whose thumbprint equals that value — the request-signing key is
 * bound in the record to the presenter key.
 */
import crypto from 'crypto';

export interface Ed25519PublicJwk {
  readonly kty: 'OKP';
  readonly crv: 'Ed25519';
  readonly x: string;
}

/** Parse an untrusted JWK. Only Ed25519 public keys are accepted; a private member is refused. */
export function parseRequestKeyJwk(raw: unknown): Ed25519PublicJwk | null {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (r.kty !== 'OKP' || r.crv !== 'Ed25519' || typeof r.x !== 'string') return null;
  if ('d' in r) return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(r.x)) return null;
  if (Buffer.from(r.x, 'base64url').length !== 32) return null;
  return { kty: 'OKP', crv: 'Ed25519', x: r.x };
}

/** RFC 7638 thumbprint (SHA-256, base64url) over the required members in lexicographic order. */
export function jwkThumbprint(jwk: Ed25519PublicJwk): string {
  const canonical = `{"crv":"${jwk.crv}","kty":"${jwk.kty}","x":"${jwk.x}"}`;
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('base64url');
}

export const REQUEST_KEY_THUMBPRINT_RE = /^[A-Za-z0-9_-]{43}$/;
