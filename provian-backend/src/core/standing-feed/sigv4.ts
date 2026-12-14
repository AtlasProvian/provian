/**
 * AWS Signature Version 4 request signing, with Node `crypto` only — what the standing-feed sink
 * needs to write to Cloudflare R2's S3-compatible API (region `auto`, service `s3`).
 *
 * The canonical request follows the S3 rules: each path segment percent-encoded once (RFC 3986
 * unreserved characters kept), query parameters sorted and encoded, headers lower-cased, trimmed
 * and sorted, and the payload's SHA-256 (hex) as the final line.
 */
import crypto from 'crypto';

export const SIGV4_ALGORITHM = 'AWS4-HMAC-SHA256';

export interface SigV4Credentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
}

export interface SigV4Request {
  readonly method: string;
  readonly url: string;
  /** Every header to sign (the `host` header is added from the URL when absent). */
  readonly headers: Readonly<Record<string, string>>;
  /** Hex SHA-256 of the body (the empty string's for no body). */
  readonly payloadSha256: string;
  readonly region: string;
  readonly service: string;
  /** `YYYYMMDD'T'HHMMSS'Z'`. */
  readonly amzDate: string;
}

export interface SigV4Signed {
  readonly canonicalRequest: string;
  readonly stringToSign: string;
  readonly signature: string;
  readonly signedHeaders: string;
  readonly authorization: string;
  /** The headers to send: the signed ones plus `authorization`. */
  readonly headers: Readonly<Record<string, string>>;
}

export function sha256Hex(data: string | Buffer): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function hmac(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

/** RFC 3986 percent-encoding (unreserved characters `A-Z a-z 0-9 - _ . ~` kept). */
export function rfc3986(s: string): string {
  return encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/** `YYYYMMDD'T'HHMMSS'Z'` for a moment. */
export function amzDateOf(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
}

function canonicalUri(pathname: string): string {
  if (pathname === '' || pathname === '/') return '/';
  return pathname.split('/').map((seg) => rfc3986(decodeURIComponent(seg))).join('/');
}

function canonicalQuery(search: string): string {
  const params = new URLSearchParams(search);
  const pairs: Array<[string, string]> = [];
  params.forEach((v, k) => pairs.push([rfc3986(k), rfc3986(v)]));
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join('&');
}

/** The signing key for a day, region and service. */
export function sigV4SigningKey(secretAccessKey: string, dateStamp: string, region: string, service: string): Buffer {
  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, 'aws4_request');
}

/** Sign one request. Throws on a malformed date or URL rather than signing something else. */
export function signSigV4(req: SigV4Request, creds: SigV4Credentials): SigV4Signed {
  if (!/^\d{8}T\d{6}Z$/.test(req.amzDate)) throw new Error('sigv4_bad_date');
  if (!/^[0-9a-f]{64}$/.test(req.payloadSha256)) throw new Error('sigv4_bad_payload_hash');
  const url = new URL(req.url);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) headers[k.toLowerCase()] = v.trim().replace(/\s+/g, ' ');
  if (headers.host === undefined) headers.host = url.host;
  const names = Object.keys(headers).sort();
  const signedHeaders = names.join(';');
  const canonicalRequest = [
    req.method.toUpperCase(),
    canonicalUri(url.pathname),
    canonicalQuery(url.search),
    names.map((n) => `${n}:${headers[n]}\n`).join(''),
    signedHeaders,
    req.payloadSha256,
  ].join('\n');
  const dateStamp = req.amzDate.slice(0, 8);
  const scope = `${dateStamp}/${req.region}/${req.service}/aws4_request`;
  const stringToSign = [SIGV4_ALGORITHM, req.amzDate, scope, sha256Hex(canonicalRequest)].join('\n');
  const signature = crypto.createHmac('sha256', sigV4SigningKey(creds.secretAccessKey, dateStamp, req.region, req.service))
    .update(stringToSign, 'utf8').digest('hex');
  const authorization = `${SIGV4_ALGORITHM} Credential=${creds.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return { canonicalRequest, stringToSign, signature, signedHeaders, authorization, headers: { ...headers, authorization } };
}
