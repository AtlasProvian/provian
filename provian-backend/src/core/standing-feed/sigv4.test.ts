/**
 * AWS Signature Version 4 against AWS's own published examples, each with a RED control: a wrong
 * secret (or a changed request byte) produces a different signature.
 */
import { describe, it, expect } from '@jest/globals';
import { amzDateOf, sha256Hex, signSigV4 } from './sigv4';

const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

describe('SigV4 against the published AWS examples', () => {
  // The Signature Version 4 test suite, "get-vanilla".
  const vanilla = {
    method: 'GET',
    url: 'https://example.amazonaws.com/',
    headers: { 'X-Amz-Date': '20150830T123600Z' },
    payloadSha256: EMPTY_SHA256,
    region: 'us-east-1',
    service: 'service',
    amzDate: '20150830T123600Z',
  };
  const vanillaCreds = { accessKeyId: 'AKIDEXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' };

  it('get-vanilla: the canonical request, signature and Authorization header', () => {
    const s = signSigV4(vanilla, vanillaCreds);
    expect(s.canonicalRequest).toBe(['GET', '/', '', 'host:example.amazonaws.com', 'x-amz-date:20150830T123600Z', '', 'host;x-amz-date', EMPTY_SHA256].join('\n'));
    expect(s.signature).toBe('5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31');
    expect(s.authorization).toBe('AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31');
  });

  it('RED: a wrong secret, or another date, signs differently', () => {
    const good = signSigV4(vanilla, vanillaCreds).signature;
    expect(signSigV4(vanilla, { ...vanillaCreds, secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEX' }).signature).not.toBe(good);
    expect(signSigV4({ ...vanilla, headers: { 'X-Amz-Date': '20150830T123601Z' }, amzDate: '20150830T123601Z' }, vanillaCreds).signature).not.toBe(good);
  });

  // The Amazon S3 documentation's signed GET Object example (header-based authentication).
  const s3Get = {
    method: 'GET',
    url: 'https://examplebucket.s3.amazonaws.com/test.txt',
    headers: { Range: 'bytes=0-9', 'x-amz-content-sha256': EMPTY_SHA256, 'x-amz-date': '20130524T000000Z' },
    payloadSha256: EMPTY_SHA256,
    region: 'us-east-1',
    service: 's3',
    amzDate: '20130524T000000Z',
  };
  const s3Creds = { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' };

  it('S3 GET Object: the published signature', () => {
    const s = signSigV4(s3Get, s3Creds);
    expect(s.signedHeaders).toBe('host;range;x-amz-content-sha256;x-amz-date');
    expect(s.signature).toBe('f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
  });

  it('RED: S3 GET Object with a wrong secret or another range does not match', () => {
    expect(signSigV4(s3Get, { ...s3Creds, secretAccessKey: 'x' + s3Creds.secretAccessKey.slice(1) }).signature)
      .not.toBe('f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
    expect(signSigV4({ ...s3Get, headers: { ...s3Get.headers, Range: 'bytes=0-10' } }, s3Creds).signature)
      .not.toBe('f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41');
  });

  it('dates and payload hashes', () => {
    expect(amzDateOf(Date.UTC(2015, 7, 30, 12, 36, 0))).toBe('20150830T123600Z');
    expect(sha256Hex('')).toBe(EMPTY_SHA256);
    expect(() => signSigV4({ ...vanilla, amzDate: '2015-08-30' }, vanillaCreds)).toThrow('sigv4_bad_date');
    expect(() => signSigV4({ ...vanilla, payloadSha256: 'nope' }, vanillaCreds)).toThrow('sigv4_bad_payload_hash');
  });
});
