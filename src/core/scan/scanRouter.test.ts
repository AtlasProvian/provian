import { describe, it, expect } from 'vitest';
import { routeScannedCode, pairingCodeFromQr, isWalletConnectUri } from './scanRouter';
import { challengeLink } from '../presentation/challengeLink';
import type { ChallengeEnvelope } from '../presentation/challengeEnvelope';
import { deepLinkValidator, isChallengeLink, isPairingLink } from '../navigation/deepLinkValidator';
import { HANDOFF_QR_PREFIX } from '../walletHandoff/handoffCrypto';

const ENV = {
    v: 1, audience: 'gate.example.com', challenge: 'a'.repeat(64), issuedAt: 1790000000, expiresAt: 1790000900,
    requester: { type: 'domain', id: 'gate.example.com', kid: 'k1' }, return: 'https://gate.example.com/gates/onboarding/decide',
    sig: 'wCKhi7R6guyvFGbWMAq6y8qVlZglo7ci5P87VYSI-rM1qYPJJnSg8F53mi7rrPvhM-OXbeqc7OzUuwfiZ2blDA',
} as unknown as ChallengeEnvelope;
const WC = `wc:${'ab'.repeat(32)}@2?relay-protocol=irn&symKey=${'cd'.repeat(32)}`;
const noPromise = () => false;

describe('the one scan button routes every Provian code', () => {
    it('a gate challenge: the link and the raw JSON', () => {
        expect(routeScannedCode(challengeLink(ENV), noPromise)).toEqual({ kind: 'challenge', envelope: ENV });
        expect(routeScannedCode(JSON.stringify(ENV), noPromise)).toEqual({ kind: 'challenge', envelope: ENV });
    });
    it('a computer pairing code: the new link and the old code', () => {
        expect(routeScannedCode('https://provian.ai/pair/scan#code=0123456789ab', noPromise)).toEqual({ kind: 'pairing', code: '0123456789ab' });
        expect(routeScannedCode('provian-computer:0123456789AB', noPromise)).toEqual({ kind: 'pairing', code: '0123456789ab' });
    });
    it('WalletConnect, a promise share link, a promise code, a wallet address', () => {
        expect(routeScannedCode(WC, noPromise)).toEqual({ kind: 'walletconnect', uri: WC });
        const share = `https://provian.ai/p?d=abc#k=${'A'.repeat(43)}`;
        expect(routeScannedCode(share, noPromise)).toEqual({ kind: 'promise_link', url: share });
        expect(routeScannedCode('PROMISE-PAYLOAD', (d) => d === 'PROMISE-PAYLOAD')).toEqual({ kind: 'promise_code', data: 'PROMISE-PAYLOAD' });
        expect(routeScannedCode('ethereum:0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5@8453', noPromise))
            .toEqual({ kind: 'address', address: { address: '0x5e645329ea23a84d6fb6006376f0b2b5e3b575f5', chain: 'evm', chainId: 8453 } });
    });
    it('RED: other links, other schemes, a restore code and garbage are not routed', () => {
        for (const bad of [
            'https://evil.example.com/present#c=abc', 'https://provian.ai/pair/scan#code=xyz', 'provian-computer:short',
            'wc:nothex@2?x', 'javascript:alert(1)', 'hello', '', 'x'.repeat(9000),
            '{"kind":"provian-handoff","key":"secret"}', `${HANDOFF_QR_PREFIX}:v1:abcdef0123456789`,
        ]) expect(routeScannedCode(bad, noPromise)).toBeNull();
        expect(pairingCodeFromQr('https://provian.ai/pair/scan#code=0123456789ab&x=1')).toBeNull();
        expect(isWalletConnectUri(`wc:${'ab'.repeat(32)}@1?x`)).toBe(false);
    });
});

describe('the camera-opened links reach the app', () => {
    it('provian.ai/present and /pair/scan parse, fragment only', () => {
        const link = deepLinkValidator(challengeLink(ENV));
        expect(link && isChallengeLink(link)).toBe(true);
        const pair = deepLinkValidator('https://provian.ai/pair/scan#code=0123456789ab');
        expect(pair && isPairingLink(pair) && pair.params.code).toBe('0123456789ab');
        expect(deepLinkValidator(challengeLink(ENV).replace('https://provian.ai/', 'https://app.provian.ai/'))).not.toBeNull();
    });
    it('RED: a query string, an extra key, a bad code or another path is refused', () => {
        const enc = challengeLink(ENV).split('#c=')[1];
        for (const bad of [
            `https://provian.ai/present?x=1#c=${enc}`, `https://provian.ai/present#c=${enc}&d=1`, 'https://provian.ai/pair/scan#code=ZZZZ',
            `https://provian.ai/presentation#c=${enc}`, 'https://provian.ai/pair#code=0123456789ab', `https://provian.ai/present#c=${enc}!`,
        ]) expect(deepLinkValidator(bad)).toBeNull();
    });
});
