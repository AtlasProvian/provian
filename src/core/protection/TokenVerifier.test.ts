import { describe, it, expect } from 'vitest';
import { filterFakeTokens, isVerifiableToken, verifyTokenAddress } from './TokenVerifier';
import { TOKEN_ADDRESSES } from '../chains/evm/config';
import { BUILT_IN_PROTOCOL_PROOF } from '../protocol/proof.generated';

describe('TokenVerifier (L-8)', () => {
    it('recognizes USDC.e and PVT case-insensitively as verifiable tokens', () => {
        expect(isVerifiableToken('USDC.e')).toBe(true);
        expect(isVerifiableToken('usdc.e')).toBe(true);
        expect(isVerifiableToken('PVT')).toBe(true);
    });

    it('catches spoofed USDC.e on Arbitrum while accepting canonical USDC.e', () => {
        const canonical = TOKEN_ADDRESSES[42161]['USDC.e'];
        expect(verifyTokenAddress('USDC.e', canonical, 42161)).toMatchObject({ isCanonical: true, expectedAddress: canonical });
        const spoofed = verifyTokenAddress('USDC.e', '0x1111111111111111111111111111111111111111', 42161);
        expect(spoofed.isCanonical).toBe(false);
        expect(spoofed.expectedAddress).toBe(canonical);
        expect(spoofed.warning).toBeDefined();
    });

    it('catches spoofed PVT on Base while accepting canonical pointer PVT kernel', () => {
        const pvtAddr = (JSON.parse(BUILT_IN_PROTOCOL_PROOF) as { addresses: { kernel: string } }).addresses.kernel;
        expect(verifyTokenAddress('PVT', pvtAddr, 8453)).toMatchObject({ isCanonical: true, expectedAddress: pvtAddr });
        const fakes = filterFakeTokens([
            { symbol: 'PVT', contractAddress: '0x2222222222222222222222222222222222222222', chainId: 8453 },
            { symbol: 'USDC.e', contractAddress: '0x3333333333333333333333333333333333333333', chainId: 42161 },
        ]);
        expect(fakes).toHaveLength(2);
    });
});
