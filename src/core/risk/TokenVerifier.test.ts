import { describe, expect, it } from 'vitest';
import { TOKEN_ADDRESSES } from '../chains/evm/config';
import { EXPECTED_DECIMALS } from '../../data/verified-tokens';
import TokenVerifier from './TokenVerifier';

describe('Risk TokenVerifier canonical allowlist', () => {
    it('verifies every canonical token in TOKEN_ADDRESSES as known-good without collision warnings', async () => {
        for (const [chainIdStr, tokens] of Object.entries(TOKEN_ADDRESSES)) {
            const chainId = Number(chainIdStr);
            for (const [symbol, address] of Object.entries(tokens)) {
                const decimals = EXPECTED_DECIMALS[symbol] ?? 18;
                const result = await TokenVerifier.verifyToken({
                    address,
                    symbol,
                    decimals,
                    chainId,
                });
                expect(result.isImpersonator, `${chainId} ${symbol}`).toBe(false);
                expect(result.block, `${chainId} ${symbol}`).toBe(false);
            }
        }
    });

    it('blocks fake tokens impersonating Base USDT or Arbitrum USDC.e', async () => {
        const fakeBaseUsdt = await TokenVerifier.verifyToken({
            address: '0x000000000000000000000000000000000000dead',
            symbol: 'USDT',
            decimals: 6,
            chainId: 8453,
        });
        expect(fakeBaseUsdt.isImpersonator).toBe(true);
        expect(fakeBaseUsdt.block).toBe(true);

        const fakeArbUsdce = await TokenVerifier.verifyToken({
            address: '0x000000000000000000000000000000000000dead',
            symbol: 'USDC.e',
            decimals: 6,
            chainId: 42161,
        });
        expect(fakeArbUsdce.isImpersonator).toBe(true);
        expect(fakeArbUsdce.block).toBe(true);
    });
});
