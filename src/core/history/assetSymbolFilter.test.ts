import { describe, expect, it } from 'vitest';
import { matchesAssetSymbol } from './assetSymbolFilter';

describe('matchesAssetSymbol', () => {
    it('matches the row symbol case-blind', () => {
        expect(matchesAssetSymbol({ symbol: 'USDC' }, 'usdc')).toBe(true);
        expect(matchesAssetSymbol({ symbol: 'ETH' }, 'USDC')).toBe(false);
    });

    it('matches either side of a swap', () => {
        const swap = { symbol: 'ETH', swapFromSymbol: 'ETH', swapToSymbol: 'USDC' };
        expect(matchesAssetSymbol(swap, 'USDC')).toBe(true);
        expect(matchesAssetSymbol(swap, 'ETH')).toBe(true);
        expect(matchesAssetSymbol(swap, 'SOL')).toBe(false);
    });

    it('matches nothing for an empty symbol', () => {
        expect(matchesAssetSymbol({ symbol: '' }, '')).toBe(false);
        expect(matchesAssetSymbol({ symbol: 'PVT' }, '  ')).toBe(false);
    });
});
