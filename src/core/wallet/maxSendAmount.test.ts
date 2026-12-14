import { describe, expect, it } from 'vitest';
import { atomicToDecimal, decimalToAtomic, maxSendAmount, paysOwnNetworkFee, usdFeeToAtomic } from './maxSendAmount';

describe('paysOwnNetworkFee', () => {
    it('is true for the native coin of its chain', () => {
        expect(paysOwnNetworkFee({ symbol: 'ETH', chain: 'Base' })).toBe(true);
        expect(paysOwnNetworkFee({ symbol: 'ETH', chain: 'Arbitrum' })).toBe(true);
        expect(paysOwnNetworkFee({ symbol: 'SOL', chain: 'Solana' })).toBe(true);
    });

    it('is false for tokens, which pay their fee in the native coin', () => {
        expect(paysOwnNetworkFee({ symbol: 'USDC', chain: 'Base', tokenAddress: '0xabc' })).toBe(false);
        expect(paysOwnNetworkFee({ symbol: 'USDC', chain: 'Solana', tokenAddress: 'EPjF' })).toBe(false);
        expect(paysOwnNetworkFee({ symbol: 'PVT', chain: 'Base', tokenAddress: '0xdef' })).toBe(false);
        expect(paysOwnNetworkFee({ symbol: 'WETH', chain: 'Base', tokenAddress: '0x420' })).toBe(false);
        expect(paysOwnNetworkFee({ symbol: 'SOL', chain: 'Base', tokenAddress: '0x123' })).toBe(false);
    });
});

describe('decimalToAtomic / atomicToDecimal', () => {
    it('rounds a balance down and a fee up', () => {
        expect(decimalToAtomic('1.2345678', 6, 'floor')).toBe(1_234_567n);
        expect(decimalToAtomic('1.2345678', 6, 'ceil')).toBe(1_234_568n);
        expect(decimalToAtomic('1.234567000', 6, 'ceil')).toBe(1_234_567n);
        expect(decimalToAtomic('1,000.5', 6, 'floor')).toBe(1_000_500_000n);
        expect(decimalToAtomic('.5', 9, 'floor')).toBe(500_000_000n);
    });

    it('refuses anything that is not a non-negative decimal', () => {
        for (const bad of ['', 'abc', '-1', '1e18', '1.2.3', 'NaN', '0x10']) {
            expect(decimalToAtomic(bad, 18, 'floor')).toBeNull();
        }
        expect(decimalToAtomic('1', -1, 'floor')).toBeNull();
        expect(decimalToAtomic('1', 1.5, 'floor')).toBeNull();
    });

    it('formats without trailing zeros', () => {
        expect(atomicToDecimal(1_500_000n, 6)).toBe('1.5');
        expect(atomicToDecimal(1n, 18)).toBe('0.000000000000000001');
        expect(atomicToDecimal(2_000_000_000n, 9)).toBe('2');
        expect(atomicToDecimal(0n, 6)).toBe('0');
    });
});

describe('usdFeeToAtomic', () => {
    it('converts a USD fee at the coin price, rounded up', () => {
        // $0.45 at $3000/ETH = 0.00015 ETH
        expect(usdFeeToAtomic(0.45, 3000, 18)).toBeGreaterThanOrEqual(150_000_000_000_000n);
        expect(usdFeeToAtomic(0.45, 3000, 18)).toBeLessThan(150_000_000_001_000n);
    });

    it('is null without a usable price', () => {
        expect(usdFeeToAtomic(0.45, 0, 18)).toBeNull();
        expect(usdFeeToAtomic(0.45, Number.NaN, 18)).toBeNull();
        expect(usdFeeToAtomic(-1, 3000, 18)).toBeNull();
    });
});

describe('maxSendAmount', () => {
    it('fills the whole balance of a token (decimals 6)', () => {
        expect(maxSendAmount({ balance: '125.430000', decimals: 6, paysOwnFee: false }))
            .toEqual({ ok: true, amount: '125.43', atomic: 125_430_000n });
    });

    it('fills the whole balance of an 18-decimal token without a fee', () => {
        expect(maxSendAmount({ balance: '42.0001', decimals: 18, paysOwnFee: false, feeAtomic: 10n ** 18n }))
            .toEqual({ ok: true, amount: '42.0001', atomic: 42_000_100_000_000_000_000n });
    });

    it('leaves the network fee on a native 18-decimal send', () => {
        const result = maxSendAmount({ balance: '0.010000', decimals: 18, paysOwnFee: true, feeAtomic: 150_000_000_000_000n });
        expect(result).toEqual({ ok: true, amount: '0.00985', atomic: 9_850_000_000_000_000n });
    });

    it('leaves the network fee on a native SOL send (decimals 9)', () => {
        const result = maxSendAmount({ balance: 1_000_000_000n, decimals: 9, paysOwnFee: true, feeAtomic: 5000n });
        expect(result).toEqual({ ok: true, amount: '0.999995', atomic: 999_995_000n });
    });

    it('refuses when the fee is as large as or larger than the balance', () => {
        expect(maxSendAmount({ balance: '0.0001', decimals: 18, paysOwnFee: true, feeAtomic: 100_000_000_000_000n }))
            .toEqual({ ok: false, reason: 'fee_exceeds_balance' });
        expect(maxSendAmount({ balance: 4000n, decimals: 9, paysOwnFee: true, feeAtomic: 5000n }))
            .toEqual({ ok: false, reason: 'fee_exceeds_balance' });
    });

    it('never produces more decimals than the asset has', () => {
        const six = maxSendAmount({ balance: '1.123456789', decimals: 6, paysOwnFee: false });
        expect(six).toEqual({ ok: true, amount: '1.123456', atomic: 1_123_456n });
        const nine = maxSendAmount({ balance: '0.1234567891234', decimals: 9, paysOwnFee: true, feeAtomic: 1n });
        expect(nine.ok && nine.amount).toBe('0.123456788');
        expect(nine.ok && nine.amount.split('.')[1].length).toBeLessThanOrEqual(9);
    });

    it('reports an empty balance and an unreadable one', () => {
        expect(maxSendAmount({ balance: '0.000000', decimals: 6, paysOwnFee: false })).toEqual({ ok: false, reason: 'no_balance' });
        expect(maxSendAmount({ balance: '0.0000001', decimals: 6, paysOwnFee: false })).toEqual({ ok: false, reason: 'no_balance' });
        expect(maxSendAmount({ balance: 'n/a', decimals: 6, paysOwnFee: false })).toEqual({ ok: false, reason: 'invalid_balance' });
        expect(maxSendAmount({ balance: -5n, decimals: 6, paysOwnFee: false })).toEqual({ ok: false, reason: 'invalid_balance' });
    });

    it('needs a fee for a native send', () => {
        expect(maxSendAmount({ balance: '1', decimals: 18, paysOwnFee: true })).toEqual({ ok: false, reason: 'invalid_balance' });
    });
});
