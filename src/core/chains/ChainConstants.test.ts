import { describe, expect, it } from 'vitest';
import {
    CHAIN_IDS,
    formatCaip2ChainName,
    formatEvmChainName,
    getMultiChainToken,
    getTokenChainsSortedByFee,
    isMultiChainToken,
} from './ChainConstants';
import { TOKEN_ADDRESSES } from './evm/config';

describe('ChainConstants multi-chain tokens and chain name formatters', () => {
    it('offers USDT across Base, Arbitrum, and Optimism with canonical TOKEN_ADDRESSES', () => {
        const usdt = getMultiChainToken('USDT');
        expect(usdt).toBeDefined();
        expect(isMultiChainToken('USDT')).toBe(true);
        expect(usdt?.chains.map(c => c.chainId)).toEqual([
            CHAIN_IDS.BASE,
            CHAIN_IDS.ARBITRUM,
            CHAIN_IDS.OPTIMISM,
        ]);
        for (const chain of usdt!.chains) {
            expect(chain.address).toBe(TOKEN_ADDRESSES[chain.chainId].USDT);
            expect(chain.decimals).toBe(6);
        }
        expect(getTokenChainsSortedByFee('USDT')[0]?.chainId).toBe(CHAIN_IDS.BASE);
    });

    it('formats EVM chain IDs and CAIP-2 identifiers into readable network names', () => {
        expect(formatEvmChainName(8453)).toBe('Base');
        expect(formatEvmChainName(42161)).toBe('Arbitrum');
        expect(formatEvmChainName(10)).toBe('Optimism');
        expect(formatEvmChainName(1)).toBe('Ethereum');
        expect(formatEvmChainName(137)).toBe('Polygon');
        expect(formatEvmChainName(99999)).toBe('Chain 99999');

        expect(formatCaip2ChainName('eip155:8453')).toBe('Base');
        expect(formatCaip2ChainName('eip155:1')).toBe('Ethereum');
        expect(formatCaip2ChainName('solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp')).toBe('Solana');
        expect(formatCaip2ChainName('cosmos:cosmoshub-4')).toBe('cosmos:cosmoshub-4');
    });
});
