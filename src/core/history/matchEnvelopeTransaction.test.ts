import { describe, expect, it } from 'vitest';
import { findMatchingEnvelopeTransaction } from './matchEnvelopeTransaction';
import type { Transaction } from './TransactionHistoryService';

const makeTx = (overrides: Partial<Transaction>): Transaction => ({
    id: 'tx-1',
    hash: 'hash-1',
    type: 'sent',
    status: 'confirmed',
    timestamp: 1_700_000_000_000,
    from: 'from-addr',
    to: 'to-addr',
    amount: '1.5',
    symbol: 'SOL',
    chain: 'Solana',
    ...overrides,
});

describe('findMatchingEnvelopeTransaction', () => {
    const SOL_PEER = '7KBx2AQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQd8Lp';
    const SOL_PEER_WRONG_CASE = '7kbx2AQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQd8Lp';

    it('matches a Solana send, receive, and swap transaction and enforces Base58 case sensitivity', () => {
        const sendTx = makeTx({
            id: 'sol-send',
            type: 'sent',
            to: SOL_PEER,
            symbol: 'SOL',
            chain: 'Solana',
        });
        const receiveTx = makeTx({
            id: 'sol-recv',
            type: 'received',
            from: SOL_PEER,
            to: 'my-sol',
            symbol: 'USDC',
            chain: 'Solana',
            timestamp: 1_700_000_060_000,
        });
        const swapTx = makeTx({
            id: 'sol-swap',
            type: 'swap',
            from: 'my-sol',
            to: '',
            symbol: 'SOL',
            swapToSymbol: 'PYUSD',
            chain: 'Solana',
            timestamp: 1_700_000_120_000,
        });

        expect(findMatchingEnvelopeTransaction({
            timestamp: 1_700_000_010_000,
            asset_symbol: 'SOL',
            counterparty_address: SOL_PEER,
        }, [sendTx, receiveTx, swapTx])?.id).toBe('sol-send');

        expect(findMatchingEnvelopeTransaction({
            timestamp: 1_700_000_010_000,
            asset_symbol: 'SOL',
            counterparty_address: SOL_PEER_WRONG_CASE,
        }, [sendTx])).toBeUndefined();

        expect(findMatchingEnvelopeTransaction({
            timestamp: 1_700_000_070_000,
            asset_symbol: 'USDC',
            counterparty_address: SOL_PEER,
        }, [sendTx, receiveTx, swapTx])?.id).toBe('sol-recv');

        expect(findMatchingEnvelopeTransaction({
            timestamp: 1_700_000_125_000,
            asset_symbol: 'PYUSD',
        }, [sendTx, receiveTx, swapTx])?.id).toBe('sol-swap');
    });

    it('matches EVM addresses case-insensitively within the timestamp window', () => {
        const evmTx = makeTx({
            id: 'evm-send',
            chain: 'Base',
            symbol: 'USDT',
            from: '0x1111111111111111111111111111111111111111',
            to: '0xAbCdEf1234567890AbCdEf1234567890AbCdEf12',
        });

        expect(findMatchingEnvelopeTransaction({
            timestamp: 1_700_000_005_000,
            asset_symbol: 'USDT',
            counterparty_address: '0xabcdef1234567890abcdef1234567890abcdef12',
        }, [evmTx])?.id).toBe('evm-send');

        expect(findMatchingEnvelopeTransaction({
            timestamp: 1_700_000_400_000, // > 5 min window
            asset_symbol: 'USDT',
            counterparty_address: '0xabcdef1234567890abcdef1234567890abcdef12',
        }, [evmTx])).toBeUndefined();
    });
});
