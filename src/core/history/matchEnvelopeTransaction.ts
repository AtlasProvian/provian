import type { Transaction } from './TransactionHistoryService';

/**
 * Tolerance for matching a PE to a Transaction by timestamp. The PE is
 * usually created within seconds of the on-chain confirmation, but allow
 * 5 minutes either way to absorb client clock skew + chain finality delay.
 */
export const PE_TX_MATCH_WINDOW_MS = 5 * 60 * 1000;

export interface EnvelopeTransactionMatchInput {
    readonly timestamp: number;
    readonly asset_symbol?: string;
    readonly counterparty_address?: string;
}

/**
 * Find the matching on-chain transaction for a Provenance Envelope across
 * Base, Arbitrum, Optimism, and Solana.
 *
 * EVM addresses are normalized to lowercase for matching, while Solana
 * Base58 addresses are compared case-sensitively.
 */
export function findMatchingEnvelopeTransaction(
    envelope: EnvelopeTransactionMatchInput,
    transactions: readonly Transaction[],
): Transaction | undefined {
    const peSymbol = (envelope.asset_symbol || '').toLowerCase();
    const peCounterparty = (envelope.counterparty_address || '').trim();
    const peCounterpartyLower = peCounterparty.toLowerCase();
    const peTimestamp = envelope.timestamp;

    return transactions.find((tx) => {
        if (Math.abs(tx.timestamp - peTimestamp) > PE_TX_MATCH_WINDOW_MS) return false;
        if (peSymbol) {
            const symbolMatch =
                tx.symbol.toLowerCase() === peSymbol ||
                (tx.type === 'swap' && tx.swapToSymbol?.toLowerCase() === peSymbol);
            if (!symbolMatch) return false;
        }
        if (peCounterparty) {
            const txCounterparty = (tx.type === 'received' ? tx.from : tx.to).trim();
            const counterpartyMatch = tx.chain === 'Solana'
                ? txCounterparty === peCounterparty
                : txCounterparty.toLowerCase() === peCounterpartyLower;
            if (!counterpartyMatch) return false;
        }
        return true;
    });
}
