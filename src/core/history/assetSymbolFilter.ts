/**
 * Whether a history row belongs to one asset (the asset screen's recent transactions and its
 * filtered full history). A swap belongs to both of its sides. Symbols compare case-blind.
 */
export function matchesAssetSymbol(
    tx: { readonly symbol: string; readonly swapFromSymbol?: string; readonly swapToSymbol?: string },
    symbol: string,
): boolean {
    const wanted = symbol.trim().toUpperCase();
    if (wanted === '') return false;
    return [tx.symbol, tx.swapFromSymbol, tx.swapToSymbol]
        .some(candidate => typeof candidate === 'string' && candidate.toUpperCase() === wanted);
}
