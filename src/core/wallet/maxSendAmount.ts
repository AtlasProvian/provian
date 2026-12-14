/**
 * The amount the Send screen's Max button fills, in exact atomic units.
 *
 * A token send (ERC-20, SPL, PVT) pays its network fee in the chain's native coin, so Max is the
 * whole token balance. A native send (ETH on an EVM chain, SOL on Solana) pays its fee out of the
 * same balance, so Max leaves the estimated fee behind; a fee as large as the balance means there
 * is nothing to send. The result never carries more decimals than the asset has, and it is the
 * canonical amount string the rest of the send flow reads.
 */
import { canonicalizeAmount } from './amountInput';

export type MaxSendAmount =
    | { readonly ok: true; readonly amount: string; readonly atomic: bigint }
    | { readonly ok: false; readonly reason: 'invalid_balance' | 'no_balance' | 'fee_exceeds_balance' };

const DECIMAL = /^\d+(\.\d*)?$|^\.\d+$/;

/** The send-asset rule the Send screen applies: the native coin of its chain pays its own fee. */
export function paysOwnNetworkFee(asset: { readonly symbol: string; readonly chain?: string; readonly tokenAddress?: string }): boolean {
    return asset.symbol === 'ETH'
        || (asset.symbol === 'WETH' && !asset.tokenAddress)
        || (asset.symbol === 'SOL' && asset.chain === 'Solana' && !asset.tokenAddress);
}

/**
 * A plain decimal string as atomic units. Extra precision is rounded `floor` (a balance: never
 * overstate it) or `ceil` (a fee: never understate it). Thousands commas are dropped. Null for
 * anything that is not a non-negative decimal.
 */
export function decimalToAtomic(text: string, decimals: number, rounding: 'floor' | 'ceil'): bigint | null {
    if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) return null;
    const plain = text.trim().replace(/,/g, '');
    if (!DECIMAL.test(plain)) return null;
    const [wholeRaw, fracRaw = ''] = plain.split('.');
    const whole = BigInt(wholeRaw === '' ? '0' : wholeRaw);
    const kept = fracRaw.slice(0, decimals).padEnd(decimals, '0');
    const dropped = fracRaw.slice(decimals);
    let atomic = whole * 10n ** BigInt(decimals) + BigInt(kept === '' ? '0' : kept);
    if (rounding === 'ceil' && /[1-9]/.test(dropped)) atomic += 1n;
    return atomic;
}

/** Atomic units as a plain decimal string with no trailing zeros. */
export function atomicToDecimal(atomic: bigint, decimals: number): string {
    const negative = atomic < 0n;
    const digits = (negative ? -atomic : atomic).toString().padStart(decimals + 1, '0');
    const whole = digits.slice(0, digits.length - decimals);
    const frac = digits.slice(digits.length - decimals).replace(/0+$/, '');
    return `${negative ? '-' : ''}${whole}${frac ? `.${frac}` : ''}`;
}

/**
 * A fee quoted in USD as native atomic units at `priceUsd`, rounded up. Null without a usable price.
 * (The Send screen's own balance check reserves this same figure for a native send.)
 */
export function usdFeeToAtomic(feeUsd: number, priceUsd: number, decimals: number): bigint | null {
    if (!Number.isFinite(feeUsd) || feeUsd < 0 || !Number.isFinite(priceUsd) || priceUsd <= 0) return null;
    const native = feeUsd / priceUsd;
    // toFixed caps at 100 digits; 36 decimals is the most this module accepts.
    return decimalToAtomic(native.toFixed(Math.min(decimals + 2, 100)), decimals, 'ceil');
}

export function maxSendAmount(input: {
    readonly balance: string | bigint;
    readonly decimals: number;
    readonly paysOwnFee: boolean;
    /** The network fee in the asset's atomic units; required when `paysOwnFee`. */
    readonly feeAtomic?: bigint;
}): MaxSendAmount {
    const balance = typeof input.balance === 'bigint'
        ? input.balance
        : decimalToAtomic(input.balance, input.decimals, 'floor');
    if (balance === null || balance < 0n) return { ok: false, reason: 'invalid_balance' };
    if (balance === 0n) return { ok: false, reason: 'no_balance' };
    let atomic = balance;
    if (input.paysOwnFee) {
        if (input.feeAtomic === undefined || input.feeAtomic < 0n) return { ok: false, reason: 'invalid_balance' };
        atomic = balance - input.feeAtomic;
        if (atomic <= 0n) return { ok: false, reason: 'fee_exceeds_balance' };
    }
    const canonical = canonicalizeAmount(atomicToDecimal(atomic, input.decimals), input.decimals);
    if (!canonical.ok) return { ok: false, reason: 'invalid_balance' };
    return { ok: true, amount: canonical.value, atomic };
}
