/**
 * The wallet address a scanned QR code names, for the Send screen's recipient field.
 *
 * Accepted: a bare EVM or Solana address, an `ethereum:` payment URI (EIP-681, including
 * `pay-`, `@chainId` and an ERC-20 `/transfer?address=` recipient), and a `solana:` payment URI
 * (Solana Pay transfer form). Anything else is not an address and returns null: another scheme,
 * a WalletConnect pairing URI, a Solana Pay transaction request (`solana:https://...`), a contract
 * call other than `transfer`, or text that fails the same address validators the Send screen
 * uses. The QR's amount, token and other parameters are never read: the person types the amount.
 */
import { detectAddressChain } from '../chains/AddressValidator';

export interface ScannedAddress {
    readonly address: string;
    readonly chain: 'evm' | 'solana';
    /** The EVM chain id the URI names (`@8453`), when it names one. */
    readonly chainId?: number;
}

/** No address QR comes near this; a longer payload is refused before any parsing. */
const MAX_QR_LENGTH = 512;
const EVM_TARGET = /^0x[0-9a-fA-F]{40}$/;
const CHAIN_ID = /^[1-9]\d{0,15}$/;

function evmAddress(text: string): string | null {
    return EVM_TARGET.test(text) && detectAddressChain(text) === 'ethereum' ? text : null;
}

function solanaAddress(text: string): string | null {
    return detectAddressChain(text) === 'solana' && text === text.trim() ? text : null;
}

/** The query parameters of a URI tail, or null when one is malformed or repeated. */
function queryParams(query: string): Map<string, string> | null {
    const params = new Map<string, string>();
    if (query === '') return params;
    for (const part of query.split('&')) {
        if (part === '') continue;
        const eq = part.indexOf('=');
        const key = eq === -1 ? part : part.slice(0, eq);
        const value = eq === -1 ? '' : part.slice(eq + 1);
        if (key === '' || params.has(key)) return null;
        params.set(key, value);
    }
    return params;
}

function parseEthereumUri(body: string): ScannedAddress | null {
    const rest = body.startsWith('pay-') ? body.slice(4) : body;
    const queryAt = rest.indexOf('?');
    const path = queryAt === -1 ? rest : rest.slice(0, queryAt);
    const params = queryParams(queryAt === -1 ? '' : rest.slice(queryAt + 1));
    if (params === null) return null;

    const slash = path.indexOf('/');
    const targetAndChain = slash === -1 ? path : path.slice(0, slash);
    const fn = slash === -1 ? null : path.slice(slash + 1);

    const at = targetAndChain.indexOf('@');
    const target = at === -1 ? targetAndChain : targetAndChain.slice(0, at);
    let chainId: number | undefined;
    if (at !== -1) {
        const raw = targetAndChain.slice(at + 1);
        if (!CHAIN_ID.test(raw)) return null;
        chainId = Number(raw);
        if (!Number.isSafeInteger(chainId)) return null;
    }

    if (evmAddress(target) === null) return null;
    let address = target;
    if (fn !== null) {
        // An ERC-20 transfer names the token contract as its target; the payee is `address=`.
        if (fn !== 'transfer') return null;
        const payee = params.get('address');
        if (payee === undefined || evmAddress(payee) === null) return null;
        address = payee;
    }
    return chainId === undefined ? { address, chain: 'evm' } : { address, chain: 'evm', chainId };
}

function parseSolanaUri(body: string): ScannedAddress | null {
    const queryAt = body.indexOf('?');
    const recipient = queryAt === -1 ? body : body.slice(0, queryAt);
    if (queryAt !== -1 && queryParams(body.slice(queryAt + 1)) === null) return null;
    const address = solanaAddress(recipient);
    return address === null ? null : { address, chain: 'solana' };
}

export function parseAddressQr(data: string): ScannedAddress | null {
    if (typeof data !== 'string' || data.length === 0 || data.length > MAX_QR_LENGTH) return null;
    const text = data.trim();
    // Whitespace or a control character anywhere inside is never part of an address or a payment URI.
    // eslint-disable-next-line no-control-regex
    if (text.length === 0 || /[\s\u0000-\u001f\u007f]/.test(text)) return null;

    const bareEvm = evmAddress(text);
    if (bareEvm !== null) return { address: bareEvm, chain: 'evm' };
    const bareSolana = solanaAddress(text);
    if (bareSolana !== null) return { address: bareSolana, chain: 'solana' };

    const colon = text.indexOf(':');
    if (colon <= 0) return null;
    const scheme = text.slice(0, colon).toLowerCase();
    const body = text.slice(colon + 1);
    if (scheme === 'ethereum') return parseEthereumUri(body);
    if (scheme === 'solana') return parseSolanaUri(body);
    return null;
}
