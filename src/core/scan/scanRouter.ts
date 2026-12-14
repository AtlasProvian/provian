/**
 * The one scan button's router: what a scanned QR code is, and where it goes.
 *
 *   a gate challenge      the provian.ai link or the raw JSON envelope  → present-and-burn
 *   a computer pairing    https://provian.ai/pair/scan#code=… or provian-computer:…  → pairing
 *   a promise             the provian.ai/p share link, or an in-person promise code  → promise import
 *   WalletConnect         wc:…@2?…                                     → Connect
 *   a wallet address      bare EVM / Solana, ethereum: / solana: URIs  → Send, address and chain filled
 *
 * Anything else is not routed. The restore-from-computer code is never routed here: it carries wallet
 * key material and is read only by the restore screen.
 */
import { parseChallengeInput } from '../presentation/challengeLink';
import { CHALLENGE_LINK_MAX_LEN } from '../presentation/gateWire';
import type { ChallengeEnvelope } from '../presentation/challengeEnvelope';
import { parseAddressQr, type ScannedAddress } from '../wallet/addressQr';
import { deepLinkValidator, isPromiseImportLink } from '../navigation/deepLinkValidator';

export const PAIRING_QR_PREFIX = 'provian-computer:';
export const PAIRING_LINK_PREFIX = 'https://provian.ai/pair/scan#code=';
const PAIRING_CODE_RE = /^[0-9a-f]{12}$/;

export type ScanRoute =
    | { readonly kind: 'challenge'; readonly envelope: ChallengeEnvelope }
    | { readonly kind: 'pairing'; readonly code: string }
    | { readonly kind: 'promise_link'; readonly url: string }
    | { readonly kind: 'promise_code'; readonly data: string }
    | { readonly kind: 'walletconnect'; readonly uri: string }
    | { readonly kind: 'address'; readonly address: ScannedAddress };

/** A computer pairing code from its QR or link, lowercased, or null. */
export function pairingCodeFromQr(data: string): string | null {
    const t = data.trim();
    const raw = t.startsWith(PAIRING_QR_PREFIX) ? t.slice(PAIRING_QR_PREFIX.length)
        : t.startsWith(PAIRING_LINK_PREFIX) ? t.slice(PAIRING_LINK_PREFIX.length) : null;
    if (raw === null) return null;
    const code = raw.toLowerCase();
    return PAIRING_CODE_RE.test(code) ? code : null;
}

/** A WalletConnect v2 pairing URI. */
export function isWalletConnectUri(data: string): boolean {
    const t = data.trim();
    return /^wc:[0-9a-f]{64}@2\?/i.test(t) && t.length <= 2048;
}

export function routeScannedCode(data: string, isPromiseCode: (data: string) => boolean): ScanRoute | null {
    // The longest code read is the longest challenge link (every other kind is far shorter).
    if (typeof data !== 'string' || data.length === 0 || data.length > CHALLENGE_LINK_MAX_LEN) return null;
    const t = data.trim();
    const code = pairingCodeFromQr(t);
    if (code !== null) return { kind: 'pairing', code };
    if (isWalletConnectUri(t)) return { kind: 'walletconnect', uri: t };
    if (t.startsWith('https://')) {
        const envelope = parseChallengeInput(t);
        if (envelope) return { kind: 'challenge', envelope };
        const link = deepLinkValidator(t);
        if (link && isPromiseImportLink(link)) return { kind: 'promise_link', url: t };
        return null;
    }
    if (t.startsWith('{')) {
        const envelope = parseChallengeInput(t);
        if (envelope) return { kind: 'challenge', envelope };
    }
    if (isPromiseCode(t)) return { kind: 'promise_code', data: t };
    const address = parseAddressQr(t);
    if (address) return { kind: 'address', address };
    return null;
}
