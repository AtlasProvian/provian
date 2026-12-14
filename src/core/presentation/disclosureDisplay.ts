/**
 * Requester-named disclosure — plain-language rendering of a request and an answer,
 * shared by the presenter screen (what is about to be disclosed) and the requester screen (what
 * was asked, what came back). Pure; every string is an i18n key under `trustLayer.disclosure`.
 */
import type { TFunction } from 'i18next';
import type { CanonicalDisclosureRequest, DisclosedRecord, DisclosureContent } from './disclosureRequest';
import { ISSUER_ROOT_NAMES } from './predicateLabels';

const CONTENT_KEY: Record<DisclosureContent, string> = {
    description: 'trustLayer.disclosure.contentDescription',
    intent: 'trustLayer.disclosure.contentIntent',
    artifacts: 'trustLayer.disclosure.contentArtifacts',
    fact_tier: 'trustLayer.disclosure.contentFactTier',
};

function short(hex: string): string {
    return hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-6)}` : hex;
}

const HOSTNAME_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Public profile names of witnesses and signers, by key or device id (`POST /v1/wallet/witness-names`). */
export type WitnessNames = Readonly<Record<string, string>>;

/**
 * A witness issuer or signer by the name people know it by: a pinned hardware root by its maker
 * (Apple App Attest, AWS Nitro Enclaves…), `chain:<name>` as that blockchain, a domain as itself,
 * a key or device whose owner has a public Provian profile by that profile's name. The short key
 * appears only when nothing better is known.
 */
export function witnessDisplayName(t: TFunction, name: string, names?: WitnessNames): string {
    const profile = names !== undefined && Object.prototype.hasOwnProperty.call(names, name) ? names[name] : undefined;
    if (/^[0-9a-f]{64}$/.test(name)) {
        const known = ISSUER_ROOT_NAMES[name];
        if (known !== undefined) return known;
        return profile !== undefined ? t('trustLayer.disclosure.witnessKeyOf', { name: profile }) : t('trustLayer.disclosure.witnessKey', { key: short(name) });
    }
    if (name.startsWith('chain:')) {
        const chain = name.slice('chain:'.length);
        return t('trustLayer.disclosure.witnessChainNamed', { chain: chain.charAt(0).toUpperCase() + chain.slice(1) });
    }
    if (HOSTNAME_RE.test(name)) return name;
    return profile !== undefined ? t('trustLayer.disclosure.witnessDeviceOf', { name: profile }) : t('trustLayer.disclosure.witnessDeviceNamed', { id: short(name) });
}

/** The keys and device ids among requests' witnesses that only a profile name can make readable. */
export function witnessIdsToResolve(requests: readonly CanonicalDisclosureRequest[]): string[] {
    const out = new Set<string>();
    for (const r of requests) {
        for (const name of [r.issuer, r.kind === 'witness' ? r.signer : undefined]) {
            if (name === undefined || name.startsWith('chain:') || HOSTNAME_RE.test(name)) continue;
            if (/^[0-9a-f]{64}$/.test(name) && ISSUER_ROOT_NAMES[name] !== undefined) continue;
            out.add(name);
        }
    }
    return [...out];
}

/**
 * One line naming WHAT the request asks for, in words. A request for one named record shows that
 * record (its type and date) when this phone holds it, and says so when it does not.
 */
export function describeDisclosureRequest(
    t: TFunction,
    req: CanonicalDisclosureRequest,
    held?: readonly { readonly actionType: string; readonly timestamp: number }[],
    actionLabel: (actionType: string) => string = (a) => a,
    names?: WitnessNames,
): string {
    if (req.kind === 'pe') {
        const record = held?.[0];
        const base = held === undefined
            ? t('trustLayer.disclosure.reqPeWords')
            : record !== undefined
                ? t('trustLayer.disclosure.reqPeHeld', { type: actionLabel(record.actionType), date: new Date(record.timestamp).toLocaleDateString() })
                : t('trustLayer.disclosure.reqPeNotHeld');
        return req.issuer !== undefined ? `${base} ${t('trustLayer.disclosure.reqIssuerTail', { issuer: witnessDisplayName(t, req.issuer, names) })}` : base;
    }
    if (req.issuer !== undefined && req.signer !== undefined) {
        return t('trustLayer.disclosure.reqWitnessBoth', { issuer: witnessDisplayName(t, req.issuer, names), signer: witnessDisplayName(t, req.signer, names), limit: req.limit });
    }
    if (req.issuer !== undefined) return t('trustLayer.disclosure.reqWitnessIssuer', { issuer: witnessDisplayName(t, req.issuer, names), limit: req.limit });
    return t('trustLayer.disclosure.reqWitnessSigner', { signer: witnessDisplayName(t, req.signer ?? '', names), limit: req.limit });
}

/** A record field path (`metadata.lines`) as words (`metadata lines`). */
export function fieldPathWords(path: string): string {
    return path.split('.').map((seg) => seg.replace(/_/g, ' ')).join(' ');
}

/** The extra the request asks beyond the metadata floor: named fields and elected content. */
export function describeDisclosureExtras(t: TFunction, req: CanonicalDisclosureRequest): string[] {
    const out: string[] = [];
    if (req.fields && req.fields.length > 0) out.push(t('trustLayer.disclosure.fieldsLine', { fields: req.fields.map(fieldPathWords).join(', ') }));
    if (req.content && req.content.length > 0) out.push(t('trustLayer.disclosure.contentLine', { content: req.content.map((c) => t(CONTENT_KEY[c])).join(', ') }));
    return out;
}

/** One line per disclosed record: type · when · witness. */
export function describeDisclosedRecord(t: TFunction, rec: DisclosedRecord, actionLabel: (actionType: string) => string): string {
    const when = new Date(rec.timestamp).toLocaleString();
    const w = rec.witness;
    const witness = w.kind === 'hardware'
        ? t('trustLayer.disclosure.witnessHardware', { scheme: w.scheme ?? 'hardware' })
        : w.kind === 'chain' ? t('trustLayer.disclosure.witnessChain') : t('trustLayer.disclosure.witnessDevice');
    return t('trustLayer.disclosure.recordLine', { type: actionLabel(rec.action_type), when, witness });
}
