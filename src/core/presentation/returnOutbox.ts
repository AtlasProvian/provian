/**
 * The return outbox — a presentation on its way back to the gate that asked for it, kept until the
 * gate answers.
 *
 * After the burn, a presentation that answers a signed challenge with a return address is sent to
 * that gate (the phone posts it itself; the web app asks the relay). A send can fail after the burn
 * is done: the network drops, the gate is slow, the answer is lost on the way back. The gate may
 * already have decided. So every such presentation is written here BEFORE the first send, and an
 * entry leaves only when:
 *   - the gate answers (any delivered answer: allow, block, received, or a 409 repeat of its earlier
 *     answer). The token and the challenge are dropped then; the answer is kept until the person
 *     has seen it, at most RETURN_ANSWER_KEEP_MS;
 *   - it can no longer matter: RETURN_HORIZON_AFTER_DEADLINE_MS (one day) after the later of the
 *     challenge's own deadline (`expiresAt`) and the moment it was queued. By then the gate refuses
 *     the presentation as expired, so sending it again cannot change anything;
 *   - it has no return address (never sendable).
 * A failed send is tried again with backoff: RETURN_RETRY_FIRST_MS after the first failure, doubling
 * up to RETURN_RETRY_MAX_MS between attempts.
 *
 * STORAGE: AsyncStorage (localStorage in the web app) under RETURN_OUTBOX_KEY, a JSON array of
 * entries. The token is a single-use presentation bound to that gate's challenge, not a wallet
 * credential, so it is non-sensitive state here; it is never logged and is dropped once the gate
 * answers. Everything read back is re-validated; a malformed entry is dropped.
 *
 * This module is pure (storage, sending and the clock are injected); `returnOutboxRuntime.ts` wires
 * it into the running app.
 */
import AsyncStorage from '@react-native-async-storage/async-storage';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { parseChallengeEnvelope, type ChallengeEnvelope } from './challengeEnvelope';
import type { DeliveryOutcome } from './challengeLink';
import { RETURN_ANSWER_MAX_REASONS, RETURN_ANSWER_REASON_MAX_CHARS, type ReturnAnswerDecision } from './gateWire';

export const RETURN_OUTBOX_KEY = '@provian_return_outbox_v1';
/** The wait after the first failed send; each later failure doubles it. */
export const RETURN_RETRY_FIRST_MS = 15_000;
/** The longest wait between two sends. */
export const RETURN_RETRY_MAX_MS = 30 * 60_000;
/** How long after the challenge's deadline a presentation is still sent. */
export const RETURN_HORIZON_AFTER_DEADLINE_MS = 24 * 60 * 60_000;
/** How long an answer the person has not opened yet is kept. */
export const RETURN_ANSWER_KEEP_MS = 7 * 24 * 60 * 60_000;
/** The outbox never holds more than this many entries; the newest are kept. */
export const RETURN_OUTBOX_MAX_ENTRIES = 50;

/** Errors after which sending again can never succeed: the entry is dropped. */
const PERMANENT_ERRORS: ReadonlySet<string> = new Set(['no_return_address']);

export interface PendingReturn {
    readonly kind: 'pending';
    /** The challenge nonce the presentation answers (one presentation per challenge). */
    readonly id: string;
    /** The wallet that made the presentation (lowercase). */
    readonly address: string;
    readonly token: string;
    readonly challengeEnvelope: ChallengeEnvelope;
    /** The gate's name as the person saw it. */
    readonly gateName: string;
    readonly createdAt: number;
    readonly attempts: number;
    readonly lastError: string | null;
    readonly lastAttemptAt: number | null;
    readonly nextAttemptAt: number;
    /** When it stops being sent (see RETURN_HORIZON_AFTER_DEADLINE_MS). */
    readonly horizonAt: number;
}

export interface AnsweredReturn {
    readonly kind: 'answered';
    readonly id: string;
    readonly address: string;
    readonly gateName: string;
    readonly createdAt: number;
    readonly attempts: number;
    readonly answeredAt: number;
    readonly decision: ReturnAnswerDecision;
    readonly reasons: readonly string[];
    /** The gate answered 409: it had already answered this presentation. */
    readonly repeat: boolean;
}

export type ReturnOutboxEntry = PendingReturn | AnsweredReturn;

/** What the screens and attention rows see of an entry: never the token or the challenge. */
export type ReturnOutboxView =
    | Omit<PendingReturn, 'token' | 'challengeEnvelope'>
    | AnsweredReturn;

export type OutboxStorage = Pick<typeof AsyncStorage, 'getItem' | 'setItem'>;

/** Sends one entry. null means it cannot be tried right now (counted as no attempt). */
export type OutboxDeliver = (entry: PendingReturn) => Promise<DeliveryOutcome | null>;

export function toReturnView(e: ReturnOutboxEntry): ReturnOutboxView {
    if (e.kind === 'answered') return e;
    const { token: _token, challengeEnvelope: _env, ...view } = e;
    return view;
}

/** The wait before the next send after `attempts` failed ones. */
export function retryDelayMs(attempts: number): number {
    const n = Math.max(1, Math.floor(attempts));
    return Math.min(RETURN_RETRY_MAX_MS, RETURN_RETRY_FIRST_MS * 2 ** Math.min(n - 1, 20));
}

/** Outbox entry id scoped by requester, return address, and challenge nonce so distinct gates never collide. */
export function returnOutboxEntryId(envelope: Pick<ChallengeEnvelope, 'challenge' | 'requester' | 'return'>): string {
    const key = JSON.stringify([
        envelope.requester?.type ?? '',
        envelope.requester?.id ?? '',
        envelope.return ?? '',
        envelope.challenge,
    ]);
    return `ret_${bytesToHex(sha256(utf8ToBytes(key))).slice(0, 48)}`;
}

/** When a presentation answering `envelope`, queued at `createdAt`, stops being sent. */
export function returnHorizonAt(envelope: Pick<ChallengeEnvelope, 'expiresAt'>, createdAt: number): number {
    const deadline = typeof envelope.expiresAt === 'number' && Number.isFinite(envelope.expiresAt) ? envelope.expiresAt * 1000 : 0;
    return Math.max(createdAt, deadline) + RETURN_HORIZON_AFTER_DEADLINE_MS;
}

const isFiniteNumber = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
const isDecision = (d: unknown): d is ReturnAnswerDecision => d === 'allow' || d === 'block' || d === 'received';

function parseEntry(raw: unknown): ReturnOutboxEntry | null {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null;
    const o = raw as Record<string, unknown>;
    if (typeof o.id !== 'string' || o.id.length === 0 || o.id.length > 256) return null;
    if (typeof o.address !== 'string' || typeof o.gateName !== 'string') return null;
    if (!isFiniteNumber(o.createdAt) || !isFiniteNumber(o.attempts)) return null;
    if (o.kind === 'pending') {
        if (typeof o.token !== 'string' || o.token.length === 0) return null;
        const env = parseChallengeEnvelope(o.challengeEnvelope);
        if (env === null) return null;
        if (!isFiniteNumber(o.nextAttemptAt) || !isFiniteNumber(o.horizonAt)) return null;
        return {
            kind: 'pending', id: o.id, address: o.address, token: o.token, challengeEnvelope: env, gateName: o.gateName,
            createdAt: o.createdAt, attempts: o.attempts,
            lastError: typeof o.lastError === 'string' ? o.lastError : null,
            lastAttemptAt: isFiniteNumber(o.lastAttemptAt) ? o.lastAttemptAt : null,
            nextAttemptAt: o.nextAttemptAt, horizonAt: o.horizonAt,
        };
    }
    if (o.kind === 'answered') {
        if (!isFiniteNumber(o.answeredAt) || !isDecision(o.decision)) return null;
        const reasons = Array.isArray(o.reasons) ? o.reasons.filter((r): r is string => typeof r === 'string')
            .map((r) => r.slice(0, RETURN_ANSWER_REASON_MAX_CHARS)).slice(0, RETURN_ANSWER_MAX_REASONS) : [];
        return {
            kind: 'answered', id: o.id, address: o.address, gateName: o.gateName, createdAt: o.createdAt, attempts: o.attempts,
            answeredAt: o.answeredAt, decision: o.decision, reasons, repeat: o.repeat === true,
        };
    }
    return null;
}

/** Whether an entry is still worth keeping at `now`. */
export function entryIsLive(e: ReturnOutboxEntry, now: number): boolean {
    return e.kind === 'pending' ? now < e.horizonAt : now < e.answeredAt + RETURN_ANSWER_KEEP_MS;
}

/** The entries saved in `storage`, malformed ones dropped. Never throws. */
export async function readReturnOutbox(storage: OutboxStorage = AsyncStorage): Promise<ReturnOutboxEntry[]> {
    try {
        const raw = await storage.getItem(RETURN_OUTBOX_KEY);
        const parsed: unknown = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed.map(parseEntry).filter((e): e is ReturnOutboxEntry => e !== null) : [];
    } catch {
        return [];
    }
}

/** The live entries, as screens may see them (no token), for display. Never throws. */
export async function readReturnOutboxViews(storage: OutboxStorage = AsyncStorage, now: number = Date.now()): Promise<ReturnOutboxView[]> {
    return (await readReturnOutbox(storage)).filter((e) => entryIsLive(e, now)).map(toReturnView);
}

export interface ReturnOutboxDeps {
    readonly storage?: OutboxStorage;
    readonly deliver: OutboxDeliver;
    readonly now?: () => number;
    /** Called after every change to the saved entries. */
    readonly onChange?: (entries: readonly ReturnOutboxEntry[]) => void;
}

export interface ReturnOutbox {
    /** The live entries (expired ones are dropped from storage on the way). */
    list(): Promise<ReturnOutboxEntry[]>;
    /** Save a presentation for its gate before the first send. Idempotent per challenge. Returns its id. */
    add(p: { token: string; challengeEnvelope: ChallengeEnvelope; gateName: string; address: string }): Promise<string>;
    /** Send one pending entry now, whatever its schedule. Returns the entry afterwards (null when gone). */
    deliverNow(id: string): Promise<ReturnOutboxEntry | null>;
    /** Send every pending entry that is due. Returns how many were tried. */
    runDue(): Promise<number>;
    /** The person saw this answer: forget it. */
    acknowledge(id: string): Promise<void>;
    /** When the next pending send is due, or null when nothing is pending. */
    nextDueAt(): Promise<number | null>;
    /** Whether a send of this entry is in flight in this process. */
    isSending(id: string): boolean;
}

export function createReturnOutbox(deps: ReturnOutboxDeps): ReturnOutbox {
    const storage = deps.storage ?? AsyncStorage;
    const now = deps.now ?? Date.now;
    const sending = new Set<string>();
    let chain: Promise<unknown> = Promise.resolve();

    /** Read, change and save under one lock, so two changes never overwrite each other. */
    const mutate = <T,>(fn: (entries: ReturnOutboxEntry[]) => { entries: ReturnOutboxEntry[]; result: T }): Promise<T> => {
        const run = chain.then(async () => {
            const before = await readReturnOutbox(storage);
            const t = now();
            const live = before.filter((e) => entryIsLive(e, t));
            const { entries, result } = fn(live);
            const kept = [...entries].sort((a, b) => b.createdAt - a.createdAt).slice(0, RETURN_OUTBOX_MAX_ENTRIES);
            const changed = JSON.stringify(kept) !== JSON.stringify(before);
            if (changed) {
                await storage.setItem(RETURN_OUTBOX_KEY, JSON.stringify(kept));
                try { deps.onChange?.(kept); } catch { /* a listener never breaks the outbox */ }
            }
            return result;
        });
        chain = run.catch(() => undefined);
        return run;
    };

    const attempt = async (id: string, onlyIfDue: boolean): Promise<ReturnOutboxEntry | null> => {
        // Check and claim the send under the outbox lock, in one step: two attempts for the same
        // entry (a resend timer and a Send-again tap, say) can never both send its token.
        const claim = await mutate((entries) => {
            const found = entries.find((e) => e.id === id) ?? null;
            if (found === null || found.kind !== 'pending' || sending.has(id)) return { entries, result: { entry: found, claimed: false } };
            if (onlyIfDue && found.nextAttemptAt > now()) return { entries, result: { entry: found, claimed: false } };
            sending.add(id);
            return { entries, result: { entry: found, claimed: true } };
        });
        if (!claim.claimed || claim.entry === null || claim.entry.kind !== 'pending') return claim.entry;
        const entry = claim.entry;
        try { deps.onChange?.(await readReturnOutbox(storage)); } catch { /* listener */ }
        let outcome: DeliveryOutcome | null;
        try {
            outcome = await deps.deliver(entry);
        } catch {
            outcome = { delivered: false, error: 'return_unreachable' };
        }
        try {
            return await mutate((entries) => {
                const i = entries.findIndex((e) => e.id === id);
                const current = i >= 0 ? entries[i] : null;
                if (current === null || current.kind !== 'pending') return { entries, result: current };
                const t = now();
                if (outcome === null) {
                    // Not tried (e.g. the web app is signed in as another wallet): no attempt is
                    // counted, and the next look waits the first retry interval.
                    const waited: PendingReturn = { ...current, nextAttemptAt: t + RETURN_RETRY_FIRST_MS };
                    const out = [...entries];
                    out[i] = waited;
                    return { entries: out, result: waited };
                }
                const attempts = current.attempts + 1;
                let next: ReturnOutboxEntry | null;
                if (outcome.delivered) {
                    next = {
                        kind: 'answered', id: current.id, address: current.address, gateName: current.gateName, createdAt: current.createdAt,
                        attempts, answeredAt: t, decision: outcome.decision, reasons: [...outcome.reasons], repeat: outcome.repeat,
                    };
                } else if (PERMANENT_ERRORS.has(outcome.error)) {
                    next = null;
                } else {
                    next = { ...current, attempts, lastError: outcome.error, lastAttemptAt: t, nextAttemptAt: t + retryDelayMs(attempts) };
                }
                const out = [...entries];
                if (next === null) out.splice(i, 1); else out[i] = next;
                return { entries: out, result: next };
            });
        } finally {
            sending.delete(id);
            try { deps.onChange?.(await readReturnOutbox(storage)); } catch { /* listener */ }
        }
    };

    return {
        list: () => mutate((entries) => ({ entries, result: entries })),
        add: (p) => mutate((entries) => {
            const id = returnOutboxEntryId(p.challengeEnvelope);
            if (entries.some((e) => e.id === id)) return { entries, result: id };
            const t = now();
            const entry: PendingReturn = {
                kind: 'pending', id, address: p.address.toLowerCase(), token: p.token, challengeEnvelope: p.challengeEnvelope,
                gateName: p.gateName, createdAt: t, attempts: 0, lastError: null, lastAttemptAt: null, nextAttemptAt: t,
                horizonAt: returnHorizonAt(p.challengeEnvelope, t),
            };
            return { entries: [...entries, entry], result: id };
        }),
        deliverNow: (id) => attempt(id, false),
        runDue: async () => {
            const due = await mutate((entries) => ({
                entries,
                result: entries.filter((e): e is PendingReturn => e.kind === 'pending' && e.nextAttemptAt <= now()).map((e) => e.id),
            }));
            let tried = 0;
            for (const id of due) {
                if (sending.has(id)) continue;
                tried++;
                await attempt(id, true);
            }
            return tried;
        },
        acknowledge: (id) => mutate((entries) => ({
            entries: entries.filter((e) => !(e.id === id && e.kind === 'answered')),
            result: undefined,
        })),
        nextDueAt: () => mutate((entries) => {
            const pending = entries.filter((e): e is PendingReturn => e.kind === 'pending');
            return { entries, result: pending.length === 0 ? null : Math.min(...pending.map((e) => e.nextAttemptAt)) };
        }),
        isSending: (id) => sending.has(id),
    };
}
