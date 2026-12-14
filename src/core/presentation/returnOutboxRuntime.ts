/**
 * The return outbox in the running app: one outbox over AsyncStorage, sent through the phone's own
 * delivery (XMLHttpRequest, bounded answer) or, in the web app, the relay's deliver route.
 *
 * Started once from the navigator. While the app is in the foreground it sends every due entry on
 * start, on every return to the foreground, and on a timer set for the next due entry while any is
 * pending (see `returnOutbox.ts` for the backoff and when an entry is dropped). A background app
 * sends nothing; the next foreground picks up where it left off, a reloaded web app included.
 *
 * Screens and the attention rows read `useReturnOutboxStore`, which holds views only (never a token).
 */
import { AppState, Platform } from 'react-native';
import { create } from 'zustand';
import type { ChallengeEnvelope } from './challengeEnvelope';
import { deliverToReturnAddress, xhrDeliveryFetch } from './challengeLink';
import {
    createReturnOutbox, entryIsLive, toReturnView,
    type PendingReturn, type ReturnOutbox, type ReturnOutboxEntry, type ReturnOutboxView,
} from './returnOutbox';
import { requestAttentionRefresh } from '../attention/attentionRefresh';

interface ReturnOutboxState {
    readonly loaded: boolean;
    readonly entries: readonly ReturnOutboxView[];
    /** Entries with a send in flight right now. */
    readonly sending: readonly string[];
}

export const useReturnOutboxStore = create<ReturnOutboxState>(() => ({ loaded: false, entries: [], sending: [] }));

/** The shortest wait the timer is set for (a due entry is sent at most this soon again). */
const MIN_TIMER_MS = 1_000;

let outbox: ReturnOutbox | null = null;
let timer: ReturnType<typeof setTimeout> | null = null;
let appStateSub: { remove(): void } | null = null;
let lastSignature = '[]';

async function currentWallet(): Promise<string | null> {
    const { useWalletStore } = await import('../../store/walletStore');
    return useWalletStore.getState().address?.toLowerCase() ?? null;
}

/** One send. The web app sends only the signed-in wallet's own presentations (the relay checks that too). */
async function deliver(entry: PendingReturn) {
    if (Platform.OS === 'web') {
        const wallet = await currentWallet();
        if (wallet === null || wallet !== entry.address) return null;
        const RelayAPIService = (await import('../../services/RelayAPIService')).default;
        return RelayAPIService.deliverPresentation(entry.token, entry.challengeEnvelope);
    }
    return deliverToReturnAddress(entry.challengeEnvelope, entry.token, xhrDeliveryFetch());
}

function publish(entries: readonly ReturnOutboxEntry[]): void {
    const now = Date.now();
    const views = entries.filter((e) => entryIsLive(e, now)).map(toReturnView);
    const sending = views.filter((v) => outbox?.isSending(v.id) === true).map((v) => v.id);
    useReturnOutboxStore.setState({ loaded: true, entries: views, sending });
    // The attention rows show pending sends and answers not yet seen; refresh them when either changes.
    const signature = JSON.stringify(views.map((v) => [v.id, v.kind, v.kind === 'pending' ? v.attempts : v.decision]));
    if (signature !== lastSignature) {
        lastSignature = signature;
        requestAttentionRefresh();
    }
}

function getOutbox(): ReturnOutbox {
    if (!outbox) outbox = createReturnOutbox({ deliver, onChange: publish });
    return outbox;
}

function foreground(): boolean {
    return AppState.currentState === 'active' || AppState.currentState === undefined;
}

/** Set the timer for the next due entry (none when nothing is pending or the app is in the background). */
async function schedule(): Promise<void> {
    if (timer) { clearTimeout(timer); timer = null; }
    if (!foreground()) return;
    const due = await getOutbox().nextDueAt().catch(() => null);
    if (due === null) return;
    timer = setTimeout(() => { timer = null; void runDue(); }, Math.max(MIN_TIMER_MS, due - Date.now()));
}

async function runDue(): Promise<void> {
    if (foreground()) await getOutbox().runDue().catch(() => 0);
    await schedule();
}

/** Load the saved entries into the store, send what is due, and keep sending while any is pending. */
export async function startReturnOutbox(): Promise<void> {
    publish(await getOutbox().list().catch(() => []));
    if (!appStateSub) {
        appStateSub = AppState.addEventListener('change', (state) => {
            if (String(state) === 'active') void runDue();
            else if (timer) { clearTimeout(timer); timer = null; }
        });
    }
    await runDue();
}

/** Re-read the saved entries into the store (a screen opening on one). */
export async function refreshReturnOutbox(): Promise<void> {
    publish(await getOutbox().list().catch(() => []));
}

/**
 * Save a presentation for its gate and send it now. Returns its id at once (the send continues
 * and the store follows it); the entry is saved before the first byte goes out.
 */
export async function queueReturn(p: { token: string; challengeEnvelope: ChallengeEnvelope; gateName: string; address: string }): Promise<string> {
    const id = await getOutbox().add(p);
    void getOutbox().deliverNow(id).finally(() => { void schedule(); });
    return id;
}

/** Send one entry again now (the Send again button). */
export async function resendReturnNow(id: string): Promise<void> {
    await getOutbox().deliverNow(id).catch(() => null);
    await schedule();
}

/** The person has seen this answer: it leaves the outbox and the attention rows. */
export async function acknowledgeReturn(id: string): Promise<void> {
    await getOutbox().acknowledge(id).catch(() => undefined);
}
