/**
 * The domains a presenter itself controls — the gate-side half of the presenter's identity set.
 *
 * A gate's outcome record counts on the presenter's record only when the gate is someone else: a
 * presenter cannot vouch for itself by running a gate and reporting its own outcomes. The relay can
 * name a domain as the presenter's own only where a binding it already verified says so:
 *
 *  - FORGE PAGES: every forge account bound to the presenter through a connected forge install
 *    (the same install → owner mapping the signer identity set reads), and — for an agent with a
 *    linked person — every forge account bound to that person or to the person's other agents. A
 *    forge account `<login>` controls `<login>.github.io`, `<login>.gitlab.io` and
 *    `<login>.bitbucket.io` and every name under them.
 *  - GATE STAFF: a gate that names a person as an approver of an agent's actions, where that person
 *    is not the agent's own linked human, has said under its domain signature that the person
 *    approves for the gate. Every gate that has named the presenter's own person that way (the
 *    linked human of an agent presenter, the person of a human presenter) is the presenter's own:
 *    its outcomes about the person's agents never count. Approvers are always people, so the
 *    linked human's other agents reach the set through that person.
 *  - REQUESTER IDENTITY: a presenter's own requester identity on the relay is always its wallet
 *    (`wallet:<id>`), never a domain; the relay signs no domain challenge for a wallet, so this
 *    source names no domain today.
 *
 * A domain the presenter controls by some binding the relay never verified (its own website, say)
 * is not knowable here; the outcome then counts as a third party's, exactly as a challenge signed by
 * that domain already does.
 *
 * Fail closed: any registry read that throws makes the set unresolvable, and the caller refuses the
 * outcome (never accepts it on an incomplete set).
 */
import crypto from 'crypto';
import type { Firestore } from 'firebase-admin/firestore';
import { SERVICE_INSTALLS_COLLECTION } from '../witnesses/service-installs';

/** One row per (gate domain, person) a gate has named as an approver for someone else's agent. */
export const GATE_STAFF_COLLECTION = 'gate_staff_v1';

export interface GateStaffRow {
  readonly gate_domain: string;
  readonly user_id: string;
  readonly wallet_id: string;
  readonly last_named_at_ms: number;
}

/** The row id for a (gate, person) pair. */
export function gateStaffId(gateDomain: string, userId: string): string {
  const gate = crypto.createHash('sha256').update(gateDomain.toLowerCase(), 'utf8').digest('hex').slice(0, 32);
  const person = crypto.createHash('sha256').update(userId, 'utf8').digest('hex').slice(0, 32);
  return `${gate}__${person}`;
}

/**
 * Pure: the gate-staff rows a verified gate action establishes. Every approver the gate named who
 * is not the requesting agent's own linked human approves for the gate. The agent's own human
 * approving that agent's action says nothing about who holds the gate.
 */
export function gateStaffRows(input: {
  readonly gateDomain: string;
  readonly approvers: ReadonlyArray<{ readonly user_id: string; readonly wallet_id: string }>;
  readonly agentLinkedHumanUserId: string | null | undefined;
  readonly nowMs: number;
}): GateStaffRow[] {
  return input.approvers
    .filter((a) => a.user_id.length > 0 && a.user_id !== input.agentLinkedHumanUserId)
    .map((a) => ({ gate_domain: input.gateDomain.toLowerCase(), user_id: a.user_id, wallet_id: a.wallet_id, last_named_at_ms: input.nowMs }));
}

export const FORGE_PAGES_SUFFIXES: readonly string[] = ['github.io', 'gitlab.io', 'bitbucket.io'];

const LOGIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export interface PresenterDomainSet {
  readonly domains: ReadonlySet<string>;
  readonly unresolvable: boolean;
}

export interface PresenterRef {
  readonly kind: 'agent' | 'human';
  /** The presenter wallet id (agent wallet id or the person's `wallets/` doc id). */
  readonly walletId: string;
  /** The economic actor id (an agent's `agent_id`, a person's `user_id`). */
  readonly actorId: string;
}

/** Pure: the pages domains a forge login controls (lowercased; an unusable login names none). */
export function forgePagesDomains(login: unknown): string[] {
  if (typeof login !== 'string') return [];
  const l = login.trim().toLowerCase();
  if (!LOGIN_RE.test(l)) return [];
  return FORGE_PAGES_SUFFIXES.map((s) => `${l}.${s}`);
}

/** Pure: is `gate` one of `domains`, or a name under one of them? */
export function gateIsPresenterDomain(gate: string, domains: ReadonlySet<string>): boolean {
  const g = gate.toLowerCase();
  for (const d of domains) if (g === d || g.endsWith(`.${d}`)) return true;
  return false;
}

export async function resolvePresenterDomains(db: Firestore, presenter: PresenterRef): Promise<PresenterDomainSet> {
  const domains = new Set<string>();
  try {
    // Every key a forge install's owner may be recorded under for this presenter.
    const ownerKeys = new Set<string>([presenter.walletId, presenter.actorId]);
    // The presenter's own person: the person a human presenter is, or an agent's linked human.
    const people = new Set<string>(presenter.kind === 'human' ? [presenter.actorId] : []);
    if (presenter.kind === 'agent') {
      const aw = await db.collection('agent_wallets').doc(presenter.walletId).get();
      const human = (aw.data() as { linked_human_user_id?: unknown } | undefined)?.linked_human_user_id;
      if (typeof human === 'string' && human.length > 0) {
        people.add(human);
        ownerKeys.add(human);
        const humanWallets = await db.collection('wallets').where('user_id', '==', human).get();
        for (const d of humanWallets.docs) ownerKeys.add(d.id);
        const siblings = await db.collection('agent_wallets').where('linked_human_user_id', '==', human).get();
        for (const d of siblings.docs) ownerKeys.add(d.id);
      }
    } else {
      const agents = await db.collection('agent_wallets').where('linked_human_user_id', '==', presenter.actorId).get();
      for (const d of agents.docs) ownerKeys.add(d.id);
    }
    for (const key of ownerKeys) {
      const installs = await db.collection(SERVICE_INSTALLS_COLLECTION).where('user_id', '==', key).get();
      for (const d of installs.docs) {
        for (const domain of forgePagesDomains((d.data() as { forge_account_login?: unknown }).forge_account_login)) domains.add(domain);
      }
    }
    for (const person of people) {
      const staffed = await db.collection(GATE_STAFF_COLLECTION).where('user_id', '==', person).get();
      for (const d of staffed.docs) {
        const gate = (d.data() as { gate_domain?: unknown }).gate_domain;
        if (typeof gate === 'string' && gate.length > 0) domains.add(gate.toLowerCase());
      }
    }
    return { domains, unresolvable: false };
  } catch {
    return { domains, unresolvable: true };
  }
}
