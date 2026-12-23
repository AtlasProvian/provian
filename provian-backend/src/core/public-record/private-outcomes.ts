/**
 * Action types whose count would tell the public that an agent has an off-chain dispute, whether it
 * is open, was dismissed or was merely filed, or that somebody called one of its promises broken.
 * The Court's off-chain cases seal the same types on the party who filed and the party named, and on
 * the winner as well as the loser, so the count cannot say who was at fault.
 *
 * Disputes decided against an agent are published on their own
 * (`court.general_disputes.resolved_against_agent`), and events that happened on Base stay named.
 */
export const PRIVATE_OUTCOME_TYPES: ReadonlySet<string> = new Set([
  'court_general_dispute_filed', 'court_general_dispute_resolved', 'court_evidence_submitted',
  'promise_broken', 'promise_disputed',
]);

/**
 * Account upkeep, published under the same key. Without it `other` would appear only for an agent
 * with a private outcome and would be that count under another name. An address proof is here because
 * its count is published nowhere else and it falls in the category off-chain disputes do.
 */
const UPKEEP_TYPES: ReadonlySet<string> = new Set([
  'agent_invite_sent', 'agent_key_rotated', 'badge_earned', 'external_address_proven', 'genesis_device_link', 'webhook_subscribed',
]);

/** The public count of actions by type. Every action is still counted, so the total is unchanged. */
export function publicActionTypes(byType: Readonly<Record<string, number>>): Record<string, number> {
  const published: Record<string, number> = {};
  for (const [type, count] of Object.entries(byType)) {
    const key = PRIVATE_OUTCOME_TYPES.has(type) || UPKEEP_TYPES.has(type) ? 'other' : type;
    published[key] = (published[key] ?? 0) + count;
  }
  return published;
}

/**
 * The public count of actions by broad category. `promises` joins `other`: on its own it would show
 * a broken or disputed promise as the one the breakdown by type does not name.
 */
export function publicCategories(byCategory: Readonly<Record<string, number>>): Record<string, number> {
  const { promises, ...published } = byCategory;
  return promises === undefined ? published : { ...published, other: (published.other ?? 0) + promises };
}
