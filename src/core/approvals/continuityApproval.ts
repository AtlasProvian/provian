/**
 * Continuity approvals — the person carries an agent's device continuity forward.
 *
 * A device the agent adds while it already has an active device starts with no carried history,
 * and a key change restarts every device's clock. The agent's linked person can carry that history
 * forward: an EIP-191 signature by the person's own wallet over
 * `provian-continuity-approval-v1\n<agent_wallet_id>\n<device:<id> | epoch:<n>>\n<request_id>\n<decision>`
 * — byte-identical to the relay (`provian-backend/src/core/presentation/continuity-approvals.ts`).
 */
import type { ContinuityApprovalRequest } from '../../services/RelayAPIService';

export const CONTINUITY_APPROVAL_TAG = 'provian-continuity-approval-v1';

export function continuityApprovalMessage(
    agentWalletId: string,
    subject: ContinuityApprovalRequest['subject'],
    requestId: string,
    decision: 'approved' | 'rejected',
): string {
    const s = 'device_id' in subject ? `device:${subject.device_id}` : `epoch:${subject.epoch}`;
    return [CONTINUITY_APPROVAL_TAG, agentWalletId, s, requestId, decision].join('\n');
}
