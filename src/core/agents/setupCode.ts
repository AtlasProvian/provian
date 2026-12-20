import { DEFAULT_INSTALL_RELAY_URL } from './installLines';

export const INSTALLER_REVIEW = 'https://provian.ai/library/manual/#review-the-installer';

export type SetupPurpose = 'agent' | 'device';

interface Invite {
    token: string;
    expiresAt: number;
    relayUrl?: string;
}

// The public instructions use the production installer without a relay override.
// Never direct a code issued for another relay to that installer.
export function validSetupCode(purpose: SetupPurpose, invite: Invite, relay: string, now = Date.now()): boolean {
    const { token, expiresAt, relayUrl } = invite;
    if (typeof token !== 'string' || !Number.isFinite(expiresAt) || expiresAt <= now) return false;
    if (relay.replace(/\/+$/, '') !== DEFAULT_INSTALL_RELAY_URL) return false;
    if (relayUrl !== undefined && (typeof relayUrl !== 'string' ||
        relayUrl.replace(/\/+$/, '') !== DEFAULT_INSTALL_RELAY_URL)) return false;
    return purpose === 'agent'
        ? token.length === 14 && /^PROV-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/.test(token)
        : token.length === 64 && /^[0-9a-f]+$/.test(token);
}

export async function copySetupCode(
    purpose: SetupPurpose, invite: Invite, relay: string, write: (text: string) => Promise<boolean>,
): Promise<boolean> {
    if (!validSetupCode(purpose, invite, relay)) return false;
    try {
        return (await write(invite.token)) !== false;
    } catch {
        return false;
    }
}
