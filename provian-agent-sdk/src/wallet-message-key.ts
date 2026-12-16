import { messagePublicKeyOf } from './thread-crypto';
import type { CommonsInstitutionsConfig } from './commons-institutions';

export async function publishAgentMessageKey(
  relay: { publishMessageKey(pubkey: string): Promise<Record<string, unknown>> },
  walletId: string, pubkey: string,
): Promise<boolean> {
  const { key } = await relay.publishMessageKey(pubkey);
  if (!key || typeof key !== 'object') return false;
  const record = key as Record<string, unknown>;
  return record.party_id === walletId && record.kind === 'agent' && record.pubkey_b64u === pubkey &&
    typeof record.key_version === 'number' && Number.isSafeInteger(record.key_version) && record.key_version > 0;
}

/** The credential is already live. Never lose it to a delivery setup failure.
 * Use the authenticated, idempotent key endpoint after validating the wallet identity. */
export async function publishIssuedWalletKey(config: CommonsInstitutionsConfig, privateKey: string): Promise<boolean> {
  try {
    const { CommonsInstitutions } = await import('./commons-institutions.js');
    const relay = new CommonsInstitutions({ ...config, relayUrl: config.relayUrl.replace(/\/$/, '') });
    const pubkey = messagePublicKeyOf(privateKey);
    for (let attempt = 0; attempt < 2; attempt++) {
      try { return await publishAgentMessageKey(relay, config.walletId, pubkey); }
      catch { /* The daemon also retries from the local keystore. */ }
    }
  } catch { /* Return the issued credential even if the key cannot be derived here. */ }
  return false;
}
