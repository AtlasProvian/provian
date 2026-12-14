/**
 * Populate the existing witness-name lookup field from registered TPM attestation keys.
 * FIRESTORE_DATABASE_ID=relay RELAY_SIGNING_KEY=<existing secret> npx tsx scripts/backfill-tpm-witness-names.ts [--apply]
 */
import type { DocumentData } from 'firebase-admin/firestore';
import { p256PointToSpkiSha256 } from '../src/core/hardware/admit';
import { visitQueryDocuments } from '../src/core/provenance/private-store';
import { relayDatabaseId, scriptDb } from './lib/script-db';

function registeredFingerprint(device: DocumentData | undefined): string | null {
  const key: unknown = device?.hardware_key;
  if (typeof key !== 'object' || key === null || !('scheme' in key)) return null;
  if (key.scheme === 'tpm_p256' && 'public_key' in key && typeof key.public_key === 'string') {
    return p256PointToSpkiSha256(key.public_key);
  }
  if (key.scheme === 'tpm2_quote' && 'ak_spki_sha256' in key && typeof key.ak_spki_sha256 === 'string' &&
      /^[0-9a-f]{64}$/.test(key.ak_spki_sha256)) return key.ak_spki_sha256;
  return null;
}

async function main(): Promise<void> {
  if (relayDatabaseId() !== 'relay') throw new Error('requires_named_relay_database');
  const apply = process.argv.includes('--apply');
  const db = scriptDb();
  const devices = db.collection('devices');
  const counts = { mode: apply ? 'apply' : 'dry_run', scanned: 0, registered: 0, alreadyIndexed: 0, missing: 0, conflicts: 0, verified: 0 };
  await visitQueryDocuments(devices, async (row) => {
    counts.scanned++;
    const device = row.data();
    const fingerprint = registeredFingerprint(device);
    if (fingerprint === null) return;
    counts.registered++;
    if (device.hardware_key_spki_sha256 === fingerprint) {
      counts.alreadyIndexed++;
      return;
    }
    if (device.hardware_key_spki_sha256 !== undefined) {
      counts.conflicts++;
      return;
    }
    counts.missing++;
    if (!apply) return;
    await db.runTransaction(async (tx) => {
      const current = (await tx.get(row.ref)).data();
      if (registeredFingerprint(current) !== fingerprint) throw new Error('registered_key_changed_retry');
      if (current?.hardware_key_spki_sha256 === fingerprint) return;
      if (current?.hardware_key_spki_sha256 !== undefined) throw new Error('fingerprint_conflict_retry');
      tx.update(row.ref, { hardware_key_spki_sha256: fingerprint });
    });
    const found = await devices.where('hardware_key_spki_sha256', '==', fingerprint).get();
    if (!found.docs.some((doc) => doc.id === row.id)) throw new Error('updated_key_absent_from_witness_lookup');
    counts.verified++;
  });
  console.log(JSON.stringify(counts));
  if (counts.conflicts > 0) process.exitCode = 1;
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'TPM witness-name backfill failed');
  process.exitCode = 1;
});
