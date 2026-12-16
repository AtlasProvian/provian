import { AbiCoder, Interface, concat, sha256, verifyMessage } from 'ethers';

/** Public, exact-intent authorization. Only the recovery preimage is disclosed;
 * the independent hash-signature seed and wallet key never enter this object. */
export interface RestorationScope {
  readonly request: string; readonly lossHash: string; readonly maximumLoss: string;
}
export interface HolderConsent {
  readonly nonce: string; readonly expiresAtMs: number; readonly signature: string;
}
export interface RecoveryOwnerOperation {
  readonly restoration?: RestorationScope;
  readonly kernel: string; readonly revision: string; readonly identity: string;
  readonly destination: string; readonly nonce: number;
  readonly holderConsent: HolderConsent;
  readonly proof: {
    readonly recoverySecret: string; readonly signingRoot: string;
    readonly nextCommitment: string; readonly nextSigningRoot: string;
    readonly publicKey: string; readonly signature: string;
  };
}
const hash = /^0x[0-9a-f]{64}$/;
const address = /^0x[0-9a-f]{40}$/;
const zero = /^0x0+$/;
export const OWNER_EXECUTOR_ABI = new Interface([
  'function execute(bytes32 identity,bytes32 operationHash,(bytes32 recoverySecret,bytes32 signingRoot,bytes32 nextCommitment,bytes32 nextSigningRoot,bytes publicKey,bytes signature) proof,bytes payload)',
  'function ownerAuthorizationNonce(bytes32) view returns(uint256)',
  'function previousAuthorization() view returns(address)',
  'function ownerRecoveryCommitment(bytes32) view returns(bytes32)',
  'function ownerSigningRoot(bytes32) view returns(bytes32)',
  'function ownerAuthorizationDigest(bytes32,bytes32,bytes32,bytes32) view returns(bytes32)',
]);
export const OWNER_KERNEL_ABI = new Interface([
  'function ownerAuthorization() view returns(address)', 'function restorationAuthority() view returns(address)', 'function operationalMinter() view returns(address)',
]);
export function recoveredBindingMessage(
  kernel: string,
  identity: string,
  account: string,
  nonce: string,
  expiresAtMs: number,
  chainId = 8453,
): string {
  if (!address.test(kernel) || zero.test(kernel) || !hash.test(identity) || zero.test(identity)
    || !address.test(account) || zero.test(account) || !hash.test(nonce) || zero.test(nonce)
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0) {
    throw new Error('recourse_owner_operation_invalid');
  }
  return [
    'Provian recovered address binding',
    `chain:${chainId}`,
    `kernel:${kernel}`,
    `identity:${identity}`,
    `address:${account}`,
    `nonce:${nonce}`,
    `expires:${expiresAtMs}`,
  ].join('\n');
}
export function recoveryOperationHash(identity: string, destination: string, restoration?: RestorationScope): string {
  if (!hash.test(identity) || zero.test(identity) || !address.test(destination) || zero.test(destination)) throw new Error('recourse_owner_operation_invalid');
  if (restoration) {
    parseRestorationScope(restoration);
    return sha256(AbiCoder.defaultAbiCoder().encode(['string', 'tuple(bytes32 request,bytes32 identity,address destination,bytes32 lossHash,uint256 maximumLoss)'],
      ['Provian bounded restoration intent', { ...restoration, identity, destination }]));
  }
  return sha256(AbiCoder.defaultAbiCoder().encode(['string', 'bytes32', 'address'], ['Provian ownership recovery', identity, destination]));
}
export function ownerOperationIntent(operation: RecoveryOwnerOperation): string {
  return sha256(AbiCoder.defaultAbiCoder().encode(
    ['string', 'uint256', 'address', 'bytes32', 'bytes32', 'uint256', 'bytes32', 'bytes32', 'bytes32'],
    ['Provian restoration owner authorization', 8453, operation.kernel, operation.identity,
      sha256(concat([operation.proof.recoverySecret, operation.proof.signingRoot])), operation.nonce,
      recoveryOperationHash(operation.identity, operation.destination, operation.restoration), operation.proof.nextCommitment, operation.proof.nextSigningRoot]));
}
export function parseRestorationScope(value: unknown): RestorationScope {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('recourse_restoration_scope_invalid');
  const fields = value as Record<string, unknown>;
  if (Object.keys(fields).sort().join(',') !== 'lossHash,maximumLoss,request'
    || typeof fields.request !== 'string' || !hash.test(fields.request) || zero.test(fields.request)
    || typeof fields.lossHash !== 'string' || !hash.test(fields.lossHash) || zero.test(fields.lossHash)
    || typeof fields.maximumLoss !== 'string' || !/^[1-9][0-9]*$/.test(fields.maximumLoss)
    || BigInt(fields.maximumLoss) >= 2n ** 256n) throw new Error('recourse_restoration_scope_invalid');
  return value as RestorationScope;
}
export function parseRecoveryOwnerOperation(value: unknown): RecoveryOwnerOperation {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('recourse_owner_operation_invalid');
  const fields = value as Record<string, unknown>;
  if (Object.keys(fields).sort().join(',') !== (fields.restoration === undefined
    ? 'destination,holderConsent,identity,kernel,nonce,proof,revision'
    : 'destination,holderConsent,identity,kernel,nonce,proof,restoration,revision')
    || typeof fields.kernel !== 'string' || !address.test(fields.kernel) || zero.test(fields.kernel)
    || typeof fields.destination !== 'string' || !address.test(fields.destination) || zero.test(fields.destination)
    || typeof fields.identity !== 'string' || !hash.test(fields.identity) || zero.test(fields.identity)
    || typeof fields.revision !== 'string' || !/^[1-9][0-9]*$/.test(fields.revision) || BigInt(fields.revision) >= 2n ** 256n
    || typeof fields.nonce !== 'number' || !Number.isSafeInteger(fields.nonce) || fields.nonce < 0 || fields.nonce >= Number.MAX_SAFE_INTEGER
    || !fields.holderConsent || typeof fields.holderConsent !== 'object' || Array.isArray(fields.holderConsent)
    || !fields.proof || typeof fields.proof !== 'object' || Array.isArray(fields.proof)) throw new Error('recourse_owner_operation_invalid');
  if (fields.restoration !== undefined) parseRestorationScope(fields.restoration);
  const consent = fields.holderConsent as Record<string, unknown>;
  if (Object.keys(consent).sort().join(',') !== 'expiresAtMs,nonce,signature'
    || typeof consent.nonce !== 'string' || !hash.test(consent.nonce) || zero.test(consent.nonce)
    || typeof consent.expiresAtMs !== 'number' || !Number.isSafeInteger(consent.expiresAtMs) || consent.expiresAtMs <= 0
    || typeof consent.signature !== 'string'
    || (!/^0x[0-9a-f]{130}$/.test(consent.signature) && !/^0x[0-9a-f]{15776}$/.test(consent.signature))) {
    throw new Error('recourse_owner_operation_invalid');
  }
  const proof = fields.proof as Record<string, unknown>;
  if (Object.keys(proof).sort().join(',') !== 'nextCommitment,nextSigningRoot,publicKey,recoverySecret,signature,signingRoot'
    || !['recoverySecret', 'signingRoot', 'nextCommitment', 'nextSigningRoot', 'publicKey'].every(key => typeof proof[key] === 'string' && hash.test(proof[key] as string))
    || typeof proof.signature !== 'string' || !/^0x[0-9a-f]{15712}$/.test(proof.signature)) throw new Error('recourse_owner_operation_invalid');
  const operation = value as RecoveryOwnerOperation;
  if (/^0x[0-9a-f]{130}$/.test(operation.holderConsent.signature)) {
    const bindingMsg = recoveredBindingMessage(operation.kernel, operation.identity, operation.destination,
      operation.holderConsent.nonce, operation.holderConsent.expiresAtMs);
    let recovered: string;
    try { recovered = verifyMessage(bindingMsg, operation.holderConsent.signature).toLowerCase(); }
    catch { throw new Error('recourse_owner_operation_invalid'); }
    if (recovered !== operation.destination) throw new Error('recourse_owner_operation_invalid');
  }
  if (sha256(operation.proof.publicKey) !== operation.proof.signingRoot
    || zero.test(operation.proof.nextCommitment) || zero.test(operation.proof.nextSigningRoot)
    || operation.proof.nextSigningRoot === operation.proof.signingRoot
    || operation.proof.nextCommitment === sha256(concat([operation.proof.recoverySecret, operation.proof.signingRoot]))) throw new Error('recourse_owner_operation_invalid');
  return operation;
}
/** Recovery or a bounded restoration intent only. Source selection, exact
 * reversal and reserve allocation use a separate evidence-checked executor. */
export function recoveryOperationCall(operation: RecoveryOwnerOperation): string {
  parseRecoveryOwnerOperation(operation);
  const coder = AbiCoder.defaultAbiCoder();
  const payload = operation.restoration
    ? coder.encode(['uint8', 'bytes'], [3, coder.encode(
      ['tuple(bytes32 request,bytes32 identity,address destination,bytes32 lossHash,uint256 maximumLoss)', 'uint256', 'bytes32', 'uint256', 'bytes'],
      [{ ...operation.restoration, identity: operation.identity, destination: operation.destination },
        operation.revision, operation.holderConsent.nonce, operation.holderConsent.expiresAtMs, operation.holderConsent.signature])])
    : coder.encode(['uint8', 'bytes'], [2, coder.encode(
      ['bytes32', 'address', 'uint256', 'bytes32', 'uint256', 'bytes'],
      [operation.identity, operation.destination, operation.revision,
        operation.holderConsent.nonce, operation.holderConsent.expiresAtMs, operation.holderConsent.signature])]);
  return OWNER_EXECUTOR_ABI.encodeFunctionData('execute', [operation.identity,
    recoveryOperationHash(operation.identity, operation.destination, operation.restoration), operation.proof, payload]);
}
export function recoveryOperationId(operation: RecoveryOwnerOperation): string {
  // The on-chain intent fixes every consequence; a retransmission with another
  // valid encoding of the signature remains the same recovery operation.
  parseRecoveryOwnerOperation(operation);
  // Consent renewals get a new delivery attempt. Alternate signature encodings
  // for the same nonce and expiry still resolve to the same attempt.
  return sha256(AbiCoder.defaultAbiCoder().encode(['string', 'bytes32', 'uint256', 'bytes32', 'uint256'],
    ['Provian queued owner operation', ownerOperationIntent(operation), operation.revision,
      operation.holderConsent.nonce, operation.holderConsent.expiresAtMs]));
}

/** Only stored records can predate per-consent delivery IDs. New submissions
 * always use recoveryOperationId, including consent renewals. */
export function matchesStoredRecoveryOperation(operation: RecoveryOwnerOperation, id: string): boolean {
  if (recoveryOperationId(operation) === id) return true;
  return sha256(AbiCoder.defaultAbiCoder().encode(['string', 'bytes32', 'uint256'],
    ['Provian queued owner operation', ownerOperationIntent(operation), operation.revision])) === id;
}
