// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ProvianProtocolPointerV2} from "./ProvianProtocolPointerV2.sol";
import {ProvianHashAccount} from "./ProvianHashAccount.sol";
import {ProvianHashAccountFactory} from "./ProvianHashAccountFactory.sol";
import {RecourseOwnerAuthorization} from "./RecourseOwnerAuthorization.sol";
import {IRecourseRestorationTypes} from "./interfaces/IRecourseRestorationTypes.sol";

interface IRestorationEvidence {
    function ownerOf(address) external view returns (bytes32);
    function identityAttestor() external view returns (address);
    function consumeTheftEvidence(bytes32 operation, uint256 revision) external returns (bytes32);
    function bindRecovered(
        bytes32 identity,
        address account,
        bytes32 nonce,
        uint256 expiresAtMs,
        bytes calldata ownerSignature
    ) external;
}

interface IRestorationPoolHistory {
    function determined(bytes32 request) external view returns (bool);
    function poolHistoryReady() external view returns (bool);
    function requiresSnapshotRecovery(bytes32 identity) external view returns (bool);
    function accountedBacking() external view returns (uint256);
    function allocatedRestorations() external view returns (uint256);
}

interface ICompletedRecoveryHistory { function complete() external view returns (bool); }

interface IRestorationGuard {
    function restorationAuthorityActive() external view returns (bool);
    function ownerRecoveryCommitment(bytes32 identity) external view returns (bytes32);
    function ownerSigningRoot(bytes32 identity) external view returns (bytes32);
    function ownerAuthorizationNonce(bytes32 identity) external view returns (uint256);
    function ownerUsedSigningRoot(bytes32 identity, bytes32 root) external view returns (bool);
    function ownerUsedRecoveryCommitment(bytes32 identity, bytes32 commitment) external view returns (bool);
    function ownerAuthorizationDigest(
        bytes32 identity,
        bytes32 operationHash,
        bytes32 nextCommitment,
        bytes32 nextSigningRoot
    ) external view returns (bytes32);
    function bindBreakOwner(bytes32 identity, bytes32 commitment, bytes32 signingRoot) external;
    function consumeOwnerAuthorization(
        bytes32 identity,
        bytes32 operationHash,
        RecourseOwnerAuthorization.OwnerProof calldata proof
    ) external returns (bytes32);
    function consumeOwnerRecovery(
        bytes32 identity,
        address destination,
        RecourseOwnerAuthorization.OwnerProof calldata proof
    ) external;
    function consumeBreakRestore(
        bytes32 identity,
        address destination,
        uint256 amount,
        bytes32 operationHash,
        RecourseOwnerAuthorization.OwnerProof calldata proof
    ) external returns (bytes32);
    function consumeOwnerReversal(
        bytes32 identity,
        IRecourseRestorationTypes.Reversal calldata r,
        RecourseOwnerAuthorization.OwnerProof calldata proof
    ) external;
    function consumeOwnerIntent(
        bytes32 identity,
        IRecourseRestorationTypes.RestorationIntent calldata intent,
        RecourseOwnerAuthorization.OwnerProof calldata proof
    ) external;
    function importBreakIntent(IRecourseRestorationTypes.RestorationIntent calldata intent) external;
}

interface IRestorationKernel {
    function balanceOf(address account) external view returns (uint256);
    function snapshotBalance() external view returns (uint256);
    function predecessorHistory() external view returns (ICompletedRecoveryHistory);
    function registryOperator() external view returns (address);
    function outgoingSequence(address) external view returns (uint256);
    function restorationAuthority() external view returns (address);
    function protocolPointer() external view returns (ProvianProtocolPointerV2);
    function ownerGuard() external view returns (IRestorationGuard);
    function applyAuthorizedReversal(
        bytes32 request,
        bytes32 identity,
        address[] calldata sources,
        uint256[] calldata amounts,
        address destination,
        uint256 poolShortfall,
        uint256 revision
    ) external returns (uint256);
    function importAuthorizedBalance(address destination, uint256 amount) external;
}

/// @notice Swappable owner-authorization module bound through pointer slot 10.
/// All owner keys, proof verification, supply conservation, and restorationAuthority gates
/// reside on the kernel; this module enforces snapshot proofs, sequence fences, and evidence.
contract ProvianRestorationAuthorization is IRecourseRestorationTypes {
    address public immutable kernel;
    bool private executing;
    bytes32 public immutable restorationRoot;
    address public immutable predecessor;
    uint256 public immutable lastGoodBlock;
    bool public immutable cryptographicBreak;
    uint256 public immutable pendingBreakAmount;
    uint256 public ordinaryImportedBalance;
    bool public institutionHistoryCommitted;
    uint256 public expectedInstitutionCount;
    uint256 public expectedInstitutionAmount;
    uint256 public importedInstitutionCount;
    uint256 public importedInstitutionAmount;

    bytes32 public immutable hashAccountCodeHash;
    ProvianHashAccountFactory public immutable hashAccountFactory;
    mapping(address => bool) public migratedAddress;
    mapping(bytes32 => bool) private _restoredIdentity;
    mapping(bytes32 => bool) private _reversalExecuted;
    bool public reversalHistoryCommitted;
    uint256 public expectedReversalHistory;
    uint256 public importedReversalHistory;

    struct ReversalEvidence {
        bytes32 identity;
        uint256 shortfall;
        bytes32 evidenceHash;
    }
    mapping(bytes32 => ReversalEvidence) private _reversalEvidence;
    address public immutable previousAuthorization;
    mapping(bytes32 => address) private _recoveredDestination;
    uint256 public restorationRevision;
    mapping(bytes32 => bool) private registeredBreakOwner;
    mapping(bytes32 => RestorationIntent) private _restorationIntents;

    error InvalidRestoration();
    error InvalidOwnerAuthorization();

    event BalanceMigrated(address indexed previousOwner, address indexed destination, uint256 amount);
    event IdentityRestored(bytes32 indexed identity, address indexed destination, uint256 amount);
    event ReversalHistoryImported(
        bytes32 indexed request, bytes32 indexed identity, uint256 shortfall, bytes32 evidenceHash
    );
    event TheftReversed(
        bytes32 indexed request,
        bytes32 indexed identity,
        address indexed destination,
        uint256 amount,
        bytes32 evidenceHash
    );
    event RestorationIntentAuthorized(
        bytes32 indexed request,
        bytes32 indexed identity,
        address indexed destination,
        bytes32 lossHash,
        uint256 maximumLoss,
        bytes32 intentHash
    );
    event RestorationIntentImported(
        bytes32 indexed request,
        bytes32 indexed identity,
        address indexed destination,
        bytes32 lossHash,
        uint256 maximumLoss
    );

    constructor(
        address kernel_,
        bytes32 root,
        address previous,
        uint256 snapshotBlock,
        bool afterBreak,
        bytes32 accountCodeHash,
        uint256 pendingAmount,
        address priorSlot10_
    ) {
        if (kernel_ == address(0)) revert InvalidRestoration();
        if (afterBreak && pendingAmount != 0) revert InvalidRestoration();
        pendingBreakAmount = pendingAmount;
        kernel = kernel_;
        restorationRoot = root;
        predecessor = previous;
        lastGoodBlock = snapshotBlock;
        cryptographicBreak = afterBreak;
        hashAccountCodeHash = accountCodeHash;
        if (afterBreak) hashAccountFactory = new ProvianHashAccountFactory();
        if (!afterBreak) {
            if (priorSlot10_ != address(0)) {
                if (
                    priorSlot10_.code.length == 0
                        || (ProvianRestorationAuthorization(priorSlot10_).kernel() != kernel_
                            && ProvianRestorationAuthorization(priorSlot10_).kernel() != previous)
                ) revert InvalidRestoration();
                previousAuthorization = priorSlot10_;
                if (ProvianRestorationAuthorization(priorSlot10_).kernel() == kernel_) {
                    restorationRevision = ProvianRestorationAuthorization(priorSlot10_).restorationRevision();
                    ordinaryImportedBalance = ProvianRestorationAuthorization(priorSlot10_).ordinaryImportedBalance();
                }
            } else {
                (bool ok, bytes memory data) = previous.staticcall(abi.encodeWithSignature("ownerAuthorization()"));
                if (ok && data.length == 32) {
                    address prior = abi.decode(data, (address));
                    if (prior != address(0)) {
                        if (prior.code.length == 0 || ProvianRestorationAuthorization(prior).kernel() != previous) {
                            revert InvalidRestoration();
                        }
                        previousAuthorization = prior;
                    }
                }
            }
        }
    }

    function ownerRecoveryCommitment(bytes32 identity) public view returns (bytes32) {
        return IRestorationKernel(kernel).ownerGuard().ownerRecoveryCommitment(identity);
    }

    function ownerSigningRoot(bytes32 identity) public view returns (bytes32) {
        return IRestorationKernel(kernel).ownerGuard().ownerSigningRoot(identity);
    }

    function ownerAuthorizationNonce(bytes32 identity) public view returns (uint256) {
        return IRestorationKernel(kernel).ownerGuard().ownerAuthorizationNonce(identity);
    }

    function ownerUsedSigningRoot(bytes32 identity, bytes32 root) public view returns (bool) {
        return IRestorationKernel(kernel).ownerGuard().ownerUsedSigningRoot(identity, root);
    }

    function ownerUsedRecoveryCommitment(bytes32 identity, bytes32 commitment) public view returns (bool) {
        return IRestorationKernel(kernel).ownerGuard().ownerUsedRecoveryCommitment(identity, commitment);
    }

    function ownerAuthorizationDigest(
        bytes32 identity,
        bytes32 operationHash,
        bytes32 nextCommitment,
        bytes32 nextSigningRoot
    ) public view returns (bytes32) {
        return IRestorationKernel(kernel).ownerGuard().ownerAuthorizationDigest(
            identity, operationHash, nextCommitment, nextSigningRoot
        );
    }

    function commitInstitutionHistory(uint256 count, uint256 amount, bytes32[] calldata proof) external {
        if (!cryptographicBreak || institutionHistoryCommitted || executing) revert InvalidRestoration();
        _verifySnapshot(sha256(abi.encode("Provian institution restoration count", predecessor, lastGoodBlock, count, amount)), proof);
        institutionHistoryCommitted = true;
        expectedInstitutionCount = count;
        expectedInstitutionAmount = amount;
    }

    function successionReady() external view returns (bool) {
        if (!IRestorationKernel(kernel).predecessorHistory().complete()) return false;
        if (cryptographicBreak) {
            return reversalHistoryReady() && institutionHistoryCommitted && importedInstitutionCount == expectedInstitutionCount
                && importedInstitutionAmount == expectedInstitutionAmount;
        }
        uint256 total = IRestorationKernel(kernel).snapshotBalance();
        return pendingBreakAmount <= total && ordinaryImportedBalance == total - pendingBreakAmount && reversalHistoryReady();
    }

    function restoredIdentity(bytes32 identity) public view returns (bool) {
        return _restoredIdentity[identity]
            || (previousAuthorization != address(0)
                && ProvianRestorationAuthorization(previousAuthorization).restoredIdentity(identity));
    }

    function breakOrigin() public view returns (address) {
        if (cryptographicBreak) return address(this);
        return previousAuthorization == address(0)
            ? address(0)
            : ProvianRestorationAuthorization(previousAuthorization).breakOrigin();
    }

    function reversalHistoryReady() public view returns (bool) {
        if (cryptographicBreak) return reversalHistoryCommitted && importedReversalHistory == expectedReversalHistory;
        return previousAuthorization == address(0)
            || ProvianRestorationAuthorization(previousAuthorization).reversalHistoryReady();
    }

    function commitReversalHistory(uint256 count, bytes32[] calldata proof) external {
        if (!cryptographicBreak || reversalHistoryCommitted || executing) revert InvalidRestoration();
        _verifySnapshot(sha256(abi.encode("Provian reversal history count", predecessor, lastGoodBlock, count)), proof);
        expectedReversalHistory = count;
        reversalHistoryCommitted = true;
    }

    function reversalExecuted(bytes32 request) public view returns (bool) {
        return _reversalExecuted[request]
            || (previousAuthorization != address(0)
                && ProvianRestorationAuthorization(previousAuthorization).reversalExecuted(request));
    }

    function reversalEvidence(bytes32 request) public view returns (ReversalEvidence memory) {
        ReversalEvidence memory evidence = _reversalEvidence[request];
        return evidence.identity != bytes32(0) || previousAuthorization == address(0)
            ? evidence
            : ProvianRestorationAuthorization(previousAuthorization).reversalEvidence(request);
    }

    function reversalOutcome(bytes32 request) public view returns (bytes32) {
        ReversalEvidence memory evidence = reversalEvidence(request);
        if (evidence.identity == bytes32(0)) return bytes32(0);
        return sha256(
            abi.encode(request, evidence.identity, recoveredDestination(evidence.identity), evidence.shortfall, evidence.evidenceHash)
        );
    }

    function recoveredDestination(bytes32 identity) public view returns (address) {
        address current = _recoveredDestination[identity];
        return current != address(0) || previousAuthorization == address(0)
            ? current
            : ProvianRestorationAuthorization(previousAuthorization).recoveredDestination(identity);
    }

    function validateBind(bytes32 identity) external view {
        if (msg.sender != kernel) revert InvalidOwnerAuthorization();
        if (
            cryptographicBreak
                && IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).identityAttestor().codehash
                    != hashAccountCodeHash
        ) revert InvalidOwnerAuthorization();
        if (cryptographicBreak) {
            IRestorationPoolHistory pool =
                IRestorationPoolHistory(IRestorationKernel(kernel).protocolPointer().component(8));
            if (!pool.poolHistoryReady() || pool.requiresSnapshotRecovery(identity)) revert InvalidOwnerAuthorization();
        }
    }

    function execute(
        bytes32 identity,
        bytes32 operationHash,
        RecourseOwnerAuthorization.OwnerProof calldata proof,
        bytes calldata payload
    ) external {
        (uint8 kind, bytes memory body) = abi.decode(payload, (uint8, bytes));
        if (
            executing || kind > 3 || (kind < 2 && !IRestorationKernel(kernel).ownerGuard().restorationAuthorityActive())
                || (kind >= 2 && snapshotRecoveryPending(identity))
        ) revert InvalidOwnerAuthorization();
        ProvianProtocolPointerV2 livePointer = IRestorationKernel(kernel).protocolPointer();
        livePointer.requireCurrent(livePointer.revision(), 0, kernel);
        livePointer.requireCurrent(livePointer.revision(), 10, address(this));
        executing = true;
        if (kind == 0) {
            (Reversal memory r, uint256 revision, bytes32 holderNonce, uint256 holderExpiresAtMs, bytes memory holderSignature) =
                abi.decode(body, (Reversal, uint256, bytes32, uint256, bytes));
            if (r.identity != identity || sha256(abi.encode("Provian theft reversal", r)) != operationHash) {
                revert InvalidRestoration();
            }
            IRestorationKernel(kernel).ownerGuard().consumeOwnerReversal(identity, r, proof);
            _reverseTheftAuthorized(r, revision, operationHash, holderNonce, holderExpiresAtMs, holderSignature);
        } else if (kind == 1) {
            BreakRestoration memory r = abi.decode(body, (BreakRestoration));
            bytes32 expectedOp = sha256(
                abi.encode(
                    "Provian cryptographic break",
                    r.identity,
                    r.amount,
                    address(r.destination),
                    r.destinationKeyRoot,
                    ProvianRestorationAuthorization(breakOrigin()).predecessor(),
                    ProvianRestorationAuthorization(breakOrigin()).lastGoodBlock()
                )
            );
            if (r.identity != identity || expectedOp != operationHash) revert InvalidRestoration();
            bytes32 prevCommitment = IRestorationKernel(kernel).ownerGuard().consumeBreakRestore(
                    identity, address(r.destination), r.amount, operationHash, proof
                );
            _restoreAfterBreak(r, prevCommitment);
        } else if (kind == 2) {
            (bytes32 recIdentity, address destination, uint256 revision, bytes32 holderNonce, uint256 holderExpiresAtMs, bytes memory holderSignature) =
                abi.decode(body, (bytes32, address, uint256, bytes32, uint256, bytes));
            livePointer.requireCurrent(revision, 0, kernel);
            if (recIdentity != identity || destination == address(0)) revert InvalidRestoration();
            bytes32 expectedOp = sha256(abi.encode("Provian ownership recovery", identity, destination));
            if (expectedOp != operationHash) revert InvalidRestoration();
            IRestorationKernel(kernel).ownerGuard().consumeOwnerRecovery(identity, destination, proof);
            _recoveredDestination[identity] = destination;
            IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).bindRecovered(
                identity, destination, holderNonce, holderExpiresAtMs, holderSignature
            );
        } else {
            (RestorationIntent memory intent, uint256 revision, bytes32 holderNonce, uint256 holderExpiresAtMs, bytes memory holderSignature) =
                abi.decode(body, (RestorationIntent, uint256, bytes32, uint256, bytes));
            livePointer.requireCurrent(revision, 0, kernel);
            if (
                // A new bounded request occupies only its signer's namespace.
                intent.request == bytes32(0) || bytes16(intent.request) != bytes16(sha256(abi.encode(identity)))
                    || intent.identity != identity || intent.destination == address(0)
                    || intent.lossHash == bytes32(0) || intent.maximumLoss == 0 || reversalExecuted(intent.request)
                    || restorationIntent(intent.request).identity != bytes32(0)
                    || IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).ownerOf(intent.destination) != bytes32(0)
            ) revert InvalidRestoration();
            bytes32 digest = restorationIntentHash(intent);
            if (digest != operationHash) revert InvalidRestoration();
            IRestorationKernel(kernel).ownerGuard().consumeOwnerIntent(identity, intent, proof);
            _restorationIntents[intent.request] = intent;
            _recoveredDestination[intent.identity] = intent.destination;
            IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).bindRecovered(
                intent.identity, intent.destination, holderNonce, holderExpiresAtMs, holderSignature
            );
            emit RestorationIntentAuthorized(
                intent.request, intent.identity, intent.destination, intent.lossHash, intent.maximumLoss, digest
            );
        }
        executing = false;
    }

    function importBalance(address previousOwner, address destination, uint256 amount, bytes32[] calldata proof) external {
        if (cryptographicBreak || previousOwner == address(0) || destination == address(0) || migratedAddress[previousOwner] || amount == 0) {
            revert InvalidRestoration();
        }
        bytes32 leaf =
            sha256(abi.encode("Provian balance succession", predecessor, lastGoodBlock, previousOwner, destination, amount));
        _verifySnapshot(leaf, proof);
        migratedAddress[previousOwner] = true;
        ordinaryImportedBalance += amount;
        ++restorationRevision;
        IRestorationKernel(kernel).importAuthorizedBalance(destination, amount);
        emit BalanceMigrated(previousOwner, destination, amount);
    }

    function snapshotRecoveryPending(bytes32 identity) public view returns (bool) {
        if (restoredIdentity(identity)) return false;
        return registeredBreakOwner[identity]
            || (previousAuthorization != address(0)
                && ProvianRestorationAuthorization(previousAuthorization).snapshotRecoveryPending(identity));
    }

    function registerBreakOwner(
        bytes32 identity,
        uint256 amount,
        bytes32 secret,
        bytes32 signingRoot,
        bytes32[] calldata snapshotProof
    ) external {
        address origin = breakOrigin();
        if (origin == address(0) || executing || restoredIdentity(identity)) revert InvalidRestoration();
        bytes32 commitment = sha256(abi.encodePacked(secret, signingRoot));
        ProvianRestorationAuthorization source = ProvianRestorationAuthorization(origin);
        _verifyRoot(
            sha256(abi.encode("Provian restoration", source.predecessor(), source.lastGoodBlock(), identity, amount, commitment)),
            snapshotProof,
            source.restorationRoot()
        );
        registeredBreakOwner[identity] = true;
        IRestorationKernel(kernel).ownerGuard().bindBreakOwner(identity, commitment, signingRoot);
    }

    function importInstitutionBalance(
        address previousInstitution,
        address destination,
        uint256 amount,
        bytes32 destinationCodeHash,
        bytes32[] calldata proof
    ) external {
        if (
            !cryptographicBreak || executing || previousInstitution == address(0) || destination == address(0)
                || destination == previousInstitution || amount == 0 || migratedAddress[previousInstitution]
                || destination.code.length == 0 || destination.codehash != destinationCodeHash
        ) revert InvalidRestoration();
        _verifySnapshot(
            sha256(
                abi.encode(
                    "Provian institution restoration",
                    predecessor,
                    lastGoodBlock,
                    previousInstitution,
                    destination,
                    amount,
                    destinationCodeHash
                )
            ),
            proof
        );
        (bool ok, bytes memory result) = destination.staticcall(abi.encodeWithSignature("pvt()"));
        if (!ok || result.length != 32 || abi.decode(result, (address)) != kernel) revert InvalidRestoration();
        migratedAddress[previousInstitution] = true;
        ++importedInstitutionCount;
        importedInstitutionAmount += amount;
        ++restorationRevision;
        IRestorationKernel(kernel).importAuthorizedBalance(destination, amount);
        emit BalanceMigrated(previousInstitution, destination, amount);
    }

    function importReversalHistory(bytes32 request, ReversalEvidence calldata evidence, bytes32[] calldata proof) external {
        if (
            !cryptographicBreak || executing || !reversalHistoryCommitted
                || importedReversalHistory >= expectedReversalHistory || request == bytes32(0)
                || reversalExecuted(request) || evidence.identity == bytes32(0) || evidence.evidenceHash == bytes32(0)
        ) revert InvalidRestoration();
        _verifySnapshot(
            sha256(
                abi.encode(
                    "Provian reversal history", predecessor, lastGoodBlock, request, evidence.identity, evidence.shortfall, evidence.evidenceHash
                )
            ),
            proof
        );
        _reversalExecuted[request] = true;
        _reversalEvidence[request] = evidence;
        ++importedReversalHistory;
        emit ReversalHistoryImported(request, evidence.identity, evidence.shortfall, evidence.evidenceHash);
    }

    function _verifySnapshot(bytes32 leaf, bytes32[] memory proof) private view {
        _verifyRoot(leaf, proof, restorationRoot);
    }

    function _verifyRoot(bytes32 leaf, bytes32[] memory proof, bytes32 root) private pure {
        if (proof.length > 256) revert InvalidRestoration();
        for (uint256 i; i < proof.length; ++i) {
            bytes32 sibling = proof[i];
            leaf = leaf < sibling ? sha256(abi.encodePacked(leaf, sibling)) : sha256(abi.encodePacked(sibling, leaf));
        }
        if (leaf != root) revert InvalidRestoration();
    }

    struct BreakRestoration {
        bytes32 identity;
        uint256 amount;
        bytes32 originalCommitment;
        ProvianHashAccount destination;
        bytes32 destinationKeyRoot;
        bytes32[] snapshotProof;
        bytes32 destinationNonce;
        uint256 destinationExpiresAtMs;
        bytes destinationSignature;
    }

    function _restoreAfterBreak(BreakRestoration memory r, bytes32 prevCommitment) private {
        address origin = breakOrigin();
        if (
            origin == address(0) || restoredIdentity(r.identity)
                || address(r.destination).codehash != hashAccountCodeHash
                || r.destination.keyCommitment() != r.destinationKeyRoot
        ) revert InvalidRestoration();
        ProvianRestorationAuthorization source = ProvianRestorationAuthorization(origin);
        _verifyRoot(
            sha256(
                abi.encode(
                    "Provian restoration", source.predecessor(), source.lastGoodBlock(), r.identity, r.amount, r.originalCommitment
                )
            ),
            r.snapshotProof,
            source.restorationRoot()
        );
        if (prevCommitment != r.originalCommitment) revert InvalidRestoration();
        _restoredIdentity[r.identity] = true;
        ++restorationRevision;
        if (r.amount != 0) IRestorationKernel(kernel).importAuthorizedBalance(address(r.destination), r.amount);
        _recoveredDestination[r.identity] = address(r.destination);
        IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).bindRecovered(
            r.identity, address(r.destination), r.destinationNonce, r.destinationExpiresAtMs, r.destinationSignature
        );
        emit IdentityRestored(r.identity, address(r.destination), r.amount);
    }

    function importRestorationIntent(RestorationIntent calldata intent, bytes32[] calldata proof) external {
        if (
            !cryptographicBreak || executing || !reversalHistoryCommitted
                || importedReversalHistory >= expectedReversalHistory || intent.request == bytes32(0)
                || intent.identity == bytes32(0) || intent.destination == address(0) || intent.lossHash == bytes32(0)
                || intent.maximumLoss == 0 || _restorationIntents[intent.request].identity != bytes32(0)
                || reversalExecuted(intent.request)
        ) revert InvalidRestoration();
        _verifySnapshot(
            sha256(abi.encode("Provian pending restoration intent", predecessor, lastGoodBlock, intent)), proof
        );
        _restorationIntents[intent.request] = intent;
        ++importedReversalHistory;
        IRestorationKernel(kernel).ownerGuard().importBreakIntent(intent);
        emit RestorationIntentImported(intent.request, intent.identity, intent.destination, intent.lossHash, intent.maximumLoss);
    }

    function restorationIntent(bytes32 request) public view returns (RestorationIntent memory intent) {
        intent = _restorationIntents[request];
        if (intent.identity == bytes32(0) && previousAuthorization != address(0)) {
            intent = ProvianRestorationAuthorization(previousAuthorization).restorationIntent(request);
        }
    }

    function restorationIntentHash(RestorationIntent memory intent) private pure returns (bytes32) {
        return sha256(abi.encode("Provian bounded restoration intent", intent));
    }

    function scopedReversalHash(RestorationIntent memory intent, Reversal memory reversal) private pure returns (bytes32) {
        return sha256(abi.encode("Provian scoped theft reversal", restorationIntentHash(intent), reversal));
    }

    function executeRestorationIntent(
        Reversal calldata reversal,
        uint256 revision,
        bytes32 holderNonce,
        uint256 holderExpiresAtMs,
        bytes calldata holderSignature
    ) external {
        if (executing || !IRestorationKernel(kernel).ownerGuard().restorationAuthorityActive()) revert InvalidOwnerAuthorization();
        ProvianProtocolPointerV2 ptr = IRestorationKernel(kernel).protocolPointer();
        ptr.requireCurrent(revision, 0, kernel);
        ptr.requireCurrent(revision, 10, address(this));
        RestorationIntent memory intent = restorationIntent(reversal.request);
        if (
            intent.identity == bytes32(0) || intent.identity != reversal.identity
                || recoveredDestination(intent.identity) != reversal.destination
        ) revert InvalidRestoration();
        uint256 total = reversal.poolShortfall;
        for (uint256 i; i < reversal.amounts.length; ++i) total += reversal.amounts[i];
        if (total > intent.maximumLoss) revert InvalidRestoration();
        executing = true;
        _reverseTheftAuthorized(
            reversal, revision, scopedReversalHash(intent, reversal), holderNonce, holderExpiresAtMs, holderSignature
        );
        executing = false;
    }

    function _reverseTheftAuthorized(
        Reversal memory reversal,
        uint256 expectedRevision,
        bytes32 operation,
        bytes32 holderNonce,
        uint256 holderExpiresAtMs,
        bytes memory holderSignature
    ) private {
        if (
            reversal.restorationRevision != restorationRevision || !reversalHistoryReady()
                || reversal.request == bytes32(0) || reversalExecuted(reversal.request) || reversal.evidenceHash == bytes32(0)
                || IRestorationPoolHistory(IRestorationKernel(kernel).protocolPointer().component(8)).determined(reversal.request)
        ) revert InvalidRestoration();
        if (
            reversal.observationAccounts.length == 0
                || reversal.observationAccounts.length != reversal.observationSequences.length
        ) revert InvalidRestoration();
        address previous;
        for (uint256 i; i < reversal.observationAccounts.length; ++i) {
            address account = reversal.observationAccounts[i];
            if (account <= previous || IRestorationKernel(kernel).outgoingSequence(account) != reversal.observationSequences[i]) {
                revert InvalidRestoration();
            }
            previous = account;
        }
        if (reversal.sources.length != reversal.sourceSequences.length || reversal.sources.length != reversal.amounts.length) {
            revert InvalidRestoration();
        }
        for (uint256 i; i < reversal.sources.length; ++i) {
            if (IRestorationKernel(kernel).outgoingSequence(reversal.sources[i]) != reversal.sourceSequences[i]) {
                revert InvalidRestoration();
            }
        }
        if (
            IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).consumeTheftEvidence(operation, expectedRevision)
                != operation
        ) revert InvalidRestoration();
        _reversalExecuted[reversal.request] = true;
        if (reversal.destination == address(0)) revert InvalidRestoration();
        uint256 reversed = IRestorationKernel(kernel).applyAuthorizedReversal(
            reversal.request,
            reversal.identity,
            reversal.sources,
            reversal.amounts,
            reversal.destination,
            reversal.poolShortfall,
            expectedRevision
        );
        _reversalEvidence[reversal.request] =
            ReversalEvidence(reversal.identity, reversal.poolShortfall, reversal.evidenceHash);
        _recoveredDestination[reversal.identity] = reversal.destination;
        IRestorationEvidence(IRestorationKernel(kernel).registryOperator()).bindRecovered(
            reversal.identity, reversal.destination, holderNonce, holderExpiresAtMs, holderSignature
        );
        emit TheftReversed(
            reversal.request, reversal.identity, reversal.destination, reversed, reversal.evidenceHash
        );
    }
}
