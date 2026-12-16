// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {RecourseOwnerAuthorization} from "./RecourseOwnerAuthorization.sol";
import {ProvianProtocolPointerV2} from "./ProvianProtocolPointerV2.sol";
import {ProvianOwnerProofVerifier} from "./crypto/ProvianOwnerProofVerifier.sol";
import {IRecourseRestorationTypes} from "./interfaces/IRecourseRestorationTypes.sol";

interface IGuardKernel {
    function BOOTSTRAP_ADMIN() external view returns (address);
    function restorationAuthority() external view returns (address);
    function ownerAuthorization() external view returns (address);
    function epochZeroArmed() external view returns (bool);
    function balanceOf(address account) external view returns (uint256);
    function predecessorHistory() external view returns (address);
    function applyBootstrapAdminRotation(address nextAdmin) external;
    function scheduledAgentFoundationRates(uint64 epoch) external view returns (bool exists, uint256 value);
    function getScheduledBeneficiaryVerifier(uint64 epoch)
        external
        view
        returns (bool exists, address verifier, bytes32 configurationId, uint64 version);
}

interface IGuardHistoryMode {
    function afterCryptographicBreak() external view returns (bool);
}

interface IGuardAuthorizationState {
    function restorationIntent(bytes32 request) external view returns (IRecourseRestorationTypes.RestorationIntent memory);
    function restoredIdentity(bytes32 identity) external view returns (bool);
    function recoveredDestination(bytes32 identity) external view returns (address);
    function breakOrigin() external view returns (address);
}

interface IGuardPoolObligations {
    function pvt() external view returns (address);
    function accountedBacking() external view returns (uint256);
    function allocatedRestorations() external view returns (uint256);
}

interface IGuardCustodyObligations {
    function pvt() external view returns (address);
    function encumberedPVT() external view returns (uint256);
}

/// @notice Non-swappable kernel companion enforcing curve-independent owner proof
/// verification, restorationAuthority execution gating, bounded intent execution,
/// and active/retired custody obligation checks on every token reversal.
contract ProvianKernelOwnerGuard is RecourseOwnerAuthorization, IRecourseRestorationTypes {
    address public immutable kernel;
    ProvianProtocolPointerV2 public immutable protocolPointer;
    bytes32 public immutable hashAccountCodeHash;
    address private immutable _priorOwnerAuth;
    address public immutable predecessorSource;

    uint256 public constant ADMIN_ROTATION_NOTICE = 7 days;
    address public pendingBootstrapAdmin;
    uint256 public pendingBootstrapAdminEffectiveAt;

    event BootstrapAdminRotationScheduled(address indexed nextAdmin, uint256 effectiveAt);
    event BootstrapAdminRotationCancelled(address indexed cancelledAdmin);
    event BootstrapAdminRotated(address indexed previousAdmin, address indexed nextAdmin);

    struct KernelIntent {
        bytes32 identity;
        address destination;
        uint256 maximumLoss;
        uint256 authorizedNonce;
        bool executed;
    }
    mapping(bytes32 => KernelIntent) public kernelIntents;
    mapping(bytes32 => address) public kernelRecoveredDestination;
    mapping(bytes32 => uint256) public kernelRecoveredNonce;
    mapping(bytes32 => bool) public kernelRestoredIdentity;

    uint64[] private _rateScheduleEpochs;
    uint64[] private _verifierScheduleEpochs;

    bytes32 private constant REVERSAL_AUTH_SLOT = keccak256("Provian kernel restoration authority");
    bytes32 private constant DIRECT_REVERSAL_SLOT = keccak256("Provian kernel direct reversal");
    bytes32 private constant BREAK_RESTORE_SLOT = keccak256("Provian kernel break restore");

    error UnauthorizedGuardCall();
    error InvalidGuardRestoration();

    constructor(
        address kernel_,
        address previousKernel_,
        ProvianProtocolPointerV2 pointer_,
        ProvianOwnerProofVerifier verifier_,
        bytes32 hashAccountCodeHash_
    ) RecourseOwnerAuthorization(verifier_) {
        if (
            kernel_ == address(0) || previousKernel_ == address(0) || address(pointer_).code.length == 0
                || hashAccountCodeHash_ == bytes32(0)
        ) revert InvalidGuardRestoration();
        kernel = kernel_;
        predecessorSource = previousKernel_;
        protocolPointer = pointer_;
        hashAccountCodeHash = hashAccountCodeHash_;
        (bool hasGuard, bytes memory guardData) = previousKernel_.staticcall(abi.encodeWithSignature("ownerGuard()"));
        if (hasGuard && guardData.length == 32) {
            address priorGuard = abi.decode(guardData, (address));
            if (priorGuard.code.length == 0) revert InvalidGuardRestoration();
            _priorOwnerAuth = priorGuard;
        } else {
            (bool ok, bytes memory authData) = previousKernel_.staticcall(abi.encodeWithSignature("ownerAuthorization()"));
            if (ok && authData.length == 32) {
                address priorAuth = abi.decode(authData, (address));
                if (priorAuth != address(0)) {
                    if (priorAuth.code.length == 0) revert InvalidGuardRestoration();
                    _priorOwnerAuth = priorAuth;
                }
            }
        }
    }

    function _ownerAuthorizationTarget() internal view override returns (address) { return kernel; }
    function _priorAuthorization() internal view override returns (address) {
        if (IGuardHistoryMode(IGuardKernel(kernel).predecessorHistory()).afterCryptographicBreak()) {
            return address(0);
        }
        return _priorOwnerAuth;
    }

    /// @notice Authorizes rotating the kernel bootstrap admin after a 7-day on-chain notice.
    /// Callable solely by the permanent pointer's curve-independent authority, never by bootstrapAdmin.
    function scheduleBootstrapAdminRotation(address nextAdmin) external {
        if (
            msg.sender != protocolPointer.authority() || pendingBootstrapAdminEffectiveAt != 0
                || nextAdmin == address(0) || nextAdmin == IGuardKernel(kernel).BOOTSTRAP_ADMIN()
        ) revert UnauthorizedGuardCall();
        if (
            IGuardHistoryMode(IGuardKernel(kernel).predecessorHistory()).afterCryptographicBreak()
                && nextAdmin.codehash != hashAccountCodeHash
        ) revert UnauthorizedGuardCall();
        uint256 effectiveAt = block.timestamp + ADMIN_ROTATION_NOTICE;
        pendingBootstrapAdmin = nextAdmin;
        pendingBootstrapAdminEffectiveAt = effectiveAt;
        emit BootstrapAdminRotationScheduled(nextAdmin, effectiveAt);
    }

    function cancelBootstrapAdminRotation() external {
        if (msg.sender != protocolPointer.authority() || pendingBootstrapAdminEffectiveAt == 0) {
            revert UnauthorizedGuardCall();
        }
        address cancelled = pendingBootstrapAdmin;
        delete pendingBootstrapAdmin;
        delete pendingBootstrapAdminEffectiveAt;
        emit BootstrapAdminRotationCancelled(cancelled);
    }

    function executeBootstrapAdminRotation() external {
        if (
            msg.sender != protocolPointer.authority() || pendingBootstrapAdminEffectiveAt == 0
                || block.timestamp < pendingBootstrapAdminEffectiveAt
        ) revert UnauthorizedGuardCall();
        address previous = IGuardKernel(kernel).BOOTSTRAP_ADMIN();
        address next = pendingBootstrapAdmin;
        delete pendingBootstrapAdmin;
        delete pendingBootstrapAdminEffectiveAt;
        IGuardKernel(kernel).applyBootstrapAdminRotation(next);
        emit BootstrapAdminRotated(previous, next);
    }

    function restorationAuthorityActive() public view returns (bool active) {
        bytes32 slot = REVERSAL_AUTH_SLOT;
        assembly ("memory-safe") { active := tload(slot) }
    }

    /// @notice Only `restorationAuthority` can open the transient execution window for value-moving reversals.
    function executeRestoration(bytes calldata data) external returns (bytes memory result) {
        if (pendingBootstrapAdminEffectiveAt != 0 || msg.sender != IGuardKernel(kernel).restorationAuthority() || restorationAuthorityActive()) {
            revert UnauthorizedGuardCall();
        }
        bytes32 authSlot = REVERSAL_AUTH_SLOT;
        bytes32 directSlot = DIRECT_REVERSAL_SLOT;
        bytes32 breakSlot = BREAK_RESTORE_SLOT;
        assembly ("memory-safe") { tstore(authSlot, 1) }
        (bool ok, bytes memory ret) = IGuardKernel(kernel).ownerAuthorization().call(data);
        assembly ("memory-safe") {
            tstore(authSlot, 0)
            tstore(directSlot, 0)
            tstore(breakSlot, 0)
        }
        if (!ok) assembly ("memory-safe") { revert(add(ret, 32), mload(ret)) }
        return ret;
    }

    function bindOwner(bytes32 identity, bytes32 commitment, bytes32 signingRoot) external {
        if (msg.sender != kernel) revert UnauthorizedGuardCall();
        _bindOwnerAuthorization(identity, commitment, signingRoot);
    }

    function bindBreakOwner(bytes32 identity, bytes32 commitment, bytes32 signingRoot) external {
        address auth = IGuardKernel(kernel).ownerAuthorization();
        address history = IGuardKernel(kernel).predecessorHistory();
        if (
            msg.sender != auth
                || (!IGuardHistoryMode(history).afterCryptographicBreak() && IGuardAuthorizationState(auth).breakOrigin() == address(0))
        ) revert UnauthorizedGuardCall();
        _bindOwnerAuthorization(identity, commitment, signingRoot);
    }

    function consumeOwnerAuthorization(bytes32 identity, bytes32 operationHash, OwnerProof calldata proof)
        external
        returns (bytes32)
    {
        if (msg.sender != IGuardKernel(kernel).ownerAuthorization()) revert UnauthorizedGuardCall();
        return _consumeOwnerAuthorization(identity, operationHash, proof);
    }

    function consumeOwnerRecovery(bytes32 identity, address destination, OwnerProof calldata proof) external {
        if (msg.sender != IGuardKernel(kernel).ownerAuthorization() || destination == address(0)) {
            revert UnauthorizedGuardCall();
        }
        bytes32 op = sha256(abi.encode("Provian ownership recovery", identity, destination));
        _consumeOwnerAuthorization(identity, op, proof);
        kernelRecoveredDestination[identity] = destination;
        kernelRecoveredNonce[identity] = ownerAuthorizationNonce(identity);
    }

    function consumeBreakRestore(
        bytes32 identity,
        address destination,
        uint256 amount,
        bytes32 operationHash,
        OwnerProof calldata proof
    ) external returns (bytes32 commitment) {
        if (
            msg.sender != IGuardKernel(kernel).ownerAuthorization() || !restorationAuthorityActive()
                || destination == address(0)
        ) revert UnauthorizedGuardCall();
        commitment = _consumeOwnerAuthorization(identity, operationHash, proof);
        kernelRecoveredDestination[identity] = destination;
        kernelRecoveredNonce[identity] = ownerAuthorizationNonce(identity);
        kernelRestoredIdentity[identity] = true;
        if (amount == 0) return commitment;
        bytes32 slot = BREAK_RESTORE_SLOT;
        bytes32 hash = sha256(abi.encode(destination, amount));
        assembly ("memory-safe") { tstore(slot, hash) }
    }

    function verifyAndConsumeBreakRestore(address destination, uint256 amount) external {
        if (msg.sender != kernel || !restorationAuthorityActive() || destination == address(0) || amount == 0) {
            revert InvalidGuardRestoration();
        }
        bytes32 slot = BREAK_RESTORE_SLOT;
        bytes32 active;
        assembly ("memory-safe") { active := tload(slot) }
        if (active != sha256(abi.encode(destination, amount))) revert InvalidGuardRestoration();
        assembly ("memory-safe") { tstore(slot, 0) }
    }

    function consumeOwnerReversal(bytes32 identity, Reversal calldata r, OwnerProof calldata proof) external {
        if (
            msg.sender != IGuardKernel(kernel).ownerAuthorization() || !restorationAuthorityActive()
                || r.identity != identity
        ) revert UnauthorizedGuardCall();
        bytes32 op = sha256(abi.encode("Provian theft reversal", r));
        _consumeOwnerAuthorization(identity, op, proof);
        kernelRecoveredDestination[identity] = r.destination;
        kernelRecoveredNonce[identity] = ownerAuthorizationNonce(identity);
        bytes32 directHash = sha256(abi.encode(r.request, r.identity, r.destination, r.sources, r.amounts));
        bytes32 slot = DIRECT_REVERSAL_SLOT;
        assembly ("memory-safe") { tstore(slot, directHash) }
    }

    function consumeOwnerIntent(bytes32 identity, RestorationIntent calldata intent, OwnerProof calldata proof)
        external
    {
        if (
            msg.sender != IGuardKernel(kernel).ownerAuthorization() || intent.request == bytes32(0)
                || intent.identity != identity || intent.destination == address(0) || intent.maximumLoss == 0
                || kernelIntents[intent.request].identity != bytes32(0)
        ) revert InvalidGuardRestoration();
        bytes32 op = sha256(abi.encode("Provian bounded restoration intent", intent));
        _consumeOwnerAuthorization(identity, op, proof);
        uint256 nonce = ownerAuthorizationNonce(identity);
        kernelRecoveredDestination[identity] = intent.destination;
        kernelRecoveredNonce[identity] = nonce;
        kernelIntents[intent.request] = KernelIntent(identity, intent.destination, intent.maximumLoss, nonce, false);
    }

    function importBreakIntent(RestorationIntent calldata intent) external {
        address history = IGuardKernel(kernel).predecessorHistory();
        if (
            msg.sender != IGuardKernel(kernel).ownerAuthorization() || IGuardKernel(kernel).epochZeroArmed()
                || !IGuardHistoryMode(history).afterCryptographicBreak() || intent.request == bytes32(0)
                || intent.identity == bytes32(0) || intent.maximumLoss == 0
                || kernelIntents[intent.request].identity != bytes32(0)
        ) revert InvalidGuardRestoration();
        kernelIntents[intent.request] = KernelIntent(intent.identity, address(0), intent.maximumLoss, 0, false);
    }

    function verifyAndConsumeReversal(
        bytes32 request,
        bytes32 identity,
        address destination,
        bytes32 directHash,
        uint256 totalWithShortfall
    ) external {
        if (msg.sender != kernel || !restorationAuthorityActive()) revert InvalidGuardRestoration();
        bytes32 slot = DIRECT_REVERSAL_SLOT;
        bytes32 activeDirect;
        assembly ("memory-safe") { activeDirect := tload(slot) }
        if (activeDirect == directHash) {
            assembly ("memory-safe") { tstore(slot, 0) }
            return;
        }
        KernelIntent storage kIntent = kernelIntents[request];
        if (kIntent.identity == 0 && _priorAuthorization() != address(0)) {
            IGuardAuthorizationState prior = IGuardAuthorizationState(_priorAuthorization());
            RestorationIntent memory t = prior.restorationIntent(request);
            if (identity == 0 || t.identity != identity || t.request != request) revert InvalidGuardRestoration();
            kIntent.identity = identity;
            kIntent.destination = prior.recoveredDestination(identity);
            kIntent.maximumLoss = t.maximumLoss;
        }
        if (kIntent.identity != identity || kIntent.executed) revert InvalidGuardRestoration();
        address expectedDestination = kIntent.destination;
        if (expectedDestination == address(0)) {
            if (!kernelRestoredIdentity[identity]) revert InvalidGuardRestoration();
            expectedDestination = kernelRecoveredDestination[identity];
        } else if (kernelRecoveredNonce[identity] > kIntent.authorizedNonce) {
            expectedDestination = kernelRecoveredDestination[identity];
        }
        if (expectedDestination == address(0) || expectedDestination != destination) revert InvalidGuardRestoration();
        if (totalWithShortfall > kIntent.maximumLoss) revert InvalidGuardRestoration();
        kIntent.executed = true;
    }

    function checkProtectedCustody(address src, uint256 postBalance) external view {
        if (msg.sender != kernel) revert UnauthorizedGuardCall();
        if (!protocolPointer.isProtectedCustody(src)) return;
        address livePool = protocolPointer.component(8);
        if (src == livePool || protocolPointer.isRetiredPool(src)) {
            if (IGuardPoolObligations(src).pvt() != kernel) revert InvalidGuardRestoration();
            uint256 encumbered =
                IGuardPoolObligations(src).accountedBacking() + IGuardPoolObligations(src).allocatedRestorations();
            if (postBalance < encumbered) revert InvalidGuardRestoration();
        } else {
            if (IGuardCustodyObligations(src).pvt() != kernel) revert InvalidGuardRestoration();
            if (postBalance < IGuardCustodyObligations(src).encumberedPVT()) revert InvalidGuardRestoration();
        }
    }

    function onScheduleAgentRate(
        bool isImport,
        uint64 effectiveEpoch,
        uint64 lastOpenedEpoch,
        address activeBenVerifier,
        bytes32 activeBenConfigId,
        uint64 activeBenVersion,
        bool differential
    ) external returns (bool) {
        if (msg.sender != kernel) revert UnauthorizedGuardCall();
        if (!isImport && differential) {
            address effVerifier = activeBenVerifier;
            bytes32 effConfigId = activeBenConfigId;
            uint64 effVersion = activeBenVersion;
            uint64 latest = lastOpenedEpoch;
            for (uint256 i; i < _verifierScheduleEpochs.length; ++i) {
                uint64 ve = _verifierScheduleEpochs[i];
                if (ve > latest && ve <= effectiveEpoch) {
                    latest = ve;
                    (, effVerifier, effConfigId, effVersion) = IGuardKernel(kernel).getScheduledBeneficiaryVerifier(ve);
                }
            }
            if (effVerifier == address(0) || effVerifier.code.length == 0 || effConfigId == bytes32(0) || effVersion == 0) {
                return false;
            }
            (bool hasNextRate, uint64 nextRateEpoch) = _nextAfter(_rateScheduleEpochs, effectiveEpoch);
            for (uint256 i; i < _verifierScheduleEpochs.length; ++i) {
                uint64 ve = _verifierScheduleEpochs[i];
                if (ve > effectiveEpoch && (!hasNextRate || ve < nextRateEpoch)) {
                    (, address v, bytes32 c, uint64 ver) = IGuardKernel(kernel).getScheduledBeneficiaryVerifier(ve);
                    if (v == address(0) || v.code.length == 0 || c == bytes32(0) || ver == 0) return false;
                }
            }
        }
        _rateScheduleEpochs.push(effectiveEpoch);
        return true;
    }

    function onScheduleBeneficiaryVerifier(
        bool isImport,
        uint64 effectiveEpoch,
        uint64 lastOpenedEpoch,
        uint256 activeBps,
        bool isNullVerifier
    ) external returns (bool) {
        if (msg.sender != kernel) revert UnauthorizedGuardCall();
        if (!isImport && isNullVerifier) {
            uint256 effBps = activeBps;
            uint64 latest = lastOpenedEpoch;
            for (uint256 i; i < _rateScheduleEpochs.length; ++i) {
                uint64 re = _rateScheduleEpochs[i];
                if (re > latest && re <= effectiveEpoch) {
                    latest = re;
                    (, effBps) = IGuardKernel(kernel).scheduledAgentFoundationRates(re);
                }
            }
            if (effBps != 50) return false;
            (bool hasNextVerifier, uint64 nextVerifierEpoch) = _nextAfter(_verifierScheduleEpochs, effectiveEpoch);
            for (uint256 i; i < _rateScheduleEpochs.length; ++i) {
                uint64 re = _rateScheduleEpochs[i];
                if (re > effectiveEpoch && (!hasNextVerifier || re < nextVerifierEpoch)) {
                    (, uint256 v) = IGuardKernel(kernel).scheduledAgentFoundationRates(re);
                    if (v != 50) return false;
                }
            }
        }
        _verifierScheduleEpochs.push(effectiveEpoch);
        return true;
    }

    function _nextAfter(uint64[] storage epochs, uint64 effectiveEpoch)
        private
        view
        returns (bool exists, uint64 nextEpoch)
    {
        for (uint256 i; i < epochs.length; ++i) {
            uint64 epoch = epochs[i];
            if (epoch > effectiveEpoch && (!exists || epoch < nextEpoch)) {
                exists = true;
                nextEpoch = epoch;
            }
        }
    }
}
