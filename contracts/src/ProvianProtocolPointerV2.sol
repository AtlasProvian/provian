// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ProvianHashAccount} from "./ProvianHashAccount.sol";

/// @notice Permanent discovery address for the protocol deployment with a fixed economic and custody manifest.
/// Slots:
/// 0=kernel, 1=eligibilityVerifier, 2=beneficiaryVerifier, 3=escrow, 4=promises,
/// 5=projectPool, 6=bonds, 7=court, 8=recoursePool, 9=settlement,
/// 10=ownerAuthorization, 11=ownershipRegistry, 12=claimValidation.
contract ProvianProtocolPointerV2 {
    uint256 public constant COMPONENT_COUNT = 13;
    uint256 public constant MODULE_CHANGE_NOTICE = 7 days;
    // Runtime codehash of the canonical deployed ProvianHashAccount authority on Base.
    bytes32 private constant DEPLOYED_HASH_ACCOUNT_CODEHASH =
        0xc0e2bd9ad0d8d35730573774965e64defd603923604ff80cdceabb0226c2329b;

    // Signing commitments rotate inside this curve-independent account. Discovery
    // can never be handed back to a curve-based key or arbitrary contract.
    address public immutable authority;
    uint256 public revision;
    bytes32 public manifestHash;
    address[13] private components;
    bytes32[13] private runtimeHashes;

    mapping(address => bool) public retired;
    mapping(address => bool) public retiredCustody;
    mapping(address => bool) public retiredPool;
    mapping(address => bool) public protectedCustody;
    mapping(address => bool) public knownComponent;
    mapping(address => address[13]) private _retiredKernelComponents;

    bytes32 public pendingModuleChangeHash;
    uint256 public pendingModuleEffectiveAt;

    error Unauthorized();
    error InvalidManifest();
    error StaleRevision();
    error ModuleChangeNoticeRequired();
    error KernelChangeRequiresPublish();
    error ModuleChangeAlreadyPending();
    error NoPendingModuleChange();
    error ModuleChangeNoticeActive();

    event DeploymentChanged(
        uint256 indexed revision,
        bytes32 indexed manifestHash,
        address[13] components,
        bytes32[13] runtimeHashes
    );
    event LegacyContractRetired(address indexed target, bytes32 runtimeHash);
    event ModuleChangeScheduled(
        uint256 indexed revision,
        bytes32 indexed changeHash,
        uint256 effectiveAt,
        address[13] components,
        bytes32[13] runtimeHashes
    );
    event ModuleChangeCancelled(bytes32 indexed changeHash);

    constructor(address authority_) {
        bytes32 codeHash = authority_.codehash;
        if (
            (codeHash != keccak256(type(ProvianHashAccount).runtimeCode) && codeHash != DEPLOYED_HASH_ACCOUNT_CODEHASH)
                || ProvianHashAccount(payable(authority_)).keyCommitment() == bytes32(0)
        ) revert InvalidManifest();
        authority = authority_;
    }

    function current() external view returns (uint256, bytes32, address[13] memory, bytes32[13] memory) {
        if (revision == 0) revert InvalidManifest();
        return (revision, manifestHash, components, runtimeHashes);
    }

    function component(uint256 index) public view returns (address target) {
        if (revision == 0 || index >= COMPONENT_COUNT) revert InvalidManifest();
        target = components[index];
        if (index == 2 && target == address(0)) return target;
        if (target.codehash != runtimeHashes[index] || retired[target]) revert InvalidManifest();
    }

    function componentForKernel(address kernel_, uint256 index) external view returns (address target) {
        if (revision == 0 || index >= COMPONENT_COUNT) revert InvalidManifest();
        if (components[0] == kernel_) return component(index);
        target = _retiredKernelComponents[kernel_][index];
        if (_retiredKernelComponents[kernel_][0] != kernel_ || (index != 2 && target == address(0))) {
            revert InvalidManifest();
        }
    }

    function isProtectedCustody(address target) external view returns (bool) {
        return protectedCustody[target];
    }

    function isRetiredPool(address target) external view returns (bool) {
        return retiredPool[target];
    }

    function isProtocolComponent(address target) external view returns (bool) {
        return target != address(0) && knownComponent[target];
    }

    /// @notice Before the first manifest, record deployments that predate this pointer.
    function registerLegacyRetirements(address[] calldata targets, bytes32[] calldata hashes) external {
        if (msg.sender != authority) revert Unauthorized();
        if (revision != 0 || targets.length != hashes.length) revert InvalidManifest();
        for (uint256 i; i < targets.length; ++i) {
            address target = targets[i];
            if (target.code.length == 0 || target == address(this) || hashes[i] != target.codehash) {
                revert InvalidManifest();
            }
            retired[target] = true;
            knownComponent[target] = true;
            emit LegacyContractRetired(target, hashes[i]);
        }
    }

    /// @notice Immediate complete-set publication for initial activation or a new kernel succession.
    /// No economic or custody slot can change without a new kernel.
    function publish(uint256 expectedRevision, address[13] calldata next, bytes32[13] calldata hashes) external {
        if (msg.sender != authority) revert Unauthorized();
        if (revision != expectedRevision) revert StaleRevision();
        if (revision != 0 && next[0] == components[0]) revert ModuleChangeNoticeRequired();
        _validateManifest(next, hashes);
        if (pendingModuleEffectiveAt != 0) {
            emit ModuleChangeCancelled(pendingModuleChangeHash);
            delete pendingModuleChangeHash;
            delete pendingModuleEffectiveAt;
        }
        _applyManifest(next, hashes);
    }

    // All thirteen current roles can move funds, bind owners or determine issuance.
    // This includes Promises (PVT transfers and burns) and both verifiers.
    // A future non-economic role must be explicitly admitted to the notice path.
    function _requireFixedRoles(address[13] calldata next, bytes32[13] calldata hashes) private view {
        for (uint256 i; i < 13; ++i) {
            if (next[i] != components[i] || hashes[i] != runtimeHashes[i]) revert KernelChangeRequiresPublish();
        }
    }

    function scheduleModuleChange(uint256 expectedRevision, address[13] calldata next, bytes32[13] calldata hashes) external {
        if (msg.sender != authority) revert Unauthorized();
        if (revision == 0 || revision != expectedRevision) revert StaleRevision();
        if (pendingModuleEffectiveAt != 0) revert ModuleChangeAlreadyPending();
        _requireFixedRoles(next, hashes);
        _validateManifest(next, hashes);
        bool changed;
        for (uint256 i = 1; i < COMPONENT_COUNT; ++i) {
            if (next[i] != components[i]) {
                changed = true;
                break;
            }
        }
        if (!changed) revert InvalidManifest();
        bytes32 changeHash = keccak256(abi.encode(next, hashes));
        uint256 effectiveAt = block.timestamp + MODULE_CHANGE_NOTICE;
        pendingModuleChangeHash = changeHash;
        pendingModuleEffectiveAt = effectiveAt;
        emit ModuleChangeScheduled(revision, changeHash, effectiveAt, next, hashes);
    }

    function cancelModuleChange() external {
        if (msg.sender != authority) revert Unauthorized();
        if (pendingModuleEffectiveAt == 0) revert NoPendingModuleChange();
        bytes32 cancelled = pendingModuleChangeHash;
        delete pendingModuleChangeHash;
        delete pendingModuleEffectiveAt;
        emit ModuleChangeCancelled(cancelled);
    }

    function executeModuleChange(uint256 expectedRevision, address[13] calldata next, bytes32[13] calldata hashes) external {
        if (msg.sender != authority) revert Unauthorized();
        if (revision == 0 || revision != expectedRevision) revert StaleRevision();
        if (pendingModuleEffectiveAt == 0) revert NoPendingModuleChange();
        if (block.timestamp < pendingModuleEffectiveAt) revert ModuleChangeNoticeActive();
        _requireFixedRoles(next, hashes);
        if (next[0] != components[0] || keccak256(abi.encode(next, hashes)) != pendingModuleChangeHash) {
            revert InvalidManifest();
        }
        _validateManifest(next, hashes);
        delete pendingModuleChangeHash;
        delete pendingModuleEffectiveAt;
        _applyManifest(next, hashes);
    }

    /// @notice Rejects stale or replaced targets immediately before a client signs.
    function requireCurrent(uint256 expectedRevision, uint256 componentIndex, address target) external view {
        if (expectedRevision != revision) revert StaleRevision();
        if (
            revision == 0 || componentIndex >= COMPONENT_COUNT || components[componentIndex] != target
                || retired[target] || target.codehash != runtimeHashes[componentIndex]
        ) revert InvalidManifest();
    }

    function _validateManifest(address[13] calldata next, bytes32[13] calldata hashes) private view {
        for (uint256 i; i < COMPONENT_COUNT; ++i) {
            if (i == 2 && next[i] == address(0) && hashes[i] == bytes32(0)) continue;
            if (
                next[i] == address(this) || next[i].code.length == 0 || retired[next[i]]
                    || hashes[i] != next[i].codehash
            ) revert InvalidManifest();
            for (uint256 j; j < i; ++j) if (next[i] == next[j]) revert InvalidManifest();
            for (uint256 j; j < COMPONENT_COUNT; ++j) {
                if (i != j && next[i] == components[j]) revert InvalidManifest();
            }
        }
    }

    function _applyManifest(address[13] calldata next, bytes32[13] calldata hashes) private {
        if (components[0] != address(0) && next[0] != components[0]) {
            _retiredKernelComponents[components[0]] = components;
        }
        for (uint256 i; i < COMPONENT_COUNT; ++i) {
            address prev = components[i];
            if (prev != address(0) && prev != next[i]) {
                retired[prev] = true;
                if (i == 3 || (i >= 5 && i <= 8)) retiredCustody[prev] = true;
                if (i == 8) retiredPool[prev] = true;
            }
            if (next[i] != address(0)) {
                knownComponent[next[i]] = true;
                if (i == 3 || (i >= 5 && i <= 8)) protectedCustody[next[i]] = true;
            }
        }
        components = next;
        runtimeHashes = hashes;
        ++revision;
        manifestHash = keccak256(abi.encode(block.chainid, address(this), revision, next, hashes));
        emit DeploymentChanged(revision, manifestHash, next, hashes);
    }
}
