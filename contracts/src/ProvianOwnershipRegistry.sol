// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {ProvianProtocolPointerV2} from "./ProvianProtocolPointerV2.sol";
import {ProvianHashAccount} from "./ProvianHashAccount.sol";
import {RecourseStandingConsent} from "./RecourseStandingConsent.sol";
import {RecourseAddressConsent} from "./RecourseAddressConsent.sol";

interface IRegisteredRecourseKernel {
    function registryOperator() external view returns (address);
    function restorationAuthority() external view returns (address);
    function ownerAuthorization() external view returns (address);
    function bindRestorationOwner(bytes32 identity, bytes32 commitment, bytes32 signingRoot) external;
}

interface IRegisteredRecoursePool {
    function standingMembership() external view returns (RecourseStandingConsent);
    function registryOperator() external view returns (address);
    function bind(bytes32 identity, address account) external;
}

interface IPointerAuthority {
    function authority() external view returns (address);
}

interface IRegisteredOwnerAuthorization {
    function recoveredDestination(bytes32 identity) external view returns (address);
    function breakOrigin() external view returns (address);
    function predecessor() external view returns (address);
    function lastGoodBlock() external view returns (uint256);
}

/// @notice Address ownership binding registry. No address can be bound to an identity
/// unless its holder signed for that binding (ordinary, recovery, or restoration intent).
contract ProvianOwnershipRegistry {
    ProvianProtocolPointerV2 public immutable pointer;
    address public immutable identityAttestor;
    address public immutable previousRegistry;
    bool public immutable afterCryptographicBreak;
    mapping(address => bytes32) private _ownerOf;
    mapping(address => uint256) private _boundBlock;

    function addressBinding(address origin) public view returns (bytes32) {
        if (origin == address(0)) revert InvalidBinding();
        return sha256(abi.encode("Provian address recovery binding", block.chainid, address(pointer), origin));
    }

    function ownerOf(address account) public view returns (bytes32) {
        bytes32 identity = _ownerOf[account];
        return identity != bytes32(0) || previousRegistry == address(0)
            ? identity
            : ProvianOwnershipRegistry(previousRegistry).ownerOf(account);
    }

    function boundBlock(address account) public view returns (uint256) {
        uint256 bound = _boundBlock[account];
        return bound != 0 || previousRegistry == address(0)
            ? bound
            : ProvianOwnershipRegistry(previousRegistry).boundBlock(account);
    }

    mapping(bytes32 => bool) public admittedEvidence;
    mapping(bytes32 => bool) public consumedEvidence;
    mapping(bytes32 => bool) public consumedBinding;
    mapping(bytes32 => uint256) public bindingBlock;

    struct Binding {
        bytes32 identity;
        address account;
        bytes32 recoveryCommitment;
        bytes32 signingRoot;
        address kernel;
        bytes32 nonce;
        uint256 expiresAtMs;
    }

    error InvalidBinding();
    event OwnershipBound(
        bytes32 indexed identity,
        address indexed account,
        address indexed kernel,
        bytes32 recoveryCommitment,
        bytes32 signingRoot,
        bytes32 digest
    );
    event RecoveredAddressBound(bytes32 indexed identity, address indexed account, address indexed kernel);

    constructor(ProvianProtocolPointerV2 pointer_, address attestor_, bool afterBreak_, address priorRegistry_) {
        if (address(pointer_).code.length == 0 || attestor_ == address(0)) revert InvalidBinding();
        pointer = pointer_;
        identityAttestor = attestor_;
        afterCryptographicBreak = afterBreak_;
        if (afterBreak_) {
            if (priorRegistry_ != address(0) || attestor_.codehash != keccak256(type(ProvianHashAccount).runtimeCode)) {
                revert InvalidBinding();
            }
        } else if (pointer_.revision() != 0) {
            address prior = IRegisteredRecourseKernel(pointer_.component(0)).registryOperator();
            if (
                (priorRegistry_ != address(0) && priorRegistry_ != prior) || prior.code.length == 0
                    || address(ProvianOwnershipRegistry(prior).pointer()) != address(pointer_)
            ) revert InvalidBinding();
            previousRegistry = prior;
        } else if (priorRegistry_ != address(0)) {
            if (
                priorRegistry_.code.length == 0
                    || IPointerAuthority(address(ProvianOwnershipRegistry(priorRegistry_).pointer())).authority()
                        != pointer_.authority()
            ) revert InvalidBinding();
            previousRegistry = priorRegistry_;
        }
    }

    function bindingDigest(Binding calldata b) public view returns (bytes32) {
        bytes memory message = abi.encodePacked(
            "Provian ownership binding\nchain:",
            Strings.toString(block.chainid),
            "\nkernel:",
            Strings.toHexString(b.kernel),
            "\nidentity:",
            Strings.toHexString(uint256(b.identity), 32),
            "\naddress:",
            Strings.toHexString(b.account),
            "\nrecovery:",
            Strings.toHexString(uint256(b.recoveryCommitment), 32),
            "\nhash-authority:",
            Strings.toHexString(uint256(b.signingRoot), 32),
            "\nnonce:",
            Strings.toHexString(uint256(b.nonce), 32),
            "\nexpires:",
            Strings.toString(b.expiresAtMs)
        );
        return MessageHashUtils.toEthSignedMessageHash(message);
    }

    function recoveredBindingDigest(
        bytes32 identity,
        address account,
        address kernel,
        bytes32 nonce,
        uint256 expiresAtMs
    ) public view returns (bytes32) {
        bytes memory message = abi.encodePacked(
            "Provian recovered address binding\nchain:",
            Strings.toString(block.chainid),
            "\nkernel:",
            Strings.toHexString(kernel),
            "\nidentity:",
            Strings.toHexString(uint256(identity), 32),
            "\naddress:",
            Strings.toHexString(account),
            "\nnonce:",
            Strings.toHexString(uint256(nonce), 32),
            "\nexpires:",
            Strings.toString(expiresAtMs)
        );
        return MessageHashUtils.toEthSignedMessageHash(message);
    }

    function bind(Binding calldata b, bytes calldata ownerSignature, bytes calldata identitySignature, uint256 revision)
        external
    {
        _bind(b, ownerSignature, identitySignature, revision, bindingDigest(b));
    }

    function memberBindingDigest(Binding calldata b, RecourseStandingConsent.StandingAuthorization calldata authorization)
        public
        view
        returns (bytes32)
    {
        return MessageHashUtils.toEthSignedMessageHash(
            sha256(abi.encode("Provian atomic member address binding", block.chainid, address(this), address(pointer), b, authorization))
        );
    }

    function bindWithConsent(
        Binding calldata b,
        bytes calldata ownerSignature,
        bytes calldata identitySignature,
        uint256 revision,
        RecourseStandingConsent.StandingAuthorization calldata authorization,
        bytes calldata consentOwnerSignature,
        bytes calldata consentAttestorSignature
    ) external {
        RecourseAddressConsent.ConsentAuthorization calldata consent = authorization.consent;
        if (
            consent.binding != b.identity || consent.account != b.account || !consent.joined
                || consent.revision != revision
        ) revert InvalidBinding();
        _bind(b, ownerSignature, identitySignature, revision, memberBindingDigest(b, authorization));
        IRegisteredRecoursePool(pointer.component(8)).standingMembership().setStandingConsent(
            authorization, consentOwnerSignature, consentAttestorSignature
        );
    }

    function _bind(
        Binding calldata b,
        bytes calldata ownerSignature,
        bytes calldata identitySignature,
        uint256 revision,
        bytes32 identityDigest
    ) private {
        bytes32 existing = ownerOf(b.account);
        if (existing == bytes32(0) && _boundBeforeBreak(b.account)) revert InvalidBinding();
        if (
            b.identity == bytes32(0) || b.account == address(0)
                || pointer.isProtocolComponent(b.account) || pointer.isProtectedCustody(b.account)
                || pointer.retired(b.account)
                || b.recoveryCommitment == bytes32(0) || b.signingRoot == bytes32(0) || b.nonce == bytes32(0)
                || b.expiresAtMs < block.timestamp * 1000 || b.expiresAtMs > (block.timestamp + 300) * 1000
                || (existing == bytes32(0) ? b.identity != addressBinding(b.account) : existing != b.identity)
        ) revert InvalidBinding();
        if (
            identityAttestor.codehash == keccak256(type(ProvianHashAccount).runtimeCode)
                && b.account.codehash != identityAttestor.codehash
        ) revert InvalidBinding();
        pointer.requireCurrent(revision, 0, b.kernel);
        address pool = pointer.component(8);
        if (
            IRegisteredRecourseKernel(b.kernel).registryOperator() != address(this)
                || IRegisteredRecoursePool(pool).registryOperator() != address(this)
        ) revert InvalidBinding();
        bytes32 digest = bindingDigest(b);
        if (
            identityAttestor == IRegisteredRecourseKernel(b.kernel).restorationAuthority()
                || consumedBinding[digest] || !SignatureChecker.isValidSignatureNow(b.account, digest, ownerSignature)
                || !SignatureChecker.isValidSignatureNow(identityAttestor, identityDigest, identitySignature)
        ) revert InvalidBinding();
        consumedBinding[digest] = true;
        bindingBlock[digest] = block.number;
        _ownerOf[b.account] = b.identity;
        if (boundBlock(b.account) == 0) _boundBlock[b.account] = block.number;
        IRegisteredRecourseKernel(b.kernel).bindRestorationOwner(b.identity, b.recoveryCommitment, b.signingRoot);
        IRegisteredRecoursePool(pool).bind(b.identity, b.account);
        emit OwnershipBound(b.identity, b.account, b.kernel, b.recoveryCommitment, b.signingRoot, digest);
    }

    function _boundBeforeBreak(address account) private view returns (bool) {
        address origin = IRegisteredOwnerAuthorization(
            IRegisteredRecourseKernel(pointer.component(0)).ownerAuthorization()
        ).breakOrigin();
        uint256 ceiling = type(uint256).max;
        while (origin != address(0)) {
            IRegisteredOwnerAuthorization history = IRegisteredOwnerAuthorization(origin);
            uint256 cutoff = history.lastGoodBlock();
            if (cutoff == 0 || cutoff >= ceiling) revert InvalidBinding();
            address previousKernel = history.predecessor();
            ProvianOwnershipRegistry previous =
                ProvianOwnershipRegistry(IRegisteredRecourseKernel(previousKernel).registryOperator());
            if (IPointerAuthority(address(previous.pointer())).authority() != pointer.authority()) revert InvalidBinding();
            uint256 bound = previous.boundBlock(account);
            if (bound != 0 && bound <= cutoff) return true;
            ceiling = cutoff;
            origin = IRegisteredOwnerAuthorization(
                IRegisteredRecourseKernel(previousKernel).ownerAuthorization()
            ).breakOrigin();
        }
        return false;
    }

    /// @notice Binds a recovered destination address ONLY with the destination holder's own proof of possession.
    /// Rejects all protocol/custody/retired contract addresses. If already bound to `identity`, re-syncs pool idempotently.
    function bindRecovered(
        bytes32 identity,
        address account,
        bytes32 nonce,
        uint256 expiresAtMs,
        bytes calldata ownerSignature
    ) external {
        address kernel = pointer.component(0);
        if (
            msg.sender != IRegisteredRecourseKernel(kernel).ownerAuthorization() || identity == bytes32(0)
                || account == address(0)
                || pointer.isProtocolComponent(account) || pointer.isProtectedCustody(account)
                || pointer.retired(account)
                || IRegisteredOwnerAuthorization(msg.sender).recoveredDestination(identity) != account
        ) revert InvalidBinding();
        bytes32 existing = ownerOf(account);
        if (existing != bytes32(0) && existing != identity) revert InvalidBinding();
        if (existing == bytes32(0)) {
            if (_boundBeforeBreak(account)) revert InvalidBinding();
            if (
                identityAttestor.codehash == keccak256(type(ProvianHashAccount).runtimeCode)
                    && account.codehash != identityAttestor.codehash
            ) revert InvalidBinding();
            if (nonce == bytes32(0) || expiresAtMs < block.timestamp * 1000 || expiresAtMs > (block.timestamp + 300) * 1000) {
                revert InvalidBinding();
            }
            bytes32 digest = recoveredBindingDigest(identity, account, kernel, nonce, expiresAtMs);
            if (consumedBinding[digest] || !SignatureChecker.isValidSignatureNow(account, digest, ownerSignature)) {
                revert InvalidBinding();
            }
            consumedBinding[digest] = true;
            bindingBlock[digest] = block.number;
            _ownerOf[account] = identity;
            if (boundBlock(account) == 0) _boundBlock[account] = block.number;
            emit RecoveredAddressBound(identity, account, kernel);
        }
        address pool = pointer.component(8);
        if (IRegisteredRecoursePool(pool).registryOperator() != address(this)) revert InvalidBinding();
        IRegisteredRecoursePool(pool).bind(identity, account);
    }

    struct TheftEvidence {
        address kernel;
        bytes32 operation;
        bytes32 identity;
        address lossAccount;
        uint256 lossBlock;
        bytes32 checkpointHash;
        bytes32 membershipHash;
        uint256 revision;
        uint256 bindingLogIndex;
        uint256 lossLogIndex;
    }

    function _evidenceBindingBlock(address account, bytes32 identity, uint256 lossBlock) private view returns (uint256) {
        uint256 current = boundBlock(account);
        if (ownerOf(account) == identity && current != 0 && current <= lossBlock) return current;
        address origin = IRegisteredOwnerAuthorization(
            IRegisteredRecourseKernel(pointer.component(0)).ownerAuthorization()
        ).breakOrigin();
        uint256 ceiling = type(uint256).max;
        while (origin != address(0)) {
            IRegisteredOwnerAuthorization history = IRegisteredOwnerAuthorization(origin);
            uint256 cutoff = history.lastGoodBlock();
            if (cutoff == 0 || cutoff >= ceiling) revert InvalidBinding();
            if (cutoff < lossBlock) return 0;
            address historicalKernel = history.predecessor();
            ProvianOwnershipRegistry previous =
                ProvianOwnershipRegistry(IRegisteredRecourseKernel(historicalKernel).registryOperator());
            if (IPointerAuthority(address(previous.pointer())).authority() != pointer.authority()) revert InvalidBinding();
            uint256 bound = previous.boundBlock(account);
            if (previous.ownerOf(account) == identity && bound != 0 && bound <= lossBlock) return bound;
            ceiling = cutoff;
            origin = IRegisteredOwnerAuthorization(
                IRegisteredRecourseKernel(historicalKernel).ownerAuthorization()
            ).breakOrigin();
        }
        return 0;
    }

    event TheftEvidenceAdmitted(bytes32 indexed operation, bytes32 indexed identity, bytes32 digest);

    function evidenceDigest(TheftEvidence calldata e) public view returns (bytes32) {
        return MessageHashUtils.toEthSignedMessageHash(sha256(abi.encode("Provian theft evidence", block.chainid, address(this), e)));
    }

    function admitTheftEvidence(TheftEvidence calldata e, bytes calldata signature) external {
        pointer.requireCurrent(e.revision, 0, e.kernel);
        uint256 bound = _evidenceBindingBlock(e.lossAccount, e.identity, e.lossBlock);
        if (
            e.operation == bytes32(0) || e.identity == bytes32(0) || e.checkpointHash == bytes32(0)
                || e.membershipHash == bytes32(0) || e.lossBlock >= block.number || bound == 0
                || (bound == e.lossBlock && e.lossLogIndex <= e.bindingLogIndex)
                || identityAttestor == IRegisteredRecourseKernel(e.kernel).restorationAuthority()
                || IRegisteredRecourseKernel(e.kernel).registryOperator() != address(this)
                || !SignatureChecker.isValidSignatureNow(identityAttestor, evidenceDigest(e), signature)
        ) revert InvalidBinding();
        bytes32 key = keccak256(abi.encode(e.kernel, e.operation, e.revision));
        if (consumedEvidence[key]) revert InvalidBinding();
        admittedEvidence[key] = true;
        emit TheftEvidenceAdmitted(e.operation, e.identity, evidenceDigest(e));
    }

    function consumeTheftEvidence(bytes32 operation, uint256 revision) external returns (bytes32) {
        address kernel = pointer.component(0);
        pointer.requireCurrent(revision, 0, kernel);
        if (
            msg.sender != IRegisteredRecourseKernel(kernel).ownerAuthorization()
                || identityAttestor == IRegisteredRecourseKernel(kernel).restorationAuthority()
        ) revert InvalidBinding();
        bytes32 key = keccak256(abi.encode(kernel, operation, revision));
        if (!admittedEvidence[key] || consumedEvidence[key]) revert InvalidBinding();
        consumedEvidence[key] = true;
        return operation;
    }
}
