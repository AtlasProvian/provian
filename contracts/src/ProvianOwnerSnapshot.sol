// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IRecourseRestorationTypes} from "./interfaces/IRecourseRestorationTypes.sol";

/// @notice Read-only owner history at retirement. No lookup is forwarded to the old contracts.
contract ProvianOwnerSnapshot is IRecourseRestorationTypes {
    struct Binding { address account; bytes32 identity; uint256 height; }
    struct Keys { bytes32 identity; bytes32 commitment; bytes32 root; uint256 nonce; }
    struct Recovery { bytes32 identity; address destination; bool restored; }
    struct Evidence { bytes32 identity; uint256 shortfall; bytes32 evidenceHash; }
    struct Receipt { bytes32 request; Evidence evidence; }
    struct State {
        Binding[] bindings;
        Keys[] changes;
        Recovery[] recoveries;
        RestorationIntent[] intents;
        Receipt[] reversals;
    }

    address public immutable pointer;
    address public immutable BOOTSTRAP_ADMIN;
    address public immutable pool;
    address public immutable kernel;
    // Ancestry metadata only. No call is made to this address.
    address public immutable previousAuthorization;
    uint256 public immutable lastGoodBlock;
    bytes32 public immutable snapshotHash;
    mapping(address => bytes32) public ownerOf;
    mapping(address => uint256) public boundBlock;
    mapping(bytes32 => bytes32) public ownerRecoveryCommitment;
    mapping(bytes32 => bytes32) public ownerSigningRoot;
    mapping(bytes32 => uint256) public ownerAuthorizationNonce;
    mapping(bytes32 => mapping(bytes32 => bool)) public ownerUsedSigningRoot;
    mapping(bytes32 => mapping(bytes32 => bool)) public ownerUsedRecoveryCommitment;
    mapping(bytes32 => address) public recoveredDestination;
    mapping(bytes32 => bool) public restoredIdentity;
    mapping(bytes32 => Evidence) public reversalEvidence;
    mapping(bytes32 => RestorationIntent) private intents;

    error InvalidSnapshot();

    constructor(address successorPointer, address oldKernel, address oldAuthorization, address admin, address oldPool, uint256 height, bytes32 digest, State memory state) {
        if (successorPointer == address(0) || admin == address(0) || oldPool == address(0) || oldKernel == address(0) || height == 0 || height >= block.number
            || digest == 0 || (block.number - height <= 256 && blockhash(height) != digest)) revert InvalidSnapshot();
        if (oldAuthorization == address(0)) revert InvalidSnapshot();
        pointer = successorPointer;
        BOOTSTRAP_ADMIN = admin;
        pool = oldPool;
        previousAuthorization = oldAuthorization;
        kernel = oldKernel;
        lastGoodBlock = height;
        snapshotHash = digest;
        for (uint256 i; i < state.changes.length; ++i) {
            Keys memory k = state.changes[i];
            bytes32 id = k.identity;
            uint256 next = ownerSigningRoot[id] == 0 ? 0 : ownerAuthorizationNonce[id] + 1;
            if (id == 0 || k.root == 0 || k.commitment == 0 || next != k.nonce
                || ownerUsedSigningRoot[id][k.root] || ownerUsedRecoveryCommitment[id][k.commitment]) revert InvalidSnapshot();
            ownerUsedSigningRoot[id][k.root] = true;
            ownerUsedRecoveryCommitment[id][k.commitment] = true;
            ownerRecoveryCommitment[id] = k.commitment;
            ownerSigningRoot[id] = k.root;
            ownerAuthorizationNonce[id] = k.nonce;
        }
        for (uint256 i; i < state.bindings.length; ++i) {
            Binding memory b = state.bindings[i];
            if (b.account == address(0) || ownerOf[b.account] != 0 || b.height == 0 || b.height > height
                || ownerSigningRoot[b.identity] == 0) revert InvalidSnapshot();
            ownerOf[b.account] = b.identity;
            boundBlock[b.account] = b.height;
        }
        for (uint256 i; i < state.recoveries.length; ++i) {
            Recovery memory r = state.recoveries[i];
            if (r.identity == 0 || ownerOf[r.destination] != r.identity || recoveredDestination[r.identity] != address(0)) revert InvalidSnapshot();
            recoveredDestination[r.identity] = r.destination;
            restoredIdentity[r.identity] = r.restored;
        }
        for (uint256 i; i < state.intents.length; ++i) {
            RestorationIntent memory t = state.intents[i];
            if (t.identity == 0 || t.request == 0 || t.maximumLoss == 0 || t.lossHash == 0
                || ownerOf[t.destination] != t.identity || intents[t.request].identity != 0) revert InvalidSnapshot();
            intents[t.request] = t;
        }
        for (uint256 i; i < state.reversals.length; ++i) {
            Receipt memory r = state.reversals[i];
            if (r.request == 0 || r.evidence.identity == 0 || r.evidence.evidenceHash == 0
                || reversalEvidence[r.request].identity != 0) revert InvalidSnapshot();
            reversalEvidence[r.request] = r.evidence;
        }
    }

    function ownerGuard() external view returns (address) { return address(this); }
    function previousRegistry() external pure returns (address) { return address(0); }
    function breakOrigin() external pure returns (address) { return address(0); }
    function reversalHistoryReady() external pure returns (bool) { return true; }
    function snapshotRecoveryPending(bytes32) external pure returns (bool) { return false; }
    function reversalExecuted(bytes32 request) external view returns (bool) { return reversalEvidence[request].identity != 0; }
    function restorationIntent(bytes32 request) external view returns (RestorationIntent memory) { return intents[request]; }
}
