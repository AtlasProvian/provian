// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// V1 requires distinct deployed contracts even when retiring the entire set.
/// No getter, token operation, approval or native transfer can succeed here.
contract ProvianRetiredRole {
    error ProtocolRetired();
    fallback() external { revert ProtocolRetired(); }
}
