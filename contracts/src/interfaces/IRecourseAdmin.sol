// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// The settlement kernel is both epoch clock and the sole source of admin authority.
interface IRecourseAdmin {
    function activeAdmin() external view returns (address);
}
