// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProvianProtocolPointerV2} from "./ProvianProtocolPointerV2.sol";
import {ProvianPVT9} from "./ProvianPVT9.sol";
import {RecourseIssuanceTickets} from "./RecourseIssuanceTickets.sol";

/// @notice Settles exact approved kernel calldata with private membership tickets atomically.
/// Reads kernel (slot 0) and Recourse Pool (slot 8) dynamically from the permanent pointer,
/// allowing slot-9 or slot-8 module replacement on the same kernel without bricking settlement.
contract ProvianMemberSettlement {
    ProvianProtocolPointerV2 public immutable pointer;
    address public immutable submitter;

    bytes32 private constant PROBE_SLOT = keccak256("Provian reverting settlement probe");

    error Unauthorized();
    error InvalidConfiguration();
    error ProbeResult(bool success, bytes result);

    constructor(address submitter_, ProvianProtocolPointerV2 pointer_) {
        if (address(pointer_).code.length == 0 || submitter_ == address(0)) {
            revert InvalidConfiguration();
        }
        pointer = pointer_;
        submitter = submitter_;
    }

    function kernel() external view returns (ProvianPVT9) {
        return ProvianPVT9(pointer.component(0));
    }

    function pool() external view returns (address) {
        return pointer.component(8);
    }

    function settleMemberBatch(
        bytes calldata kernelCall,
        RecourseIssuanceTickets.IssuanceContext calldata context,
        RecourseIssuanceTickets.IssuanceTicket[] calldata tickets,
        bytes calldata attestorSignature
    ) external {
        if (msg.sender != submitter || probeActive()) revert Unauthorized();
        (address liveKernel, address livePool) = _validate(kernelCall, context);
        RecourseIssuanceTickets(livePool).installIssuanceTickets(context, tickets, attestorSignature);
        _execute(kernelCall, context, liveKernel, livePool);
    }

    function probeMemberBatch(
        bytes calldata kernelCall,
        RecourseIssuanceTickets.IssuanceContext calldata context,
        RecourseIssuanceTickets.IssuanceTicket[] calldata tickets
    ) external {
        if (msg.sender != submitter) revert Unauthorized();
        (bool success, bytes memory result) =
            address(this).call(abi.encodeCall(this.executeProbe, (kernelCall, context, tickets)));
        revert ProbeResult(success, result);
    }

    function executeProbe(
        bytes calldata kernelCall,
        RecourseIssuanceTickets.IssuanceContext calldata context,
        RecourseIssuanceTickets.IssuanceTicket[] calldata tickets
    ) external {
        if (msg.sender != address(this)) revert Unauthorized();
        (address liveKernel, address livePool) = _validate(kernelCall, context);
        bytes32 slot = PROBE_SLOT;
        assembly ("memory-safe") { tstore(slot, 1) }
        RecourseIssuanceTickets(livePool).installIssuanceTickets(context, tickets, hex"");
        _execute(kernelCall, context, liveKernel, livePool);
    }

    function probeActive() public view returns (bool active) {
        bytes32 slot = PROBE_SLOT;
        assembly ("memory-safe") { active := tload(slot) }
    }

    function _validate(bytes calldata kernelCall, RecourseIssuanceTickets.IssuanceContext calldata context)
        private
        view
        returns (address liveKernel, address livePool)
    {
        liveKernel = pointer.component(0);
        livePool = pointer.component(8);
        pointer.requireCurrent(context.revision, 9, address(this));
        pointer.requireCurrent(context.revision, 0, liveKernel);
        pointer.requireCurrent(context.revision, 8, livePool);
        if (kernelCall.length < 4 + 7 * 32) revert InvalidConfiguration();
        bytes4 selector = bytes4(kernelCall[:4]);
        if (
            (context.lane == 0 && selector != ProvianPVT9.settleStandardPEBatch.selector)
                || (context.lane == 1 && selector != ProvianPVT9.settleGenesisPEBatch.selector) || context.lane > 1
        ) revert InvalidConfiguration();
        (bytes32 batchId, uint64 epoch, bytes32 policyHash) =
            abi.decode(kernelCall[4:100], (bytes32, uint64, bytes32));
        if (batchId != context.batchId || epoch != context.epoch || policyHash != context.policyHash) {
            revert InvalidConfiguration();
        }
    }

    function _execute(
        bytes calldata kernelCall,
        RecourseIssuanceTickets.IssuanceContext calldata context,
        address liveKernel,
        address livePool
    ) private {
        (bool success, bytes memory reason) = liveKernel.call(kernelCall);
        if (!success) assembly ("memory-safe") { revert(add(reason, 32), mload(reason)) }
        ProvianPVT9.BatchRecord memory record = ProvianPVT9(liveKernel).getBatchRecord(context.batchId);
        if (
            !record.settled || uint8(record.lane) != context.lane || record.epoch != context.epoch
                || record.policyHash != context.policyHash || record.settlementDigest != context.settlementDigest
        ) revert InvalidConfiguration();
        RecourseIssuanceTickets(livePool).finishIssuanceTickets(context.batchId);
    }

    function cancelMemberBatch(bytes32 batchId, uint256 revision) external {
        if (msg.sender != submitter) revert Unauthorized();
        address liveKernel = pointer.component(0);
        address livePool = pointer.component(8);
        pointer.requireCurrent(revision, 9, address(this));
        pointer.requireCurrent(revision, 0, liveKernel);
        pointer.requireCurrent(revision, 8, livePool);
        if (ProvianPVT9(liveKernel).getBatchRecord(batchId).settled) revert InvalidConfiguration();
        RecourseIssuanceTickets(livePool).cancelIssuanceBatch(batchId, revision);
    }
}
