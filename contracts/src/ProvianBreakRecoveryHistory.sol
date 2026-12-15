// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {ProvianRecoveryHistory} from "./ProvianRecoveryHistory.sol";
import {ProvianPVT9} from "./ProvianPVT9.sol";
import {ProvianHashAccount} from "./ProvianHashAccount.sol";

/// @notice Last-good monetary history after a curve break. The hash-authorized
/// successor publication commits the explicit treasury recovery mapping. Only
/// treasury destinations change; historical policies and economic amounts do not.
contract ProvianBreakRecoveryHistory is ProvianRecoveryHistory {
    struct TreasuryRecovery { address previous; ProvianHashAccount successor; }
    bytes private recoveredState;
    bytes32 public immutable treasuryRecoveryHash;
    bytes32 private immutable hashAccountCodeHash;
    TreasuryRecovery[] private _recoveries;
    mapping(address => address) private _recoveryMap;
    mapping(address => bool) private _recoveryUsed;

    constructor(address previous, uint256 cutoff, bytes32 historyRoot, uint256 count,
        State memory source, TreasuryRecovery[] memory recoveries)
        ProvianRecoveryHistory(previous, cutoff, historyRoot, count, source, false) {
        bytes32 codeHash = keccak256(type(ProvianHashAccount).runtimeCode);
        hashAccountCodeHash = codeHash;
        for (uint256 i; i < recoveries.length; ++i) {
            TreasuryRecovery memory r = recoveries[i];
            if (r.previous == address(0) || address(r.successor).codehash != codeHash
                || r.successor.keyCommitment() == bytes32(0)) revert InvalidHistory();
            for (uint256 j; j < i; ++j) {
                if (recoveries[j].previous == r.previous || recoveries[j].successor == r.successor) revert InvalidHistory();
            }
            _recoveries.push(r);
            _recoveryMap[r.previous] = address(r.successor);
        }
        treasuryRecoveryHash = sha256(abi.encode(recoveries));
        source.provianTreasury = _recoverAndTrack(source.provianTreasury, codeHash);
        source.foundationTreasury = _recoverAndTrack(source.foundationTreasury, codeHash);
        if (source.economicRoot == bytes32(0)) {
            for (uint256 i; i < source.schedules.length; ++i) {
                if (!source.schedules[i].treasuriesSet) continue;
                source.schedules[i].provianTreasury = _recoverAndTrack(source.schedules[i].provianTreasury, codeHash);
                source.schedules[i].foundationTreasury = _recoverAndTrack(source.schedules[i].foundationTreasury, codeHash);
            }
            if (!_allRecoveriesUsed()) revert InvalidHistory();
        }
        recoveredState = abi.encode(source);
    }

    function _recoverAndTrack(address previous, bytes32 codeHash) private returns (address) {
        address mapped = _recoveryMap[previous];
        if (mapped != address(0)) {
            _recoveryUsed[previous] = true;
            return mapped;
        }
        if (previous.codehash != codeHash || ProvianHashAccount(payable(previous)).keyCommitment() == bytes32(0)) {
            revert InvalidHistory();
        }
        return previous;
    }

    function _beforeStoreEconomicSchedule(EconomicSchedule memory schedule)
        internal
        override
        returns (EconomicSchedule memory)
    {
        if (schedule.treasuriesSet) {
            schedule.provianTreasury = _recoverAndTrack(schedule.provianTreasury, hashAccountCodeHash);
            schedule.foundationTreasury = _recoverAndTrack(schedule.foundationTreasury, hashAccountCodeHash);
        }
        return schedule;
    }

    function _allRecoveriesUsed() private view returns (bool) {
        for (uint256 i; i < _recoveries.length; ++i) {
            if (!_recoveryUsed[_recoveries[i].previous]) return false;
        }
        return true;
    }

    function sourceState() external view returns (State memory) { return abi.decode(encodedState, (State)); }
    function baseState() external view override returns (State memory) { return abi.decode(recoveredState, (State)); }
    function state() external view override returns (State memory) {
        return _populateStreamedState(abi.decode(recoveredState, (State)));
    }
    function afterCryptographicBreak() external pure override returns (bool) { return true; }
    function complete() external view override returns (bool) {
        return importedCount == entryCount && importedEconomicEntries == economicEntryCount && _allRecoveriesUsed();
    }

    /// @notice Broken curve keys cannot establish a trustworthy retirement of
    /// the old rail. Publication by the permanent hash authority selects the
    /// last-good history; clients refuse the retired deployment thereafter.
    function validArming(ProvianPVT9.EpochZeroConfig calldata config, ProvianPVT9.VerifierConfig calldata beneficiary)
        external view override returns (bool) {
        if (importedEconomicEntries != economicEntryCount || !_allRecoveriesUsed()) return false;
        return _armingMatches(abi.decode(recoveredState, (State)), config, beneficiary);
    }
}
