// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IRecourseRestorationTypes {
    struct Reversal {
        bytes32 request;
        bytes32 identity;
        address destination;
        address[] sources;
        uint256[] amounts;
        uint256[] sourceSequences;
        address[] observationAccounts;
        uint256[] observationSequences;
        uint256 poolShortfall;
        uint256 restorationRevision;
        bytes32 evidenceHash;
    }

    struct RestorationIntent {
        bytes32 request;
        bytes32 identity;
        address destination;
        bytes32 lossHash;
        uint256 maximumLoss;
    }
}
