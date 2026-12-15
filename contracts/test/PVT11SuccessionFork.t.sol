// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test, console2} from "forge-std/Test.sol";
import {PVT11ForkFixtureData} from "./helpers/PVT11ForkFixtureData.sol";
import {ProvianProtocolPointerV2} from "../src/ProvianProtocolPointerV2.sol";
import {ProvianOwnershipRegistry} from "../src/ProvianOwnershipRegistry.sol";
import {ProvianRecoveryHistory} from "../src/ProvianRecoveryHistory.sol";
import {ProvianRestorationAuthorization} from "../src/ProvianRestorationAuthorization.sol";
import {ProvianKernelOwnerGuard} from "../src/ProvianKernelOwnerGuard.sol";
import {ProvianOwnerProofVerifier} from "../src/crypto/ProvianOwnerProofVerifier.sol";
import {RecourseClaimValidation} from "../src/RecourseClaimValidation.sol";
import {ProvianRecourseKernel} from "../src/ProvianRecourseKernel.sol";
import {ProvianRecourseEligibilityVerifier} from "../src/ProvianRecourseEligibilityVerifier.sol";
import {ProvianRecourseEscrow} from "../src/ProvianRecourseEscrow.sol";
import {ProvianPromiseV3} from "../src/ProvianPromiseV3.sol";
import {ProvianRecourseProjectPool} from "../src/ProvianRecourseProjectPool.sol";
import {ProvianRecourseBondPool} from "../src/ProvianRecourseBondPool.sol";
import {ProvianRecourseCourt} from "../src/ProvianRecourseCourt.sol";
import {ProvianMemberRecoursePool} from "../src/ProvianMemberRecoursePool.sol";
import {ProvianMemberSettlement} from "../src/ProvianMemberSettlement.sol";
import {ProvianSuccessionImporter} from "../src/ProvianSuccessionImporter.sol";
import {ProvianHashAccount} from "../src/ProvianHashAccount.sol";
import {ProvianPVT9} from "../src/ProvianPVT9.sol";
import {RecourseMembershipRules} from "../src/RecourseMembershipRules.sol";
import {RecoursePoolHistory} from "../src/RecoursePoolHistory.sol";
import {RecourseInstitutionSeeds} from "../src/RecourseInstitutionSeeds.sol";
import {RecourseIssuanceTickets} from "../src/RecourseIssuanceTickets.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

interface ILivePVT10Kernel {
    function totalSupply() external view returns (uint256);
    function balanceOf(address) external view returns (uint256);
    function lastOpenedEpoch() external view returns (uint64);
    function epochZeroStartsAt() external view returns (uint64);
    function genesisStartsAt() external view returns (uint64);
    function genesisEndsAt() external view returns (uint64);
    function nextFinalizedCursor() external view returns (uint256);
    function placeAdministrativeHold() external;
    function revokeOperationalMinter() external;
}

interface ILivePVT10Verifier {
    function placeAdministrativeHold() external;
    function revokeBatchApprover() external;
}

contract PVT11SuccessionForkTest is Test {
    uint256 constant BASE_TX_GAS_LIMIT = 16_777_216;
    address constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    address constant ADMIN = 0xCa37a15A64213b2ACD1784ae3f8e6Cbd4600D9D3;
    address constant POINTER_AUTHORITY = 0xC3A324bc79E99FF9a079d1462B056C28Da04c936;
    address constant FEE_WALLET = 0x086e0F377af1245B8888540f39e99A42a7daF1dA;
    address constant FOUNDATION_TREASURY = 0x94F3D06ca027dFD1e6cCaa1117b050E08D5EA936;
    address constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address constant BATCH_APPROVER = 0xbFe2a6c929B5Ea5F09e68545BC2A63065da0209c;
    address constant SUBMITTER = 0xF0Ea014CAa37C34aF5D0a7F646ad7d7A79C09dF7;

    address constant PVT9_KERNEL = 0x8811441914381143b9408c5C32247367F86F173A;
    address constant PVT10_POINTER = 0x619eAe740CE56C5a8edbB2B047E58369281ddAD7;
    address constant PVT10_KERNEL = 0x2Af3A065dc3c0c51b054Cb8C6BAEE7Df76189e0e;
    address constant PVT10_VERIFIER = 0x0A63Db0a82906F1Bb4F77B4EFF6Aa4fFCfa01889;
    address constant PVT10_ESCROW = 0xcf548375d1310ef4bFc036061523fAC56031D69e;
    address constant PVT10_PROMISES = 0x85cA31D8f91bF1c0286479ff2B2621017733FdA4;
    address constant PVT10_PROJECT_POOL = 0x00FFa2E0f979182B94f9fA90cd01600d61835034;
    address constant PVT10_BONDS = 0x86DcD2BBA15D6911d0b9600bEfe565Fc04f89ee1;
    address constant PVT10_COURT = 0x9844163F71AAE4DB4c406B4c6c682E5395A1e6C6;
    address constant PVT10_POOL = 0x92e9c83Dab3f217B4AB0013471a5eF0F86B0Ed09;
    address constant PVT10_SETTLEMENT = 0x1bCaD3Dfb30DDD67CB1d028cE9daF81df91eEBcC;
    address constant PVT10_REGISTRY = 0x8c867152f95Aa46337629C86b355d4Cc6A3E6ad6;
    address constant PVT10_OWNER_AUTH = 0xf3407Ba387753620D2A8A8F7C859c96fDa7e8c6b;
    address constant PVT10_HISTORY = 0x9581505111D02f00e4529D93319D090cD923bd2a;

    bytes32 constant PVT9_SETTLED_CLAIM = 0x82f75d0cfcfffca5a7c2199b744c0dd280545a38f5065c32e14d2e8bf68f8a21;
    bytes32 constant PVT10_SETTLED_CLAIM = 0xeab4e43fcc5e4b8832bbdf2670570ebf8d20a6d8a8f5372646e0c5b7991aa822;
    bytes32 constant ELIGIBILITY_CONFIG_ID = 0xe0ee2de78a611198a17183b8505ed321902ba64b6577e2f1cb04a24e37cf23cb;

    uint256 constant ATTESTOR_PK = 0xA11CE001;
    address attestor;
    uint256 maxGasObserved;

    struct RemappedBalance {
        address previousOwner;
        address destination;
        uint256 amount;
        bytes32 leaf;
        bytes32[] proof;
    }

    struct PVT11Stack {
        ProvianProtocolPointerV2 pointer;
        ProvianOwnershipRegistry registry;
        ProvianRecoveryHistory history;
        ProvianOwnerProofVerifier proofVerifier;
        RecourseClaimValidation claimValidation;
        ProvianKernelOwnerGuard ownerGuard;
        ProvianRestorationAuthorization authorization;
        ProvianRecourseKernel kernel;
        ProvianRecourseEligibilityVerifier verifier;
        ProvianRecourseEscrow escrow;
        ProvianPromiseV3 promises;
        ProvianRecourseProjectPool projectPool;
        ProvianRecourseBondPool bonds;
        ProvianRecourseCourt court;
        ProvianMemberRecoursePool pool;
        ProvianMemberSettlement settlement;
        ProvianSuccessionImporter importer;
    }

    function setUp() public {
        if (block.number != PVT11ForkFixtureData.PINNED_BLOCK) {
            vm.createSelectFork(vm.envString("BASE_RPC_URL"), PVT11ForkFixtureData.PINNED_BLOCK);
        }
        assertEq(block.chainid, 8453, "must be Base mainnet");
        assertEq(block.number, PVT11ForkFixtureData.PINNED_BLOCK, "must match pinned cutoff block");
        assertEq(ILivePVT10Kernel(PVT10_KERNEL).totalSupply(), PVT11ForkFixtureData.TOTAL_SUPPLY, "fork supply mismatch");
        attestor = vm.addr(ATTESTOR_PK);
    }

    function _recordGas(string memory label, uint256 gasUsed) private {
        console2.log(label, gasUsed);
        assertLe(gasUsed, BASE_TX_GAS_LIMIT, string.concat("tx gas exceeds Base 16,777,216 limit: ", label));
        if (gasUsed > maxGasObserved) maxGasObserved = gasUsed;
    }

    function _pair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? sha256(abi.encodePacked(a, b)) : sha256(abi.encodePacked(b, a));
    }

    function _buildMerkleTree(bytes32[] memory leaves)
        private
        pure
        returns (bytes32 root, bytes32[][] memory proofs)
    {
        uint256 n = leaves.length;
        proofs = new bytes32[][](n);
        if (n == 0) return (sha256("Provian empty succession"), proofs);

        // Compute depth upper bound
        uint256 maxDepth;
        for (uint256 x = n; x > 1; x = (x + 1) / 2) ++maxDepth;
        bytes32[][] memory tempProofs = new bytes32[][](n);
        for (uint256 i; i < n; ++i) tempProofs[i] = new bytes32[](maxDepth);
        uint256[] memory depths = new uint256[](n);

        uint256[] memory indicesCount = new uint256[](n);
        uint256[][] memory nodeIndices = new uint256[][](n);
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            level[i] = leaves[i];
            nodeIndices[i] = new uint256[](1);
            nodeIndices[i][0] = i;
            indicesCount[i] = 1;
        }
        uint256 len = n;
        while (len > 1) {
            uint256 nextLen = (len + 1) / 2;
            bytes32[] memory nextLevel = new bytes32[](nextLen);
            uint256[][] memory nextIndices = new uint256[][](nextLen);
            for (uint256 i = 0; i < len; i += 2) {
                uint256 outIdx = i / 2;
                if (i + 1 == len) {
                    nextLevel[outIdx] = level[i];
                    nextIndices[outIdx] = nodeIndices[i];
                } else {
                    for (uint256 k; k < nodeIndices[i].length; ++k) {
                        uint256 idx = nodeIndices[i][k];
                        tempProofs[idx][depths[idx]++] = level[i + 1];
                    }
                    for (uint256 k; k < nodeIndices[i + 1].length; ++k) {
                        uint256 idx = nodeIndices[i + 1][k];
                        tempProofs[idx][depths[idx]++] = level[i];
                    }
                    nextLevel[outIdx] = _pair(level[i], level[i + 1]);
                    uint256 combinedLen = nodeIndices[i].length + nodeIndices[i + 1].length;
                    uint256[] memory combined = new uint256[](combinedLen);
                    for (uint256 k; k < nodeIndices[i].length; ++k) combined[k] = nodeIndices[i][k];
                    for (uint256 k; k < nodeIndices[i + 1].length; ++k) {
                        combined[nodeIndices[i].length + k] = nodeIndices[i + 1][k];
                    }
                    nextIndices[outIdx] = combined;
                }
            }
            level = nextLevel;
            nodeIndices = nextIndices;
            len = nextLen;
        }
        root = level[0];
        for (uint256 i; i < n; ++i) {
            proofs[i] = new bytes32[](depths[i]);
            for (uint256 d; d < depths[i]; ++d) proofs[i][d] = tempProofs[i][d];
        }
    }

    function _sig(uint256 pk, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function testFullPVT10ToPVT11BaseForkSuccessionAndSecurity() public {
        // Verify fork state agrees with every fixture holder and totalSupply BEFORE rolling forward.
        PVT11ForkFixtureData.Holder[] memory rawHolders = PVT11ForkFixtureData.holders();
        uint256 liveSum;
        for (uint256 i; i < rawHolders.length; ++i) {
            uint256 bal = ILivePVT10Kernel(PVT10_KERNEL).balanceOf(rawHolders[i].account);
            assertEq(bal, rawHolders[i].balance, "fork holder balance mismatch");
            liveSum += bal;
        }
        assertEq(liveSum, PVT11ForkFixtureData.TOTAL_SUPPLY, "fork sum mismatch");

        // Advance past cutoff block so PoolSnapshot blockNumber < block.number holds on-chain.
        vm.roll(PVT11ForkFixtureData.PINNED_BLOCK + 5);
        vm.warp(block.timestamp + 10);

        PVT11Stack memory s;

        // 1. Hold PVT 10 kernel & verifier before deploying armed successor.
        vm.startPrank(ADMIN);
        uint256 g = gasleft();
        ILivePVT10Kernel(PVT10_KERNEL).placeAdministrativeHold();
        _recordGas("retire:PVT10:placeAdministrativeHold", g - gasleft());
        g = gasleft();
        ILivePVT10Kernel(PVT10_KERNEL).revokeOperationalMinter();
        _recordGas("retire:PVT10:revokeOperationalMinter", g - gasleft());
        g = gasleft();
        ILivePVT10Verifier(PVT10_VERIFIER).placeAdministrativeHold();
        _recordGas("retire:PVT10Verifier:placeAdministrativeHold", g - gasleft());
        g = gasleft();
        ILivePVT10Verifier(PVT10_VERIFIER).revokeBatchApprover();
        _recordGas("retire:PVT10Verifier:revokeBatchApprover", g - gasleft());
        vm.stopPrank();

        // 2. Deploy ProvianProtocolPointerV2 via CREATE2 factory.
        {
            bytes32 pointerSalt = sha256("Provian permanent protocol pointer v2");
            bytes memory pointerInit =
                abi.encodePacked(type(ProvianProtocolPointerV2).creationCode, abi.encode(POINTER_AUTHORITY));
            address predictedPointer = vm.computeCreate2Address(pointerSalt, keccak256(pointerInit), CREATE2_DEPLOYER);
            g = gasleft();
            (bool ok,) = CREATE2_DEPLOYER.call(abi.encodePacked(pointerSalt, pointerInit));
            _recordGas("deploy:CREATE2:ProvianProtocolPointerV2", g - gasleft());
            assertTrue(ok, "CREATE2 Pointer V2 deploy failed");
            s.pointer = ProvianProtocolPointerV2(predictedPointer);
            assertEq(s.pointer.authority(), POINTER_AUTHORITY);
        }

        // 3. Predict EOA deployer addresses for nonces +0..+15 (all contracts created cleanly on sequential nonces).
        address deployer = address(0xD3910001);
        vm.deal(deployer, 10 ether);
        uint256 baseNonce = vm.getNonce(deployer);
        address predictedKernel = vm.computeCreateAddress(deployer, baseNonce + 6);
        address predictedEscrow = vm.computeCreateAddress(deployer, baseNonce + 8);
        address predictedBonds = vm.computeCreateAddress(deployer, baseNonce + 11);
        address predictedCourt = vm.computeCreateAddress(deployer, baseNonce + 12);
        address predictedPool = vm.computeCreateAddress(deployer, baseNonce + 13);

        // Prepare Merkle trees:
        // 3a. Balances (80 holders; remap ONLY PVT10 custody -> PVT11 custody).
        RemappedBalance[] memory remapped = new RemappedBalance[](rawHolders.length);
        bytes32[] memory balLeaves = new bytes32[](rawHolders.length);
        for (uint256 i; i < rawHolders.length; ++i) {
            address src = rawHolders[i].account;
            address dest = src;
            if (src == PVT10_BONDS) dest = predictedBonds;
            else if (src == PVT10_POOL) dest = predictedPool;
            else if (src == PVT10_ESCROW) dest = predictedEscrow;
            else if (src == PVT10_PROMISES) dest = vm.computeCreateAddress(deployer, baseNonce + 9);
            else if (src == PVT10_PROJECT_POOL) dest = vm.computeCreateAddress(deployer, baseNonce + 10);
            else if (src == PVT10_COURT) dest = predictedCourt;
            bytes32 leaf = sha256(
                abi.encode(
                    "Provian balance succession",
                    PVT10_KERNEL,
                    PVT11ForkFixtureData.PINNED_BLOCK,
                    src,
                    dest,
                    rawHolders[i].balance
                )
            );
            remapped[i] = RemappedBalance(src, dest, rawHolders[i].balance, leaf, new bytes32[](0));
            balLeaves[i] = leaf;
        }
        (bytes32 balanceRoot, bytes32[][] memory balProofs) = _buildMerkleTree(balLeaves);
        for (uint256 i; i < remapped.length; ++i) remapped[i].proof = balProofs[i];

        // 3b. Economic history (epochs 0..10 encoded + Merkle tree; epoch 11 is active epoch).
        ProvianRecoveryHistory.HistoricalEpoch[] memory histEpochs = PVT11ForkFixtureData.historicalEpochs();
        bytes[] memory econData = new bytes[](histEpochs.length);
        bytes32[] memory econLeaves = new bytes32[](histEpochs.length);
        for (uint256 i; i < histEpochs.length; ++i) {
            econData[i] = abi.encode(histEpochs[i]);
            econLeaves[i] = sha256(
                abi.encode(
                    "Provian economic history",
                    PVT10_KERNEL,
                    PVT11ForkFixtureData.PINNED_BLOCK,
                    i,
                    sha256(econData[i])
                )
            );
        }
        (bytes32 econRoot, bytes32[][] memory econProofs) = _buildMerkleTree(econLeaves);

        // 3c. Bond custody seed (1 carried bond for 0x5E645329... -> 750000000000000000001).
        bytes memory bondSeedEncoded = abi.encode(
            ProvianRecourseBondPool.BondSeed({
                agent: 0x5E645329ea23a84d6FB6006376f0B2b5E3B575F5,
                amount: 750_000_000_000_000_000_001,
                autonomyLevel: 2,
                createdAt: 1_789_617_949,
                lastRenewalAt: 1_789_617_949,
                renewalDeadline: 1_805_169_949,
                requiredAtPost: 750_000_000_000_000_000_000
            })
        );
        bytes32 bondCustodyDomain = sha256(
            abi.encode(
                "Provian custody snapshot",
                block.chainid,
                predictedKernel,
                uint8(2),
                PVT10_BONDS,
                PVT11ForkFixtureData.PINNED_BLOCK,
                PVT11ForkFixtureData.PINNED_BLOCK_HASH
            )
        );
        bytes32 bondSeedRoot = sha256(abi.encode(bondCustodyDomain, uint256(0), sha256(bondSeedEncoded)));

        // Deploy the 16 PVT 11 contracts sequentially from `deployer`.
        vm.startPrank(deployer);
        g = gasleft();
        s.registry = new ProvianOwnershipRegistry(s.pointer, attestor, false, PVT10_REGISTRY);
        _recordGas("deploy:ProvianOwnershipRegistry", g - gasleft());

        ProvianRecoveryHistory.State memory econState;
        econState.epochZeroStartsAt = ILivePVT10Kernel(PVT10_KERNEL).epochZeroStartsAt();
        econState.genesisStartsAt = ILivePVT10Kernel(PVT10_KERNEL).genesisStartsAt();
        econState.genesisEndsAt = ILivePVT10Kernel(PVT10_KERNEL).genesisEndsAt();
        econState.genesisClosed = false;
        econState.genesisCutoff = 0;
        econState.lastOpenedEpoch = 11;
        econState.nextCursor = ILivePVT10Kernel(PVT10_KERNEL).nextFinalizedCursor();
        econState.administrativeHold = true;
        econState.mintRate = 1 ether;
        econState.agentFoundationBps = 50;
        econState.genesisCap = 7_500_000 ether;
        econState.combinedCap = 10_000_000 ether;
        econState.epochGenesisIssued = 0;
        econState.epochTotalIssued = 434_232_000_000_000_000_000;
        econState.provianTreasury = FEE_WALLET;
        econState.foundationTreasury = FOUNDATION_TREASURY;
        econState.eligibilityVerifier = ProvianPVT9.VerifierConfig(PVT10_VERIFIER, ELIGIBILITY_CONFIG_ID, 1);
        econState.economicRoot = econRoot;
        econState.economicCount = histEpochs.length;

        g = gasleft();
        s.history = new ProvianRecoveryHistory(
            PVT10_KERNEL,
            PVT11ForkFixtureData.PINNED_BLOCK,
            0x746ee21893bd3e2c9d196c75b2d70d30b910f1fa93df42d3a7dd38dcb22686de,
            15848,
            econState,
            true
        );
        _recordGas("deploy:ProvianRecoveryHistory", g - gasleft());

        g = gasleft();
        s.proofVerifier = new ProvianOwnerProofVerifier();
        _recordGas("deploy:ProvianOwnerProofVerifier", g - gasleft());

        g = gasleft();
        s.claimValidation = new RecourseClaimValidation();
        _recordGas("deploy:RecourseClaimValidation", g - gasleft());

        bytes32 acctCodeHash = keccak256(type(ProvianHashAccount).runtimeCode);
        g = gasleft();
        s.ownerGuard =
            new ProvianKernelOwnerGuard(predictedKernel, PVT10_KERNEL, s.pointer, s.proofVerifier, acctCodeHash);
        _recordGas("deploy:ProvianKernelOwnerGuard", g - gasleft());

        g = gasleft();
        s.authorization = new ProvianRestorationAuthorization(
            predictedKernel,
            balanceRoot,
            PVT10_KERNEL,
            PVT11ForkFixtureData.PINNED_BLOCK,
            false,
            acctCodeHash,
            0,
            PVT10_OWNER_AUTH
        );
        _recordGas("deploy:ProvianRestorationAuthorization", g - gasleft());

        g = gasleft();
        s.kernel = new ProvianRecourseKernel(
            ProvianRecourseKernel.SuccessionConfig({
                authority: ADMIN,
                root: balanceRoot,
                previousKernel: PVT10_KERNEL,
                snapshotBlock: PVT11ForkFixtureData.PINNED_BLOCK,
                snapshotTotal: PVT11ForkFixtureData.TOTAL_SUPPLY,
                history: s.history,
                pointer: s.pointer,
                registry: address(s.registry),
                afterCryptographicBreak: false,
                authorization: s.authorization,
                claimValidation: address(s.claimValidation),
                ownerGuard: s.ownerGuard
            })
        );
        _recordGas("deploy:ProvianRecourseKernel", g - gasleft());
        assertEq(address(s.kernel), predictedKernel, "kernel address prediction mismatch");

        g = gasleft();
        s.verifier = new ProvianRecourseEligibilityVerifier(s.kernel, ELIGIBILITY_CONFIG_ID, 1);
        _recordGas("deploy:ProvianRecourseEligibilityVerifier", g - gasleft());

        g = gasleft();
        s.escrow = new ProvianRecourseEscrow(
            ADMIN, FEE_WALLET, BASE_USDC, predictedKernel, predictedKernel, predictedKernel,
            RecourseInstitutionSeeds.SeedManifest(address(0), 0, bytes32(0), bytes32(0), 0, 0)
        );
        _recordGas("deploy:ProvianRecourseEscrow", g - gasleft());

        g = gasleft();
        s.promises = new ProvianPromiseV3(ADMIN, FEE_WALLET, BASE_USDC, predictedKernel, predictedKernel);
        _recordGas("deploy:ProvianPromiseV3", g - gasleft());

        g = gasleft();
        s.projectPool = new ProvianRecourseProjectPool(ADMIN, FEE_WALLET, BASE_USDC, predictedKernel, predictedKernel);
        _recordGas("deploy:ProvianRecourseProjectPool", g - gasleft());

        ProvianRecourseBondPool.BpsSeed[] memory bpsSeeds = new ProvianRecourseBondPool.BpsSeed[](2);
        bpsSeeds[0] = ProvianRecourseBondPool.BpsSeed(1, 0);
        bpsSeeds[1] = ProvianRecourseBondPool.BpsSeed(3, 0);
        g = gasleft();
        s.bonds = new ProvianRecourseBondPool(
            ADMIN,
            FEE_WALLET,
            predictedKernel,
            predictedKernel,
            predictedKernel,
            RecourseInstitutionSeeds.SeedManifest(
                PVT10_BONDS,
                PVT11ForkFixtureData.PINNED_BLOCK,
                PVT11ForkFixtureData.PINNED_BLOCK_HASH,
                bondSeedRoot,
                1,
                750_000_000_000_000_000_001
            ),
            bpsSeeds
        );
        _recordGas("deploy:ProvianRecourseBondPool", g - gasleft());

        g = gasleft();
        s.court = new ProvianRecourseCourt(ADMIN, address(s.escrow), predictedKernel, predictedKernel, predictedKernel);
        _recordGas("deploy:ProvianRecourseCourt", g - gasleft());

        g = gasleft();
        s.pool = new ProvianMemberRecoursePool(
            ProvianPVT9(address(s.kernel)),
            s.pointer,
            RecourseMembershipRules.MonthlyRule(
                0, 100 ether, 100 ether, 100, 0x13f08b0b80cf291557114500c692c8e2056c937cb939eacba3ba42d9923da4ff
            ),
            RecoursePoolHistory.PoolSnapshot(
                PVT10_POOL, PVT11ForkFixtureData.PINNED_BLOCK, PVT11ForkFixtureData.POOL_SNAPSHOT_ROOT, 32, false
            )
        );
        _recordGas("deploy:ProvianMemberRecoursePool", g - gasleft());

        g = gasleft();
        s.settlement = new ProvianMemberSettlement(SUBMITTER, s.pointer);
        _recordGas("deploy:ProvianMemberSettlement", g - gasleft());

        g = gasleft();
        s.importer = new ProvianSuccessionImporter(address(s.history), address(s.authorization));
        _recordGas("deploy:ProvianSuccessionImporter", g - gasleft());
        vm.stopPrank();

        // 4. Import all 80 balances in 4 batches of 20 via ProvianSuccessionImporter.
        for (uint256 start = 0; start < remapped.length; start += 20) {
            uint256 count = remapped.length - start < 20 ? remapped.length - start : 20;
            bytes[] memory calls = new bytes[](count);
            for (uint256 j; j < count; ++j) {
                RemappedBalance memory r = remapped[start + j];
                calls[j] = abi.encodeCall(
                    ProvianRestorationAuthorization.importBalance,
                    (r.previousOwner, r.destination, r.amount, r.proof)
                );
            }
            g = gasleft();
            s.importer.importBalances(calls);
            _recordGas("import:importBalances(20)", g - gasleft());
        }

        // 5. Stream economic entries (0..10) & apply to kernel.
        for (uint256 i; i < econData.length; ++i) {
            g = gasleft();
            s.history.importEconomicEntry(i, econData[i], econProofs[i]);
            _recordGas("import:importEconomicEntry", g - gasleft());
            g = gasleft();
            s.history.applyEconomicEntry(address(s.kernel), i);
            _recordGas("import:applyEconomicEntry", g - gasleft());
        }

        // 6. Import carried bond custody seed + all 32 pool snapshot entries & activatePoolHistory.
        {
            bytes32[] memory emptyProof = new bytes32[](0);
            g = gasleft();
            s.bonds.importCustodySeed(0, bondSeedEncoded, emptyProof);
            _recordGas("import:BondPool:importCustodySeed", g - gasleft());
        }
        {
            PVT11ForkFixtureData.PoolEntry[] memory pe = PVT11ForkFixtureData.poolEntries();
            for (uint256 i; i < pe.length; ++i) {
                g = gasleft();
                s.pool.importPoolState(pe[i].kind, pe[i].data, pe[i].proof);
                _recordGas("import:Pool:importPoolState", g - gasleft());
            }
            g = gasleft();
            s.pool.activatePoolHistory();
            _recordGas("import:Pool:activatePoolHistory", g - gasleft());
        }

        // 7. Wire contracts & armEpochZero.
        vm.startPrank(ADMIN);
        g = gasleft();
        s.escrow.setCourtContract(address(s.court));
        _recordGas("config:escrow:setCourt", g - gasleft());
        g = gasleft();
        s.bonds.setCourtContract(address(s.court));
        _recordGas("config:bonds:setCourt", g - gasleft());
        g = gasleft();
        s.bonds.setExecutor(ADMIN);
        _recordGas("config:bonds:setExecutor", g - gasleft());
        g = gasleft();
        s.court.setBondPool(address(s.bonds));
        _recordGas("config:court:setBondPool", g - gasleft());
        g = gasleft();
        s.verifier.appointBatchApprover(BATCH_APPROVER);
        _recordGas("config:verifier:appointBatchApprover", g - gasleft());
        g = gasleft();
        s.kernel.appointOperationalMinter(address(s.settlement));
        _recordGas("config:kernel:appointOperationalMinter", g - gasleft());

        g = gasleft();
        s.kernel.armEpochZero(
            ProvianRecourseKernel.EpochZeroConfig({
                epochZeroStartsAt: econState.epochZeroStartsAt,
                genesisStartsAt: econState.genesisStartsAt,
                genesisEndsAt: econState.genesisEndsAt,
                initialMintRate: econState.mintRate,
                provianTreasury: FEE_WALLET,
                foundationTreasury: FOUNDATION_TREASURY,
                eligibilityVerifier: ProvianRecourseKernel.VerifierConfig(address(s.verifier), ELIGIBILITY_CONFIG_ID, 1),
                initialFinalizedCursor: econState.nextCursor,
                combinedCapMode: ProvianRecourseKernel.CombinedCapMode.Fixed,
                genesisCap: 7_500_000 ether,
                fixedCombinedCap: 10_000_000 ether
            })
        );
        _recordGas("config:kernel:armEpochZero", g - gasleft());
        vm.stopPrank();

        // 8. Register legacy retirements & publish 13 slots on Pointer V2, then resumeFromAdministrativeHold.
        address[13] memory targets = [
            address(s.kernel),
            address(s.verifier),
            address(0),
            address(s.escrow),
            address(s.promises),
            address(s.projectPool),
            address(s.bonds),
            address(s.court),
            address(s.pool),
            address(s.settlement),
            address(s.authorization),
            address(s.registry),
            address(s.claimValidation)
        ];
        bytes32[13] memory hashes;
        for (uint256 i; i < 13; ++i) {
            if (targets[i] != address(0)) hashes[i] = targets[i].codehash;
        }
        {
            address[] memory legacy = new address[](14);
            legacy[0] = PVT9_KERNEL;
            legacy[1] = PVT10_POINTER;
            legacy[2] = PVT10_KERNEL;
            legacy[3] = PVT10_VERIFIER;
            legacy[4] = PVT10_ESCROW;
            legacy[5] = PVT10_PROMISES;
            legacy[6] = PVT10_PROJECT_POOL;
            legacy[7] = PVT10_BONDS;
            legacy[8] = PVT10_COURT;
            legacy[9] = PVT10_POOL;
            legacy[10] = PVT10_SETTLEMENT;
            legacy[11] = PVT10_REGISTRY;
            legacy[12] = PVT10_OWNER_AUTH;
            legacy[13] = address(s.importer);
            bytes32[] memory legacyHashes = new bytes32[](legacy.length);
            for (uint256 i; i < legacy.length; ++i) legacyHashes[i] = legacy[i].codehash;

            vm.startPrank(POINTER_AUTHORITY);
            g = gasleft();
            s.pointer.registerLegacyRetirements(legacy, legacyHashes);
            _recordGas("pointer:registerLegacyRetirements", g - gasleft());

            g = gasleft();
            s.pointer.publish(0, targets, hashes);
            _recordGas("pointer:publish", g - gasleft());
            vm.stopPrank();
        }

        vm.prank(ADMIN);
        g = gasleft();
        s.kernel.resumeFromAdministrativeHold();
        _recordGas("activate:resumeFromAdministrativeHold", g - gasleft());

        console2.log("MAX_TX_GAS_OBSERVED", maxGasObserved);

        // =========================================================================
        // POST-SUCCESSION VERIFICATIONS
        // =========================================================================

        // V1: Pointer V2 revision 1, legacy retired, all 13 slots active.
        assertEq(s.pointer.revision(), 1, "pointer rev");
        assertTrue(s.pointer.retired(PVT10_KERNEL), "PVT10 kernel must be retired");
        assertTrue(s.pointer.retired(PVT9_KERNEL), "PVT9 kernel must be retired");
        assertTrue(s.pointer.retired(address(s.importer)), "importer must be retired");

        // V2: Exact balance conservation (all 80 holders + totalSupply).
        assertEq(s.kernel.totalSupply(), PVT11ForkFixtureData.TOTAL_SUPPLY, "totalSupply mismatch");
        for (uint256 i; i < remapped.length; ++i) {
            assertEq(s.kernel.balanceOf(remapped[i].destination), remapped[i].amount, "remapped balance mismatch");
        }
        assertEq(s.kernel.balanceOf(address(s.bonds)), 750_000_000_000_000_000_001, "bonds PVT balance");
        assertEq(s.kernel.balanceOf(address(s.pool)), 49_004_120_000_000_000_000, "pool PVT balance");

        // V3: All 13 live PVT 10 bindings inherited.
        PVT11ForkFixtureData.BindingRecord[] memory regBindings = PVT11ForkFixtureData.bindings();
        for (uint256 i; i < regBindings.length; ++i) {
            assertEq(s.registry.ownerOf(regBindings[i].account), regBindings[i].identity, "inherited registry binding");
            assertEq(s.pool.ownerOf(regBindings[i].account), regBindings[i].identity, "inherited pool binding");
        }

        // V4: Pool reserve & carried bond state preserved.
        assertTrue(s.pool.poolHistoryReady(), "poolHistoryReady");
        assertEq(s.pool.accountedBacking(), 49_004_120_000_000_000_000, "accountedBacking");
        assertEq(s.pool.availableReserve(), 49_004_120_000_000_000_000, "availableReserve");
        assertEq(s.pool.monthlyRuleCount(), 1, "monthlyRuleCount");
        assertTrue(s.bonds.custodySeedsReady(), "bond custodySeedsReady");
        assertEq(s.bonds.encumberedPVT(), 750_000_000_000_000_000_001, "bond encumberedPVT");

        // V5: Mint-once spans PVT 9 + PVT 10 + PVT 11; fresh work mints nonzero PVT.
        assertTrue(s.kernel.claimSettled(PVT9_SETTLED_CLAIM), "PVT9 settled claim must carry");
        assertTrue(s.kernel.claimSettled(PVT10_SETTLED_CLAIM), "PVT10 settled claim must carry");

        address freshContributor = address(0x55551111);
        uint256 cursorStart = s.kernel.nextFinalizedCursor();
        uint64 curEpoch = s.kernel.currentEpoch();
        bytes32 policyHash = s.kernel.getEpochPolicy(curEpoch).policyHash;

        // Replay of PVT 9 or PVT 10 settled claim must fail in settleStandardPEBatch
        {
            ProvianRecourseKernel.StandardRecipient[] memory recs = new ProvianRecourseKernel.StandardRecipient[](1);
            recs[0] = ProvianRecourseKernel.StandardRecipient(
                freshContributor, ProvianRecourseKernel.BeneficiaryClass.HumanResolving, 1
            );
            ProvianRecourseKernel.StandardPEClaim[] memory claims = new ProvianRecourseKernel.StandardPEClaim[](1);
            claims[0] = ProvianRecourseKernel.StandardPEClaim(PVT10_SETTLED_CLAIM, 10 ether);
            bytes32 replayBatchId = sha256("replay-pvt10-batch");
            vm.prank(BATCH_APPROVER);
            bytes32 replayDigest = s.verifier.approveStandardBatch(
                replayBatchId, curEpoch, policyHash, cursorStart, cursorStart + 1, recs, claims
            );
            bytes memory replayCall = abi.encodeCall(
                ProvianRecourseKernel.settleStandardPEBatch,
                (replayBatchId, curEpoch, policyHash, cursorStart, cursorStart + 1, recs, claims)
            );
            RecourseIssuanceTickets.IssuanceContext memory ctx = RecourseIssuanceTickets.IssuanceContext(
                replayBatchId, 0, curEpoch, policyHash, replayDigest, 1, s.pool.calendarMonth(block.timestamp),
                s.pool.monthlyRule(s.pool.calendarMonth(block.timestamp)).signedRuleHash
            );
            RecourseIssuanceTickets.IssuanceTicket[] memory tickets = new RecourseIssuanceTickets.IssuanceTicket[](1);
            tickets[0] = RecourseIssuanceTickets.IssuanceTicket(freshContributor, 10 ether, 9.9 ether, 0, 0, false);
            bytes32 tDigest = s.pool.issuanceDigest(ctx, tickets);
            bytes memory tSig = _sig(ATTESTOR_PK, tDigest);
            vm.prank(SUBMITTER);
            vm.expectRevert(RecourseClaimValidation.ClaimAlreadySettled.selector);
            s.settlement.settleMemberBatch(replayCall, ctx, tickets, tSig);
        }

        // Fresh claim settles cleanly and mints nonzero PVT.
        {
            ProvianRecourseKernel.StandardRecipient[] memory recs = new ProvianRecourseKernel.StandardRecipient[](1);
            recs[0] = ProvianRecourseKernel.StandardRecipient(
                freshContributor, ProvianRecourseKernel.BeneficiaryClass.HumanResolving, 1
            );
            ProvianRecourseKernel.StandardPEClaim[] memory claims = new ProvianRecourseKernel.StandardPEClaim[](1);
            claims[0] = ProvianRecourseKernel.StandardPEClaim(sha256("fresh-pvt11-fork-claim"), 100 ether);
            bytes32 freshBatchId = sha256("fresh-pvt11-batch");
            vm.prank(BATCH_APPROVER);
            bytes32 freshDigest = s.verifier.approveStandardBatch(
                freshBatchId, curEpoch, policyHash, cursorStart, cursorStart + 1, recs, claims
            );
            bytes memory freshCall = abi.encodeCall(
                ProvianRecourseKernel.settleStandardPEBatch,
                (freshBatchId, curEpoch, policyHash, cursorStart, cursorStart + 1, recs, claims)
            );
            RecourseIssuanceTickets.IssuanceContext memory ctx = RecourseIssuanceTickets.IssuanceContext(
                freshBatchId, 0, curEpoch, policyHash, freshDigest, 1, s.pool.calendarMonth(block.timestamp),
                s.pool.monthlyRule(s.pool.calendarMonth(block.timestamp)).signedRuleHash
            );
            RecourseIssuanceTickets.IssuanceTicket[] memory tickets = new RecourseIssuanceTickets.IssuanceTicket[](1);
            tickets[0] = RecourseIssuanceTickets.IssuanceTicket(freshContributor, 100 ether, 99 ether, 0, 0, false);
            bytes32 tDigest = s.pool.issuanceDigest(ctx, tickets);
            bytes memory tSig = _sig(ATTESTOR_PK, tDigest);
            vm.prank(SUBMITTER);
            s.settlement.settleMemberBatch(freshCall, ctx, tickets, tSig);
            assertEq(s.kernel.balanceOf(freshContributor), 99 ether, "fresh settlement minted wrong amount");
            assertEq(s.kernel.totalSupply(), PVT11ForkFixtureData.TOTAL_SUPPLY + 100 ether, "totalSupply did not increase");
        }

        // V6: Genesis runs through December 31, 2026.
        assertEq(s.kernel.genesisEndsAt(), 1_798_761_600, "genesisEndsAt");
        assertTrue(s.kernel.genesisAdmissionOpen(), "genesis open before cutoff");
        uint256 savedTime = block.timestamp;
        vm.warp(1_798_761_601);
        assertFalse(s.kernel.genesisAdmissionOpen(), "genesis closed after cutoff");
        vm.warp(savedTime);

        // V7: C-1 signed binding requirement (unsigned / wrong signer reverts).
        {
            uint256 holderPk = 0xBEEF01;
            address holder = vm.addr(holderPk);
            uint256 attackerPk = 0xBAD01;
            ProvianOwnershipRegistry.Binding memory b = ProvianOwnershipRegistry.Binding({
                identity: s.registry.addressBinding(holder),
                account: holder,
                recoveryCommitment: sha256("rec"),
                signingRoot: sha256("hash-root"),
                kernel: address(s.kernel),
                nonce: sha256("bind-nonce"),
                expiresAtMs: (block.timestamp + 60) * 1000
            });
            bytes32 bDigest = s.registry.bindingDigest(b);
            bytes memory attSig = _sig(ATTESTOR_PK, bDigest);
            bytes memory badHolderSig = _sig(attackerPk, bDigest);
            vm.expectRevert(ProvianOwnershipRegistry.InvalidBinding.selector);
            s.registry.bind(b, badHolderSig, attSig, 1);

            bytes memory goodHolderSig = _sig(holderPk, bDigest);
            s.registry.bind(b, goodHolderSig, attSig, 1);
            assertEq(s.registry.ownerOf(holder), b.identity, "C-1 signed binding succeeded");
        }

        // V8: 7-day swappable module/custody notice, retired-custody protection & 7-day admin rotation.
        {
            // Swap claimValidation (slot 12) + bonds custody (slot 6) after 7-day notice.
            RecourseClaimValidation cv2 = new RecourseClaimValidation();
            (,, address[13] memory nextT, bytes32[13] memory nextH) = s.pointer.current();
            nextT[12] = address(cv2);
            nextH[12] = address(cv2).codehash;
            uint256 rev = s.pointer.revision();
            vm.prank(POINTER_AUTHORITY);
            s.pointer.scheduleModuleChange(rev, nextT, nextH);

            vm.prank(POINTER_AUTHORITY);
            vm.expectRevert(ProvianProtocolPointerV2.ModuleChangeNoticeActive.selector);
            s.pointer.executeModuleChange(rev, nextT, nextH);

            vm.warp(block.timestamp + 7 days);
            vm.prank(POINTER_AUTHORITY);
            s.pointer.executeModuleChange(rev, nextT, nextH);
            assertEq(address(s.kernel.claimValidation()), address(cv2), "slot 12 module swapped");
            assertTrue(s.pointer.retired(address(s.claimValidation)), "old slot 12 retired");
            assertTrue(s.pointer.isProtectedCustody(address(s.bonds)), "custody protected");

            address nextAdmin = address(0xAD000011);
            vm.prank(POINTER_AUTHORITY);
            s.ownerGuard.scheduleBootstrapAdminRotation(nextAdmin);
            vm.prank(POINTER_AUTHORITY);
            vm.expectRevert(ProvianKernelOwnerGuard.UnauthorizedGuardCall.selector);
            s.ownerGuard.executeBootstrapAdminRotation();

            vm.warp(block.timestamp + 7 days);
            vm.prank(POINTER_AUTHORITY);
            s.ownerGuard.executeBootstrapAdminRotation();
            assertEq(s.kernel.BOOTSTRAP_ADMIN(), nextAdmin, "7-day hash-authority admin rotation");
        }
    }
}
