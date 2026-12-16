// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ProvianRecourseProjectPool} from "../src/ProvianRecourseProjectPool.sol";
import {Test} from "forge-std/Test.sol";
import {SlhTestSigner} from "./helpers/SlhTestSigner.sol";
import {MockPVT9Verifier} from "./ProvianPVT9TestBase.sol";
import {MockUSDC, MockPVT} from "./MockTokens.sol";
import {ProvianPVT9} from "../src/ProvianPVT9.sol";
import {ProvianHashAccount} from "../src/ProvianHashAccount.sol";
import {ProvianProtocolPointerV2} from "../src/ProvianProtocolPointerV2.sol";
import {ProvianOwnerProofVerifier} from "../src/crypto/ProvianOwnerProofVerifier.sol";
import {ProvianKernelOwnerGuard} from "../src/ProvianKernelOwnerGuard.sol";
import {ProvianRecoveryHistory} from "../src/ProvianRecoveryHistory.sol";
import {ProvianBreakRecoveryHistory} from "../src/ProvianBreakRecoveryHistory.sol";
import {ProvianRestorationAuthorization} from "../src/ProvianRestorationAuthorization.sol";
import {ProvianOwnershipRegistry} from "../src/ProvianOwnershipRegistry.sol";
import {RecourseClaimValidation} from "../src/RecourseClaimValidation.sol";
import {ProvianRecourseKernel} from "../src/ProvianRecourseKernel.sol";
import {ProvianMemberRecoursePool} from "../src/ProvianMemberRecoursePool.sol";
import {ProvianMemberSettlement} from "../src/ProvianMemberSettlement.sol";
import {ProvianRecourseEligibilityVerifier} from "../src/ProvianRecourseEligibilityVerifier.sol";
import {RecourseMembershipRules} from "../src/RecourseMembershipRules.sol";
import {RecoursePoolHistory} from "../src/RecoursePoolHistory.sol";
import {RecourseOwnerAuthorization} from "../src/RecourseOwnerAuthorization.sol";
import {IRecourseRestorationTypes} from "../src/interfaces/IRecourseRestorationTypes.sol";
import {ProvianPromiseV3} from "../src/ProvianPromiseV3.sol";
import {ProvianRecourseBondPool} from "../src/ProvianRecourseBondPool.sol";
import {ProvianRecourseCourt} from "../src/ProvianRecourseCourt.sol";
import {ProvianRecourseEscrow} from "../src/ProvianRecourseEscrow.sol";
import {ProvianX402FeeSettler} from "../src/ProvianX402FeeSettler.sol";
import {RecourseInstitutionSeeds} from "../src/RecourseInstitutionSeeds.sol";
import {RecourseAddressConsent} from "../src/RecourseAddressConsent.sol";
import {RecourseStandingConsent} from "../src/RecourseStandingConsent.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract SignedErc1271Wallet {
    address public immutable owner;
    constructor(address owner_) { owner = owner_; }
    function isValidSignature(bytes32 digest, bytes calldata signature) external view returns (bytes4) {
        return ECDSA.recover(digest, signature) == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

contract DummyEpochClock {
    function activeAdmin() external pure returns (address) { return 0xCa37a15A64213b2ACD1784ae3f8e6Cbd4600D9D3; }
    function currentEpoch() external pure returns (uint64) { return 0; }
    function totalSupply() external pure returns (uint256) { return 0; }
}

contract DummyEscrowForCourt {
    mapping(bytes32 => address) public disputeDepositor;
    mapping(bytes32 => address) public disputeRecipient;
    mapping(bytes32 => address) public outside;
    function setParticipants(bytes32 id, address dep, address rec) external {
        disputeDepositor[id] = dep;
        disputeRecipient[id] = rec;
    }
    function disputeSettledAt(bytes32) external pure returns (uint256) { return 0; }
    function getParties(bytes32 id) external view returns (address, address) {
        return (disputeDepositor[id], disputeRecipient[id]);
    }
    function settledOutsideCourt(bytes32 id) external view returns (address) { return outside[id]; }
    function resolveDispute(bytes32, bool) external {}
}

contract AdversarialSlot10Module {
    address public immutable kernel;
    constructor(address kernel_) { kernel = kernel_; }
    function attackDirectReversal(address source, address dest, uint256 amount, uint256 shortfall) external {
        address[] memory sources = source == address(0) ? new address[](0) : new address[](1);
        uint256[] memory amounts = source == address(0) ? new uint256[](0) : new uint256[](1);
        if (source != address(0)) {
            sources[0] = source;
            amounts[0] = amount;
        }
        ProvianRecourseKernel(kernel).applyAuthorizedReversal(
            sha256("evil"), sha256("evil-id"), sources, amounts, dest, shortfall,
            ProvianRecourseKernel(kernel).protocolPointer().revision()
        );
    }
    function attackBreakMint(address dest, uint256 amount) external {
        ProvianRecourseKernel(kernel).importAuthorizedBalance(dest, amount);
    }
}

contract PVT11SecurityAndModulesTest is SlhTestSigner {
    address constant ADMIN = 0xCa37a15A64213b2ACD1784ae3f8e6Cbd4600D9D3;
    uint256 constant ATTESTOR_KEY = 0x445566;
    address attestor;

    function setUp() public {
        vm.chainId(8453);
        vm.warp(1_705_276_800);
        attestor = vm.addr(ATTESTOR_KEY);
    }

    function _sig(uint256 key, bytes32 digest) private returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _pair(bytes32 a, bytes32 b) private pure returns (bytes32) {
        return a < b ? sha256(abi.encodePacked(a, b)) : sha256(abi.encodePacked(b, a));
    }

    struct Stack {
        ProvianHashAccount pointerAuth;
        ProvianProtocolPointerV2 pointer;
        ProvianOwnershipRegistry registry;
        ProvianRecoveryHistory history;
        ProvianKernelOwnerGuard ownerGuard;
        ProvianRestorationAuthorization authorization;
        ProvianRecourseKernel kernel;
        ProvianMemberRecoursePool pool;
        ProvianMemberSettlement settlement;
        ProvianRecourseEligibilityVerifier verifier;
        address mockPrev;
    }

    function _deployStack(bool afterBreak, bytes32 economicRoot, uint256 economicCount, uint64 lastOpenedEpoch)
        private
        returns (Stack memory s)
    {
        s.pointerAuth = new ProvianHashAccount(sha256(slhPublic(1)));
        s.pointer = new ProvianProtocolPointerV2(address(s.pointerAuth));
        address regAttestor = afterBreak ? address(new ProvianHashAccount(sha256(slhPublic(2)))) : attestor;
        s.registry = new ProvianOwnershipRegistry(s.pointer, regAttestor, afterBreak, address(0));
        s.mockPrev = address(0x1234);
        vm.mockCall(s.mockPrev, abi.encodeWithSignature("administrativeHold()"), abi.encode(true));
        vm.mockCall(s.mockPrev, abi.encodeWithSignature("operationalMinter()"), abi.encode(address(0)));
        vm.mockCall(s.mockPrev, abi.encodeWithSignature("BOOTSTRAP_ADMIN()"), abi.encode(ADMIN));
        address mockPrevVerifier = address(0xB001);
        vm.mockCall(mockPrevVerifier, abi.encodeWithSignature("administrativeHold()"), abi.encode(true));
        vm.mockCall(mockPrevVerifier, abi.encodeWithSignature("batchApprover()"), abi.encode(address(0)));

        ProvianRecoveryHistory.State memory prior;
        prior.epochZeroStartsAt = 1_700_000_000;
        prior.genesisStartsAt = 1_700_000_000;
        prior.genesisEndsAt = 1_800_000_000;
        prior.lastOpenedEpoch = lastOpenedEpoch;
        MockPVT9Verifier benVerifier = new MockPVT9Verifier(keccak256("ben TEST ONLY"), 1, keccak256("elig TEST ONLY"), 1);
        prior.mintRate = 1 ether;
        prior.agentFoundationBps = 100;
        prior.genesisCap = 7_500_000 ether;
        prior.combinedCap = 10_000_000 ether;
        prior.provianTreasury = address(0xA001);
        prior.foundationTreasury = address(0xA002);
        prior.eligibilityVerifier = ProvianPVT9.VerifierConfig(mockPrevVerifier, keccak256("elig TEST ONLY"), 1);
        prior.beneficiaryVerifier = ProvianPVT9.VerifierConfig(address(benVerifier), keccak256("ben TEST ONLY"), 1);
        prior.economicRoot = economicRoot;
        prior.economicCount = economicCount;
        prior.administrativeHold = true;

        if (afterBreak) {
            ProvianBreakRecoveryHistory.TreasuryRecovery[] memory recoveries =
                new ProvianBreakRecoveryHistory.TreasuryRecovery[](2);
            recoveries[0] = ProvianBreakRecoveryHistory.TreasuryRecovery(
                prior.provianTreasury, new ProvianHashAccount(sha256("company TEST ONLY"))
            );
            recoveries[1] = ProvianBreakRecoveryHistory.TreasuryRecovery(
                prior.foundationTreasury, new ProvianHashAccount(sha256("foundation TEST ONLY"))
            );
            s.history = new ProvianBreakRecoveryHistory(
                s.mockPrev, 100, sha256("empty history TEST ONLY"), 0, prior, recoveries
            );
        } else {
            s.history = new ProvianRecoveryHistory(s.mockPrev, 100, sha256("empty history TEST ONLY"), 0, prior, true);
        }
        ProvianOwnerProofVerifier proofVerifier = new ProvianOwnerProofVerifier();
        RecourseClaimValidation claimValidation = new RecourseClaimValidation();
        bytes32 acctHash = keccak256(type(ProvianHashAccount).runtimeCode);
        address kernelAdmin = afterBreak ? address(new ProvianHashAccount(sha256(slhPublic(6)))) : ADMIN;
        address predictedKernel = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        s.ownerGuard = new ProvianKernelOwnerGuard(predictedKernel, s.mockPrev, s.pointer, proofVerifier, acctHash);
        bytes32 snapshotRoot = afterBreak
            ? sha256(abi.encode("Provian restoration", s.mockPrev, uint256(100), sha256("zero holder"), uint256(0),
                sha256(abi.encodePacked(sha256("secret TEST ONLY"), sha256(slhPublic(5))))))
            : sha256("empty root TEST ONLY");
        s.authorization = new ProvianRestorationAuthorization(
            predictedKernel, snapshotRoot, s.mockPrev, 100, afterBreak, acctHash, 0, address(0)
        );
        s.kernel = new ProvianRecourseKernel(
            ProvianRecourseKernel.SuccessionConfig(
                kernelAdmin, snapshotRoot, s.mockPrev, 100, 0, s.history, s.pointer, address(s.registry),
                afterBreak, s.authorization, address(claimValidation), s.ownerGuard
            )
        );
        require(address(s.kernel) == predictedKernel, "nonce_mismatch");
        s.verifier = new ProvianRecourseEligibilityVerifier(s.kernel, keccak256("elig TEST ONLY"), 1);
        s.settlement = new ProvianMemberSettlement(address(this), s.pointer);
        s.pool = new ProvianMemberRecoursePool(
            ProvianPVT9(address(s.kernel)),
            s.pointer,
            RecourseMembershipRules.MonthlyRule(0, 100 ether, 100 ether, 100, sha256("rule TEST ONLY")),
            RecoursePoolHistory.PoolSnapshot(address(0), 0, bytes32(0), 0, false)
        );
        address[13] memory targets;
        bytes32[13] memory hashes;
        for (uint256 i; i < 13; ++i) {
            targets[i] = address(uint160(0x5000 + i));
            vm.etch(targets[i], abi.encodePacked(hex"60", uint8(i + 1), hex"60005260206000f3"));
        }
        targets[0] = address(s.kernel);
        targets[1] = address(s.verifier);
        targets[2] = s.history.baseState().beneficiaryVerifier.verifier;
        targets[8] = address(s.pool);
        targets[9] = address(s.settlement);
        targets[10] = address(s.authorization);
        targets[11] = address(s.registry);
        targets[12] = address(claimValidation);
        for (uint256 i; i < 13; ++i) hashes[i] = targets[i].codehash;
        vm.prank(address(s.pointerAuth));
        s.pointer.publish(0, targets, hashes);
    }

    function test50PlusEpochsAndSchedulesStreamWithinGasLimit() public {
        uint256 epochCount = 52;
        uint256 schedCount = 52;
        uint256 total = epochCount + schedCount;
        bytes[] memory encoded = new bytes[](total);
        bytes32[] memory leaves = new bytes32[](total);
        uint64 origin = 1_700_000_000;
        address elig = address(0xB001);
        for (uint64 i; i < epochCount; ++i) {
            ProvianPVT9.EpochPolicy memory p;
            p.opened = true;
            p.epoch = i;
            p.startsAt = origin + i * 7 days;
            p.combinedCapMode = ProvianPVT9.CombinedCapMode.Fixed;
            p.mintRate = 1 ether;
            p.agentFoundationBps = 100;
            p.genesisCap = 7_500_000 ether;
            p.combinedCap = 10_000_000 ether;
            p.provianTreasury = address(0xA001);
            p.foundationTreasury = address(0xA002);
            p.eligibilityVerifier = ProvianPVT9.VerifierConfig(elig, keccak256("elig TEST ONLY"), 1);
            p.policyHash = sha256(abi.encode("policy TEST ONLY", i));
            encoded[i] = abi.encode(ProvianRecoveryHistory.HistoricalEpoch(p, 1 ether, 2 ether));
            leaves[i] = sha256(abi.encode("Provian economic history", address(0x1234), uint256(100), uint256(i), sha256(encoded[i])));
        }
        for (uint256 j; j < schedCount; ++j) {
            uint256 idx = epochCount + j;
            ProvianRecoveryHistory.EconomicSchedule memory sch;
            sch.epoch = uint64(epochCount + 1 + j);
            sch.mintRateSet = true;
            sch.mintRate = 1 ether + j;
            encoded[idx] = abi.encode(sch);
            leaves[idx] = sha256(abi.encode("Provian economic history", address(0x1234), uint256(100), idx, sha256(encoded[idx])));
        }
        // Build Merkle tree (104 leaves -> pad to 128 for simple proof derivation)
        uint256 size = 128;
        bytes32[][] memory tree = new bytes32[][](8);
        tree[0] = new bytes32[](size);
        for (uint256 i; i < total; ++i) tree[0][i] = leaves[i];
        uint256 n = total;
        for (uint256 lvl; lvl < 7; ++lvl) {
            uint256 nextN = (n + 1) / 2;
            tree[lvl + 1] = new bytes32[](nextN);
            for (uint256 k; k < n; k += 2) {
                tree[lvl + 1][k / 2] = (k + 1 < n) ? _pair(tree[lvl][k], tree[lvl][k + 1]) : tree[lvl][k];
            }
            n = nextN;
        }
        bytes32 econRoot = tree[7][0];
        Stack memory s = _deployStack(false, econRoot, total, uint64(epochCount));

        for (uint256 i; i < total; ++i) {
            // Compute Merkle proof length up to root
            bytes32[] memory tmp = new bytes32[](8);
            uint256 pLen;
            uint256 idx = i;
            uint256 curN = total;
            for (uint256 lvl; lvl < 7 && curN > 1; ++lvl) {
                uint256 sib = idx ^ 1;
                if (sib < curN) tmp[pLen++] = tree[lvl][sib];
                curN = (curN + 1) / 2;
                idx /= 2;
            }
            bytes32[] memory proof = new bytes32[](pLen);
            for (uint256 p; p < pLen; ++p) proof[p] = tmp[p];

            uint256 g0 = gasleft();
            s.history.importEconomicEntry(i, encoded[i], proof);
            uint256 importGas = g0 - gasleft();
            assertLt(importGas, 500_000);

            uint256 g1 = gasleft();
            s.history.applyEconomicEntry(address(s.kernel), i);
            uint256 applyGas = g1 - gasleft();
            assertLt(applyGas, 500_000);
        }
        assertTrue(s.history.complete());
        assertEq(s.kernel.getEpochPolicy(51).policyHash, sha256(abi.encode("policy TEST ONLY", uint64(51))));
        (bool exists, uint256 rate) = s.kernel.scheduledMintRates(uint64(epochCount + schedCount));
        assertTrue(exists);
        assertEq(rate, 1 ether + schedCount - 1);
    }

    function testAdversarialSlot10SwapCannotSpoofMintOrBypassGuard() public {
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        // Arm epoch zero and lift hold cleanly.
        vm.startPrank(ADMIN);
        s.verifier.appointBatchApprover(address(this));
        s.kernel.appointOperationalMinter(address(s.settlement));
        s.kernel.installRecoveredBeneficiaryVerifier(
            ProvianRecourseKernel.VerifierConfig(s.pointer.component(2), keccak256("ben TEST ONLY"), 1)
        );
        s.kernel.armEpochZero(
            ProvianRecourseKernel.EpochZeroConfig(
                1_700_000_000, 1_700_000_000, 1_800_000_000, 1 ether, address(0xA001), address(0xA002),
                ProvianRecourseKernel.VerifierConfig(address(s.verifier), keccak256("elig TEST ONLY"), 1),
                0, ProvianRecourseKernel.CombinedCapMode.Fixed, 7_500_000 ether, 10_000_000 ether
            )
        );
        s.kernel.resumeFromAdministrativeHold();
        vm.stopPrank();

        AdversarialSlot10Module evil = new AdversarialSlot10Module(address(s.kernel));
        (,, address[13] memory nextTargets, bytes32[13] memory nextHashes) = s.pointer.current();
        address original = nextTargets[10];
        nextTargets[10] = address(evil);
        nextHashes[10] = address(evil).codehash;
        uint256 rev = s.pointer.revision();
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianProtocolPointerV2.KernelChangeRequiresPublish.selector);
        s.pointer.scheduleModuleChange(rev, nextTargets, nextHashes);
        vm.warp(block.timestamp + 7 days);
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianProtocolPointerV2.NoPendingModuleChange.selector);
        s.pointer.executeModuleChange(rev, nextTargets, nextHashes);
        assertEq(address(s.kernel.ownerAuthorization()), original);
        vm.expectRevert(ProvianRecourseKernel.InvalidRestoration.selector);
        evil.attackDirectReversal(address(0), address(0x8888), 0, 1 ether);
        vm.expectRevert(ProvianRecourseKernel.InvalidRestoration.selector);
        evil.attackBreakMint(address(0x8888), 500 ether);

        // 3. Nor can an outside caller call applyAuthorizedReversal or importAuthorizedBalance directly.
        address[] memory srcs = new address[](1); srcs[0] = address(0x9999);
        uint256[] memory amts = new uint256[](1); amts[0] = 10 ether;
        uint256 revNow = s.pointer.revision();
        bytes32 reqX = sha256("x");
        bytes32 idY = sha256("y");
        vm.expectRevert(ProvianRecourseKernel.InvalidRestoration.selector);
        s.kernel.applyAuthorizedReversal(reqX, idY, srcs, amts, address(0x8888), 0, revNow);
        vm.expectRevert(ProvianRecourseKernel.InvalidRestoration.selector);
        s.kernel.importAuthorizedBalance(address(0x8888), 1 ether);
    }

    function testBootstrapAdminRotation7DayHashAuthorityAndBreakRule() public {
        // Non-break ordinary stack: EOA nextAdmin succeeds after 7-day notice from pointer authority.
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        address nextEoa = address(0xCAFE);
        ProvianKernelOwnerGuard guard = s.kernel.ownerGuard();

        vm.prank(ADMIN);
        vm.expectRevert(ProvianKernelOwnerGuard.UnauthorizedGuardCall.selector);
        guard.scheduleBootstrapAdminRotation(nextEoa);

        vm.prank(address(s.pointerAuth));
        guard.scheduleBootstrapAdminRotation(nextEoa);

        vm.prank(ADMIN);
        vm.expectRevert(ProvianRecourseKernel.OnlyBootstrapAdmin.selector);
        s.kernel.appointOperationalMinter(ADMIN);
        vm.prank(ADMIN);
        vm.expectRevert(ProvianRecourseEligibilityVerifier.OnlyBootstrapAdmin.selector);
        s.verifier.appointBatchApprover(ADMIN);
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianKernelOwnerGuard.UnauthorizedGuardCall.selector);
        guard.scheduleBootstrapAdminRotation(address(0xBEEF));

        // Early execute reverts.
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianKernelOwnerGuard.UnauthorizedGuardCall.selector);
        guard.executeBootstrapAdminRotation();

        vm.warp(block.timestamp + 7 days);
        vm.prank(address(s.pointerAuth));
        guard.executeBootstrapAdminRotation();
        assertEq(s.kernel.BOOTSTRAP_ADMIN(), nextEoa);

        assertEq(s.verifier.BOOTSTRAP_ADMIN(), nextEoa);
        assertEq(s.kernel.restorationAuthority(), nextEoa);
        vm.prank(ADMIN);
        vm.expectRevert(ProvianRecourseEligibilityVerifier.OnlyBootstrapAdmin.selector);
        s.verifier.appointBatchApprover(ADMIN);
        vm.prank(nextEoa);
        s.verifier.appointBatchApprover(address(123));
        assertEq(s.verifier.batchApprover(), address(123));

        Stack memory brk = _deployStack(true, bytes32(0), 0, 0);
        ProvianKernelOwnerGuard brkGuard = brk.kernel.ownerGuard();
        vm.prank(address(brk.pointerAuth));
        vm.expectRevert(ProvianKernelOwnerGuard.UnauthorizedGuardCall.selector);
        brkGuard.scheduleBootstrapAdminRotation(nextEoa);

        ProvianHashAccount nextHashAdmin = new ProvianHashAccount(sha256(slhPublic(3)));
        vm.prank(address(brk.pointerAuth));
        brkGuard.scheduleBootstrapAdminRotation(address(nextHashAdmin));
        vm.warp(block.timestamp + 7 days);
        vm.prank(address(brk.pointerAuth));
        brkGuard.executeBootstrapAdminRotation();
        assertEq(brk.kernel.BOOTSTRAP_ADMIN(), address(nextHashAdmin));
    }

    function testSettlementRefusesPoolReplacement() public {
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        assertEq(address(s.settlement.kernel()), address(s.kernel));
        assertEq(s.settlement.pool(), address(s.pool));

        // Deploy a second pool & swap slot 8 after 7 days.
        ProvianMemberRecoursePool pool2 = new ProvianMemberRecoursePool(
            ProvianPVT9(address(s.kernel)),
            s.pointer,
            RecourseMembershipRules.MonthlyRule(0, 100 ether, 100 ether, 100, sha256("rule2 TEST ONLY")),
            RecoursePoolHistory.PoolSnapshot(address(0), 0, bytes32(0), 0, false)
        );
        (,, address[13] memory nextTargets, bytes32[13] memory nextHashes) = s.pointer.current();
        nextTargets[8] = address(pool2);
        nextHashes[8] = address(pool2).codehash;
        uint256 rev = s.pointer.revision();
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianProtocolPointerV2.KernelChangeRequiresPublish.selector);
        s.pointer.scheduleModuleChange(rev, nextTargets, nextHashes);
        assertEq(s.settlement.pool(), address(s.pool));
    }

    function testRecoveryExecutionRejectsWrongHolderBeforeChangingEitherRegistry() public {
        _exerciseOwner(0);
        _exerciseOwner(2);
        _exerciseOwner(3);
    }

    function testZeroBalanceBreakNeedsRealHolderSignatureAndFinishes() public {
        Stack memory s = _deployStack(true, bytes32(0), 0, 0);
        vm.mockCall(s.mockPrev, abi.encodeWithSignature("registryOperator()"), abi.encode(address(0xB101)));
        vm.mockCall(address(0xB101), abi.encodeWithSignature("pointer()"), abi.encode(address(s.pointer)));
        vm.mockCall(address(0xB101), abi.encodeWithSignature("boundBlock(address)"), abi.encode(uint256(0)));
        vm.mockCall(s.mockPrev, abi.encodeWithSignature("ownerAuthorization()"), abi.encode(address(0xB102)));
        vm.mockCall(address(0xB102), abi.encodeWithSignature("breakOrigin()"), abi.encode(address(0)));
        RecourseOwnerAuthorization.OwnerProof memory proof;
        proof.publicKey = slhPublic(5);
        proof.signingRoot = sha256(proof.publicKey);
        proof.recoverySecret = sha256("secret TEST ONLY");
        proof.nextCommitment = sha256("next TEST ONLY");
        proof.nextSigningRoot = sha256(slhPublic(6));
        ProvianRestorationAuthorization.BreakRestoration memory r;
        r.identity = sha256("zero holder");
        r.originalCommitment = sha256(abi.encodePacked(proof.recoverySecret, proof.signingRoot));
        r.destinationKeyRoot = sha256(slhPublic(4));
        r.destination = new ProvianHashAccount(r.destinationKeyRoot);
        r.destinationNonce = sha256("holder nonce");
        r.destinationExpiresAtMs = (block.timestamp+60)*1000;
        s.authorization.registerBreakOwner(r.identity,0,proof.recoverySecret,proof.signingRoot,r.snapshotProof);
        bytes32 op = sha256(abi.encode("Provian cryptographic break", r.identity, r.amount,
            address(r.destination), r.destinationKeyRoot, s.mockPrev, uint256(100)));
        (,proof.signature) = slhSign(5,s.authorization.ownerAuthorizationDigest(r.identity,op,proof.nextCommitment,proof.nextSigningRoot));
        bytes32 holder = s.registry.recoveredBindingDigest(r.identity,address(r.destination),address(s.kernel),
            r.destinationNonce,r.destinationExpiresAtMs);
        address authority = s.kernel.restorationAuthority();
        for (uint256 i; i<2; ++i) {
            (bytes memory pk,bytes memory sig) = slhSign(i==0 ? 3 : 4,r.destination.signatureDigest(holder));
            r.destinationSignature = abi.encodePacked(pk,sig);
            bytes memory payload = abi.encode(uint8(1),abi.encode(r));
            vm.prank(authority);
            if (i==0) vm.expectRevert(ProvianOwnershipRegistry.InvalidBinding.selector);
            s.ownerGuard.executeRestoration(abi.encodeCall(s.authorization.execute,(r.identity,op,proof,payload)));
            assertEq(s.registry.ownerOf(address(r.destination)),i==0 ? bytes32(0) : r.identity);
            assertEq(s.ownerGuard.kernelRestoredIdentity(r.identity),i==1);
            assertEq(s.authorization.restoredIdentity(r.identity),i==1);
            assertEq(s.kernel.totalSupply(),0);
        }
    }

    function _exerciseOwner(uint8 kind) private {
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        address owner = vm.addr(800);
        address destination = vm.addr(801);
        uint256 expiry = (block.timestamp + 60) * 1000;
        RecourseOwnerAuthorization.OwnerProof memory proof;
        proof.publicKey = slhPublic(5);
        proof.signingRoot = sha256(proof.publicKey);
        proof.recoverySecret = sha256("secret TEST ONLY");
        proof.nextCommitment = sha256("next TEST ONLY");
        proof.nextSigningRoot = sha256(slhPublic(6));
        bytes32 id = s.registry.addressBinding(owner);
        ProvianOwnershipRegistry.Binding memory b = ProvianOwnershipRegistry.Binding(id, owner,
            sha256(abi.encodePacked(proof.recoverySecret, proof.signingRoot)), proof.signingRoot,
            address(s.kernel), sha256("owner"), expiry);
        bytes32 digest = s.registry.bindingDigest(b);
        s.registry.bind(b, _sig(800,digest), _sig(ATTESTOR_KEY,digest), 1);
        bytes32 nonce = sha256("nonce");
        bytes32 holder = s.registry.recoveredBindingDigest(id, destination, address(s.kernel), nonce, expiry);
        bytes32 op;
        bytes memory body;
        bytes memory badBody;
        if (kind == 0) {
            IRecourseRestorationTypes.Reversal memory r;
            r.request = sha256("request");
            r.identity = id;
            r.destination = destination;
            r.poolShortfall = 1;
            r.evidenceHash = sha256("evidence");
            r.observationAccounts = new address[](1);
            r.observationAccounts[0] = owner;
            r.observationSequences = new uint256[](1);
            op = sha256(abi.encode("Provian theft reversal",r));
            ProvianOwnershipRegistry.TheftEvidence memory e = ProvianOwnershipRegistry.TheftEvidence(
                address(s.kernel), op, id, owner, block.number, sha256("block"), sha256("member"), 1, 0, 1);
            vm.roll(block.number + 1);
            s.registry.admitTheftEvidence(e,_sig(ATTESTOR_KEY,s.registry.evidenceDigest(e)));
            body = abi.encode(r,1,nonce,expiry,_sig(801,holder));
            badBody = abi.encode(r,1,nonce,expiry,_sig(800,holder));
        } else if (kind == 2) {
            op = sha256(abi.encode("Provian ownership recovery",id,destination));
            body = abi.encode(id,destination,1,nonce,expiry,_sig(801,holder));
            badBody = abi.encode(id,destination,1,nonce,expiry,_sig(800,holder));
        } else {
            IRecourseRestorationTypes.RestorationIntent memory intent = IRecourseRestorationTypes.RestorationIntent(
                sha256(abi.encode(id)),id,destination,sha256("verified loss"),1);
            op = sha256(abi.encode("Provian bounded restoration intent",intent));
            body = abi.encode(intent,1,nonce,expiry,_sig(801,holder));
            badBody = abi.encode(intent,1,nonce,expiry,_sig(800,holder));
        }
        (,proof.signature) = slhSign(5,s.authorization.ownerAuthorizationDigest(id,op,proof.nextCommitment,proof.nextSigningRoot));
        for (uint256 i; i<2; ++i) {
            bytes memory payload = abi.encode(kind, i==0 ? badBody : body);
            vm.prank(ADMIN);
            if (i==0) vm.expectRevert(ProvianOwnershipRegistry.InvalidBinding.selector);
            if (kind==0) s.ownerGuard.executeRestoration(abi.encodeCall(s.authorization.execute,(id,op,proof,payload)));
            else s.authorization.execute(id,op,proof,payload);
            assertEq(s.registry.ownerOf(destination), i==0 ? bytes32(0) : id);
            assertEq(s.pool.ownerOf(destination), i==0 ? bytes32(0) : id);
            assertEq(s.authorization.ownerAuthorizationNonce(id),i);
        }
    }

    function testInitialBindingSignaturesAndProtocolRejection() public {
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        uint256 holderKey = 0x778899;
        address holderEoa = vm.addr(holderKey);
        SignedErc1271Wallet erc1271 = new SignedErc1271Wallet(holderEoa);
        ProvianHashAccount hashAcct = new ProvianHashAccount(sha256(slhPublic(4)));

        bytes32 rec = sha256("rec TEST ONLY");
        bytes32 root = sha256(slhPublic(5));
        uint256 rev = s.pointer.revision();

        uint256 expMs = (block.timestamp + 60) * 1000;

        // Kind 0 (EOA): wrong signer fails, holder signature succeeds.
        ProvianOwnershipRegistry.Binding memory b0 = ProvianOwnershipRegistry.Binding(
            s.registry.addressBinding(holderEoa), holderEoa, rec, root, address(s.kernel), sha256("b0"), expMs
        );
        bytes32 d0 = s.registry.bindingDigest(b0);
        vm.expectRevert(ProvianOwnershipRegistry.InvalidBinding.selector);
        s.registry.bind(b0, _sig(0xDEAD, d0), _sig(ATTESTOR_KEY, d0), rev);
        s.registry.bind(b0, _sig(holderKey, d0), _sig(ATTESTOR_KEY, d0), rev);
        assertEq(s.registry.ownerOf(holderEoa), b0.identity);

        // Kind 2 (ERC-1271): passes with owner signature checked through isValidSignature.
        ProvianOwnershipRegistry.Binding memory b2 = ProvianOwnershipRegistry.Binding(
            s.registry.addressBinding(address(erc1271)), address(erc1271), rec, root, address(s.kernel), sha256("b2"), expMs
        );
        bytes32 d2 = s.registry.bindingDigest(b2);
        s.registry.bind(b2, _sig(holderKey, d2), _sig(ATTESTOR_KEY, d2), rev);
        assertEq(s.registry.ownerOf(address(erc1271)), b2.identity);

        // Kind 3 (ProvianHashAccount): passes with SLH-DSA signature.
        ProvianOwnershipRegistry.Binding memory b3 = ProvianOwnershipRegistry.Binding(
            s.registry.addressBinding(address(hashAcct)), address(hashAcct), rec, root, address(s.kernel), sha256("b3"), expMs
        );
        bytes32 d3 = s.registry.bindingDigest(b3);
        (bytes memory pk, bytes memory slhSig) = slhSign(4, hashAcct.signatureDigest(d3));
        s.registry.bind(b3, abi.encodePacked(pk, slhSig), _sig(ATTESTOR_KEY, d3), rev);
        assertEq(s.registry.ownerOf(address(hashAcct)), b3.identity);

        // Protocol component address rejected even with attestor signature.
        ProvianOwnershipRegistry.Binding memory bProto = ProvianOwnershipRegistry.Binding(
            s.registry.addressBinding(address(s.pool)), address(s.pool), rec, root, address(s.kernel), sha256("bp"), expMs
        );
        bytes32 dp = s.registry.bindingDigest(bProto);
        vm.expectRevert(ProvianOwnershipRegistry.InvalidBinding.selector);
        s.registry.bind(bProto, _sig(holderKey, dp), _sig(ATTESTOR_KEY, dp), rev);
    }

    function testDustCannotConsumeProjectSeatsAndRemainderCanClose() public {
        MockPVT token = new MockPVT();
        ProvianRecourseProjectPool p = new ProvianRecourseProjectPool(
            ADMIN,address(0xFEE),address(new MockUSDC()),address(token),address(new DummyEpochClock()));
        bytes32 id = sha256("project");
        p.createPool(id, address(0xCAFE), 100 ether, block.timestamp+1 days, ProvianRecourseProjectPool.Currency.PVT);
        token.mint(address(this),100 ether);
        token.approve(address(p),100 ether);
        vm.expectRevert(ProvianRecourseProjectPool.InvalidAmount.selector);
        p.contribute(id,1);
        p.contribute(id,100 ether - 1);
        token.mint(address(177),1);
        vm.startPrank(address(177)); token.approve(address(p),1); p.contribute(id,1); vm.stopPrank();
        assertEq(token.balanceOf(address(p)),100 ether);
    }

    function testInstitutionFixesPromiseBondCourtAndX402() public {
        MockUSDC usdc = new MockUSDC();
        MockPVT pvt = new MockPVT();
        DummyEpochClock clock = new DummyEpochClock();

        // PromiseV3: funding at/after deadline reverts DeadlinePassed().
        ProvianPromiseV3 promiseContract = new ProvianPromiseV3(ADMIN, address(0xFEE), address(usdc), address(pvt), address(clock));
        bytes32 pid = keccak256("late-promise");
        uint256 deadline = block.timestamp + 1 hours;
        vm.prank(address(0x1111));
        promiseContract.createPromise(pid, 100e6, 105e6, deadline, ProvianPromiseV3.Currency.USDC);
        vm.warp(deadline);
        usdc.mint(address(0x2222), 200e6);
        vm.startPrank(address(0x2222));
        usdc.approve(address(promiseContract), 200e6);
        vm.expectRevert(ProvianPromiseV3.DeadlinePassed.selector);
        promiseContract.fundPromise(pid);
        vm.stopPrank();

        // BondPool: isBondHealthy checks expiration and requiredAtPost.
        RecourseInstitutionSeeds.SeedManifest memory emptyManifest;
        ProvianRecourseBondPool.BpsSeed[] memory emptyBps = new ProvianRecourseBondPool.BpsSeed[](0);
        ProvianRecourseBondPool bondPool = new ProvianRecourseBondPool(
            ADMIN, address(0xFEE), address(pvt), address(clock), address(clock), emptyManifest, emptyBps
        );
        address agent = address(0x3333);
        pvt.mint(agent, 2000e18);
        vm.startPrank(agent);
        pvt.approve(address(bondPool), 2000e18);
        bondPool.postBond(2, 0);
        vm.stopPrank();
        assertTrue(bondPool.isBondHealthy(agent));
        (,,,, uint256 renewalDeadline,,) = bondPool.bonds(agent);
        vm.warp(renewalDeadline + 1);
        assertFalse(bondPool.isBondHealthy(agent));

        // Court: escrowRewardSwept is treated as terminal and second sweep reverts RewardAlreadySwept.
        DummyEscrowForCourt dummyEscrow = new DummyEscrowForCourt();
        bytes32 eid = keccak256("swept-escrow");
        dummyEscrow.setParticipants(eid, address(0x4444), address(0x5555));
        ProvianRecourseCourt court = new ProvianRecourseCourt(
            ADMIN, address(dummyEscrow), address(clock), address(pvt), address(clock)
        );
        pvt.mint(address(court), 300e18);
        vm.prank(address(dummyEscrow));
        court.fundEscrowDisputeReward(eid, 300e18);
        address arb = address(0xAB1);
        vm.prank(ADMIN); court.assignPanel(eid,[arb,address(0xAB2),address(0xAB3)]);
        uint256 collateral = court.arbitratorCollateral();
        pvt.mint(arb,collateral);
        vm.startPrank(arb); pvt.approve(address(court),collateral); court.postEscrowCollateral(eid); vm.stopPrank();
        assertEq(pvt.balanceOf(arb),0);
        vm.warp(block.timestamp + court.UNASSIGNED_REWARD_BURN_DELAY() + 60 days);
        court.burnUnclaimableEscrowReward(eid);
        assertTrue(court.escrowRewardSwept(keccak256(abi.encode(uint8(1), eid))));
        vm.expectRevert(ProvianRecourseCourt.RewardAlreadySwept.selector);
        court.burnUnclaimableEscrowReward(eid);

        court.settleArbitratorCollateral(1,eid,0);
        assertEq(pvt.balanceOf(arb),collateral);
        assertEq(court.getPostedAmount(1,eid,0),0);

        // X402FeeSettler: ZeroPaymentAmount on 0 amount Permit2 settlement.
        ProvianX402FeeSettler settler = new ProvianX402FeeSettler(
            address(usdc), address(0x6666), address(0xFEE), address(0x7777), address(pvt)
        );
        ProvianX402FeeSettler.PermitTransferFrom memory permit = ProvianX402FeeSettler.PermitTransferFrom(
            ProvianX402FeeSettler.TokenPermissions(address(pvt), 0), 1, block.timestamp + 100
        );
        ProvianX402FeeSettler.Witness memory witness = ProvianX402FeeSettler.Witness(address(0x8888), 0);
        vm.prank(address(0x6666));
        vm.expectRevert(ProvianX402FeeSettler.ZeroPaymentAmount.selector);
        settler.settleWithPermit2(permit, address(0x9999), witness, "", 100);
    }

    function _armStack(Stack memory s) private {
        vm.startPrank(ADMIN);
        s.verifier.appointBatchApprover(address(this));
        s.kernel.appointOperationalMinter(address(s.settlement));
        s.kernel.installRecoveredBeneficiaryVerifier(
            ProvianRecourseKernel.VerifierConfig(s.pointer.component(2), keccak256("ben TEST ONLY"), 1)
        );
        s.kernel.armEpochZero(
            ProvianRecourseKernel.EpochZeroConfig(
                1_700_000_000, 1_700_000_000, 1_800_000_000, 1 ether, address(0xA001), address(0xA002),
                ProvianRecourseKernel.VerifierConfig(address(s.verifier), keccak256("elig TEST ONLY"), 1),
                0, ProvianRecourseKernel.CombinedCapMode.Fixed, 7_500_000 ether, 10_000_000 ether
            )
        );
        s.kernel.resumeFromAdministrativeHold();
        vm.stopPrank();
    }

    function testPostBreakSuccessionFromPVT11PreservesHistoricalModules() public {
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        _armStack(s);
        vm.prank(ADMIN);
        s.kernel.placeAdministrativeHold();
        vm.roll(block.number + 1);
        uint256 cutoff = block.number - 1;

        ProvianHashAccount reg12Attestor = new ProvianHashAccount(sha256(slhPublic(7)));
        ProvianOwnershipRegistry reg12 = new ProvianOwnershipRegistry(s.pointer, address(reg12Attestor), true, address(0));
        ProvianBreakRecoveryHistory.TreasuryRecovery[] memory recs = new ProvianBreakRecoveryHistory.TreasuryRecovery[](2);
        recs[0] = ProvianBreakRecoveryHistory.TreasuryRecovery(address(0xA001), new ProvianHashAccount(sha256("co12 TEST ONLY")));
        recs[1] = ProvianBreakRecoveryHistory.TreasuryRecovery(address(0xA002), new ProvianHashAccount(sha256("fn12 TEST ONLY")));
        ProvianRecoveryHistory.State memory st12;
        st12.epochZeroStartsAt = 1_700_000_000;
        st12.genesisStartsAt = 1_700_000_000;
        st12.genesisEndsAt = 1_800_000_000;
        st12.mintRate = 1 ether;
        st12.agentFoundationBps = 100;
        st12.genesisCap = 7_500_000 ether;
        st12.combinedCap = 10_000_000 ether;
        st12.provianTreasury = address(0xA001);
        st12.foundationTreasury = address(0xA002);
        st12.eligibilityVerifier = ProvianPVT9.VerifierConfig(address(s.verifier), keccak256("elig TEST ONLY"), 1);
        st12.beneficiaryVerifier = ProvianPVT9.VerifierConfig(s.pointer.component(2), keccak256("ben TEST ONLY"), 1);
        st12.administrativeHold = true;
        ProvianBreakRecoveryHistory hist12 = new ProvianBreakRecoveryHistory(
            address(s.kernel), cutoff, sha256("empty12 TEST ONLY"), 0, st12, recs
        );
        bytes32 acctHash = keccak256(type(ProvianHashAccount).runtimeCode);
        ProvianOwnerProofVerifier proofVerifier12 = new ProvianOwnerProofVerifier();
        RecourseClaimValidation claimVal12 = new RecourseClaimValidation();
        address admin12 = address(new ProvianHashAccount(sha256(slhPublic(8))));
        address predK12 = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 2);
        ProvianKernelOwnerGuard guard12 = new ProvianKernelOwnerGuard(
            predK12, address(s.kernel), s.pointer, proofVerifier12, acctHash
        );
        ProvianRestorationAuthorization auth12 = new ProvianRestorationAuthorization(
            predK12, sha256("root12 TEST ONLY"), address(s.kernel), cutoff, true, acctHash, 0, address(0)
        );
        ProvianRecourseKernel k12 = new ProvianRecourseKernel(
            ProvianRecourseKernel.SuccessionConfig(
                admin12,
                sha256("root12 TEST ONLY"),
                address(s.kernel),
                cutoff,
                0,
                hist12,
                s.pointer,
                address(reg12),
                true,
                auth12,
                address(claimVal12),
                guard12
            )
        );
        require(address(k12) == predK12, "k12_nonce");

        (,, address[13] memory nextTargets, bytes32[13] memory nextHashes) = s.pointer.current();
        nextTargets[0] = address(k12);
        nextTargets[1] = address(new ProvianRecourseEligibilityVerifier(k12, keccak256("elig TEST ONLY"), 1));
        nextTargets[8] = address(new ProvianMemberRecoursePool(
            ProvianPVT9(address(k12)),
            s.pointer,
            RecourseMembershipRules.MonthlyRule(0, 100 ether, 100 ether, 100, sha256("r12 TEST ONLY")),
            RecoursePoolHistory.PoolSnapshot(address(0), 0, bytes32(0), 0, false)
        ));
        nextTargets[10] = address(auth12);
        nextTargets[11] = address(reg12);
        nextTargets[12] = address(claimVal12);
        for (uint256 i; i < 13; ++i) nextHashes[i] = nextTargets[i].codehash;
        uint256 rev = s.pointer.revision();
        vm.prank(address(s.pointerAuth));
        s.pointer.publish(rev, nextTargets, nextHashes);

        // K11 continues resolving its historical slot 10/11 modules rather than looping to Auth12/Reg12.
        assertEq(address(s.kernel.ownerAuthorization()), address(s.authorization));
        assertEq(s.kernel.registryOperator(), address(s.registry));

        ProvianHashAccount newAcct = new ProvianHashAccount(sha256(slhPublic(9)));
        uint256 rev12 = s.pointer.revision();
        uint256 expMs = (block.timestamp + 60) * 1000;
        ProvianOwnershipRegistry.Binding memory b = ProvianOwnershipRegistry.Binding(
            reg12.addressBinding(address(newAcct)), address(newAcct), sha256("rec12"), sha256(slhPublic(9)),
            address(k12), sha256("nonce12"), expMs
        );
        bytes32 d = reg12.bindingDigest(b);
        (bytes memory hPk, bytes memory hSig) = slhSign(9, newAcct.signatureDigest(d));
        (bytes memory aPk, bytes memory aSig) = slhSign(7, reg12Attestor.signatureDigest(d));
        reg12.bind(b, abi.encodePacked(hPk, hSig), abi.encodePacked(aPk, aSig), rev12);
        assertEq(reg12.ownerOf(address(newAcct)), b.identity);
    }

    function testSameKernelSlot8SwapCannotMoveReserves() public {
        Stack memory s = _deployStack(false, bytes32(0), 0, 0);
        _armStack(s);
        deal(address(s.kernel), address(s.pool), 50 ether);
        vm.roll(105);
        uint256 cutoff = block.number - 1;

        bytes memory d0 = abi.encode(uint256(0), uint256(50 ether));
        RecourseMembershipRules.MonthlyRule memory rule2 =
            RecourseMembershipRules.MonthlyRule(0, 100 ether, 100 ether, 100, sha256("rule2 TEST ONLY"));
        bytes memory d1 = abi.encode(uint256(0), rule2);
        bytes32 l0 = sha256(abi.encode("Provian pool succession", address(s.pool), cutoff, uint8(0), sha256(d0)));
        bytes32 l1 = sha256(abi.encode("Provian pool succession", address(s.pool), cutoff, uint8(1), sha256(d1)));
        bytes32 root = _pair(l0, l1);

        vm.expectRevert(ProvianMemberRecoursePool.InvalidInput.selector);
        new ProvianMemberRecoursePool(
            ProvianPVT9(address(s.kernel)), s.pointer, rule2,
            RecoursePoolHistory.PoolSnapshot(address(s.pool), cutoff, root, 2, false));
        // Even an otherwise valid empty deployment cannot take the slot.
        ProvianMemberRecoursePool pool2 = new ProvianMemberRecoursePool(
            ProvianPVT9(address(s.kernel)), s.pointer, rule2,
            RecoursePoolHistory.PoolSnapshot(address(0), 0, bytes32(0), 0, false));
        (,, address[13] memory nextTargets, bytes32[13] memory nextHashes) = s.pointer.current();
        nextTargets[8] = address(pool2);
        nextHashes[8] = address(pool2).codehash;
        uint256 rev = s.pointer.revision();
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianProtocolPointerV2.KernelChangeRequiresPublish.selector);
        s.pointer.scheduleModuleChange(rev, nextTargets, nextHashes);
        deal(address(s.kernel), address(s.pool), 51 ether);
        vm.warp(block.timestamp + 7 days);
        vm.prank(address(s.pointerAuth));
        vm.expectRevert(ProvianProtocolPointerV2.NoPendingModuleChange.selector);
        s.pointer.executeModuleChange(rev, nextTargets, nextHashes);
        assertEq(s.pointer.component(8), address(s.pool));
        assertEq(s.kernel.balanceOf(address(s.pool)), 51 ether);
        assertEq(s.kernel.balanceOf(address(pool2)), 0);
        vm.expectRevert(RecoursePoolHistory.InvalidPoolHistory.selector);
        pool2.activatePoolHistory();
    }
}
