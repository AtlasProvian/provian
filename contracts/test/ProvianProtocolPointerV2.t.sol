// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ProvianProtocolPointerV2} from "../src/ProvianProtocolPointerV2.sol";
import {ProvianHashAccount} from "../src/ProvianHashAccount.sol";
import {SlhTestSigner} from "./helpers/SlhTestSigner.sol";

contract PointerV2ModuleA {
    uint256 public immutable tag = 1;
}

contract PointerV2ModuleB {
    uint256 public immutable tag = 2;
}

contract PointerV2CustodyA {
    uint256 public immutable kind = 1;
}

contract PointerV2CustodyB {
    uint256 public immutable kind = 2;
}

contract PointerV2PoolA {
    uint256 public immutable poolTag = 1;
}

contract PointerV2PoolB {
    uint256 public immutable poolTag = 2;
}

contract ProvianProtocolPointerV2Test is SlhTestSigner {
    ProvianHashAccount authority;
    ProvianProtocolPointerV2 pointer;
    address[13] targets;
    bytes32[13] hashes;

    function setUp() public {
        vm.warp(1_700_000_000);
        authority = new ProvianHashAccount(sha256(slhPublic(1)));
        pointer = new ProvianProtocolPointerV2(address(authority));
        for (uint256 i; i < 13; ++i) {
            address a = address(uint160(0x3000 + i));
            vm.etch(a, abi.encodePacked(hex"60", uint8(i + 1), hex"60005260206000f3"));
            targets[i] = a;
            hashes[i] = a.codehash;
        }
        targets[3] = address(new PointerV2CustodyA());
        hashes[3] = targets[3].codehash;
        targets[8] = address(new PointerV2PoolA());
        hashes[8] = targets[8].codehash;
        targets[10] = address(new PointerV2ModuleA());
        hashes[10] = targets[10].codehash;
    }

    function _publish(uint256 expectedRev) private {
        vm.prank(address(authority));
        pointer.publish(expectedRev, targets, hashes);
    }

    function testPublish13SlotsAndLegacyRetirements() public {
        address legacy = address(0x9001);
        vm.etch(legacy, hex"600160005260206000f3");
        address[] memory legacyAddrs = new address[](1);
        legacyAddrs[0] = legacy;
        bytes32[] memory legacyHashes = new bytes32[](1);
        legacyHashes[0] = legacy.codehash;

        vm.prank(address(0x7));
        vm.expectRevert(ProvianProtocolPointerV2.Unauthorized.selector);
        pointer.registerLegacyRetirements(legacyAddrs, legacyHashes);

        vm.prank(address(authority));
        pointer.registerLegacyRetirements(legacyAddrs, legacyHashes);
        assertTrue(pointer.retired(legacy));

        _publish(0);
        assertEq(pointer.revision(), 1);
        assertEq(pointer.COMPONENT_COUNT(), 13);
        (,, address[13] memory curTargets, bytes32[13] memory curHashes) = pointer.current();
        for (uint256 i; i < 13; ++i) {
            assertEq(pointer.component(i), targets[i]);
            assertEq(curTargets[i], targets[i]);
            assertEq(curHashes[i], hashes[i]);
            assertTrue(pointer.isProtocolComponent(targets[i]));
        }
        assertTrue(pointer.isProtectedCustody(targets[3]));
        assertTrue(pointer.isProtectedCustody(targets[8]));
        assertFalse(pointer.isProtectedCustody(targets[10]));
    }

    function testModuleChangeRequires7DayNoticeAndCannotSwapSlot0() public {
        _publish(0);
        address modB = address(new PointerV2ModuleB());
        bytes32 modBHash = modB.codehash;

        // Slot 0 (kernel) cannot be swapped through scheduleModuleChange.
        address[13] memory swapKernelTargets = targets;
        bytes32[13] memory swapKernelHashes = hashes;
        address newKernel = address(0x9999);
        vm.etch(newKernel, hex"60aa60005260206000f3");
        swapKernelTargets[0] = newKernel;
        swapKernelHashes[0] = newKernel.codehash;
        vm.prank(address(authority));
        vm.expectRevert(ProvianProtocolPointerV2.KernelChangeRequiresPublish.selector);
        pointer.scheduleModuleChange(1, swapKernelTargets, swapKernelHashes);

        address[13] memory nextTargets = targets;
        bytes32[13] memory nextHashes = hashes;
        nextTargets[10] = modB;
        nextHashes[10] = modBHash;

        // Unauthorized caller cannot schedule.
        vm.expectRevert(ProvianProtocolPointerV2.Unauthorized.selector);
        pointer.scheduleModuleChange(1, nextTargets, nextHashes);

        // Schedule valid swap for slot 10 via real ProvianHashAccount SLH signature.
        bytes memory schedData = abi.encodeCall(pointer.scheduleModuleChange, (1, nextTargets, nextHashes));
        bytes32 nextRoot = sha256(slhPublic(2));
        bytes32 digest = authority.intentDigest(address(pointer), 0, 2_000_000, schedData, nextRoot);
        (, bytes memory sig) = slhSign(1, digest);
        assertTrue(authority.execute(address(pointer), 0, 2_000_000, schedData, nextRoot, slhPublic(1), sig));

        assertEq(pointer.pendingModuleEffectiveAt(), block.timestamp + 7 days);
        assertNotEq(pointer.pendingModuleChangeHash(), bytes32(0));

        // Cannot execute early.
        vm.warp(pointer.pendingModuleEffectiveAt() - 1);
        vm.prank(address(authority));
        vm.expectRevert(ProvianProtocolPointerV2.ModuleChangeNoticeActive.selector);
        pointer.executeModuleChange(1, nextTargets, nextHashes);

        // Cancel clears pending change.
        vm.prank(address(authority));
        pointer.cancelModuleChange();
        assertEq(pointer.pendingModuleEffectiveAt(), 0);
        assertEq(pointer.pendingModuleChangeHash(), bytes32(0));

        // Re-schedule, wait 7 days, execute -> retires old slot 10, bumps revision, rejects retired reuse.
        vm.prank(address(authority));
        pointer.scheduleModuleChange(1, nextTargets, nextHashes);
        vm.warp(block.timestamp + 7 days);
        address oldMod = targets[10];
        vm.prank(address(authority));
        pointer.executeModuleChange(1, nextTargets, nextHashes);

        assertEq(pointer.revision(), 2);
        assertEq(pointer.component(10), modB);
        assertTrue(pointer.retired(oldMod));
        assertTrue(pointer.isProtocolComponent(oldMod));
        assertTrue(pointer.isProtocolComponent(modB));

        address[13] memory revertTargets = nextTargets;
        bytes32[13] memory revertHashes = nextHashes;
        revertTargets[10] = oldMod;
        revertHashes[10] = oldMod.codehash;
        vm.prank(address(authority));
        vm.expectRevert(ProvianProtocolPointerV2.InvalidManifest.selector);
        pointer.scheduleModuleChange(2, revertTargets, revertHashes);
    }

    function testCustodyAndPoolSwapKeepsRetiredCustodyProtected() public {
        _publish(0);
        address oldEscrow = targets[3];
        address newEscrow = address(new PointerV2CustodyB());
        address oldPool = targets[8];
        address newPool = address(new PointerV2PoolB());

        address[13] memory nextTargets = targets;
        bytes32[13] memory nextHashes = hashes;
        nextTargets[3] = newEscrow;
        nextHashes[3] = newEscrow.codehash;
        nextTargets[8] = newPool;
        nextHashes[8] = newPool.codehash;

        vm.startPrank(address(authority));
        pointer.scheduleModuleChange(1, nextTargets, nextHashes);
        vm.warp(block.timestamp + 7 days);
        pointer.executeModuleChange(1, nextTargets, nextHashes);
        vm.stopPrank();

        assertTrue(pointer.retired(oldEscrow));
        assertTrue(pointer.retiredCustody(oldEscrow));
        assertTrue(pointer.isProtectedCustody(oldEscrow));
        assertTrue(pointer.isProtectedCustody(newEscrow));

        assertTrue(pointer.retired(oldPool));
        assertTrue(pointer.retiredCustody(oldPool));
        assertTrue(pointer.retiredPool(oldPool));
        assertTrue(pointer.isRetiredPool(oldPool));
        assertTrue(pointer.isProtectedCustody(oldPool));
        assertTrue(pointer.isProtectedCustody(newPool));
    }
}
