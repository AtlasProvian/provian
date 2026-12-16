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

        // Every current role can affect money or binding rules. Check all of
        // them independently, including enabling the optional verifier.
        for (uint256 i = 1; i < 13; ++i) {
            nextTargets = targets;
            nextHashes = hashes;
            nextTargets[i] = modB;
            nextHashes[i] = modBHash;
            vm.prank(address(authority));
            vm.expectRevert(ProvianProtocolPointerV2.KernelChangeRequiresPublish.selector);
            pointer.scheduleModuleChange(1, nextTargets, nextHashes);
            assertEq(pointer.pendingModuleEffectiveAt(), 0);
            assertEq(pointer.component(i), targets[i]);
        }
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

        nextTargets[0] = address(new PointerV2ModuleB());
        nextHashes[0] = nextTargets[0].codehash;
        vm.prank(address(authority));
        pointer.publish(1, nextTargets, nextHashes);
        assertEq(pointer.componentForKernel(targets[0], 8), oldPool);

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
