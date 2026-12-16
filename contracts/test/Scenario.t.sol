// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqVault} from "../src/PqVault.sol";
import {PqVaultFactory} from "../src/PqVaultFactory.sol";
import {MockERC20, MockVerifier} from "./mocks/Mocks.sol";

/// @notice Beneficiary that tries to re-enter the vault while receiving a withdrawal.
/// @dev With the mock verifier it can produce a valid signature itself, because the
///      digest is public. With ML-DSA it could not forge one; the test then proves the
///      guard, not the signature check.
contract ReentrantBeneficiary {
    PqVault public immutable vault;
    uint256 public reentryId;
    bytes public keyA;
    bytes public keyB;

    constructor(PqVault vault_) {
        vault = vault_;
    }

    function arm(uint256 id, bytes calldata first, bytes calldata second) external {
        reentryId = id;
        keyA = first;
        keyB = second;
    }

    receive() external payable {
        bytes32 digest = vault.digestFor(reentryId);
        bytes[] memory keys = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        keys[0] = keyA;
        keys[1] = keyB;
        sigs[0] = abi.encodePacked(digest);
        sigs[1] = abi.encodePacked(digest);
        vault.executeWithdrawal(reentryId, keys, sigs);
    }
}

/// @title End-to-end scenario
/// @notice One test that walks the path a real client takes, in order, on the real
///         contracts: create the vault, fund it, withdraw below the threshold, queue a
///         large withdrawal, cancel it as guardians, execute after the timelock, fail a
///         cross-vault replay, and fail a reentrancy attempt.
contract ScenarioTest is Test {
    PqVaultFactory internal factory;
    PqVault internal vault;
    MockVerifier internal verifier;
    MockVerifier internal verifier65;
    MockVerifier internal verifier87;
    MockERC20 internal usdc;

    address internal constant VENDOR = address(0xB0B);
    address internal constant TREASURY = address(0xA11CE);

    bytes internal pk1 = abi.encodePacked("signer-1");
    bytes internal pk2 = abi.encodePacked("signer-2");
    bytes internal pk3 = abi.encodePacked("signer-3");
    bytes internal g1 = abi.encodePacked("guardian-1");
    bytes internal g2 = abi.encodePacked("guardian-2");
    bytes internal g3 = abi.encodePacked("guardian-3");

    uint64 internal constant DEADLINE = 30 days;
    uint256 internal constant ETH_LARGE = 1 ether;
    uint256 internal constant USDC_LARGE = 100_000e6;

    function setUp() public {
        vm.deal(address(this), 100 ether);
        verifier = new MockVerifier(44);
        verifier65 = new MockVerifier(65);
        verifier87 = new MockVerifier(87);
        usdc = new MockERC20();
        usdc.mint(address(this), 1_000_000e6);

        factory = new PqVaultFactory(address(verifier), address(verifier65), address(verifier87));
        vault = PqVault(factory.createVault(uint8(44), bytes32(uint256(1)), _config()));
        usdc.approve(address(vault), type(uint256).max);
    }

    // ------------------------------------------------------------------ scenario

    function test_full_lifecycle() public {
        // 1. Fund: the treasury sends ETH and USDC and sees them credited one to one.
        vault.deposit{value: 10 ether}();
        vault.depositToken(address(usdc), 250_000e6);
        assertEq(vault.balanceOf(address(0)), 10 ether);
        assertEq(vault.balanceOf(address(usdc)), 250_000e6);
        assertEq(address(vault).balance, 10 ether);
        assertEq(usdc.balanceOf(address(vault)), 250_000e6);

        // 2. Routine payment below the threshold: 2 of 3 signers, no timelock.
        uint256 payment = _request(vault, address(0), VENDOR, 0.5 ether, DEADLINE, pk1);
        uint256 vendorBefore = VENDOR.balance;
        _execute(vault, payment, pk1, pk2);
        assertEq(VENDOR.balance - vendorBefore, 0.5 ether);
        assertEq(vault.balanceOf(address(0)), 9.5 ether);

        // 3. Large withdrawal: queued for 48 hours instead of executing.
        uint256 large = _request(vault, address(0), TREASURY, 2 ether, DEADLINE, pk1);
        assertGt(vault.getRequest(large).executeAfter, block.timestamp);
        (bytes[] memory largeKeys, bytes[] memory largeSigs) = _pair(pk1, pk2, vault.digestFor(large));
        vm.expectRevert(PqVault.NotYetExecutable.selector);
        vault.executeWithdrawal(large, largeKeys, largeSigs);

        // 4. Guardians stop it: cancel needs 2 of 3 guardian keys and moves no funds.
        _cancel(vault, large, g1, g2);
        assertEq(vault.getRequest(large).cancelled, true);
        assertEq(vault.balanceOf(address(0)), 9.5 ether);
        vm.expectRevert(PqVault.AlreadyClosed.selector);
        vault.executeWithdrawal(large, largeKeys, largeSigs);

        // 5. The treasury re-issues it, waits out the timelock and it executes.
        uint256 reissued = _request(vault, address(0), TREASURY, 2 ether, DEADLINE, pk1);
        _warp(48 hours + 1);
        _execute(vault, reissued, pk1, pk3);
        assertEq(vault.balanceOf(address(0)), 7.5 ether);

        // 6. Cross-vault replay: a signature for vault A does not execute a request on B,
        //    even with the same signers, asset, recipient and amount.
        PqVault other = PqVault(factory.createVault(uint8(44), bytes32(uint256(2)), _config()));
        other.deposit{value: 1 ether}();

        uint256 here = _request(vault, address(0), VENDOR, 0.1 ether, DEADLINE, pk1);
        uint256 there = _request(other, address(0), VENDOR, 0.1 ether, DEADLINE, pk1);
        bytes32 signedForHere = vault.digestFor(here);
        assertTrue(signedForHere != other.digestFor(there));

        bytes[] memory keys = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        keys[0] = pk1;
        keys[1] = pk2;
        sigs[0] = abi.encodePacked(signedForHere);
        sigs[1] = abi.encodePacked(signedForHere);

        vm.expectRevert(PqVault.BadSignature.selector);
        other.executeWithdrawal(there, keys, sigs);

        // 7. Reentrancy: a beneficiary that calls back into the vault cannot start a
        //    second withdrawal; the whole transfer reverts and nothing is marked executed.
        ReentrantBeneficiary thief = new ReentrantBeneficiary(vault);
        uint256 first = _request(vault, address(0), address(thief), 0.1 ether, DEADLINE, pk1);
        uint256 second = _request(vault, address(0), VENDOR, 0.1 ether, DEADLINE, pk1);
        thief.arm(second, pk1, pk2);

        uint256 balanceBefore = vault.balanceOf(address(0));
        (bytes[] memory firstKeys, bytes[] memory firstSigs) = _pair(pk1, pk2, vault.digestFor(first));
        vm.expectRevert(PqVault.TransferFailed.selector);
        vault.executeWithdrawal(first, firstKeys, firstSigs);
        assertEq(vault.getRequest(first).executed, false);
        assertEq(vault.balanceOf(address(0)), balanceBefore);

        // 8. Guardians recover a lost signer set: 2/3 propose a new set, seven days pass,
        //    and a current owner can veto it with one signature. Guardians never move
        //    funds; recovery only changes the signer set.
        bytes32[] memory newSigners = _newSigners();
        uint256 recoveryId = vault.recoveryCount();
        bytes32 recoveryDigest = vault.recoveryDigest(recoveryId, newSigners, 2);
        (bytes[] memory guardianKeys, bytes[] memory guardianSigs) = _pair(g1, g2, recoveryDigest);
        vault.initiateRecovery(newSigners, 2, guardianKeys, guardianSigs);

        uint256 balanceBeforeRecovery = vault.balanceOf(address(0));
        bytes32 vetoDigest = vault.recoveryVetoDigest(recoveryId);
        vault.vetoRecovery(recoveryId, pk1, abi.encodePacked(vetoDigest));

        _warp(7 days + 1);
        vm.expectRevert(PqVault.RecoveryClosed.selector);
        vault.executeRecovery(recoveryId, newSigners);

        // The guardians retry; nobody vetoes this one, so the new set takes over.
        uint256 secondRecovery = vault.recoveryCount();
        bytes32 secondDigest = vault.recoveryDigest(secondRecovery, newSigners, 2);
        (guardianKeys, guardianSigs) = _pair(g1, g2, secondDigest);
        vault.initiateRecovery(newSigners, 2, guardianKeys, guardianSigs);

        _warp(7 days + 1);
        vault.executeRecovery(secondRecovery, newSigners);
        assertEq(vault.threshold(), 2);
        assertEq(vault.balanceOf(address(0)), balanceBeforeRecovery);

        // The new set authorizes a payment; the old key no longer can.
        uint256 afterRecovery = _request(vault, address(0), VENDOR, 0.1 ether, DEADLINE, pk2);
        (bytes[] memory oldKeys, bytes[] memory oldSigs) = _pair(pk1, pk2, vault.digestFor(afterRecovery));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.executeWithdrawal(afterRecovery, oldKeys, oldSigs);
        _execute(vault, afterRecovery, pk2, pk3);

        // 9. Invariant: what the vault owes equals what it holds.
        assertEq(address(vault).balance, vault.balanceOf(address(0)));
        assertEq(usdc.balanceOf(address(vault)), vault.balanceOf(address(usdc)));
    }

    // ------------------------------------------------------------------- helpers

    function _request(
        PqVault target,
        address asset,
        address to,
        uint256 amount,
        uint64 deadline,
        bytes memory signerKey
    ) internal returns (uint256) {
        bytes32 d = target.requestDigest(target.requestCount(), asset, to, amount, deadline);
        return target.requestWithdrawal(asset, to, amount, deadline, signerKey, abi.encodePacked(d));
    }

    function _execute(PqVault target, uint256 id, bytes memory first, bytes memory second) internal {
        (bytes[] memory keys, bytes[] memory sigs) = _pair(first, second, target.digestFor(id));
        target.executeWithdrawal(id, keys, sigs);
    }

    function _cancel(PqVault target, uint256 id, bytes memory first, bytes memory second) internal {
        (bytes[] memory keys, bytes[] memory sigs) = _pair(first, second, target.cancelDigest(id));
        target.cancelWithdrawal(id, keys, sigs);
    }

    function _newSigners() internal view returns (bytes32[] memory list) {
        list = new bytes32[](2);
        list[0] = keccak256(pk2);
        list[1] = keccak256(pk3);
    }

    /// @dev A second relative `vm.warp(block.timestamp + ...)` is folded into the first
    ///      value, because the compiler treats `block.timestamp` as constant in a
    ///      transaction. The cheatcode timestamp is the authoritative one.
    function _warp(uint256 seconds_) internal {
        vm.warp(vm.getBlockTimestamp() + seconds_);
    }

    function _config() internal view returns (PqVault.Config memory) {
        return PqVault.Config({
            signers: _signers(),
            threshold: 2,
            guardians: _guardians(),
            guardianThreshold: 2,
            assets: _assets(),
            largeThresholds: _limits(),
            txLimits: _txLimits(),
            dailyLimits: _dailyLimits(),
            monthlyLimits: _monthlyLimits(),
            feeRateBps: 0,
            feeRecipient: address(0)
        });
    }

    function _signers() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pk1);
        list[1] = keccak256(pk2);
        list[2] = keccak256(pk3);
    }

    function _guardians() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(g1);
        list[1] = keccak256(g2);
        list[2] = keccak256(g3);
    }

    function _assets() internal view returns (address[] memory list) {
        list = new address[](2);
        list[0] = address(0);
        list[1] = address(usdc);
    }

    function _limits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = ETH_LARGE;
        list[1] = USDC_LARGE;
    }

    function _txLimits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = 10 ether;
        list[1] = 1_000_000e6;
    }

    function _dailyLimits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = 100 ether;
        list[1] = 10_000_000e6;
    }

    function _monthlyLimits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = 300 ether;
        list[1] = 30_000_000e6;
    }

    function _pair(bytes memory first, bytes memory second, bytes32 digest)
        internal
        pure
        returns (bytes[] memory pks, bytes[] memory sigs)
    {
        pks = new bytes[](2);
        sigs = new bytes[](2);
        pks[0] = first;
        pks[1] = second;
        sigs[0] = abi.encodePacked(digest);
        sigs[1] = abi.encodePacked(digest);
    }
}
