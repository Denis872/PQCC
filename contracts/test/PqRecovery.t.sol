// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqVault} from "../src/PqVault.sol";
import {MockVerifier} from "./mocks/Mocks.sol";

/// @notice Guardian recovery: 2/3 guardians may propose a new signer set, but it only
///         activates after seven days and any current signer can veto it with one
///         signature. Guardians never move funds directly.
contract PqRecoveryTest is Test {
    PqVault internal vault;
    MockVerifier internal verifier;

    address internal constant RECIPIENT = address(0xBEEF);

    bytes internal pkA = abi.encodePacked("key-a");
    bytes internal pkB = abi.encodePacked("key-b");
    bytes internal pkC = abi.encodePacked("key-c");
    bytes internal pkD = abi.encodePacked("key-d");
    bytes internal pkG1 = abi.encodePacked("guardian-1");
    bytes internal pkG2 = abi.encodePacked("guardian-2");
    bytes internal pkG3 = abi.encodePacked("guardian-3");
    bytes internal pkX = abi.encodePacked("stranger");

    uint64 internal constant DEADLINE = 30 days;

    function setUp() public {
        vm.deal(address(this), 100 ether);
        verifier = new MockVerifier(44);
        vault = new PqVault(address(verifier), _config());
        vault.deposit{value: 5 ether}();
    }

    // --------------------------------------------------------------- initiation

    function test_recovery_records_the_proposal() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);

        assertEq(id, 0);
        assertEq(vault.recoveryCount(), 1);
        PqVault.Recovery memory recovery = vault.getRecovery(id);
        assertEq(recovery.newSignersHash, keccak256(abi.encode(newSigners)));
        assertEq(recovery.newThreshold, 2);
        assertEq(recovery.executeAfter, block.timestamp + 7 days);
        assertEq(recovery.executed, false);
        assertEq(recovery.cancelled, false);
    }

    function test_recovery_requires_guardian_quorum() public {
        bytes32[] memory newSigners = _newSigners();
        bytes32 digest = vault.recoveryDigest(vault.recoveryCount(), newSigners, 2);

        bytes[] memory keys = new bytes[](1);
        bytes[] memory sigs = new bytes[](1);
        keys[0] = pkG1;
        sigs[0] = abi.encodePacked(digest);

        vm.expectRevert(PqVault.QuorumNotMet.selector);
        vault.initiateRecovery(newSigners, 2, keys, sigs);
    }

    function test_recovery_rejects_a_non_guardian() public {
        bytes32[] memory newSigners = _newSigners();
        bytes32 digest = vault.recoveryDigest(vault.recoveryCount(), newSigners, 2);
        (bytes[] memory keys, bytes[] memory sigs) = _pair(pkG1, pkA, digest);

        vm.expectRevert(PqVault.NotSigner.selector);
        vault.initiateRecovery(newSigners, 2, keys, sigs);
    }

    function test_recovery_rejects_an_invalid_new_set() public {
        bytes32[] memory empty = new bytes32[](0);
        vm.expectRevert(PqVault.InvalidSignerSet.selector);
        vault.initiateRecovery(empty, 2, new bytes[](0), new bytes[](0));

        bytes32[] memory one = new bytes32[](1);
        one[0] = keccak256(pkB);
        vm.expectRevert(PqVault.InvalidSignerSet.selector);
        vault.initiateRecovery(one, 0, new bytes[](0), new bytes[](0));

        vm.expectRevert(PqVault.InvalidSignerSet.selector);
        vault.initiateRecovery(one, 2, new bytes[](0), new bytes[](0));

        bytes32[] memory duplicate = new bytes32[](2);
        duplicate[0] = keccak256(pkB);
        duplicate[1] = keccak256(pkB);
        vm.expectRevert(PqVault.InvalidSignerSet.selector);
        vault.initiateRecovery(duplicate, 1, new bytes[](0), new bytes[](0));
    }

    // ------------------------------------------------------------------ timing

    function test_recovery_waits_seven_days() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);

        vm.expectRevert(PqVault.RecoveryNotYetExecutable.selector);
        vault.executeRecovery(id, newSigners);

        _warp(7 days + 1);
        vault.executeRecovery(id, newSigners);

        assertEq(vault.getRecovery(id).executed, true);
        _assertSigners(_newSigners());
        assertEq(vault.threshold(), 2);
    }

    function test_recovery_change_affects_the_threshold() public {
        bytes32[] memory newSigners = _threeSigners();
        uint256 id = _initiate(newSigners, 3);
        _warp(7 days + 1);
        vault.executeRecovery(id, newSigners);
        assertEq(vault.threshold(), 3);

        uint256 requestId = _request(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkB);
        (bytes[] memory twoKeys, bytes[] memory twoSigs) = _pair(pkB, pkC, vault.digestFor(requestId));

        vm.expectRevert(PqVault.QuorumNotMet.selector);
        vault.executeWithdrawal(requestId, twoKeys, twoSigs);
    }

    function test_recovery_execution_is_permissionless() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);
        _warp(7 days + 1);

        vm.prank(address(0xBEEF));
        vault.executeRecovery(id, newSigners);
        assertEq(vault.getRecovery(id).executed, true);
    }

    // -------------------------------------------------------------------- veto

    function test_owner_veto_blocks_recovery() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);

        _veto(id, pkA);
        assertEq(vault.getRecovery(id).cancelled, true);

        _warp(7 days + 1);
        vm.expectRevert(PqVault.RecoveryClosed.selector);
        vault.executeRecovery(id, newSigners);

        _assertSigners(_originalSignerHashes());
    }

    function test_only_a_current_signer_can_veto() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);

        bytes32 vetoDigest = vault.recoveryVetoDigest(id);
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.vetoRecovery(id, pkX, abi.encodePacked(vetoDigest));

        vm.expectRevert(PqVault.NotSigner.selector);
        vault.vetoRecovery(id, pkG1, abi.encodePacked(vetoDigest));
    }

    function test_veto_requires_a_valid_signature() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);

        vm.expectRevert(PqVault.BadSignature.selector);
        vault.vetoRecovery(id, pkA, abi.encodePacked(bytes32(uint256(0xdead))));
    }

    function test_veto_cannot_reopen_a_closed_recovery() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);
        _veto(id, pkA);

        bytes32 vetoDigest = vault.recoveryVetoDigest(id);
        vm.expectRevert(PqVault.RecoveryClosed.selector);
        vault.vetoRecovery(id, pkB, abi.encodePacked(vetoDigest));
    }

    function test_veto_and_execute_reject_nonexistent_recovery_id() public {
        bytes32 vetoDigest = vault.recoveryVetoDigest(0);
        vm.expectRevert(PqVault.InvalidId.selector);
        vault.vetoRecovery(0, pkA, abi.encodePacked(vetoDigest));

        vm.expectRevert(PqVault.InvalidId.selector);
        vault.executeRecovery(0, _newSigners());
    }

    // ------------------------------------------------------------------ effect

    function test_execute_recovery_rejects_a_different_set() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);
        _warp(7 days + 1);

        bytes32[] memory different = _threeSigners();
        vm.expectRevert(PqVault.RecoveryHashMismatch.selector);
        vault.executeRecovery(id, different);
    }

    function test_new_signers_can_execute_old_signers_cannot() public {
        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);
        _warp(7 days + 1);
        vault.executeRecovery(id, newSigners);

        uint256 first = _request(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkB);
        (bytes[] memory newKeys, bytes[] memory newSigs) = _pair(pkB, pkC, vault.digestFor(first));
        vault.executeWithdrawal(first, newKeys, newSigs);
        assertEq(vault.getRequest(first).executed, true);

        // Removed signer cannot even open a new request nor satisfy execution quorum.
        bytes32 oldReqDigest = vault.requestDigest(vault.requestCount(), address(0), RECIPIENT, 0.1 ether, DEADLINE);
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkA, abi.encodePacked(oldReqDigest));

        uint256 second = _request(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkB);
        (bytes[] memory oldKeys, bytes[] memory oldSigs) = _pair(pkA, pkB, vault.digestFor(second));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.executeWithdrawal(second, oldKeys, oldSigs);
    }

    function test_recovery_never_moves_funds() public {
        uint256 balanceBefore = address(vault).balance;
        uint256 owedBefore = vault.balanceOf(address(0));

        bytes32[] memory newSigners = _newSigners();
        uint256 id = _initiate(newSigners, 2);
        _veto(id, pkA);

        uint256 second = _initiate(newSigners, 2);
        _warp(7 days + 1);
        vault.executeRecovery(second, newSigners);

        assertEq(address(vault).balance, balanceBefore);
        assertEq(vault.balanceOf(address(0)), owedBefore);
    }

    function test_guardians_cannot_withdraw() public {
        uint256 id = _request(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkA);
        (bytes[] memory keys, bytes[] memory sigs) = _pair(pkG1, pkG2, vault.digestFor(id));

        vm.expectRevert(PqVault.NotSigner.selector);
        vault.executeWithdrawal(id, keys, sigs);

        assertEq(address(vault).balance, 5 ether);
    }

    function test_quorum_rotate_signers_ejects_compromised_signer_and_prevents_veto_griefing() public {
        // Compromised single signer (pkA) tries to grief by filling requests and vetoing guardian recovery.
        uint64 maxTtlDeadline = uint64(block.timestamp + vault.MAX_REQUEST_TTL());
        _request(address(0), RECIPIENT, 1 ether, maxTtlDeadline, pkA);
        uint256 recId = _initiate(_newSigners(), 2);
        _veto(recId, pkA);
        assertEq(vault.getRecovery(recId).cancelled, true);

        // Honest 2-of-3 quorum (pkB, pkC) rotates pkA out directly without waiting for recovery or being vetoed.
        bytes32[] memory rotated = _threeSigners();
        uint256 nonce = vault.rotationNonce();
        bytes32 rotDigest = vault.rotateDigest(nonce, rotated, 2);
        (bytes[] memory keys, bytes[] memory sigs) = _pair(pkB, pkC, rotDigest);

        // Guardian or below-quorum rotation fails.
        (bytes[] memory gKeys, bytes[] memory gSigs) = _pair(pkG1, pkG2, rotDigest);
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.rotateSigners(rotated, 2, gKeys, gSigs);

        vault.rotateSigners(rotated, 2, keys, sigs);
        assertEq(vault.rotationNonce(), nonce + 1);
        _assertSigners(rotated);

        // Replaying the same rotation signatures fails because rotationNonce incremented.
        vm.expectRevert(PqVault.BadSignature.selector);
        vault.rotateSigners(rotated, 2, keys, sigs);

        // Ejected pkA can no longer open requests or veto subsequent recoveries.
        bytes32 d = vault.requestDigest(vault.requestCount(), address(0), RECIPIENT, 0.1 ether, maxTtlDeadline);
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, maxTtlDeadline, pkA, abi.encodePacked(d));
    }

    // ---------------------------------------------------------------- helpers

    function _request(address asset, address to, uint256 amount, uint64 deadline, bytes memory signerKey)
        internal
        returns (uint256)
    {
        bytes32 d = vault.requestDigest(vault.requestCount(), asset, to, amount, deadline);
        return vault.requestWithdrawal(asset, to, amount, deadline, signerKey, abi.encodePacked(d));
    }

    function _config() internal view returns (PqVault.Config memory) {
        address[] memory assets = new address[](1);
        assets[0] = address(0);

        return PqVault.Config({
            signers: _originalSignerHashes(),
            threshold: 2,
            guardians: _guardianHashes(),
            guardianThreshold: 2,
            assets: assets,
            largeThresholds: _one(1 ether),
            txLimits: _one(10 ether),
            dailyLimits: _one(100 ether),
            monthlyLimits: _one(300 ether),
            feeRateBps: 0,
            feeRecipient: address(0)
        });
    }

    function _one(uint256 value) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = value;
    }

    function _originalSignerHashes() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkA);
        list[1] = keccak256(pkB);
        list[2] = keccak256(pkC);
    }

    function _newSigners() internal view returns (bytes32[] memory list) {
        list = new bytes32[](2);
        list[0] = keccak256(pkB);
        list[1] = keccak256(pkC);
    }

    function _threeSigners() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkB);
        list[1] = keccak256(pkC);
        list[2] = keccak256(pkD);
    }

    function _guardianHashes() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkG1);
        list[1] = keccak256(pkG2);
        list[2] = keccak256(pkG3);
    }

    function _initiate(bytes32[] memory newSigners, uint8 newThreshold) internal returns (uint256 id) {
        id = vault.recoveryCount();
        bytes32 digest = vault.recoveryDigest(id, newSigners, newThreshold);
        (bytes[] memory keys, bytes[] memory sigs) = _pair(pkG1, pkG2, digest);
        id = vault.initiateRecovery(newSigners, newThreshold, keys, sigs);
    }

    function _veto(uint256 id, bytes memory ownerKey) internal {
        vault.vetoRecovery(id, ownerKey, abi.encodePacked(vault.recoveryVetoDigest(id)));
    }

    function _warp(uint256 seconds_) internal {
        vm.warp(vm.getBlockTimestamp() + seconds_);
    }

    function _assertSigners(bytes32[] memory expected) internal view {
        bytes32[] memory actual = vault.signers();
        assertEq(actual.length, expected.length);
        for (uint256 i; i < expected.length; ++i) {
            assertEq(actual[i], expected[i]);
        }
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
