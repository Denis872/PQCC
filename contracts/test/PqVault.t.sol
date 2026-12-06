// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqVault} from "../src/PqVault.sol";
import {PqVaultFactory} from "../src/PqVaultFactory.sol";
import {FeeOnTransferERC20, MockERC20, MockVerifier} from "./mocks/Mocks.sol";

contract PqVaultTest is Test {
    PqVault internal vault;
    MockVerifier internal verifier;
    MockERC20 internal token;
    MockERC20 internal other;

    address internal constant RECIPIENT = address(0xBEEF);

    bytes internal pkA = abi.encodePacked("key-a");
    bytes internal pkB = abi.encodePacked("key-b");
    bytes internal pkC = abi.encodePacked("key-c");
    bytes internal pkG1 = abi.encodePacked("guardian-1");
    bytes internal pkG2 = abi.encodePacked("guardian-2");
    bytes internal pkG3 = abi.encodePacked("guardian-3");
    bytes internal pkX = abi.encodePacked("stranger");

    uint64 internal constant DEADLINE = 30 days;
    uint256 internal constant ETH_LARGE = 1 ether;
    uint256 internal constant TOKEN_LARGE = 1000e6;

    function setUp() public {
        vm.deal(address(this), 100 ether);

        verifier = new MockVerifier();
        token = new MockERC20();
        other = new MockERC20();

        vault = new PqVault(address(verifier), _signers(), 2, _guardians(), 2, _assets(address(token)), _limits());

        token.mint(address(this), 1_000_000e6);
        token.approve(address(vault), type(uint256).max);
    }

    // ---------------------------------------------------------------- deposits

    function test_deposit_updates_balance() public {
        vault.deposit{value: 3 ether}();
        assertEq(vault.balanceOf(address(0)), 3 ether);
        assertEq(address(vault).balance, 3 ether);
        assertEq(vault.isAsset(address(0)), true);
    }

    function test_deposit_rejects_zero() public {
        vm.expectRevert(PqVault.ZeroAmount.selector);
        vault.deposit{value: 0}();
    }

    function test_deposit_token_and_withdraw() public {
        vault.depositToken(address(token), 5_000e6);
        assertEq(vault.balanceOf(address(token)), 5_000e6);

        uint256 id = vault.requestWithdrawal(address(token), RECIPIENT, 500e6, DEADLINE);
        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        assertEq(token.balanceOf(RECIPIENT), 500e6);
        assertEq(vault.balanceOf(address(token)), 4_500e6);
    }

    function test_deposit_token_rejects_unsupported() public {
        vm.expectRevert(PqVault.NotAsset.selector);
        vault.depositToken(address(other), 1);
    }

    function test_deposit_token_rejects_fee_on_transfer() public {
        FeeOnTransferERC20 feeToken = new FeeOnTransferERC20();
        feeToken.mint(address(this), 10_000);

        address[] memory assets = new address[](1);
        assets[0] = address(feeToken);
        uint256[] memory limits = new uint256[](1);
        limits[0] = 1e6;

        PqVault feeVault = new PqVault(address(verifier), _signers(), 2, _guardians(), 2, assets, limits);

        vm.expectRevert(PqVault.TransferFailed.selector);
        feeVault.depositToken(address(feeToken), 1_000);
    }

    // ------------------------------------------------------------- withdrawals

    function test_withdraw_executes_with_quorum() public {
        vault.deposit{value: 5 ether}();

        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.4 ether, DEADLINE);
        uint256 before = RECIPIENT.balance;

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        assertEq(RECIPIENT.balance - before, 0.4 ether);
        assertEq(vault.balanceOf(address(0)), 4.6 ether);
        assertEq(vault.getRequest(id).executed, true);
    }

    function test_withdraw_reverts_below_quorum() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        bytes[] memory pks = new bytes[](1);
        bytes[] memory sigs = new bytes[](1);
        pks[0] = pkA;
        sigs[0] = abi.encodePacked(vault.digestFor(id));

        vm.expectRevert(PqVault.QuorumNotMet.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_withdraw_reverts_on_duplicate_key() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkA, vault.digestFor(id));
        vm.expectRevert(PqVault.DuplicateKey.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_withdraw_reverts_for_stranger() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkX, vault.digestFor(id));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_withdraw_reverts_on_bad_signature() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        sigs[1] = abi.encodePacked(bytes32(uint256(0xdead)));

        vm.expectRevert(PqVault.BadSignature.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_large_withdrawal_waits_for_timelock() public {
        vault.deposit{value: 5 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, ETH_LARGE + 1, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));

        vm.expectRevert(PqVault.NotYetExecutable.selector);
        vault.executeWithdrawal(id, pks, sigs);

        vm.warp(block.timestamp + 48 hours + 1);
        vault.executeWithdrawal(id, pks, sigs);
        assertEq(vault.getRequest(id).executed, true);
    }

    function test_withdrawal_below_threshold_has_no_timelock() public {
        vault.deposit{value: 5 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, ETH_LARGE, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);
        assertEq(vault.getRequest(id).executed, true);
    }

    function test_guardians_can_cancel() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkG1, pkG2, vault.cancelDigest(id));
        vault.cancelWithdrawal(id, pks, sigs);

        (bytes[] memory ownerPks, bytes[] memory ownerSigs) = _pair(pkA, pkB, vault.digestFor(id));
        vm.expectRevert(PqVault.AlreadyClosed.selector);
        vault.executeWithdrawal(id, ownerPks, ownerSigs);
    }

    function test_non_guardian_cannot_cancel() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.cancelWithdrawal(id, pks, sigs);
    }

    function test_replay_reverts() public {
        vault.deposit{value: 1 ether}();
        uint256 id = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        vm.expectRevert(PqVault.AlreadyClosed.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_unknown_asset_reverts() public {
        vm.expectRevert(PqVault.NotAsset.selector);
        vault.requestWithdrawal(address(other), RECIPIENT, 1, DEADLINE);
    }

    function test_zero_amount_reverts() public {
        vm.expectRevert(PqVault.ZeroAmount.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0, DEADLINE);
    }

    function test_expired_deadline_reverts() public {
        vault.deposit{value: 1 ether}();
        vm.expectRevert(PqVault.DeadlinePassed.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, uint64(block.timestamp));
    }

    function test_request_beyond_balance_reverts() public {
        vault.deposit{value: 1 ether}();
        vm.expectRevert(PqVault.InsufficientBalance.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 2 ether, DEADLINE);
    }

    function test_digest_is_bound_to_request() public {
        vault.deposit{value: 4 ether}();
        uint256 first = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);
        uint256 second = vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE);

        assertTrue(vault.digestFor(first) != vault.digestFor(second));
    }

    // ---------------------------------------------------------------- factory

    function test_factory_deploys_deterministically() public {
        PqVaultFactory factory = new PqVaultFactory(address(verifier), address(verifier), address(verifier));

        address predicted = vm.computeCreate2Address(
            bytes32(uint256(1)),
            keccak256(
                bytes.concat(
                    type(PqVault).creationCode,
                    abi.encode(
                        address(verifier),
                        _signers(),
                        uint8(2),
                        _guardians(),
                        uint8(2),
                        _assets(address(token)),
                        _limits()
                    )
                )
            ),
            address(factory)
        );

        address deployed = factory.createVault(
            uint8(65),
            bytes32(uint256(1)),
            _signers(),
            uint8(2),
            _guardians(),
            uint8(2),
            _assets(address(token)),
            _limits()
        );

        assertEq(deployed, predicted);
        assertEq(factory.verifierFor(65), address(verifier));
    }

    function test_factory_rejects_unknown_parameter_set() public {
        PqVaultFactory factory = new PqVaultFactory(address(verifier), address(verifier), address(verifier));
        vm.expectRevert(PqVaultFactory.UnknownParameterSet.selector);
        factory.verifierFor(99);
    }

    // --------------------------------------------------------------- helpers

    function _signers() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkA);
        list[1] = keccak256(pkB);
        list[2] = keccak256(pkC);
    }

    function _guardians() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkG1);
        list[1] = keccak256(pkG2);
        list[2] = keccak256(pkG3);
    }

    function _assets(address token_) internal pure returns (address[] memory list) {
        list = new address[](2);
        list[0] = address(0);
        list[1] = token_;
    }

    function _limits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = ETH_LARGE;
        list[1] = TOKEN_LARGE;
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
