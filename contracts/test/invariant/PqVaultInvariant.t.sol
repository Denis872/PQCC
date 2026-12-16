// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqPolicy} from "../../src/PqPolicy.sol";
import {PqVault} from "../../src/PqVault.sol";
import {PqVaultFactory} from "../../src/PqVaultFactory.sol";
import {MockERC20, MockVerifier} from "../mocks/Mocks.sol";
import {PqVaultHandler} from "./PqVaultHandler.sol";

/// @title Stateful invariants for PqVault, PqPolicy and guardian recovery
/// @notice Verifies asset conservation, quorum enforcement, timelock integrity, monotonic
///         request/recovery nonces, closed-state irreversibility and signer-set invariants.
contract PqVaultInvariantTest is Test {
    address internal constant RECIPIENT = address(0xBEEF);
    address internal constant FEE_RECIPIENT = address(0xFEE1);

    PqVaultFactory internal factory;
    PqVault internal vault;
    PqPolicy internal policy;
    MockVerifier internal verifier;
    MockERC20 internal usdc;
    PqVaultHandler internal handler;

    function setUp() public {
        verifier = new MockVerifier(44);
        usdc = new MockERC20();
        factory = new PqVaultFactory(address(verifier), address(new MockVerifier(65)), address(new MockVerifier(87)));
        vault = PqVault(factory.createVault(uint8(44), bytes32(uint256(1)), _initialConfig()));
        policy = vault.policy();
        handler = new PqVaultHandler(vault, usdc, RECIPIENT, FEE_RECIPIENT);

        bytes4[] memory selectors = new bytes4[](12);
        selectors[0] = PqVaultHandler.depositEth.selector;
        selectors[1] = PqVaultHandler.depositUsdc.selector;
        selectors[2] = PqVaultHandler.sendUnsolicitedUsdc.selector;
        selectors[3] = PqVaultHandler.requestWithdrawal.selector;
        selectors[4] = PqVaultHandler.executeWithdrawal.selector;
        selectors[5] = PqVaultHandler.cancelWithdrawal.selector;
        selectors[6] = PqVaultHandler.expireWithdrawal.selector;
        selectors[7] = PqVaultHandler.warpTime.selector;
        selectors[8] = PqVaultHandler.initiateRecovery.selector;
        selectors[9] = PqVaultHandler.vetoRecovery.selector;
        selectors[10] = PqVaultHandler.executeRecovery.selector;
        selectors[11] = PqVaultHandler.adversarialProbe.selector;

        targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));
        targetContract(address(handler));
    }

    function invariant_protocolIntegrity() public view {
        assertFalse(handler.ghostViolation(), handler.ghostViolationReason());

        _assertSolvencyAndBalances();
        _assertQuorumAndRequests();
        _assertPolicyLimits();
        _assertSignersAndGuardians();
    }

    function afterInvariant() public view {
        // Verify full history over all requests and recoveries at the end of every fuzz run.
        uint256 totalRequests = vault.requestCount();
        for (uint256 id; id < totalRequests; ++id) {
            PqVault.Request memory req = vault.getRequest(id);
            assertEq(req.nonce, id);
            assertFalse(req.executed && req.cancelled);
            assertEq(req.executed, handler.ghostReqExecuted(id));
            assertEq(req.cancelled, handler.ghostReqCancelled(id));
            assertEq(req.executeAfter, handler.ghostReqExpectedExecuteAfter(id));
            if (req.executed) {
                assertGe(handler.ghostReqExecutedAt(id), req.executeAfter);
                assertLt(handler.ghostReqExecutedAt(id), req.deadline);
            }
        }

        uint256 totalRecoveries = vault.recoveryCount();
        for (uint256 id; id < totalRecoveries; ++id) {
            PqVault.Recovery memory rec = vault.getRecovery(id);
            assertFalse(rec.executed && rec.cancelled);
            assertEq(rec.executed, handler.ghostRecExecuted(id));
            assertEq(rec.cancelled, handler.ghostRecVetoed(id));
        }

        // Spot-check ERC-1271 positive & negative paths with the final active signer set.
        handler.verifyErc1271(keccak256(abi.encode("afterInvariant", totalRequests, totalRecoveries)), totalRequests);
    }

    function _assertSolvencyAndBalances() private view {
        address eth = address(0);
        address token = address(usdc);

        // Vault balances match what the vault accounts for (unsolicited ERC-20 excluded from internal accounting).
        assertEq(address(vault).balance, vault.balanceOf(eth) + vault.claimableFee(eth));
        assertEq(
            usdc.balanceOf(address(vault)),
            vault.balanceOf(token) + vault.claimableFee(token) + handler.ghostUnsolicitedUsdc()
        );

        // Ghost conservation: deposits minus payouts and fees equal accounted vault balances.
        assertEq(
            vault.balanceOf(eth),
            handler.ghostDeposited(eth) - handler.ghostAuthorizedWithdrawn(eth) - handler.ghostFeesPaid(eth)
                - vault.claimableFee(eth)
        );
        assertEq(
            vault.balanceOf(token),
            handler.ghostDeposited(token) - handler.ghostAuthorizedWithdrawn(token) - handler.ghostFeesPaid(token)
                - vault.claimableFee(token)
        );
        assertEq(handler.ghostWithdrawn(eth), handler.ghostAuthorizedWithdrawn(eth));
        assertEq(handler.ghostWithdrawn(token), handler.ghostAuthorizedWithdrawn(token));

        // Recipients received exactly the authorized payouts and settled fees.
        assertEq(RECIPIENT.balance, handler.ghostRecipientStartEth() + handler.ghostAuthorizedWithdrawn(eth));
        assertEq(usdc.balanceOf(RECIPIENT), handler.ghostAuthorizedWithdrawn(token));
        assertEq(FEE_RECIPIENT.balance, handler.ghostFeeRecipientStartEth() + handler.ghostFeesPaid(eth));
        assertEq(usdc.balanceOf(FEE_RECIPIENT), handler.ghostFeesPaid(token));
    }

    function _assertQuorumAndRequests() private view {
        uint256 reqCount = vault.requestCount();
        assertEq(reqCount, handler.ghostLastRequestCount());
        assertEq(reqCount, handler.pendingRequestCount() + handler.closedRequestCount());

        uint256 pendingCount = handler.pendingRequestCount();
        uint256 pendingStart = pendingCount > 8 ? pendingCount - 8 : 0;
        for (uint256 i = pendingStart; i < pendingCount; ++i) {
            uint256 id = handler.pendingRequestAt(i);
            PqVault.Request memory req = vault.getRequest(id);
            assertEq(req.nonce, id);
            assertFalse(req.executed);
            assertFalse(req.cancelled);
            assertEq(req.executeAfter, handler.ghostReqExpectedExecuteAfter(id));
        }

        // Verify a bounded slice of closed requests remain closed (full loop runs in afterInvariant).
        uint256 closedCount = handler.closedRequestCount();
        uint256 sampleStart = closedCount > 8 ? closedCount - 8 : 0;
        for (uint256 i = sampleStart; i < closedCount; ++i) {
            uint256 id = handler.closedRequestAt(i);
            PqVault.Request memory req = vault.getRequest(id);
            assertTrue(req.executed || req.cancelled);
            assertFalse(req.executed && req.cancelled);
            assertEq(req.executed, handler.ghostReqExecuted(id));
            assertEq(req.cancelled, handler.ghostReqCancelled(id));
        }
    }

    function _assertPolicyLimits() private view {
        address[2] memory assets = [address(0), address(usdc)];
        for (uint256 i; i < 2; ++i) {
            address asset = assets[i];
            PqPolicy.Limits memory limits = policy.limitsOf(asset);
            (PqPolicy.Bucket memory daily, PqPolicy.Bucket memory monthly) = policy.spent(asset);
            assertLe(daily.spent, limits.dailyLimit);
            assertLe(monthly.spent, limits.monthlyLimit);
        }
    }

    function _assertSignersAndGuardians() private view {
        uint256 recCount = vault.recoveryCount();
        assertEq(recCount, handler.ghostLastRecoveryCount());
        assertEq(recCount, handler.pendingRecoveryCount() + handler.closedRecoveryCount());

        bytes32[] memory currentSigners = vault.signers();
        uint8 currentThreshold = vault.threshold();
        assertGt(currentSigners.length, 0);
        assertGt(currentThreshold, 0);
        assertLe(currentThreshold, currentSigners.length);

        for (uint256 i; i < currentSigners.length; ++i) {
            for (uint256 j; j < i; ++j) {
                assertTrue(currentSigners[i] != currentSigners[j]);
            }
        }

        // Guardian set and guardian threshold are immutable.
        bytes32[] memory currentGuardians = vault.guardians();
        assertEq(currentGuardians.length, 3);
        assertEq(vault.guardianThreshold(), 2);
        for (uint256 i; i < 3; ++i) {
            assertEq(currentGuardians[i], handler.initialGuardianHashAt(i));
        }
    }

    function _initialConfig() private view returns (PqVault.Config memory) {
        bytes32[] memory signers_ = new bytes32[](3);
        for (uint256 i; i < 3; ++i) {
            signers_[i] = keccak256(abi.encodePacked("signer-", i));
        }

        bytes32[] memory guardians_ = new bytes32[](3);
        for (uint256 i; i < 3; ++i) {
            guardians_[i] = keccak256(abi.encodePacked("guardian-", i));
        }

        address[] memory assets = new address[](2);
        assets[0] = address(0);
        assets[1] = address(usdc);

        uint256[] memory large = new uint256[](2);
        large[0] = 1 ether;
        large[1] = 10_000e6;

        uint256[] memory txLim = new uint256[](2);
        txLim[0] = 5 ether;
        txLim[1] = 50_000e6;

        uint256[] memory dailyLim = new uint256[](2);
        dailyLim[0] = 20 ether;
        dailyLim[1] = 200_000e6;

        uint256[] memory monthlyLim = new uint256[](2);
        monthlyLim[0] = 100 ether;
        monthlyLim[1] = 1_000_000e6;

        return PqVault.Config({
            signers: signers_,
            threshold: 2,
            guardians: guardians_,
            guardianThreshold: 2,
            assets: assets,
            largeThresholds: large,
            txLimits: txLim,
            dailyLimits: dailyLim,
            monthlyLimits: monthlyLim,
            feeRateBps: 10,
            feeRecipient: FEE_RECIPIENT
        });
    }
}
