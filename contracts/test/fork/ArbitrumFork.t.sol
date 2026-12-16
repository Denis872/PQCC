// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {PqVault} from "../../src/PqVault.sol";
import {PqVaultFactory} from "../../src/PqVaultFactory.sol";
import {PqFee} from "../../src/PqFee.sol";
import {PqPolicy} from "../../src/PqPolicy.sol";
import {MockVerifier} from "../mocks/Mocks.sol";

interface IArbitrumERC20 {
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function balanceOf(address account) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function transfer(address to, uint256 value) external returns (bool);
}

interface ICircleUSDC is IArbitrumERC20 {
    function blacklister() external view returns (address);
    function isBlacklisted(address account) external view returns (bool);
    function blacklist(address account) external;
    function unBlacklist(address account) external;
}

interface ISafe141 {
    function nonce() external view returns (uint256);
    function isOwner(address owner) external view returns (bool);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool success);
    function setup(
        address[] calldata _owners,
        uint256 _threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
}

interface ISafeProxyFactory141 {
    function createProxyWithNonce(address _singleton, bytes memory initializer, uint256 saltNonce)
        external
        returns (address proxy);
}

/// @notice Integration tests against a live Arbitrum One fork (Circle USDC, ARB, and Safe v1.4.1).
/// @dev Skips cleanly when `ARBITRUM_ONE_RPC_URL` is unset so offline `forge test` runs in `pr.yml`
///      never depend on external RPC availability.
contract ArbitrumForkTest is Test {
    address internal constant ETH = address(0);
    address internal constant USDC_ADDR = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831;
    address internal constant ARB_ADDR = 0x912CE59144191C1204E64559FE8253a0e49E6548;

    address internal constant SAFE_SINGLETON_141 = 0x41675C099F32341bf84BFc5382aF534df5C7461a;
    address internal constant SAFE_FACTORY_141 = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address internal constant SAFE_FALLBACK_141 = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    address internal constant RECIPIENT = address(0xBEEF);
    address internal constant BLOCKED_RECIPIENT = address(0xBADC0DE);
    address internal constant FEE_RECIPIENT = address(0xFEE1);

    uint256 internal constant ETH_LARGE = 2 ether;
    uint256 internal constant USDC_LARGE = 100_000e6;
    uint256 internal constant ARB_LARGE = 50_000e18;

    ICircleUSDC internal constant usdc = ICircleUSDC(USDC_ADDR);
    IArbitrumERC20 internal constant arb = IArbitrumERC20(ARB_ADDR);

    MockVerifier internal verifier;
    PqVaultFactory internal factory;
    PqVault internal vault;

    bytes internal pkA = abi.encodePacked("fork-signer-a");
    bytes internal pkB = abi.encodePacked("fork-signer-b");
    bytes internal pkC = abi.encodePacked("fork-signer-c");
    bytes internal pkG1 = abi.encodePacked("fork-guardian-1");
    bytes internal pkG2 = abi.encodePacked("fork-guardian-2");
    bytes internal pkG3 = abi.encodePacked("fork-guardian-3");

    receive() external payable {}

    function setUp() public {
        string memory rpcUrl = vm.envOr("ARBITRUM_ONE_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true, "ARBITRUM_ONE_RPC_URL not set");
            return;
        }

        uint256 forkBlock = vm.envOr("ARBITRUM_FORK_BLOCK", uint256(0));
        if (forkBlock > 0) {
            vm.createSelectFork(rpcUrl, forkBlock);
        } else {
            vm.createSelectFork(rpcUrl);
        }

        assertEq(block.chainid, 42161);
        assertEq(usdc.decimals(), 6);
        assertEq(arb.decimals(), 18);

        verifier = new MockVerifier(44);
        factory = new PqVaultFactory(address(verifier), address(new MockVerifier(65)), address(new MockVerifier(87)));
        vault = PqVault(factory.createVault(44, bytes32(uint256(1)), _defaultConfig(10, FEE_RECIPIENT)));

        vm.deal(address(this), 20 ether);
        deal(USDC_ADDR, address(this), 1_000_000e6);
        deal(ARB_ADDR, address(this), 1_000_000e18);

        assertTrue(usdc.approve(address(vault), type(uint256).max));
        assertTrue(arb.approve(address(vault), type(uint256).max));
    }

    function test_fork_deposit_and_withdraw_real_usdc_and_arb_with_fee() public {
        vault.deposit{value: 5 ether}();
        vault.depositToken(USDC_ADDR, 100_000e6);
        vault.depositToken(ARB_ADDR, 100_000e18);

        assertEq(vault.balanceOf(USDC_ADDR), 100_000e6);
        assertEq(usdc.balanceOf(address(vault)), 100_000e6);
        assertEq(vault.balanceOf(ARB_ADDR), 100_000e18);
        assertEq(arb.balanceOf(address(vault)), 100_000e18);

        vm.warp(vm.getBlockTimestamp() + 365 days);

        uint64 deadline = uint64(vm.getBlockTimestamp() + 10 days);
        uint256 usdcId = _request(USDC_ADDR, RECIPIENT, 10_000e6, deadline);
        uint256 arbId = _request(ARB_ADDR, RECIPIENT, 10_000e18, deadline);

        _executeWithdraw(usdcId);
        _executeWithdraw(arbId);

        assertEq(usdc.balanceOf(RECIPIENT), 10_000e6);
        assertEq(arb.balanceOf(RECIPIENT), 10_000e18);
        // 10 bps pro-rata over 1 year = 0.1% of 100k = 100 USDC / 100 ARB (within 1 wei rounding).
        assertApproxEqAbs(usdc.balanceOf(FEE_RECIPIENT), 100e6, 1);
        assertApproxEqAbs(arb.balanceOf(FEE_RECIPIENT), 100e18, 1);
        assertEq(usdc.balanceOf(address(vault)), vault.balanceOf(USDC_ADDR));
        assertEq(arb.balanceOf(address(vault)), vault.balanceOf(ARB_ADDR));
    }

    function test_fork_large_arb_withdrawal_timelock_and_guardian_cancel() public {
        vault.depositToken(ARB_ADDR, 200_000e18);
        (uint256 dailyBefore,) = vault.policy().remaining(ARB_ADDR);

        uint64 deadline = uint64(vm.getBlockTimestamp() + 10 days);
        uint256 largeAmount = 80_000e18; // > ARB_LARGE (50_000 ARB)
        uint256 id = _request(ARB_ADDR, RECIPIENT, largeAmount, deadline);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vm.expectRevert(PqVault.NotYetExecutable.selector);
        vault.executeWithdrawal(id, pks, sigs);

        // Guardians cancel and return policy budget into the still-open bucket.
        (bytes[] memory gPks, bytes[] memory gSigs) = _pair(pkG1, pkG2, vault.cancelDigest(id));
        vault.cancelWithdrawal(id, gPks, gSigs);

        (uint256 dailyRestored,) = vault.policy().remaining(ARB_ADDR);
        assertEq(dailyRestored, dailyBefore);
        assertEq(arb.balanceOf(RECIPIENT), 0);

        // Re-issue, wait out 48h timelock, and settle.
        uint256 secondId = _request(ARB_ADDR, RECIPIENT, largeAmount, deadline);
        vm.warp(vm.getBlockTimestamp() + vault.TIMELOCK());
        _executeWithdraw(secondId);

        assertEq(arb.balanceOf(RECIPIENT), largeAmount);
        assertEq(arb.balanceOf(address(vault)), vault.balanceOf(ARB_ADDR));
    }

    function test_fork_usdc_fee_recipient_blacklisted_defers_without_blocking_client() public {
        vault.depositToken(USDC_ADDR, 100_000e6);
        vm.warp(vm.getBlockTimestamp() + 365 days);

        address blacklister = usdc.blacklister();
        vm.prank(blacklister);
        usdc.blacklist(FEE_RECIPIENT);
        assertTrue(usdc.isBlacklisted(FEE_RECIPIENT));

        uint64 deadline = uint64(vm.getBlockTimestamp() + 10 days);
        uint256 id = _request(USDC_ADDR, RECIPIENT, 10_000e6, deadline);
        _executeWithdraw(id);

        // Client exit succeeds; fee is deferred safely into claimableFee.
        assertEq(usdc.balanceOf(RECIPIENT), 10_000e6);
        assertApproxEqAbs(vault.claimableFee(USDC_ADDR), 100e6, 1);
        assertEq(usdc.balanceOf(FEE_RECIPIENT), 0);
        assertEq(usdc.balanceOf(address(vault)), vault.balanceOf(USDC_ADDR) + vault.claimableFee(USDC_ADDR));

        // Once unblacklisted, deferred fee can be claimed permissionlessly.
        vm.prank(blacklister);
        usdc.unBlacklist(FEE_RECIPIENT);
        vault.claimFee(USDC_ADDR);

        assertEq(vault.claimableFee(USDC_ADDR), 0);
        assertApproxEqAbs(usdc.balanceOf(FEE_RECIPIENT), 100e6, 1);
        assertEq(usdc.balanceOf(address(vault)), vault.balanceOf(USDC_ADDR));
    }

    function test_fork_usdc_recipient_blacklisted_reverts_and_expire_releases_policy() public {
        vault.depositToken(USDC_ADDR, 100_000e6);
        (uint256 dailyBefore,) = vault.policy().remaining(USDC_ADDR);

        uint64 deadline = uint64(vm.getBlockTimestamp() + 7 days);
        uint256 blockedAmount = 50_000e6;
        uint256 id = _request(USDC_ADDR, BLOCKED_RECIPIENT, blockedAmount, deadline);

        vm.prank(usdc.blacklister());
        usdc.blacklist(BLOCKED_RECIPIENT);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vm.expectRevert(PqVault.TransferFailed.selector);
        vault.executeWithdrawal(id, pks, sigs);
        assertEq(vault.balanceOf(USDC_ADDR), 100_000e6);

        // After deadline, anyone releases the stuck policy budget without guardian quorum (F-04).
        vm.warp(deadline);
        vault.expireWithdrawal(id);

        (uint256 dailyReset,) = vault.policy().remaining(USDC_ADDR);
        assertEq(dailyReset, dailyBefore);

        uint64 cleanDeadline = uint64(vm.getBlockTimestamp() + 7 days);
        uint256 cleanId = _request(USDC_ADDR, RECIPIENT, blockedAmount, cleanDeadline);
        _executeWithdraw(cleanId);
        assertEq(usdc.balanceOf(RECIPIENT), blockedAmount);
    }

    function test_fork_vault_blacklisted_isolates_usdc_while_eth_and_arb_exit() public {
        vault.deposit{value: 4 ether}();
        vault.depositToken(USDC_ADDR, 50_000e6);
        vault.depositToken(ARB_ADDR, 50_000e18);

        vm.prank(usdc.blacklister());
        usdc.blacklist(address(vault));

        uint64 deadline = uint64(vm.getBlockTimestamp() + 7 days);
        uint256 usdcId = _request(USDC_ADDR, RECIPIENT, 1_000e6, deadline);
        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(usdcId));
        vm.expectRevert(PqVault.TransferFailed.selector);
        vault.executeWithdrawal(usdcId, pks, sigs);

        // ETH and ARB remain unaffected when Circle freezes the vault on USDC (Threat Model A-3).
        uint256 ethBefore = RECIPIENT.balance;
        uint256 ethId = _request(ETH, RECIPIENT, 1 ether, deadline);
        _executeWithdraw(ethId);
        assertEq(RECIPIENT.balance - ethBefore, 1 ether);

        uint256 arbId = _request(ARB_ADDR, RECIPIENT, 5_000e18, deadline);
        _executeWithdraw(arbId);
        assertEq(arb.balanceOf(RECIPIENT), 5_000e18);
    }

    function test_fork_real_safe_1_4_1_owned_by_vault_spends_real_usdc() public {
        address[] memory owners = new address[](1);
        owners[0] = address(vault);
        bytes memory initializer = abi.encodeCall(
            ISafe141.setup, (owners, 1, address(0), "", SAFE_FALLBACK_141, address(0), 0, payable(address(0)))
        );
        ISafe141 safe =
            ISafe141(ISafeProxyFactory141(SAFE_FACTORY_141).createProxyWithNonce(SAFE_SINGLETON_141, initializer, 777));
        assertTrue(safe.isOwner(address(vault)));

        deal(USDC_ADDR, address(safe), 5_000e6);

        bytes memory callData = abi.encodeCall(IArbitrumERC20.transfer, (RECIPIENT, 1_250e6));
        bytes32 safeTxHash =
            safe.getTransactionHash(USDC_ADDR, 0, callData, 0, 0, 0, 0, address(0), address(0), safe.nonce());

        bytes32 digest = vault.erc1271Digest(safeTxHash);
        bytes memory vaultSig = _encodeErc1271Pair(pkA, pkB, digest);
        bytes memory packedSafeSig = abi.encodePacked(
            bytes32(uint256(uint160(address(vault)))),
            bytes32(uint256(65)),
            uint8(0),
            uint256(vaultSig.length),
            vaultSig
        );

        bool ok =
            safe.execTransaction(USDC_ADDR, 0, callData, 0, 0, 0, 0, address(0), payable(address(0)), packedSafeSig);
        assertTrue(ok);
        assertEq(usdc.balanceOf(RECIPIENT), 1_250e6);
        assertEq(usdc.balanceOf(address(safe)), 3_750e6);
        assertEq(safe.nonce(), 1);
    }

    // ----------------------------------------------------------------- helpers

    function _request(address asset, address to, uint256 amount, uint64 deadline) internal returns (uint256) {
        bytes32 reqDigest = vault.requestDigest(vault.requestCount(), asset, to, amount, deadline);
        return vault.requestWithdrawal(asset, to, amount, deadline, pkA, abi.encodePacked(reqDigest));
    }

    function _executeWithdraw(uint256 id) internal {
        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);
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

    function _encodeErc1271Pair(bytes memory first, bytes memory second, bytes32 digest)
        internal
        pure
        returns (bytes memory)
    {
        (bytes[] memory pks, bytes[] memory sigs) = _pair(first, second, digest);
        return abi.encode(pks, sigs);
    }

    function _defaultConfig(uint16 feeRateBps, address feeRecipient) internal view returns (PqVault.Config memory) {
        bytes32[] memory signers_ = new bytes32[](3);
        signers_[0] = keccak256(pkA);
        signers_[1] = keccak256(pkB);
        signers_[2] = keccak256(pkC);

        bytes32[] memory guardians_ = new bytes32[](3);
        guardians_[0] = keccak256(pkG1);
        guardians_[1] = keccak256(pkG2);
        guardians_[2] = keccak256(pkG3);

        address[] memory assets = new address[](3);
        assets[0] = ETH;
        assets[1] = USDC_ADDR;
        assets[2] = ARB_ADDR;

        uint256[] memory large = new uint256[](3);
        large[0] = ETH_LARGE;
        large[1] = USDC_LARGE;
        large[2] = ARB_LARGE;

        uint256[] memory txL = new uint256[](3);
        txL[0] = 5 ether;
        txL[1] = 200_000e6;
        txL[2] = 100_000e18;

        uint256[] memory dailyL = new uint256[](3);
        dailyL[0] = 10 ether;
        dailyL[1] = 400_000e6;
        dailyL[2] = 200_000e18;

        uint256[] memory monthlyL = new uint256[](3);
        monthlyL[0] = 50 ether;
        monthlyL[1] = 1_200_000e6;
        monthlyL[2] = 600_000e18;

        return PqVault.Config({
            signers: signers_,
            threshold: 2,
            guardians: guardians_,
            guardianThreshold: 2,
            assets: assets,
            largeThresholds: large,
            txLimits: txL,
            dailyLimits: dailyL,
            monthlyLimits: monthlyL,
            feeRateBps: feeRateBps,
            feeRecipient: feeRecipient
        });
    }
}
