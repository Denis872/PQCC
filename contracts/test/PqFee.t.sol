// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqFee} from "../src/PqFee.sol";
import {PqVault} from "../src/PqVault.sol";
import {PqVaultFactory} from "../src/PqVaultFactory.sol";
import {MockERC20, MockVerifier} from "./mocks/Mocks.sol";

/// @notice Fee recipient that rejects ETH until toggled on, proving fees cannot block withdrawals.
contract ToggleableFeeRecipient {
    bool public acceptEth;

    function setAccept(bool accept_) external {
        acceptEth = accept_;
    }

    receive() external payable {
        require(acceptEth, "rejected");
    }
}

/// @notice Minimal ERC-20 that returns false when transferring to a blocked recipient.
contract BlockableERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    address public blocked;

    function setBlocked(address who) external {
        blocked = who;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (to == blocked) return false;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        if (to == blocked) return false;
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract PqFeeTest is Test {
    address internal constant ETH = address(0);
    address internal constant RECIPIENT = address(0xBEEF);
    address internal constant FEE_RECIPIENT = address(0xFEE1);

    MockVerifier internal verifier;
    MockERC20 internal usdc;
    PqVaultFactory internal factory;

    bytes internal pkA = abi.encodePacked("key-a");
    bytes internal pkB = abi.encodePacked("key-b");
    bytes internal pkC = abi.encodePacked("key-c");
    bytes internal pkG1 = abi.encodePacked("guardian-1");
    bytes internal pkG2 = abi.encodePacked("guardian-2");
    bytes internal pkG3 = abi.encodePacked("guardian-3");

    function setUp() public {
        vm.deal(address(this), 10_000 ether);
        verifier = new MockVerifier(44);
        usdc = new MockERC20();
        usdc.mint(address(this), 10_000_000e6);
        factory = new PqVaultFactory(address(verifier), address(new MockVerifier(65)), address(new MockVerifier(87)));
    }

    // -------------------------------------------------------------- direct PqFee

    function test_one_year_at_10_bps() public {
        PqFee fee = new PqFee(address(this), 10, FEE_RECIPIENT, _twoAssets());
        vm.warp(vm.getBlockTimestamp() + 365 days);

        assertApproxEqAbs(fee.pending(ETH, 1_000 ether), 1 ether, 1);
        assertApproxEqAbs(fee.pending(address(usdc), 1_000_000e6), 1_000e6, 1);

        fee.consume(ETH, 1_000 ether);
        assertEq(fee.accruedOf(ETH), 0);
    }

    function test_empty_balance_and_accrued_does_not_revert() public {
        PqFee fee = new PqFee(address(this), 10, FEE_RECIPIENT, _twoAssets());
        vm.warp(vm.getBlockTimestamp() + 365 days);
        fee.accrue(ETH, 1_000 ether);
        assertEq(fee.accruedOf(ETH), 1 ether);

        // Settling when remaining balance is zero must not revert and clears the ledger.
        fee.consume(ETH, 0);
        assertEq(fee.accruedOf(ETH), 0);

        // Settling when balance is smaller than accrued caps at balance without reverting.
        vm.warp(vm.getBlockTimestamp() + 365 days);
        fee.accrue(ETH, 1_000 ether);
        fee.consume(ETH, 0.25 ether);
        assertEq(fee.accruedOf(ETH), 0);
    }

    function test_rejects_fee_rate_above_25_bps() public {
        vm.expectRevert(PqFee.FeeRateTooHigh.selector);
        new PqFee(address(this), 26, FEE_RECIPIENT, _twoAssets());

        vm.expectRevert(PqVaultFactory.InvalidFeeRate.selector);
        factory.createVault(44, bytes32(uint256(1)), _config(26, FEE_RECIPIENT));
    }

    function test_rejects_zero_recipient_when_rate_nonzero() public {
        vm.expectRevert(PqFee.InvalidConfig.selector);
        new PqFee(address(this), 1, address(0), _twoAssets());
    }

    function test_rejects_vault_as_fee_recipient_when_rate_nonzero() public {
        vm.expectRevert(PqFee.InvalidConfig.selector);
        new PqFee(address(this), 10, address(this), _twoAssets());

        // Direct vault construction also rejects self as feeRecipient.
        vm.expectRevert(PqFee.InvalidConfig.selector);
        new PqVault(address(verifier), _config(10, vm.computeCreateAddress(address(this), vm.getNonce(address(this)))));
    }

    function test_only_vault_can_accrue_or_consume() public {
        PqFee fee = new PqFee(address(this), 10, FEE_RECIPIENT, _twoAssets());
        vm.prank(address(0xDEAD));
        vm.expectRevert(PqFee.NotVault.selector);
        fee.accrue(ETH, 1 ether);

        vm.prank(address(0xDEAD));
        vm.expectRevert(PqFee.NotVault.selector);
        fee.consume(ETH, 1 ether);
    }

    function test_muldiv_handles_extreme_balances_without_overflow() public {
        PqFee fee = new PqFee(address(this), 25, FEE_RECIPIENT, _twoAssets());
        vm.warp(vm.getBlockTimestamp() + 365 days);

        // 1e70 exceeds 2^232 and would overflow naive (balance * rate * elapsed).
        uint256 hugeBalance = 1e70;
        uint256 due = fee.pending(address(usdc), hugeBalance);
        assertApproxEqAbs(due, (hugeBalance * 25) / 10_000, 1);

        fee.consume(address(usdc), hugeBalance);
        assertEq(fee.accruedOf(address(usdc)), 0);

        // Also test max uint256 over 500 years: saturates cleanly without reverting.
        vm.warp(vm.getBlockTimestamp() + 500 * 365 days);
        assertEq(fee.pending(address(usdc), type(uint256).max), type(uint256).max);
        fee.consume(address(usdc), type(uint256).max);
        assertEq(fee.accruedOf(address(usdc)), 0);
    }

    function test_rejects_duplicate_assets() public {
        address[] memory dup = new address[](2);
        dup[0] = ETH;
        dup[1] = ETH;
        vm.expectRevert(PqFee.InvalidConfig.selector);
        new PqFee(address(this), 10, FEE_RECIPIENT, dup);
    }

    // --------------------------------------------------------- vault integration

    function test_vault_collects_10_bps_fee_on_eth_and_usdc_withdrawal() public {
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(1)), _config(10, FEE_RECIPIENT)));
        usdc.approve(address(vault), type(uint256).max);

        vault.deposit{value: 1_000 ether}();
        vault.depositToken(address(usdc), 1_000_000e6);

        vm.warp(vm.getBlockTimestamp() + 365 days);

        uint256 ethId = _request(vault, ETH, RECIPIENT, 10 ether, uint64(vm.getBlockTimestamp() + 10 days));
        uint256 usdcId = _request(vault, address(usdc), RECIPIENT, 10_000e6, uint64(vm.getBlockTimestamp() + 10 days));

        _execute(vault, ethId);
        _execute(vault, usdcId);

        assertEq(RECIPIENT.balance, 10 ether);
        assertEq(usdc.balanceOf(RECIPIENT), 10_000e6);
        assertApproxEqAbs(FEE_RECIPIENT.balance, 1 ether, 1);
        assertApproxEqAbs(usdc.balanceOf(FEE_RECIPIENT), 1_000e6, 1);
        assertEq(vault.balanceOf(ETH), address(vault).balance);
        assertEq(vault.balanceOf(address(usdc)), usdc.balanceOf(address(vault)));
    }

    function test_vault_multiple_deposits_accrue_pro_rata() public {
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(2)), _config(10, FEE_RECIPIENT)));
        vault.deposit{value: 100 ether}();

        vm.warp(vm.getBlockTimestamp() + 182 days);
        vault.deposit{value: 100 ether}();

        vm.warp(vm.getBlockTimestamp() + 183 days);
        uint256 expected = (100 ether * uint256(10) * 182 days) / (10_000 * 365 days)
            + (200 ether * uint256(10) * 183 days) / (10_000 * 365 days);

        uint256 id = _request(vault, ETH, RECIPIENT, 1 ether, uint64(vm.getBlockTimestamp() + 7 days));
        uint256 feeBefore = FEE_RECIPIENT.balance;
        _execute(vault, id);

        assertEq(FEE_RECIPIENT.balance - feeBefore, expected);
    }

    function test_vault_zero_balance_idle_time_does_not_charge_new_deposit() public {
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(3)), _config(25, FEE_RECIPIENT)));
        vm.warp(vm.getBlockTimestamp() + 5 * 365 days);

        vault.deposit{value: 100 ether}();
        uint256 id = _request(vault, ETH, RECIPIENT, 10 ether, uint64(vm.getBlockTimestamp() + 7 days));
        uint256 feeBefore = FEE_RECIPIENT.balance;
        _execute(vault, id);

        assertEq(FEE_RECIPIENT.balance, feeBefore);
        assertEq(vault.balanceOf(ETH), 90 ether);
    }

    function test_vault_full_balance_withdrawal_deducts_fee_without_revert() public {
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(4)), _config(10, FEE_RECIPIENT)));
        vault.deposit{value: 100 ether}();

        vm.warp(vm.getBlockTimestamp() + 365 days);
        uint256 id = _request(vault, ETH, RECIPIENT, 100 ether, uint64(vm.getBlockTimestamp() + 10 days));
        vm.warp(vm.getBlockTimestamp() + 48 hours + 1);

        uint256 recipientBefore = RECIPIENT.balance;
        uint256 feeBefore = FEE_RECIPIENT.balance;
        uint256 expectedFee = vault.fee().pending(ETH, 100 ether);
        vm.expectEmit(true, false, false, true, address(vault));
        emit PqVault.WithdrawalExecuted(id, 100 ether - expectedFee, expectedFee);
        _execute(vault, id);

        uint256 charged = FEE_RECIPIENT.balance - feeBefore;
        uint256 received = RECIPIENT.balance - recipientBefore;
        assertEq(charged + received, 100 ether);
        assertGt(charged, 0.1 ether);
        assertEq(vault.balanceOf(ETH), 0);
        assertEq(address(vault).balance, 0);
    }

    function test_vault_over_accrued_fee_caps_at_balance_and_executes() public {
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(5)), _config(25, FEE_RECIPIENT)));
        vault.deposit{value: 10 ether}();

        // 405 years at 25 bps exceeds 100% of principal.
        vm.warp(vm.getBlockTimestamp() + 405 * 365 days);
        uint256 id = _request(vault, ETH, RECIPIENT, 5 ether, uint64(vm.getBlockTimestamp() + 10 days));
        vm.warp(vm.getBlockTimestamp() + 48 hours + 1);

        uint256 recipientBefore = RECIPIENT.balance;
        uint256 feeBefore = FEE_RECIPIENT.balance;
        vm.expectEmit(true, false, false, true, address(vault));
        emit PqVault.WithdrawalExecuted(id, 0, 10 ether);
        _execute(vault, id);

        assertEq(RECIPIENT.balance - recipientBefore, 0);
        assertEq(FEE_RECIPIENT.balance - feeBefore, 10 ether);
        assertEq(vault.balanceOf(ETH), 0);
        assertEq(address(vault).balance, 0);
    }

    function test_vault_broken_eth_fee_recipient_defers_without_blocking_withdrawal() public {
        ToggleableFeeRecipient broken = new ToggleableFeeRecipient();
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(6)), _config(10, address(broken))));
        vault.deposit{value: 100 ether}();

        vm.warp(vm.getBlockTimestamp() + 365 days);
        uint256 id = _request(vault, ETH, RECIPIENT, 1 ether, uint64(vm.getBlockTimestamp() + 10 days));

        uint256 recipientBefore = RECIPIENT.balance;
        _execute(vault, id);

        assertEq(RECIPIENT.balance - recipientBefore, 1 ether);
        assertApproxEqAbs(vault.claimableFee(ETH), 0.1 ether, 1);
        assertEq(address(vault).balance, vault.balanceOf(ETH) + vault.claimableFee(ETH));

        broken.setAccept(true);
        uint256 expectedClaim = vault.claimableFee(ETH);
        vault.claimFee(ETH);
        assertEq(address(broken).balance, expectedClaim);
        assertEq(vault.claimableFee(ETH), 0);
        assertEq(address(vault).balance, vault.balanceOf(ETH));
    }

    function test_vault_blocked_token_fee_recipient_defers_without_blocking_withdrawal() public {
        BlockableERC20 token = new BlockableERC20();
        token.mint(address(this), 1_000_000e6);
        token.setBlocked(FEE_RECIPIENT);

        PqVault.Config memory cfg = _configForAssets(_ethAndToken(address(token)), 10, FEE_RECIPIENT);
        PqVault vault = PqVault(factory.createVault(44, bytes32(uint256(7)), cfg));
        token.approve(address(vault), type(uint256).max);
        vault.depositToken(address(token), 100_000e6);

        vm.warp(vm.getBlockTimestamp() + 365 days);
        uint256 id = _request(vault, address(token), RECIPIENT, 1_000e6, uint64(vm.getBlockTimestamp() + 10 days));
        _execute(vault, id);

        assertEq(token.balanceOf(RECIPIENT), 1_000e6);
        assertApproxEqAbs(vault.claimableFee(address(token)), 100e6, 1);

        token.setBlocked(address(0));
        uint256 expectedClaim = vault.claimableFee(address(token));
        vault.claimFee(address(token));
        assertEq(token.balanceOf(FEE_RECIPIENT), expectedClaim);
        assertEq(vault.claimableFee(address(token)), 0);
    }

    // ----------------------------------------------------------------- helpers

    function _request(PqVault vault, address asset, address to, uint256 amount, uint64 deadline)
        private
        returns (uint256)
    {
        bytes32 digest = vault.requestDigest(vault.requestCount(), asset, to, amount, deadline);
        return vault.requestWithdrawal(asset, to, amount, deadline, pkA, abi.encodePacked(digest));
    }

    function _execute(PqVault vault, uint256 id) private {
        bytes32 digest = vault.digestFor(id);
        bytes[] memory pks = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        pks[0] = pkA;
        pks[1] = pkB;
        sigs[0] = abi.encodePacked(digest);
        sigs[1] = abi.encodePacked(digest);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function _twoAssets() private view returns (address[] memory list) {
        list = new address[](2);
        list[0] = ETH;
        list[1] = address(usdc);
    }

    function _ethAndToken(address token) private pure returns (address[] memory list) {
        list = new address[](2);
        list[0] = ETH;
        list[1] = token;
    }

    function _config(uint16 rateBps, address feeRecipient_) private view returns (PqVault.Config memory) {
        return _configForAssets(_twoAssets(), rateBps, feeRecipient_);
    }

    function _configForAssets(address[] memory assets, uint16 rateBps, address feeRecipient_)
        private
        view
        returns (PqVault.Config memory)
    {
        bytes32[] memory signers_ = new bytes32[](3);
        signers_[0] = keccak256(pkA);
        signers_[1] = keccak256(pkB);
        signers_[2] = keccak256(pkC);

        bytes32[] memory guardians_ = new bytes32[](3);
        guardians_[0] = keccak256(pkG1);
        guardians_[1] = keccak256(pkG2);
        guardians_[2] = keccak256(pkG3);

        uint256[] memory large = new uint256[](2);
        large[0] = 20 ether;
        large[1] = 200_000e6;

        uint256[] memory txLim = new uint256[](2);
        txLim[0] = 500 ether;
        txLim[1] = 5_000_000e6;

        uint256[] memory dailyLim = new uint256[](2);
        dailyLim[0] = 1_000 ether;
        dailyLim[1] = 10_000_000e6;

        uint256[] memory monthlyLim = new uint256[](2);
        monthlyLim[0] = 3_000 ether;
        monthlyLim[1] = 30_000_000e6;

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
            feeRateBps: rateBps,
            feeRecipient: feeRecipient_
        });
    }
}
