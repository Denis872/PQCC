// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqPolicy} from "../src/PqPolicy.sol";

/// @notice The test contract plays the vault: it deploys the policy pointing at itself and
///         is therefore the only address allowed to reserve and release.
contract PqPolicyTest is Test {
    PqPolicy internal policy;
    address internal constant ETH = address(0);
    address internal constant USDC = address(0xA0b8);

    uint256 internal constant TX_LIMIT = 100 ether;
    uint256 internal constant DAILY_LIMIT = 1_000 ether;
    uint256 internal constant MONTHLY_LIMIT = 3_000 ether;

    function setUp() public {
        policy = new PqPolicy(address(this), _assets(), _tx(), _daily(), _monthly());
    }

    // ---------------------------------------------------------------- reserving

    function test_reserve_within_limits() public {
        policy.reserve(ETH, TX_LIMIT);
        (uint256 daily, uint256 monthly) = policy.remaining(ETH);
        assertEq(daily, DAILY_LIMIT - TX_LIMIT);
        assertEq(monthly, MONTHLY_LIMIT - TX_LIMIT);
    }

    function test_transaction_limit() public {
        vm.expectRevert(abi.encodeWithSelector(PqPolicy.LimitExceeded.selector, PqPolicy.Kind.Transaction));
        policy.reserve(ETH, TX_LIMIT + 1);
    }

    function test_daily_limit() public {
        for (uint256 i; i < 10; ++i) {
            policy.reserve(ETH, TX_LIMIT);
        }

        vm.expectRevert(abi.encodeWithSelector(PqPolicy.LimitExceeded.selector, PqPolicy.Kind.Daily));
        policy.reserve(ETH, 1);
    }

    function test_daily_window_rolls_over() public {
        for (uint256 i; i < 10; ++i) {
            policy.reserve(ETH, TX_LIMIT);
        }

        _warp(24 hours + 1);
        policy.reserve(ETH, TX_LIMIT);

        (uint256 daily,) = policy.remaining(ETH);
        assertEq(daily, DAILY_LIMIT - TX_LIMIT);
    }

    // ---------------------------------------------------------------- monthly

    function test_monthly_limit() public {
        // The monthly limit equals the daily one: after the daily bucket rolls, the next
        // withdrawal must hit the monthly limit instead of the daily one.
        PqPolicy p = new PqPolicy(address(this), _assets(), _tx(), _daily(), _one(DAILY_LIMIT));
        for (uint256 i; i < 10; ++i) {
            p.reserve(ETH, TX_LIMIT);
        }

        _warp(24 hours + 1);
        vm.expectRevert(abi.encodeWithSelector(PqPolicy.LimitExceeded.selector, PqPolicy.Kind.Monthly));
        p.reserve(ETH, 1);
    }

    function test_monthly_limit_over_three_days() public {
        PqPolicy p = new PqPolicy(address(this), _assets(), _tx(), _daily(), _one(3 * DAILY_LIMIT));
        for (uint256 day; day < 3; ++day) {
            for (uint256 i; i < 10; ++i) {
                p.reserve(ETH, TX_LIMIT);
            }
            _warp(24 hours + 1);
        }

        vm.expectRevert(abi.encodeWithSelector(PqPolicy.LimitExceeded.selector, PqPolicy.Kind.Monthly));
        p.reserve(ETH, 1);
    }

    function test_monthly_window_rolls_over() public {
        PqPolicy p = new PqPolicy(address(this), _assets(), _tx(), _daily(), _one(DAILY_LIMIT));
        for (uint256 i; i < 10; ++i) {
            p.reserve(ETH, TX_LIMIT);
        }

        _warp(30 days + 1);
        p.reserve(ETH, TX_LIMIT);

        (uint256 daily, uint256 monthly) = p.remaining(ETH);
        assertEq(daily, DAILY_LIMIT - TX_LIMIT);
        assertEq(monthly, DAILY_LIMIT - TX_LIMIT);
    }

    // ---------------------------------------------------------------- releasing

    function test_release_returns_budget() public {
        (uint64 dStart, uint64 mStart) = policy.reserve(ETH, TX_LIMIT);
        policy.release(ETH, TX_LIMIT, dStart, mStart);

        (uint256 daily,) = policy.remaining(ETH);
        assertEq(daily, DAILY_LIMIT);
        policy.reserve(ETH, TX_LIMIT);
    }

    function test_release_saturates_at_zero() public {
        (uint64 dStart, uint64 mStart) = policy.reserve(ETH, TX_LIMIT);
        // A cancellation after the daily window rolled over must not touch the next daily bucket.
        _warp(24 hours + 1);
        policy.release(ETH, TX_LIMIT, dStart, mStart);

        (uint256 daily, uint256 monthly) = policy.remaining(ETH);
        assertEq(daily, DAILY_LIMIT);
        assertEq(monthly, MONTHLY_LIMIT);
    }

    function test_release_does_not_inflate_new_window() public {
        // Day 0 reserve in bucket d0/m0.
        (uint64 d0, uint64 m0) = policy.reserve(ETH, TX_LIMIT);

        // Day 1: new daily bucket starts, reserve full daily limit.
        _warp(24 hours + 1);
        for (uint256 i; i < 10; ++i) {
            policy.reserve(ETH, TX_LIMIT);
        }
        (uint256 dailyBefore,) = policy.remaining(ETH);
        assertEq(dailyBefore, 0);

        // Releasing Day 0 reservation must refund monthly (same 30d window) but NOT Day 1 daily.
        policy.release(ETH, TX_LIMIT, d0, m0);
        (uint256 dailyAfter, uint256 monthlyAfter) = policy.remaining(ETH);
        assertEq(dailyAfter, 0);
        assertEq(monthlyAfter, MONTHLY_LIMIT - 10 * TX_LIMIT);

        // Month 2: releasing Month 1 reservation must NOT refund Month 2.
        _warp(30 days + 1);
        policy.reserve(ETH, TX_LIMIT);
        policy.release(ETH, TX_LIMIT, d0, m0);
        (, uint256 monthlyNew) = policy.remaining(ETH);
        assertEq(monthlyNew, MONTHLY_LIMIT - TX_LIMIT);
    }

    // ------------------------------------------------------------------ access

    function test_only_vault_reserves() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(PqPolicy.NotVault.selector);
        policy.reserve(ETH, 1 ether);
    }

    function test_only_vault_releases() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(PqPolicy.NotVault.selector);
        policy.release(ETH, 1 ether, 0, 0);
    }

    function test_unknown_asset() public {
        vm.expectRevert(PqPolicy.UnknownAsset.selector);
        policy.reserve(address(0xDEAD), 1);

        vm.expectRevert(PqPolicy.UnknownAsset.selector);
        policy.spent(address(0xDEAD));
    }

    // -------------------------------------------------------------- validation

    function test_rejects_transaction_limit_above_half_daily() public {
        uint256[] memory txLimits = new uint256[](1);
        txLimits[0] = DAILY_LIMIT / 2 + 1;
        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), _assets(), txLimits, _one(DAILY_LIMIT), _one(MONTHLY_LIMIT));
    }

    function test_rejects_daily_above_monthly() public {
        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), _assets(), _one(1), _one(DAILY_LIMIT), _one(DAILY_LIMIT - 1));
    }

    function test_rejects_zero_limits() public {
        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), _assets(), _one(0), _one(DAILY_LIMIT), _one(MONTHLY_LIMIT));
    }

    function test_rejects_length_mismatch() public {
        uint256[] memory txLimits = new uint256[](2);
        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), _assets(), txLimits, _one(DAILY_LIMIT), _one(MONTHLY_LIMIT));
    }

    function test_rejects_limits_above_uint192_max() public {
        uint256 over = uint256(type(uint192).max) + 1;
        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), _assets(), _one(1), _one(2), _one(over));

        // Passing max uint256 txLimit must revert cleanly with InvalidConfig, not panic overflow.
        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), _assets(), _one(type(uint256).max), _one(10), _one(10));
    }

    function test_rejects_duplicate_assets() public {
        address[] memory dupAssets = new address[](2);
        dupAssets[0] = ETH;
        dupAssets[1] = ETH;
        uint256[] memory txs = new uint256[](2);
        txs[0] = TX_LIMIT;
        txs[1] = TX_LIMIT;
        uint256[] memory days_ = new uint256[](2);
        days_[0] = DAILY_LIMIT;
        days_[1] = DAILY_LIMIT;
        uint256[] memory months_ = new uint256[](2);
        months_[0] = MONTHLY_LIMIT;
        months_[1] = MONTHLY_LIMIT;

        vm.expectRevert(PqPolicy.InvalidConfig.selector);
        new PqPolicy(address(this), dupAssets, txs, days_, months_);
    }

    // ---------------------------------------------------------------- helpers

    /// @dev `block.timestamp` is assumed constant across a transaction, so a second
    ///      `vm.warp(block.timestamp + ...)` is folded into the first value and does not
    ///      advance time. The cheatcode timestamp is the authoritative one.
    function _warp(uint256 seconds_) internal {
        vm.warp(vm.getBlockTimestamp() + seconds_);
    }

    /// A policy with a tight monthly limit, so the monthly rule can be isolated from the
    /// daily one.
    function _policy(uint256 monthlyLimit) internal returns (PqPolicy) {
        return new PqPolicy(address(this), _assets(), _tx(), _daily(), _one(monthlyLimit));
    }

    function _one(uint256 value) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = value;
    }

    function _assets() internal pure returns (address[] memory list) {
        list = new address[](1);
        list[0] = ETH;
    }

    function _tx() internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = TX_LIMIT;
    }

    function _daily() internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = DAILY_LIMIT;
    }

    function _monthly() internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = MONTHLY_LIMIT;
    }
}
