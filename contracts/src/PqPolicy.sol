// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PqPolicy
/// @notice Spend limits for one vault: per transaction, per 24 hours, per 30 days.
/// @dev One instance per vault, deployed by the vault itself so the address is fixed from
///      birth. Limits are immutable; the only address allowed to reserve and release
///      budget is the vault. There is no owner and no setter.
///
///      Windows are fixed buckets, not rolling ones: a bucket remembers when it started and
///      how much it has spent, and resets once the window has passed. That is cheap and
///      predictable, at the cost of a boundary effect: a client can spend the daily limit
///      at the end of one bucket and again at the start of the next. The constructor
///      refuses configurations where the per-transaction limit is more than half the daily
///      limit, which bounds that effect to twice the limit over two adjacent buckets.
contract PqPolicy {
    /// @notice Length of the short window.
    uint64 public constant DAILY_WINDOW = 24 hours;
    /// @notice Length of the long window.
    uint64 public constant MONTHLY_WINDOW = 30 days;

    struct Limits {
        uint256 txLimit;
        uint256 dailyLimit;
        uint256 monthlyLimit;
    }

    struct Bucket {
        uint64 start;
        uint192 spent;
    }

    /// @notice The only address allowed to reserve and release budget.
    address public immutable vault;

    mapping(address asset => bool) public isAsset;
    mapping(address asset => Limits) private _limits;
    mapping(address asset => Bucket) private _daily;
    mapping(address asset => Bucket) private _monthly;

    event Reserved(address indexed asset, uint256 amount, uint256 dailySpent, uint256 monthlySpent);
    event Released(address indexed asset, uint256 amount);

    error NotVault();
    error InvalidConfig();
    error UnknownAsset();
    error LimitExceeded(Kind kind);

    /// @notice Which limit was hit, so a client can tell the user what to do next.
    enum Kind {
        Transaction,
        Daily,
        Monthly
    }

    modifier onlyVault() {
        if (msg.sender != vault) revert NotVault();
        _;
    }

    /// @param vault_ the vault this policy belongs to.
    /// @param assets_ allowlisted assets, in the same order as the three limit arrays.
    constructor(
        address vault_,
        address[] memory assets_,
        uint256[] memory txLimits_,
        uint256[] memory dailyLimits_,
        uint256[] memory monthlyLimits_
    ) {
        if (vault_ == address(0)) revert InvalidConfig();
        if (assets_.length == 0) revert InvalidConfig();
        if (
            assets_.length != txLimits_.length || assets_.length != dailyLimits_.length
                || assets_.length != monthlyLimits_.length
        ) {
            revert InvalidConfig();
        }

        vault = vault_;

        for (uint256 i; i < assets_.length; ++i) {
            address asset = assets_[i];
            if (isAsset[asset]) revert InvalidConfig();

            uint256 txLimit = txLimits_[i];
            uint256 dailyLimit = dailyLimits_[i];
            uint256 monthlyLimit = monthlyLimits_[i];

            // Reject configurations that cannot protect: a per-transaction limit above half
            // the daily one turns the daily window into a formality. Also bound monthlyLimit
            // to uint192 so Bucket.spent never truncates or overflows on addition.
            if (txLimit == 0 || dailyLimit == 0 || monthlyLimit == 0) revert InvalidConfig();
            if (monthlyLimit > type(uint192).max) revert InvalidConfig();
            if (dailyLimit > monthlyLimit) revert InvalidConfig();
            if (txLimit > dailyLimit / 2) revert InvalidConfig();

            isAsset[asset] = true;
            _limits[asset] = Limits(txLimit, dailyLimit, monthlyLimit);
            _daily[asset].start = uint64(block.timestamp);
            _monthly[asset].start = uint64(block.timestamp);
        }
    }

    /// @notice Reserves budget for a withdrawal request, or reverts with the limit it hit.
    /// @dev Called by the vault before the request exists, returning the active window start
    ///      timestamps so a future cancellation only refunds into matching open buckets.
    function reserve(address asset, uint256 amount)
        external
        onlyVault
        returns (uint64 dailyStart, uint64 monthlyStart)
    {
        Limits memory limits = _limitsFor(asset);
        if (amount > limits.txLimit) revert LimitExceeded(Kind.Transaction);

        _rollDaily(asset);
        _rollMonthly(asset);

        Bucket storage daily = _daily[asset];
        Bucket storage monthly = _monthly[asset];

        if (daily.spent + amount > limits.dailyLimit) revert LimitExceeded(Kind.Daily);
        if (monthly.spent + amount > limits.monthlyLimit) revert LimitExceeded(Kind.Monthly);

        daily.spent = uint192(daily.spent + amount);
        monthly.spent = uint192(monthly.spent + amount);

        emit Reserved(asset, amount, daily.spent, monthly.spent);
        return (daily.start, monthly.start);
    }

    /// @notice Returns budget when a request is cancelled or expires.
    /// @dev Only refunds into a bucket if that exact window is still open and has not rolled
    ///      over, preventing stale cancellations from inflating the budget of a new window.
    function release(address asset, uint256 amount, uint64 dailyStart, uint64 monthlyStart) external onlyVault {
        _limitsFor(asset);

        Bucket storage daily = _daily[asset];
        if (daily.start == dailyStart && block.timestamp < uint256(dailyStart) + DAILY_WINDOW) {
            uint256 dailySpent = daily.spent;
            daily.spent = uint192(dailySpent > amount ? dailySpent - amount : 0);
        }

        Bucket storage monthly = _monthly[asset];
        if (monthly.start == monthlyStart && block.timestamp < uint256(monthlyStart) + MONTHLY_WINDOW) {
            uint256 monthlySpent = monthly.spent;
            monthly.spent = uint192(monthlySpent > amount ? monthlySpent - amount : 0);
        }

        emit Released(asset, amount);
    }

    /// @notice Configured limits for an asset.
    function limitsOf(address asset) external view returns (Limits memory) {
        return _limitsFor(asset);
    }

    /// @notice Current window state for an asset.
    function spent(address asset) external view returns (Bucket memory daily, Bucket memory monthly) {
        return (_daily[asset], _monthly[asset]);
    }

    /// @notice Remaining budget for an asset, after applying window rollovers as of now.
    function remaining(address asset) external view returns (uint256 daily, uint256 monthly) {
        Limits memory limits = _limitsFor(asset);
        uint256 dailySpent = _projected(asset, true);
        uint256 monthlySpent = _projected(asset, false);
        daily = dailySpent >= limits.dailyLimit ? 0 : limits.dailyLimit - dailySpent;
        monthly = monthlySpent >= limits.monthlyLimit ? 0 : limits.monthlyLimit - monthlySpent;
    }

    function _limitsFor(address asset) private view returns (Limits memory) {
        if (!isAsset[asset]) revert UnknownAsset();
        return _limits[asset];
    }

    /// @dev Two explicit functions instead of one that returns a storage pointer: returning
    ///      a pointer selected by a ternary let the reset write land in a copy, so the
    ///      counter never reset. Tests caught it; the comment is here so nobody puts the
    ///      clever version back.
    function _rollDaily(address asset) private {
        Bucket storage bucket = _daily[asset];
        if (block.timestamp >= uint256(bucket.start) + DAILY_WINDOW) {
            bucket.start = uint64(block.timestamp);
            bucket.spent = 0;
        }
    }

    function _rollMonthly(address asset) private {
        Bucket storage bucket = _monthly[asset];
        if (block.timestamp >= uint256(bucket.start) + MONTHLY_WINDOW) {
            bucket.start = uint64(block.timestamp);
            bucket.spent = 0;
        }
    }

    function _projected(address asset, bool daily) private view returns (uint256) {
        Bucket storage bucket = daily ? _daily[asset] : _monthly[asset];
        uint64 window = daily ? DAILY_WINDOW : MONTHLY_WINDOW;
        if (block.timestamp >= uint256(bucket.start) + window) return 0;
        return bucket.spent;
    }
}
