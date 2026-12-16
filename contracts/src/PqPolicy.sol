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

    struct AssetPolicy {
        uint64 dailyStart;
        uint192 dailySpent;
        uint64 monthlyStart;
        uint192 monthlySpent;
        uint192 txLimit;
        bool active;
        uint192 dailyLimit;
        uint192 monthlyLimit;
    }

    /// @notice The only address allowed to reserve and release budget.
    address public immutable vault;

    mapping(address asset => AssetPolicy) private _policies;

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

        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i; i < assets_.length; ++i) {
            AssetPolicy storage p = _policies[assets_[i]];
            if (p.active) revert InvalidConfig();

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

            p.dailyStart = nowTs;
            p.monthlyStart = nowTs;
            p.txLimit = uint192(txLimit);
            p.active = true;
            p.dailyLimit = uint192(dailyLimit);
            p.monthlyLimit = uint192(monthlyLimit);
        }
    }

    /// @notice Returns whether `asset` is configured in this policy.
    function isAsset(address asset) external view returns (bool) {
        return _policies[asset].active;
    }

    /// @notice Reserves budget for a withdrawal request, or reverts with the limit it hit.
    /// @dev Called by the vault before the request exists, returning the active window start
    ///      timestamps so a future cancellation only refunds into matching open buckets.
    function reserve(address asset, uint256 amount)
        external
        onlyVault
        returns (uint64 dailyStart, uint64 monthlyStart)
    {
        AssetPolicy storage p = _policies[asset];
        uint256 txLimit = p.txLimit;
        if (!p.active) revert UnknownAsset();
        if (amount > txLimit) revert LimitExceeded(Kind.Transaction);

        dailyStart = p.dailyStart;
        uint256 dailySpent = p.dailySpent;
        if (block.timestamp >= uint256(dailyStart) + DAILY_WINDOW) {
            dailyStart = uint64(block.timestamp);
            dailySpent = 0;
        }
        uint256 newDaily = dailySpent + amount;
        if (newDaily > p.dailyLimit) revert LimitExceeded(Kind.Daily);

        monthlyStart = p.monthlyStart;
        uint256 monthlySpent = p.monthlySpent;
        if (block.timestamp >= uint256(monthlyStart) + MONTHLY_WINDOW) {
            monthlyStart = uint64(block.timestamp);
            monthlySpent = 0;
        }
        uint256 newMonthly = monthlySpent + amount;
        if (newMonthly > p.monthlyLimit) revert LimitExceeded(Kind.Monthly);

        p.dailyStart = dailyStart;
        p.dailySpent = uint192(newDaily);
        p.monthlyStart = monthlyStart;
        p.monthlySpent = uint192(newMonthly);

        emit Reserved(asset, amount, newDaily, newMonthly);
    }

    /// @notice Returns budget when a request is cancelled or expires.
    /// @dev Only refunds into a bucket if that exact window is still open and has not rolled
    ///      over, preventing stale cancellations from inflating the budget of a new window.
    function release(address asset, uint256 amount, uint64 dailyStart, uint64 monthlyStart) external onlyVault {
        AssetPolicy storage p = _policies[asset];
        if (!p.active) revert UnknownAsset();

        if (p.dailyStart == dailyStart && block.timestamp < uint256(dailyStart) + DAILY_WINDOW) {
            uint256 dailySpent = p.dailySpent;
            if (dailySpent != 0) {
                p.dailySpent = uint192(dailySpent > amount ? dailySpent - amount : 0);
            }
        }

        if (p.monthlyStart == monthlyStart && block.timestamp < uint256(monthlyStart) + MONTHLY_WINDOW) {
            uint256 monthlySpent = p.monthlySpent;
            if (monthlySpent != 0) {
                p.monthlySpent = uint192(monthlySpent > amount ? monthlySpent - amount : 0);
            }
        }

        emit Released(asset, amount);
    }

    /// @notice Configured limits for an asset.
    function limitsOf(address asset) external view returns (Limits memory) {
        AssetPolicy storage p = _policies[asset];
        if (!p.active) revert UnknownAsset();
        return Limits(p.txLimit, p.dailyLimit, p.monthlyLimit);
    }

    /// @notice Current window state for an asset.
    function spent(address asset) external view returns (Bucket memory daily, Bucket memory monthly) {
        AssetPolicy storage p = _policies[asset];
        if (!p.active) revert UnknownAsset();
        return (Bucket(p.dailyStart, p.dailySpent), Bucket(p.monthlyStart, p.monthlySpent));
    }

    /// @notice Remaining budget for an asset, after applying window rollovers as of now.
    function remaining(address asset) external view returns (uint256 daily, uint256 monthly) {
        AssetPolicy storage p = _policies[asset];
        if (!p.active) revert UnknownAsset();
        uint256 dailySpent = block.timestamp >= uint256(p.dailyStart) + DAILY_WINDOW ? 0 : p.dailySpent;
        uint256 monthlySpent = block.timestamp >= uint256(p.monthlyStart) + MONTHLY_WINDOW ? 0 : p.monthlySpent;
        uint256 dailyLimit = p.dailyLimit;
        uint256 monthlyLimit = p.monthlyLimit;
        daily = dailySpent >= dailyLimit ? 0 : dailyLimit - dailySpent;
        monthly = monthlySpent >= monthlyLimit ? 0 : monthlyLimit - monthlySpent;
    }
}
