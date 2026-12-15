// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PqFee
/// @notice Pro-rata custody fee accrual for one vault, settled only upon withdrawal.
/// @dev Deployed by `PqVault` so the vault address, annual rate (0..25 bps) and recipient
///      are immutable from birth. There is no owner, no keeper and no way to block a
///      withdrawal when accrued fees exceed the remaining balance.
contract PqFee {
    /// @notice Maximum annual rate allowed by ADR-0009 (0.25% = 25 bps).
    uint16 public constant MAX_FEE_RATE_BPS = 25;

    /// @notice Annual denominator for pro-rata accrual.
    uint256 public constant YEAR = 365 days;

    uint256 private constant BPS_DENOMINATOR = 10_000;
    uint256 private constant ACCRUAL_DENOM = BPS_DENOMINATOR * YEAR;
    // Exact decomposition of 2^256 = Q_BASE * ACCRUAL_DENOM + R_BASE for overflow-free 512-bit division.
    uint256 private constant Q_BASE = 367174306308080274681541682549111833629090514540970839800410908193;
    uint256 private constant R_BASE = 168649639936;

    address public immutable vault;
    uint16 public immutable feeRateBps;
    address public immutable feeRecipient;

    mapping(address asset => bool) public isAsset;
    mapping(address asset => uint64) private _lastAccrued;
    mapping(address asset => uint256) private _accrued;

    event Accrued(address indexed asset, uint256 added, uint256 totalAccrued);
    event Charged(address indexed asset, uint256 amount);

    error NotVault();
    error InvalidConfig();
    error FeeRateTooHigh();
    error UnknownAsset();

    modifier onlyVault() {
        if (msg.sender != vault) revert NotVault();
        _;
    }

    constructor(address vault_, uint16 feeRateBps_, address feeRecipient_, address[] memory assets_) {
        if (vault_ == address(0) || assets_.length == 0) revert InvalidConfig();
        if (feeRateBps_ > MAX_FEE_RATE_BPS) revert FeeRateTooHigh();
        if (feeRateBps_ > 0 && feeRecipient_ == address(0)) revert InvalidConfig();

        vault = vault_;
        feeRateBps = feeRateBps_;
        feeRecipient = feeRecipient_;

        uint64 nowTs = uint64(block.timestamp);
        for (uint256 i; i < assets_.length; ++i) {
            if (isAsset[assets_[i]]) revert InvalidConfig();
            isAsset[assets_[i]] = true;
            _lastAccrued[assets_[i]] = nowTs;
        }
    }

    /// @notice Accrues pro-rata fee over `balance` since the previous update.
    /// @dev Must be called by the vault before `balanceOf[asset]` changes.
    function accrue(address asset, uint256 balance) external onlyVault {
        if (!isAsset[asset]) revert UnknownAsset();
        _accrue(asset, balance);
    }

    /// @notice Accrues up to now and clears the accrued ledger up to `balance`.
    /// @dev Never reverts on an empty or insufficient balance: caps the settled fee at
    ///      `balance` and resets the ledger so unpaid fee debt never blocks a client exit.
    function consume(address asset, uint256 balance) external onlyVault {
        if (!isAsset[asset]) revert UnknownAsset();
        uint256 total = _accrue(asset, balance);
        uint256 feePaid = total > balance ? balance : total;
        _accrued[asset] = 0;
        emit Charged(asset, feePaid);
    }

    /// @notice Total stored plus pending fee for `asset` assuming constant `balance` since last update.
    function pending(address asset, uint256 balance) external view returns (uint256) {
        if (!isAsset[asset]) revert UnknownAsset();
        return _saturatingAdd(_accrued[asset], _pending(asset, balance));
    }

    /// @notice Previously accrued (unsettled) fee stored for `asset`.
    function accruedOf(address asset) external view returns (uint256) {
        return _accrued[asset];
    }

    /// @notice Timestamp of the most recent accrual for `asset`.
    function lastAccruedAt(address asset) external view returns (uint64) {
        return _lastAccrued[asset];
    }

    function _accrue(address asset, uint256 balance) private returns (uint256 total) {
        uint256 added = _pending(asset, balance);
        _lastAccrued[asset] = uint64(block.timestamp);
        total = _saturatingAdd(_accrued[asset], added);
        _accrued[asset] = total;
        if (added > 0) emit Accrued(asset, added, total);
    }

    function _pending(address asset, uint256 balance) private view returns (uint256) {
        if (feeRateBps == 0 || balance == 0) return 0;
        uint256 last = _lastAccrued[asset];
        if (block.timestamp <= last) return 0;
        uint256 elapsed = block.timestamp - last;
        uint256 scale = feeRateBps;
        if (elapsed > type(uint256).max / scale) return type(uint256).max;
        return _mulDivByDenomCapped(balance, scale * elapsed);
    }

    function _saturatingAdd(uint256 a, uint256 b) private pure returns (uint256) {
        unchecked {
            uint256 sum = a + b;
            return sum < a ? type(uint256).max : sum;
        }
    }

    /// @dev Computes `floor(x * y / ACCRUAL_DENOM)` with 512-bit intermediate precision,
    ///      capping at `type(uint256).max` rather than reverting so fees can never block exits.
    function _mulDivByDenomCapped(uint256 x, uint256 y) private pure returns (uint256) {
        uint256 prod0;
        uint256 prod1;
        assembly {
            let mm := mulmod(x, y, not(0))
            prod0 := mul(x, y)
            prod1 := sub(sub(mm, prod0), lt(mm, prod0))
        }
        if (prod1 >= ACCRUAL_DENOM) return type(uint256).max;

        uint256 q0 = prod0 / ACCRUAL_DENOM;
        uint256 r0 = mulmod(prod0, 1, ACCRUAL_DENOM);
        uint256 carryQ = (prod1 * R_BASE + r0) / ACCRUAL_DENOM;
        return prod1 * Q_BASE + q0 + carryQ;
    }
}
