// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IPqVerifier} from "./interfaces/IPqVerifier.sol";

/// @title PqVault
/// @notice Non-custodial vault on Arbitrum. Assets move only on a quorum of ML-DSA
///         signatures verified by an immutable Stylus contract.
/// @dev There is no owner, no pause, no upgrade path and no function that moves funds
///      without a quorum. See docs/adr/0006..0009 for the reasoning.
contract PqVault {
    /// @notice Timelock applied to withdrawals above the per-asset threshold.
    uint256 public constant TIMELOCK = 48 hours;

    /// @notice Domain tags for the two message kinds this contract signs over.
    bytes32 public constant DOMAIN_WITHDRAW = keccak256("PQCC/v1/vault");
    bytes32 public constant DOMAIN_CANCEL = keccak256("PQCC/v1/cancel");

    /// @notice Native asset marker.
    address public constant ETH = address(0);

    struct Request {
        address asset;
        address to;
        uint256 amount;
        uint256 nonce;
        uint64 deadline;
        uint64 executeAfter;
        bool executed;
        bool cancelled;
    }

    address public immutable verifier;
    uint8 public immutable threshold;
    uint8 public immutable guardianThreshold;

    mapping(address asset => bool) public isAsset;
    mapping(address asset => uint256) public balanceOf;
    mapping(address asset => uint256) public largeThreshold;

    bytes32[] private _signers;
    bytes32[] private _guardians;

    uint256 public requestCount;
    mapping(uint256 id => Request) private _requests;

    bool private _locked;

    event Deposited(address indexed asset, uint256 amount);
    event WithdrawalRequested(
        uint256 indexed id,
        address indexed asset,
        address indexed to,
        uint256 amount,
        uint256 nonce,
        uint64 deadline,
        uint64 executeAfter
    );
    event WithdrawalExecuted(uint256 indexed id);
    event WithdrawalCancelled(uint256 indexed id);

    error NotAsset();
    error ZeroAmount();
    error InsufficientBalance();
    error DeadlinePassed();
    error NotYetExecutable();
    error AlreadyClosed();
    error LengthMismatch();
    error QuorumNotMet();
    error NotSigner();
    error DuplicateKey();
    error BadSignature();
    error TransferFailed();
    error Reentrant();
    error InvalidConfig();

    /// @param verifier_ Stylus verifier for the chosen ML-DSA parameter set.
    /// @param signers_ keccak256 hashes of the ML-DSA public keys that may authorize.
    /// @param threshold_ how many distinct signers are required.
    /// @param guardians_ hashes of guardian keys, which may cancel but never move funds.
    /// @param guardianThreshold_ how many guardians are required to cancel.
    /// @param assets_ allowlisted assets; address(0) is the native asset.
    /// @param largeThresholds_ per-asset amount above which the timelock applies.
    constructor(
        address verifier_,
        bytes32[] memory signers_,
        uint8 threshold_,
        bytes32[] memory guardians_,
        uint8 guardianThreshold_,
        address[] memory assets_,
        uint256[] memory largeThresholds_
    ) {
        if (verifier_ == address(0)) revert InvalidConfig();
        if (signers_.length == 0 || threshold_ == 0 || threshold_ > signers_.length) revert InvalidConfig();
        if (guardians_.length == 0 || guardianThreshold_ == 0 || guardianThreshold_ > guardians_.length) {
            revert InvalidConfig();
        }
        if (assets_.length != largeThresholds_.length) revert InvalidConfig();

        verifier = verifier_;
        threshold = threshold_;
        guardianThreshold = guardianThreshold_;

        for (uint256 i; i < signers_.length; ++i) {
            _signers.push(signers_[i]);
        }
        for (uint256 i; i < guardians_.length; ++i) {
            _guardians.push(guardians_[i]);
        }
        for (uint256 i; i < assets_.length; ++i) {
            isAsset[assets_[i]] = true;
            largeThreshold[assets_[i]] = largeThresholds_[i];
        }
    }

    /// @notice Deposits the native asset.
    function deposit() external payable {
        if (msg.value == 0) revert ZeroAmount();
        balanceOf[ETH] += msg.value;
        emit Deposited(ETH, msg.value);
    }

    /// @notice Deposits an allowlisted ERC-20.
    /// @dev Rejects fee-on-transfer tokens: the received amount must equal the requested one.
    function depositToken(address token, uint256 amount) external {
        if (token == ETH || !isAsset[token]) revert NotAsset();
        if (amount == 0) revert ZeroAmount();

        uint256 before = _tokenBalance(token);
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 received = _tokenBalance(token) - before;
        if (received != amount) revert TransferFailed();

        balanceOf[token] += received;
        emit Deposited(token, received);
    }

    /// @notice Creates a withdrawal request and starts the timelock when required.
    function requestWithdrawal(address asset, address to, uint256 amount, uint64 deadline)
        external
        returns (uint256 id)
    {
        if (!isAsset[asset]) revert NotAsset();
        if (amount == 0) revert ZeroAmount();
        if (amount > balanceOf[asset]) revert InsufficientBalance();
        if (deadline <= block.timestamp) revert DeadlinePassed();

        id = requestCount++;
        uint64 executeAfter = uint64(block.timestamp);
        if (amount > largeThreshold[asset]) {
            executeAfter = uint64(block.timestamp + TIMELOCK);
        }

        _requests[id] = Request({
            asset: asset,
            to: to,
            amount: amount,
            nonce: id,
            deadline: deadline,
            executeAfter: executeAfter,
            executed: false,
            cancelled: false
        });

        emit WithdrawalRequested(id, asset, to, amount, id, deadline, executeAfter);
    }

    /// @notice Executes a withdrawal with a quorum of ML-DSA signatures.
    function executeWithdrawal(uint256 id, bytes[] calldata publicKeys, bytes[] calldata signatures) external {
        if (_locked) revert Reentrant();

        Request storage request = _requests[id];
        if (request.executed || request.cancelled) revert AlreadyClosed();
        if (block.timestamp < request.executeAfter) revert NotYetExecutable();
        if (request.deadline <= block.timestamp) revert DeadlinePassed();

        _checkQuorum(_signers, threshold, publicKeys, signatures, digestFor(id));

        if (request.amount > balanceOf[request.asset]) revert InsufficientBalance();
        request.executed = true;
        balanceOf[request.asset] -= request.amount;

        _locked = true;
        _send(request.asset, request.to, request.amount);
        _locked = false;

        emit WithdrawalExecuted(id);
    }

    /// @notice Cancels a pending withdrawal with a quorum of guardian signatures.
    /// @dev Guardians can stop a withdrawal but cannot move funds.
    function cancelWithdrawal(uint256 id, bytes[] calldata publicKeys, bytes[] calldata signatures) external {
        Request storage request = _requests[id];
        if (request.executed || request.cancelled) revert AlreadyClosed();

        _checkQuorum(_guardians, guardianThreshold, publicKeys, signatures, cancelDigest(id));

        request.cancelled = true;
        emit WithdrawalCancelled(id);
    }

    /// @notice Digest the signers authorize for a request.
    function digestFor(uint256 id) public view returns (bytes32) {
        Request storage request = _requests[id];
        return keccak256(
            abi.encode(
                DOMAIN_WITHDRAW,
                block.chainid,
                address(this),
                request.asset,
                request.to,
                request.amount,
                request.nonce,
                request.deadline
            )
        );
    }

    /// @notice Digest the guardians authorize to cancel a request.
    function cancelDigest(uint256 id) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_CANCEL, block.chainid, address(this), id));
    }

    /// @notice Full request data.
    function getRequest(uint256 id) external view returns (Request memory) {
        return _requests[id];
    }

    /// @notice Signer key hashes.
    function signers() external view returns (bytes32[] memory) {
        return _signers;
    }

    /// @notice Guardian key hashes.
    function guardians() external view returns (bytes32[] memory) {
        return _guardians;
    }

    function _checkQuorum(
        bytes32[] storage hashes,
        uint8 required,
        bytes[] calldata publicKeys,
        bytes[] calldata signatures,
        bytes32 digest
    ) private view {
        if (publicKeys.length != signatures.length) revert LengthMismatch();
        if (publicKeys.length < required) revert QuorumNotMet();

        IPqVerifier verifier_ = IPqVerifier(verifier);
        for (uint256 i; i < publicKeys.length; ++i) {
            bytes32 hash = keccak256(publicKeys[i]);
            if (!_contains(hashes, hash)) revert NotSigner();
            for (uint256 j; j < i; ++j) {
                if (keccak256(publicKeys[j]) == hash) revert DuplicateKey();
            }
            if (!verifier_.verify(publicKeys[i], signatures[i], digest)) revert BadSignature();
        }
    }

    function _contains(bytes32[] storage hashes, bytes32 hash) private view returns (bool) {
        for (uint256 i; i < hashes.length; ++i) {
            if (hashes[i] == hash) return true;
        }
        return false;
    }

    function _send(address asset, address to, uint256 amount) private {
        if (asset == ETH) {
            (bool ok,) = to.call{value: amount}("");
            if (!ok) revert TransferFailed();
        } else {
            _safeTransfer(asset, to, amount);
        }
    }

    function _tokenBalance(address token) private view returns (uint256) {
        (bool ok, bytes memory data) = token.staticcall(abi.encodeWithSelector(bytes4(0x70a08231), address(this)));
        if (!ok || data.length < 32) revert TransferFailed();
        return abi.decode(data, (uint256));
    }

    function _safeTransfer(address token, address to, uint256 amount) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(bytes4(0xa9059cbb), to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(bytes4(0x23b872dd), from, to, amount));
        if (!ok || (data.length != 0 && !abi.decode(data, (bool)))) revert TransferFailed();
    }
}
