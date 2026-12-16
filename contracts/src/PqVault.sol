// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IERC1271} from "./interfaces/IERC1271.sol";
import {IPqVerifier} from "./interfaces/IPqVerifier.sol";
import {PqFee} from "./PqFee.sol";
import {PqPolicy} from "./PqPolicy.sol";

/// @title PqVault
/// @notice Non-custodial vault on Arbitrum. Assets move only on a quorum of ML-DSA
///         signatures verified by an immutable Stylus contract.
/// @dev There is no owner, no pause, no upgrade path and no function that moves funds
///      without a quorum. See docs/adr/0006..0009 for the reasoning.
contract PqVault is IERC1271 {
    /// @notice Timelock applied to withdrawals above the per-asset threshold.
    uint256 public constant TIMELOCK = 48 hours;

    /// @notice Maximum lifetime allowed for a withdrawal request deadline.
    uint256 public constant MAX_REQUEST_TTL = 30 days;

    /// @notice Delay between a guardian recovery and the signer-set change.
    uint256 public constant RECOVERY_TIMELOCK = 7 days;

    /// @notice Domain tags for the messages this contract signs over.
    bytes32 public constant DOMAIN_REQUEST = keccak256("PQCC/v1/request");
    bytes32 public constant DOMAIN_WITHDRAW = keccak256("PQCC/v1/vault");
    bytes32 public constant DOMAIN_CANCEL = keccak256("PQCC/v1/cancel");
    bytes32 public constant DOMAIN_RECOVERY = keccak256("PQCC/v1/recovery");
    bytes32 public constant DOMAIN_RECOVERY_VETO = keccak256("PQCC/v1/recovery-veto");
    bytes32 public constant DOMAIN_ROTATE = keccak256("PQCC/v1/rotate");
    bytes32 public constant DOMAIN_ERC1271 = keccak256("PQCC/v1/erc1271");

    bytes4 private constant _ERC1271_MAGIC = IERC1271.isValidSignature.selector;
    bytes4 private constant _SAFE_1271_MAGIC = bytes4(0x20c13b0b);
    bytes4 private constant _ERC1271_INVALID = 0xffffffff;
    uint8 private constant _UNLOCKED = 1;
    uint8 private constant _LOCKED = 2;

    /// @notice Native asset marker.
    address public constant ETH = address(0);

    struct Request {
        address asset;
        uint64 monthlyStart;
        address to;
        uint256 amount;
        uint256 nonce;
        uint64 deadline;
        uint64 executeAfter;
        uint64 dailyStart;
        bool executed;
        bool cancelled;
    }

    struct StoredRequest {
        address asset;
        uint48 monthlyStart;
        uint48 dailyStart;
        address to;
        uint48 deadline;
        uint48 executeAfter;
        uint192 amount;
        bool executed;
        bool cancelled;
    }

    struct Recovery {
        bytes32 newSignersHash;
        uint8 newThreshold;
        uint64 executeAfter;
        bool executed;
        bool cancelled;
    }

    /// @notice Immutable configuration given at deployment.
    /// @dev Grouped in a struct so the factory does not run out of stack while building
    ///      the CREATE2 creation code. Arrays are per asset and must have the same length.
    struct Config {
        bytes32[] signers;
        uint8 threshold;
        bytes32[] guardians;
        uint8 guardianThreshold;
        address[] assets;
        uint256[] largeThresholds;
        uint256[] txLimits;
        uint256[] dailyLimits;
        uint256[] monthlyLimits;
        uint16 feeRateBps;
        address feeRecipient;
    }

    address public immutable verifier;
    uint8 public threshold;
    uint8 private _locked = _UNLOCKED;
    uint8 public immutable guardianThreshold;
    /// @notice Spend-limit policy deployed by this vault, fixed at the vault's birth.
    PqPolicy public immutable policy;
    /// @notice Pro-rata fee module deployed by this vault, fixed at the vault's birth.
    PqFee public immutable fee;
    /// @notice Recipient of accrued custody fees, fixed at deployment.
    address public immutable feeRecipient;
    bool private immutable _hasFee;

    mapping(address asset => bool) public isAsset;
    mapping(address asset => uint256) public balanceOf;
    mapping(address asset => uint256) public largeThreshold;
    mapping(address asset => uint256) public claimableFee;

    bytes32[] private _signers;
    bytes32[] private _guardians;

    uint256 public requestCount;
    mapping(uint256 id => StoredRequest) private _requests;

    uint256 public recoveryCount;
    mapping(uint256 id => Recovery) private _recoveries;
    uint256 public rotationNonce;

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
    event WithdrawalExecuted(uint256 indexed id, uint256 payout, uint256 feePaid);
    event WithdrawalCancelled(uint256 indexed id);
    event WithdrawalExpired(uint256 indexed id);
    event FeeCollected(address indexed asset, uint256 amount);
    event FeeDeferred(address indexed asset, uint256 amount);
    event RecoveryInitiated(
        uint256 indexed id, bytes32 indexed newSignersHash, uint8 newThreshold, uint64 executeAfter
    );
    event RecoveryVetoed(uint256 indexed id, bytes32 indexed pkHash);
    event RecoveryExecuted(uint256 indexed id, bytes32 indexed newSignersHash, uint8 newThreshold);
    event SignersRotated(uint256 indexed nonce, bytes32 indexed newSignersHash, uint8 newThreshold);

    error NotAsset();
    error ZeroAmount();
    error InsufficientBalance();
    error DeadlinePassed();
    error NotYetExecutable();
    error AlreadyClosed();
    error InvalidId();
    error InvalidRecipient();
    error NotExpired();
    error LengthMismatch();
    error QuorumNotMet();
    error NotSigner();
    error DuplicateKey();
    error BadSignature();
    error TransferFailed();
    error Reentrant();
    error InvalidConfig();
    error InvalidSignerSet();
    error RecoveryClosed();
    error RecoveryNotYetExecutable();
    error RecoveryHashMismatch();

    /// @param verifier_ Stylus verifier for the chosen ML-DSA parameter set.
    /// @param config_ signer, guardian and per-asset configuration.
    constructor(address verifier_, Config memory config_) {
        if (verifier_ == address(0)) revert InvalidConfig();
        _validateConfigSet(config_.signers, config_.threshold);
        _validateConfigSet(config_.guardians, config_.guardianThreshold);

        uint256 assetCount = config_.assets.length;
        if (
            assetCount == 0 || assetCount != config_.largeThresholds.length || assetCount != config_.txLimits.length
                || assetCount != config_.dailyLimits.length || assetCount != config_.monthlyLimits.length
        ) {
            revert InvalidConfig();
        }

        verifier = verifier_;
        threshold = config_.threshold;
        guardianThreshold = config_.guardianThreshold;
        policy =
            new PqPolicy(address(this), config_.assets, config_.txLimits, config_.dailyLimits, config_.monthlyLimits);
        fee = new PqFee(address(this), config_.feeRateBps, config_.feeRecipient, config_.assets);
        feeRecipient = config_.feeRecipient;
        _hasFee = config_.feeRateBps != 0;

        for (uint256 i; i < config_.signers.length; ++i) {
            _signers.push(config_.signers[i]);
        }
        for (uint256 i; i < config_.guardians.length; ++i) {
            _guardians.push(config_.guardians[i]);
        }
        for (uint256 i; i < assetCount; ++i) {
            address asset = config_.assets[i];
            if (isAsset[asset]) revert InvalidConfig();
            if (asset != ETH && asset.code.length == 0) revert InvalidConfig();
            isAsset[asset] = true;
            largeThreshold[asset] = config_.largeThresholds[i];
        }
    }

    /// @notice Deposits the native asset.
    function deposit() external payable {
        if (_locked == _LOCKED) revert Reentrant();
        if (!isAsset[ETH]) revert NotAsset();
        if (msg.value == 0) revert ZeroAmount();
        uint256 oldBalance = balanceOf[ETH];
        balanceOf[ETH] = oldBalance + msg.value;
        if (_hasFee) fee.accrue(ETH, oldBalance);
        emit Deposited(ETH, msg.value);
    }

    /// @notice Deposits an allowlisted ERC-20.
    /// @dev Rejects fee-on-transfer tokens: the received amount must equal the requested one.
    function depositToken(address token, uint256 amount) external {
        if (_locked == _LOCKED) revert Reentrant();
        if (token == ETH || !isAsset[token]) revert NotAsset();
        if (amount == 0) revert ZeroAmount();

        _locked = _LOCKED;
        uint256 before = _tokenBalance(token);
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 received = _tokenBalance(token) - before;
        if (received != amount) revert TransferFailed();

        uint256 oldBalance = balanceOf[token];
        balanceOf[token] = oldBalance + received;
        if (_hasFee) fee.accrue(token, oldBalance);
        _locked = _UNLOCKED;
        emit Deposited(token, received);
    }

    /// @notice Creates a withdrawal request authorized by one current signer and starts the timelock when required.
    /// @dev Requires a valid ML-DSA signature from a current signer over `requestDigest(...)` so
    ///      unauthenticated callers cannot exhaust `PqPolicy` spend limits or spam storage. Reserves
    ///      the spend budget before storing the request and records bucket starts for safe refunds.
    function requestWithdrawal(
        address asset,
        address to,
        uint256 amount,
        uint64 deadline,
        bytes calldata publicKey,
        bytes calldata signature
    ) external returns (uint256 id) {
        if (_locked == _LOCKED) revert Reentrant();
        if (!isAsset[asset]) revert NotAsset();
        if (to == address(0) || to == address(this)) revert InvalidRecipient();
        if (amount == 0) revert ZeroAmount();
        if (amount > balanceOf[asset]) revert InsufficientBalance();

        uint64 executeAfter = uint64(block.timestamp);
        if (amount > largeThreshold[asset]) {
            executeAfter = uint64(block.timestamp + TIMELOCK);
        }
        if (
            deadline <= block.timestamp || deadline <= executeAfter || deadline > block.timestamp + MAX_REQUEST_TTL
                || deadline > type(uint48).max
        ) {
            revert DeadlinePassed();
        }

        id = requestCount;
        bytes32 pkHash = keccak256(publicKey);
        if (!_contains(_signers, pkHash)) revert NotSigner();
        if (!IPqVerifier(verifier).verify(publicKey, signature, requestDigest(id, asset, to, amount, deadline))) {
            revert BadSignature();
        }

        requestCount = id + 1;
        (uint64 dailyStart, uint64 monthlyStart) = policy.reserve(asset, amount);

        _requests[id] = StoredRequest({
            asset: asset,
            monthlyStart: uint48(monthlyStart),
            dailyStart: uint48(dailyStart),
            to: to,
            deadline: uint48(deadline),
            executeAfter: uint48(executeAfter),
            amount: uint192(amount),
            executed: false,
            cancelled: false
        });

        emit WithdrawalRequested(id, asset, to, amount, id, deadline, executeAfter);
    }

    /// @notice Executes a withdrawal with a quorum of ML-DSA signatures.
    function executeWithdrawal(uint256 id, bytes[] calldata publicKeys, bytes[] calldata signatures) external {
        if (_locked == _LOCKED) revert Reentrant();
        if (id >= requestCount) revert InvalidId();

        StoredRequest storage request = _requests[id];
        if (request.executed || request.cancelled) revert AlreadyClosed();
        if (block.timestamp < request.executeAfter) revert NotYetExecutable();
        if (request.deadline <= block.timestamp) revert DeadlinePassed();

        StoredRequest memory r = request;
        _checkQuorum(_signers, threshold, publicKeys, signatures, _withdrawDigest(id, r));

        uint256 available = balanceOf[r.asset];
        if (r.amount > available) revert InsufficientBalance();

        uint256 feeDue = _hasFee ? fee.pending(r.asset, available) : 0;
        uint256 feePaid = feeDue > available ? available : feeDue;
        uint256 payout = available - r.amount >= feePaid ? r.amount : available - feePaid;

        request.executed = true;
        balanceOf[r.asset] = available - payout - feePaid;

        _locked = _LOCKED;
        if (_hasFee) fee.consume(r.asset, available);
        if (payout > 0) _send(r.asset, r.to, payout);
        if (feePaid > 0) _payFee(r.asset, feePaid);
        _locked = _UNLOCKED;

        emit WithdrawalExecuted(id, payout, feePaid);
    }

    /// @notice Transfers previously deferred custody fees to the immutable fee recipient.
    function claimFee(address asset) external {
        if (_locked == _LOCKED) revert Reentrant();
        uint256 amount = claimableFee[asset];
        if (amount == 0) revert ZeroAmount();

        claimableFee[asset] = 0;
        _locked = _LOCKED;
        bool ok = _trySendFee(asset, amount);
        _locked = _UNLOCKED;
        if (!ok) revert TransferFailed();

        emit FeeCollected(asset, amount);
    }

    /// @notice Cancels a pending withdrawal with a quorum of guardian signatures.
    /// @dev Guardians can stop a withdrawal but cannot move funds. The reserved budget is
    ///      returned only into the matching open buckets because the money never moved.
    function cancelWithdrawal(uint256 id, bytes[] calldata publicKeys, bytes[] calldata signatures) external {
        if (_locked == _LOCKED) revert Reentrant();
        if (id >= requestCount) revert InvalidId();
        StoredRequest storage request = _requests[id];
        if (request.executed || request.cancelled) revert AlreadyClosed();

        _checkQuorum(_guardians, guardianThreshold, publicKeys, signatures, cancelDigest(id));

        request.cancelled = true;
        policy.release(request.asset, request.amount, request.dailyStart, request.monthlyStart);
        emit WithdrawalCancelled(id);
    }

    /// @notice Closes an expired withdrawal request and returns its reserved policy budget.
    /// @dev Callable by anyone once `block.timestamp >= request.deadline`, so failed or stale
    ///      requests cannot lock spend limits indefinitely when guardians are unavailable.
    function expireWithdrawal(uint256 id) external {
        if (_locked == _LOCKED) revert Reentrant();
        if (id >= requestCount) revert InvalidId();
        StoredRequest storage request = _requests[id];
        if (request.executed || request.cancelled) revert AlreadyClosed();
        if (block.timestamp < request.deadline) revert NotExpired();

        request.cancelled = true;
        policy.release(request.asset, request.amount, request.dailyStart, request.monthlyStart);
        emit WithdrawalExpired(id);
    }

    /// @notice Initiates a signer-set change with a guardian quorum.
    /// @dev The new set is committed by hash; the full set is supplied again at execution.
    ///      Any current signer can veto it during the seven-day delay.
    function initiateRecovery(
        bytes32[] calldata newSigners,
        uint8 newThreshold,
        bytes[] calldata guardianPublicKeys,
        bytes[] calldata guardianSignatures
    ) external returns (uint256 id) {
        _validateRecoverySet(newSigners, newThreshold);

        id = recoveryCount;
        bytes32 newSignersHash = keccak256(abi.encode(newSigners));
        _checkQuorum(
            _guardians,
            guardianThreshold,
            guardianPublicKeys,
            guardianSignatures,
            _recoveryDigest(id, newSignersHash, newThreshold)
        );

        recoveryCount = id + 1;
        uint64 executeAfter = uint64(block.timestamp + RECOVERY_TIMELOCK);
        _recoveries[id] = Recovery({
            newSignersHash: newSignersHash,
            newThreshold: newThreshold,
            executeAfter: executeAfter,
            executed: false,
            cancelled: false
        });

        emit RecoveryInitiated(id, newSignersHash, newThreshold, executeAfter);
    }

    /// @notice Vetoes a pending recovery with one current signer signature.
    function vetoRecovery(uint256 id, bytes calldata publicKey, bytes calldata signature) external {
        if (id >= recoveryCount) revert InvalidId();
        Recovery storage recovery = _recoveries[id];
        if (recovery.executed || recovery.cancelled) revert RecoveryClosed();

        bytes32 pkHash = keccak256(publicKey);
        if (!_contains(_signers, pkHash)) revert NotSigner();
        if (!IPqVerifier(verifier).verify(publicKey, signature, recoveryVetoDigest(id))) revert BadSignature();

        recovery.cancelled = true;
        emit RecoveryVetoed(id, pkHash);
    }

    /// @notice Executes a recovery after its delay. Anyone may submit the stored set.
    function executeRecovery(uint256 id, bytes32[] calldata newSigners) external {
        if (id >= recoveryCount) revert InvalidId();
        Recovery storage recovery = _recoveries[id];
        if (recovery.executed || recovery.cancelled) revert RecoveryClosed();
        if (block.timestamp < recovery.executeAfter) revert RecoveryNotYetExecutable();
        if (keccak256(abi.encode(newSigners)) != recovery.newSignersHash) revert RecoveryHashMismatch();

        recovery.executed = true;
        _replaceSigners(newSigners, recovery.newThreshold);
        emit RecoveryExecuted(id, recovery.newSignersHash, recovery.newThreshold);
    }

    /// @notice Rotates the signer set directly with a quorum of current signers.
    /// @dev Allows an honest `M-of-N` quorum to eject a single compromised signer immediately
    ///      without being blocked by a single-key `vetoRecovery`.
    function rotateSigners(
        bytes32[] calldata newSigners,
        uint8 newThreshold,
        bytes[] calldata publicKeys,
        bytes[] calldata signatures
    ) external {
        if (_locked == _LOCKED) revert Reentrant();
        _validateRecoverySet(newSigners, newThreshold);

        uint256 nonce = rotationNonce;
        bytes32 newSignersHash = keccak256(abi.encode(newSigners));
        _checkQuorum(_signers, threshold, publicKeys, signatures, _rotateDigest(nonce, newSignersHash, newThreshold));

        rotationNonce = nonce + 1;
        _replaceSigners(newSigners, newThreshold);
        emit SignersRotated(nonce, newSignersHash, newThreshold);
    }

    /// @notice Validates an ERC-1271 signature against the current signer quorum.
    /// @dev Expects `signature` to be `abi.encode(bytes[] publicKeys, bytes[] signatures)` over
    ///      `erc1271Digest(hash)`. Returns `0xffffffff` on malformed input or failed quorum
    ///      instead of reverting, matching EIP-1271 and Safe contract-signature checks.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _verifyEncodedQuorum(erc1271Digest(hash), signature) ? _ERC1271_MAGIC : _ERC1271_INVALID;
    }

    /// @notice Legacy Safe (v1.1-v1.4) `ISignatureValidator.isValidSignature(bytes,bytes)` overload.
    /// @dev Hashes raw `data` to align with `erc1271Digest(keccak256(data))` and returns `0x20c13b0b` on valid quorum.
    function isValidSignature(bytes calldata data, bytes calldata signature) external view returns (bytes4) {
        return _verifyEncodedQuorum(erc1271Digest(keccak256(data)), signature) ? _SAFE_1271_MAGIC : _ERC1271_INVALID;
    }

    /// @notice Digest one current signer authorizes to create a withdrawal request.
    function requestDigest(uint256 id, address asset, address to, uint256 amount, uint64 deadline)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN_REQUEST, block.chainid, address(this), id, asset, to, amount, deadline));
    }

    /// @notice Digest the signers authorize for a request.
    function digestFor(uint256 id) public view returns (bytes32) {
        return _withdrawDigest(id, _requests[id]);
    }

    /// @notice Digest the guardians authorize to cancel a request.
    function cancelDigest(uint256 id) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_CANCEL, block.chainid, address(this), id));
    }

    /// @notice Digest the guardians authorize to initiate a recovery.
    function recoveryDigest(uint256 id, bytes32[] calldata newSigners, uint8 newThreshold)
        public
        view
        returns (bytes32)
    {
        return _recoveryDigest(id, keccak256(abi.encode(newSigners)), newThreshold);
    }

    /// @notice Digest a current signer authorizes to veto a recovery.
    function recoveryVetoDigest(uint256 id) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_RECOVERY_VETO, block.chainid, address(this), id));
    }

    /// @notice Digest the current signers authorize to rotate the signer set.
    function rotateDigest(uint256 nonce, bytes32[] calldata newSigners, uint8 newThreshold)
        public
        view
        returns (bytes32)
    {
        return _rotateDigest(nonce, keccak256(abi.encode(newSigners)), newThreshold);
    }

    /// @notice Digest the signers authorize for an ERC-1271 signature check.
    /// @dev Wraps `hash` with the chain, vault address and a distinct domain tag so an
    ///      ERC-1271 signature cannot replay as a withdrawal, cancellation or recovery.
    function erc1271Digest(bytes32 hash) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_ERC1271, block.chainid, address(this), hash));
    }

    /// @notice Full recovery data.
    function getRecovery(uint256 id) external view returns (Recovery memory) {
        return _recoveries[id];
    }

    /// @notice Full request data.
    function getRequest(uint256 id) external view returns (Request memory) {
        StoredRequest memory r = _requests[id];
        return Request({
            asset: r.asset,
            monthlyStart: r.monthlyStart,
            to: r.to,
            amount: r.amount,
            nonce: r.deadline > 0 ? id : 0,
            deadline: r.deadline,
            executeAfter: r.executeAfter,
            dailyStart: r.dailyStart,
            executed: r.executed,
            cancelled: r.cancelled
        });
    }

    /// @notice Signer key hashes.
    function signers() external view returns (bytes32[] memory) {
        return _signers;
    }

    /// @notice Guardian key hashes.
    function guardians() external view returns (bytes32[] memory) {
        return _guardians;
    }

    function _withdrawDigest(uint256 id, StoredRequest memory request) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_WITHDRAW,
                block.chainid,
                address(this),
                request.asset,
                request.to,
                request.amount,
                request.deadline > 0 ? id : 0,
                request.deadline
            )
        );
    }

    function _recoveryDigest(uint256 id, bytes32 newSignersHash, uint8 newThreshold) private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_RECOVERY, block.chainid, address(this), id, newSignersHash, newThreshold));
    }

    function _rotateDigest(uint256 nonce, bytes32 newSignersHash, uint8 newThreshold) private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_ROTATE, block.chainid, address(this), nonce, newSignersHash, newThreshold));
    }

    enum SignerCheck {
        Valid,
        NotSigner,
        DuplicateKey,
        BadSignature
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
        uint256 seenMask = 0;
        for (uint256 i; i < publicKeys.length; ++i) {
            (SignerCheck status, uint256 nextMask) =
                _verifySignerEntry(verifier_, hashes, seenMask, publicKeys[i], signatures[i], digest);
            if (status == SignerCheck.NotSigner) revert NotSigner();
            if (status == SignerCheck.DuplicateKey) revert DuplicateKey();
            if (status == SignerCheck.BadSignature) revert BadSignature();
            seenMask = nextMask;
        }
    }

    function _verifyEncodedQuorum(bytes32 digest, bytes calldata encoded) private view returns (bool) {
        if (encoded.length < 64) return false;

        uint256 pksOffset = _readWord(encoded, 0);
        uint256 sigsOffset = _readWord(encoded, 32);

        (bool pksOk, uint256 count, uint256 pksHeads) = _arrayMeta(encoded, pksOffset);
        (bool sigsOk, uint256 sigsCount, uint256 sigsHeads) = _arrayMeta(encoded, sigsOffset);
        if (!pksOk || !sigsOk || count != sigsCount || count < threshold || count > _signers.length) {
            return false;
        }

        IPqVerifier verifier_ = IPqVerifier(verifier);
        uint256 seenMask = 0;
        for (uint256 i; i < count; ++i) {
            (bool pkOk, bytes calldata pk) = _readSlice(encoded, pksHeads, i);
            (bool sigOk, bytes calldata sig) = _readSlice(encoded, sigsHeads, i);
            if (!pkOk || !sigOk) return false;

            (SignerCheck status, uint256 nextMask) = _verifySignerEntry(verifier_, _signers, seenMask, pk, sig, digest);
            if (status != SignerCheck.Valid) return false;
            seenMask = nextMask;
        }

        return true;
    }

    function _verifySignerEntry(
        IPqVerifier verifier_,
        bytes32[] storage hashes,
        uint256 seenMask,
        bytes calldata pk,
        bytes calldata sig,
        bytes32 digest
    ) private view returns (SignerCheck status, uint256 nextMask) {
        (bool found, uint256 idx) = _indexOf(hashes, keccak256(pk));
        if (!found) return (SignerCheck.NotSigner, seenMask);
        uint256 bit = 1 << idx;
        if ((seenMask & bit) != 0) return (SignerCheck.DuplicateKey, seenMask);
        try verifier_.verify(pk, sig, digest) returns (bool ok) {
            if (!ok) return (SignerCheck.BadSignature, seenMask);
        } catch {
            return (SignerCheck.BadSignature, seenMask);
        }
        return (SignerCheck.Valid, seenMask | bit);
    }

    function _arrayMeta(bytes calldata data, uint256 offset)
        private
        pure
        returns (bool ok, uint256 count, uint256 heads)
    {
        if (offset > data.length || data.length - offset < 32) return (false, 0, 0);
        count = _readWord(data, offset);
        heads = offset + 32;
        if (count > (data.length - heads) / 32) return (false, 0, 0);
        return (true, count, heads);
    }

    function _readSlice(bytes calldata data, uint256 heads, uint256 index)
        private
        pure
        returns (bool ok, bytes calldata slice)
    {
        uint256 rel = _readWord(data, heads + index * 32);
        if (rel > data.length - heads || data.length - heads - rel < 32) return (false, data[0:0]);
        uint256 pos = heads + rel;
        uint256 len = _readWord(data, pos);
        uint256 start = pos + 32;
        if (len > data.length - start) return (false, data[0:0]);
        return (true, data[start:start + len]);
    }

    function _readWord(bytes calldata data, uint256 offset) private pure returns (uint256) {
        return abi.decode(data[offset:offset + 32], (uint256));
    }

    function _indexOf(bytes32[] storage hashes, bytes32 hash) private view returns (bool found, uint256 index) {
        for (uint256 i; i < hashes.length; ++i) {
            if (hashes[i] == hash) return (true, i);
        }
        return (false, 0);
    }

    function _contains(bytes32[] storage hashes, bytes32 hash) private view returns (bool) {
        (bool found,) = _indexOf(hashes, hash);
        return found;
    }

    function _validateConfigSet(bytes32[] memory set, uint8 required) private pure {
        if (set.length == 0 || set.length > 255 || required == 0 || required > set.length || _hasZeroOrDuplicate(set)) {
            revert InvalidConfig();
        }
    }

    function _validateRecoverySet(bytes32[] memory set, uint8 required) private pure {
        if (set.length == 0 || set.length > 255 || required == 0 || required > set.length || _hasZeroOrDuplicate(set)) {
            revert InvalidSignerSet();
        }
    }

    function _hasZeroOrDuplicate(bytes32[] memory set) private pure returns (bool) {
        for (uint256 i; i < set.length; ++i) {
            if (set[i] == bytes32(0)) return true;
            for (uint256 j; j < i; ++j) {
                if (set[i] == set[j]) return true;
            }
        }
        return false;
    }

    function _replaceSigners(bytes32[] memory newSigners, uint8 newThreshold) private {
        delete _signers;
        for (uint256 i; i < newSigners.length; ++i) {
            _signers.push(newSigners[i]);
        }
        threshold = newThreshold;
    }

    function _payFee(address asset, uint256 amount) private {
        // `_locked` prevents reentrancy into `claimFee` or `executeWithdrawal` during `_trySendFee`.
        if (_trySendFee(asset, amount)) {
            emit FeeCollected(asset, amount);
        } else {
            claimableFee[asset] += amount;
            emit FeeDeferred(asset, amount);
        }
    }

    function _trySendFee(address asset, uint256 amount) private returns (bool ok) {
        if (asset == ETH) {
            (ok,) = feeRecipient.call{value: amount}("");
        } else {
            bytes memory data;
            (ok, data) = asset.call(abi.encodeWithSelector(bytes4(0xa9059cbb), feeRecipient, amount));
            ok = ok && (data.length == 0 ? asset.code.length > 0 : (data.length >= 32 && abi.decode(data, (bool))));
        }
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
        if (!ok || (data.length == 0 ? token.code.length == 0 : (data.length < 32 || !abi.decode(data, (bool))))) {
            revert TransferFailed();
        }
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) private {
        (bool ok, bytes memory data) = token.call(abi.encodeWithSelector(bytes4(0x23b872dd), from, to, amount));
        if (!ok || (data.length == 0 ? token.code.length == 0 : (data.length < 32 || !abi.decode(data, (bool))))) {
            revert TransferFailed();
        }
    }
}
