// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqFee} from "../../src/PqFee.sol";
import {PqPolicy} from "../../src/PqPolicy.sol";
import {PqVault} from "../../src/PqVault.sol";
import {MockERC20} from "../mocks/Mocks.sol";

/// @notice Stateful fuzz handler driving valid and adversarial flows against PqVault, PqPolicy,
///         PqFee and guardian recovery while maintaining ghost accounting for invariant assertions.
contract PqVaultHandler is Test {
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 private constant ERC1271_INVALID = 0xffffffff;

    PqVault public immutable vault;
    PqPolicy public immutable policy;
    PqFee public immutable fee;
    MockERC20 public immutable usdc;
    address public immutable recipient;
    address public immutable feeRecipient;

    address public constant ETH = address(0);

    bytes[5] private _signerPks;
    bytes32[5] private _signerHashes;
    bytes[3] private _guardianPks;
    bytes32[3] private _guardianHashes;
    bytes private _strangerPk;

    uint8[] private _activeSignerIndices;
    uint256[] private _pendingRequestIds;
    uint256[] private _closedRequestIds;
    uint256[] private _pendingRecoveryIds;
    uint256[] private _closedRecoveryIds;

    mapping(uint256 id => uint8[]) private _proposedIndices;
    mapping(uint256 id => uint8) private _proposedThreshold;

    // Ghost state checked by invariant assertions.
    mapping(address asset => uint256) public ghostDeposited;
    mapping(address asset => uint256) public ghostWithdrawn;
    mapping(address asset => uint256) public ghostAuthorizedWithdrawn;
    mapping(address asset => uint256) public ghostFeesPaid;
    uint256 public ghostUnsolicitedUsdc;
    uint256 public immutable ghostRecipientStartEth;
    uint256 public immutable ghostFeeRecipientStartEth;

    mapping(uint256 id => uint64) public ghostReqCreatedAt;
    mapping(uint256 id => uint64) public ghostReqExpectedExecuteAfter;
    mapping(uint256 id => uint64) public ghostReqExecutedAt;
    mapping(uint256 id => bool) public ghostReqExecuted;
    mapping(uint256 id => bool) public ghostReqCancelled;

    mapping(uint256 id => bool) public ghostRecExecuted;
    mapping(uint256 id => bool) public ghostRecVetoed;

    uint256 public ghostLastRequestCount;
    uint256 public ghostLastRecoveryCount;
    bool public ghostViolation;
    string public ghostViolationReason;

    constructor(PqVault vault_, MockERC20 usdc_, address recipient_, address feeRecipient_) {
        vault = vault_;
        policy = vault_.policy();
        fee = vault_.fee();
        usdc = usdc_;
        recipient = recipient_;
        feeRecipient = feeRecipient_;
        ghostRecipientStartEth = recipient_.balance;
        ghostFeeRecipientStartEth = feeRecipient_.balance;

        for (uint256 i; i < 5; ++i) {
            _signerPks[i] = abi.encodePacked("signer-", i);
            _signerHashes[i] = keccak256(_signerPks[i]);
        }
        for (uint256 i; i < 3; ++i) {
            _guardianPks[i] = abi.encodePacked("guardian-", i);
            _guardianHashes[i] = keccak256(_guardianPks[i]);
        }
        _strangerPk = abi.encodePacked("stranger");

        _activeSignerIndices.push(0);
        _activeSignerIndices.push(1);
        _activeSignerIndices.push(2);

        usdc.approve(address(vault), type(uint256).max);
    }

    // -------------------------------------------------------------- deposits

    function depositEth(uint256 amountSeed) external {
        uint256 amount = bound(amountSeed, 1, 5 ether);
        vm.deal(address(this), amount);

        uint256 beforeVault = vault.balanceOf(ETH);
        vault.deposit{value: amount}();
        if (vault.balanceOf(ETH) != beforeVault + amount) _fail("depositEth mismatch");

        ghostDeposited[ETH] += amount;
    }

    function depositUsdc(uint256 amountSeed) external {
        uint256 amount = bound(amountSeed, 1, 50_000e6);
        usdc.mint(address(this), amount);

        uint256 beforeVault = vault.balanceOf(address(usdc));
        vault.depositToken(address(usdc), amount);
        if (vault.balanceOf(address(usdc)) != beforeVault + amount) _fail("depositUsdc mismatch");

        ghostDeposited[address(usdc)] += amount;
    }

    function sendUnsolicitedUsdc(uint256 amountSeed) external {
        uint256 amount = bound(amountSeed, 1, 1_000e6);
        usdc.mint(address(this), amount);

        uint256 accountedBefore = vault.balanceOf(address(usdc));
        bool ok = usdc.transfer(address(vault), amount);
        if (!ok) _fail("unsolicited transfer failed");
        if (vault.balanceOf(address(usdc)) != accountedBefore) _fail("unsolicited changed balanceOf");

        ghostUnsolicitedUsdc += amount;
    }

    // ----------------------------------------------------------- withdrawals

    function requestWithdrawal(uint256 assetSeed, uint256 amountSeed, uint256 deadlineSeed) external {
        address asset = (assetSeed & 1) == 0 ? ETH : address(usdc);

        uint256 vaultBal = vault.balanceOf(asset);
        (uint256 remDaily, uint256 remMonthly) = policy.remaining(asset);
        uint256 txLimit = policy.limitsOf(asset).txLimit;

        uint256 maxAmt = _min(vaultBal, _min(txLimit, _min(remDaily, remMonthly)));
        if (maxAmt == 0) return;

        uint256 amount = bound(amountSeed, 1, maxAmt);
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        uint64 minLifetime = amount > vault.largeThreshold(asset) ? uint64(vault.TIMELOCK()) + 1 hours : 1 hours;
        uint64 deadline = nowTs + uint64(bound(deadlineSeed, minLifetime, 30 days));

        uint256 expectedId = vault.requestCount();
        uint8 signerIdx = _activeSignerIndices[amountSeed % _activeSignerIndices.length];
        bytes memory reqPk = _signerPks[signerIdx];
        bytes32 reqDigest = vault.requestDigest(expectedId, asset, recipient, amount, deadline);
        uint256 id = vault.requestWithdrawal(asset, recipient, amount, deadline, reqPk, abi.encodePacked(reqDigest));
        if (id != expectedId || vault.requestCount() != expectedId + 1) _fail("request nonce non-monotonic");

        PqVault.Request memory req = vault.getRequest(id);
        uint64 expectedExec = amount > vault.largeThreshold(asset) ? nowTs + uint64(vault.TIMELOCK()) : nowTs;
        if (req.nonce != id || req.executeAfter != expectedExec || req.amount != amount) {
            _fail("request metadata mismatch");
        }

        ghostLastRequestCount = expectedId + 1;
        ghostReqCreatedAt[id] = nowTs;
        ghostReqExpectedExecuteAfter[id] = expectedExec;
        _pendingRequestIds.push(id);
    }

    function executeWithdrawal(uint256 idSeed, uint256 extraSignersSeed) external {
        if (_pendingRequestIds.length == 0) return;

        uint256 slot = idSeed % _pendingRequestIds.length;
        uint256 id = _pendingRequestIds[slot];
        PqVault.Request memory req = vault.getRequest(id);

        if (req.executed || req.cancelled) {
            _removePendingRequest(slot);
            return;
        }

        uint8 required = vault.threshold();
        uint256 count = required + (extraSignersSeed % (_activeSignerIndices.length - required + 1));
        (bytes[] memory pks, bytes[] memory sigs) = _activeQuorum(count, vault.digestFor(id));

        uint64 nowTs = uint64(vm.getBlockTimestamp());
        bool canExecute = nowTs >= req.executeAfter && req.deadline > nowTs && req.amount <= vault.balanceOf(req.asset);

        if (!canExecute) {
            (bool unexpected,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, pks, sigs)));
            if (unexpected) _fail("withdrawal executed before timelock, after deadline, or beyond balance");
            return;
        }

        uint256 balBefore = vault.balanceOf(req.asset);
        uint256 recBefore = req.asset == ETH ? recipient.balance : usdc.balanceOf(recipient);
        uint256 feeBefore = req.asset == ETH ? feeRecipient.balance : usdc.balanceOf(feeRecipient);
        vault.executeWithdrawal(id, pks, sigs);
        uint256 recDelta = (req.asset == ETH ? recipient.balance : usdc.balanceOf(recipient)) - recBefore;
        uint256 feeDelta = (req.asset == ETH ? feeRecipient.balance : usdc.balanceOf(feeRecipient)) - feeBefore;
        if (balBefore - vault.balanceOf(req.asset) != recDelta + feeDelta + vault.claimableFee(req.asset)) {
            _fail("withdrawal debit mismatch");
        }
        if (recDelta > req.amount) _fail("recipient overpaid");
        if (nowTs < req.executeAfter || nowTs >= req.deadline) _fail("timelock or deadline invariant broken");

        ghostReqExecuted[id] = true;
        ghostReqExecutedAt[id] = nowTs;
        ghostWithdrawn[req.asset] += recDelta;
        ghostAuthorizedWithdrawn[req.asset] += recDelta;
        ghostFeesPaid[req.asset] += feeDelta;
        _removePendingRequest(slot);
        _closedRequestIds.push(id);
    }

    function cancelWithdrawal(uint256 idSeed, uint256 guardianComboSeed) external {
        if (_pendingRequestIds.length == 0) return;

        uint256 slot = idSeed % _pendingRequestIds.length;
        uint256 id = _pendingRequestIds[slot];
        PqVault.Request memory req = vault.getRequest(id);

        if (req.executed || req.cancelled) {
            _removePendingRequest(slot);
            return;
        }

        uint256 ethBefore = vault.balanceOf(ETH);
        uint256 usdcBefore = vault.balanceOf(address(usdc));
        (bytes[] memory gPks, bytes[] memory gSigs) = _guardianQuorum(guardianComboSeed, vault.cancelDigest(id));

        vault.cancelWithdrawal(id, gPks, gSigs);

        if (vault.balanceOf(ETH) != ethBefore || vault.balanceOf(address(usdc)) != usdcBefore) {
            _fail("cancellation moved funds");
        }

        ghostReqCancelled[id] = true;
        _removePendingRequest(slot);
        _closedRequestIds.push(id);
    }

    function expireWithdrawal(uint256 idSeed) external {
        if (_pendingRequestIds.length == 0) return;

        uint256 slot = idSeed % _pendingRequestIds.length;
        uint256 id = _pendingRequestIds[slot];
        PqVault.Request memory req = vault.getRequest(id);

        if (req.executed || req.cancelled) {
            _removePendingRequest(slot);
            return;
        }

        if (vm.getBlockTimestamp() < req.deadline) {
            (bool unexpected,) = address(vault).call(abi.encodeCall(PqVault.expireWithdrawal, (id)));
            if (unexpected) _fail("expired request before deadline");
            return;
        }

        uint256 ethBefore = vault.balanceOf(ETH);
        uint256 usdcBefore = vault.balanceOf(address(usdc));
        vault.expireWithdrawal(id);

        if (vault.balanceOf(ETH) != ethBefore || vault.balanceOf(address(usdc)) != usdcBefore) {
            _fail("expiration moved funds");
        }

        ghostReqCancelled[id] = true;
        _removePendingRequest(slot);
        _closedRequestIds.push(id);
    }

    // -------------------------------------------------------------- time

    function warpTime(uint256 deltaSeed) external {
        uint256 delta = bound(deltaSeed, 1 minutes, 10 days);
        vm.warp(vm.getBlockTimestamp() + delta);
    }

    // -------------------------------------------------------------- recovery

    function initiateRecovery(uint256 countSeed, uint256 permSeed, uint256 thresholdSeed) external {
        uint256 count = bound(countSeed, 2, 5);
        uint8 newThreshold = uint8(bound(thresholdSeed, 1, count));

        uint8[] memory indices = new uint8[](count);
        bytes32[] memory newSigners = new bytes32[](count);
        uint256 start = permSeed % 5;
        for (uint256 i; i < count; ++i) {
            uint8 idx = uint8((start + i) % 5);
            indices[i] = idx;
            newSigners[i] = _signerHashes[idx];
        }

        uint256 expectedId = vault.recoveryCount();
        bytes32 digest = vault.recoveryDigest(expectedId, newSigners, newThreshold);
        (bytes[] memory gPks, bytes[] memory gSigs) = _guardianQuorum(permSeed, digest);

        uint256 ethBefore = vault.balanceOf(ETH);
        uint256 usdcBefore = vault.balanceOf(address(usdc));
        uint256 id = vault.initiateRecovery(newSigners, newThreshold, gPks, gSigs);

        if (id != expectedId || vault.recoveryCount() != expectedId + 1) _fail("recovery id non-monotonic");
        if (vault.balanceOf(ETH) != ethBefore || vault.balanceOf(address(usdc)) != usdcBefore) {
            _fail("initiateRecovery moved funds");
        }

        ghostLastRecoveryCount = expectedId + 1;
        _proposedIndices[id] = indices;
        _proposedThreshold[id] = newThreshold;
        _pendingRecoveryIds.push(id);
    }

    function vetoRecovery(uint256 recSeed, uint256 signerSlotSeed) external {
        if (_pendingRecoveryIds.length == 0) return;

        uint256 slot = recSeed % _pendingRecoveryIds.length;
        uint256 id = _pendingRecoveryIds[slot];
        PqVault.Recovery memory rec = vault.getRecovery(id);

        if (rec.executed || rec.cancelled) {
            _removePendingRecovery(slot);
            return;
        }

        uint8 idx = _activeSignerIndices[signerSlotSeed % _activeSignerIndices.length];
        bytes memory pk = _signerPks[idx];
        bytes memory sig = abi.encodePacked(vault.recoveryVetoDigest(id));

        uint256 ethBefore = vault.balanceOf(ETH);
        uint256 usdcBefore = vault.balanceOf(address(usdc));
        vault.vetoRecovery(id, pk, sig);

        if (vault.balanceOf(ETH) != ethBefore || vault.balanceOf(address(usdc)) != usdcBefore) {
            _fail("vetoRecovery moved funds");
        }

        ghostRecVetoed[id] = true;
        _removePendingRecovery(slot);
        _closedRecoveryIds.push(id);
    }

    function executeRecovery(uint256 recSeed) external {
        if (_pendingRecoveryIds.length == 0) return;

        uint256 slot = recSeed % _pendingRecoveryIds.length;
        uint256 id = _pendingRecoveryIds[slot];
        PqVault.Recovery memory rec = vault.getRecovery(id);

        if (rec.executed || rec.cancelled) {
            _removePendingRecovery(slot);
            return;
        }

        bytes32[] memory newSigners = _hashesFor(_proposedIndices[id]);

        if (vm.getBlockTimestamp() < rec.executeAfter) {
            (bool unexpected,) = address(vault).call(abi.encodeCall(PqVault.executeRecovery, (id, newSigners)));
            if (unexpected) _fail("executeRecovery bypassed 7-day delay");
            return;
        }

        uint256 ethBefore = vault.balanceOf(ETH);
        uint256 usdcBefore = vault.balanceOf(address(usdc));
        uint256 ethActualBefore = address(vault).balance;
        uint256 usdcActualBefore = usdc.balanceOf(address(vault));

        vault.executeRecovery(id, newSigners);

        if (
            vault.balanceOf(ETH) != ethBefore || vault.balanceOf(address(usdc)) != usdcBefore
                || address(vault).balance != ethActualBefore || usdc.balanceOf(address(vault)) != usdcActualBefore
        ) {
            _fail("executeRecovery moved funds");
        }

        _setActiveSignerIndices(_proposedIndices[id]);
        ghostRecExecuted[id] = true;
        _removePendingRecovery(slot);
        _closedRecoveryIds.push(id);
    }

    // -------------------------------------------------------------- ERC-1271

    function verifyErc1271(bytes32 hash, uint256 extraSeed) external view {
        uint8 required = vault.threshold();
        uint256 count = required + (extraSeed % (_activeSignerIndices.length - required + 1));
        (bytes[] memory pks, bytes[] memory sigs) = _activeQuorum(count, vault.erc1271Digest(hash));

        if (vault.isValidSignature(hash, abi.encode(pks, sigs)) != ERC1271_MAGIC) {
            revert("valid erc1271 rejected");
        }

        // Raw hash without DOMAIN_ERC1271 wrapping must always be rejected.
        (bytes[] memory rawPks, bytes[] memory rawSigs) = _activeQuorum(count, hash);
        if (vault.isValidSignature(hash, abi.encode(rawPks, rawSigs)) != ERC1271_INVALID) {
            revert("unwrapped erc1271 accepted");
        }
    }

    // ----------------------------------------------------------- adversarial

    function adversarialProbe(uint256 kindSeed, uint256 idSeed, uint256 saltSeed) external {
        uint256 kind = kindSeed % 13;

        if (kind == 0 && _pendingRequestIds.length > 0) {
            // Below quorum.
            uint256 id = _pendingRequestIds[idSeed % _pendingRequestIds.length];
            uint8 required = vault.threshold();
            if (required > 1) {
                (bytes[] memory pks, bytes[] memory sigs) = _activeQuorum(required - 1, vault.digestFor(id));
                (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, pks, sigs)));
                if (ok) _fail("below quorum withdrawal succeeded");
            }
        } else if (kind == 1 && _pendingRequestIds.length > 0) {
            // Duplicate signer key.
            uint256 id = _pendingRequestIds[idSeed % _pendingRequestIds.length];
            uint8 required = vault.threshold();
            if (required >= 2) {
                bytes[] memory pks = new bytes[](required);
                bytes[] memory sigs = new bytes[](required);
                bytes32 digest = vault.digestFor(id);
                bytes memory pk = _signerPks[_activeSignerIndices[0]];
                for (uint256 i; i < required; ++i) {
                    pks[i] = pk;
                    sigs[i] = abi.encodePacked(digest);
                }
                (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, pks, sigs)));
                if (ok) _fail("duplicate key withdrawal succeeded");
            }
        } else if (kind == 2 && _pendingRequestIds.length > 0) {
            // Guardian or stranger trying to execute a withdrawal.
            uint256 id = _pendingRequestIds[idSeed % _pendingRequestIds.length];
            bytes32 digest = vault.digestFor(id);
            (bytes[] memory gPks, bytes[] memory gSigs) = _guardianQuorum(saltSeed, digest);
            (bool ok1,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, gPks, gSigs)));
            if (ok1) _fail("guardian executed withdrawal");

            bytes[] memory sPks = new bytes[](vault.threshold());
            bytes[] memory sSigs = new bytes[](vault.threshold());
            for (uint256 i; i < sPks.length; ++i) {
                sPks[i] = i == 0 ? _strangerPk : _signerPks[_activeSignerIndices[i % _activeSignerIndices.length]];
                sSigs[i] = abi.encodePacked(digest);
            }
            (bool ok2,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, sPks, sSigs)));
            if (ok2) _fail("stranger executed withdrawal");
        } else if (kind == 3 && _pendingRequestIds.length > 0) {
            // Cross-domain: ERC-1271 signature passed to executeWithdrawal.
            uint256 id = _pendingRequestIds[idSeed % _pendingRequestIds.length];
            bytes32 ercDigest = vault.erc1271Digest(vault.digestFor(id));
            (bytes[] memory pks, bytes[] memory sigs) = _activeQuorum(vault.threshold(), ercDigest);
            (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, pks, sigs)));
            if (ok) _fail("erc1271 signature executed withdrawal");
        } else if (kind == 4 && _closedRequestIds.length > 0) {
            // Replay closed (executed or cancelled) request.
            uint256 id = _closedRequestIds[idSeed % _closedRequestIds.length];
            (bytes[] memory pks, bytes[] memory sigs) = _activeQuorum(vault.threshold(), vault.digestFor(id));
            (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (id, pks, sigs)));
            if (ok) _fail("closed request replayed");
        } else if (kind == 5 && _pendingRequestIds.length > 0) {
            // Signers attempting to cancel a request (only guardians may cancel).
            uint256 id = _pendingRequestIds[idSeed % _pendingRequestIds.length];
            (bytes[] memory pks, bytes[] memory sigs) = _activeQuorum(vault.threshold(), vault.cancelDigest(id));
            (bool ok,) = address(vault).call(abi.encodeCall(PqVault.cancelWithdrawal, (id, pks, sigs)));
            if (ok) _fail("owner signers cancelled withdrawal");
        } else if (kind == 6 && _pendingRecoveryIds.length > 0) {
            // Guardian or stranger trying to veto a recovery.
            uint256 id = _pendingRecoveryIds[idSeed % _pendingRecoveryIds.length];
            bytes32 vetoDigest = vault.recoveryVetoDigest(id);
            (bool ok1,) = address(vault)
                .call(abi.encodeCall(PqVault.vetoRecovery, (id, _guardianPks[0], abi.encodePacked(vetoDigest))));
            (bool ok2,) = address(vault)
                .call(abi.encodeCall(PqVault.vetoRecovery, (id, _strangerPk, abi.encodePacked(vetoDigest))));
            if (ok1 || ok2) _fail("non-signer vetoed recovery");
        } else if (kind == 7 && _closedRecoveryIds.length > 0) {
            // Re-executing an executed or vetoed recovery.
            uint256 id = _closedRecoveryIds[idSeed % _closedRecoveryIds.length];
            bytes32[] memory set = _hashesFor(_proposedIndices[id]);
            (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeRecovery, (id, set)));
            if (ok) _fail("closed recovery executed again");
        } else if (kind == 8 && _pendingRecoveryIds.length > 0) {
            // Executing a recovery with a tampered signer set.
            uint256 id = _pendingRecoveryIds[idSeed % _pendingRecoveryIds.length];
            bytes32[] memory wrongSet = new bytes32[](1);
            wrongSet[0] = keccak256(_strangerPk);
            (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeRecovery, (id, wrongSet)));
            if (ok) _fail("recovery executed with wrong signer set");
        } else if (kind == 9) {
            // Direct unauthorized calls to PqPolicy and PqFee from non-vault address.
            address caller = address(uint160(bound(saltSeed, 1, 10_000)));
            if (caller == address(vault)) caller = address(0xDEAD);
            vm.prank(caller);
            (bool ok1,) = address(policy).call(abi.encodeCall(PqPolicy.reserve, (ETH, 1)));
            vm.prank(caller);
            (bool ok2,) = address(policy).call(abi.encodeCall(PqPolicy.release, (ETH, 1, 0, 0)));
            vm.prank(caller);
            (bool ok3,) = address(fee).call(abi.encodeCall(PqFee.accrue, (ETH, 1)));
            vm.prank(caller);
            (bool ok4,) = address(fee).call(abi.encodeCall(PqFee.consume, (ETH, 1)));
            if (ok1 || ok2 || ok3 || ok4) _fail("non-vault called PqPolicy or PqFee");
        } else if (kind == 10) {
            // Old/inactive signer (e.g. removed after recovery) cannot execute withdrawals or veto recoveries.
            (bool found, uint8 inactiveIdx) = _findInactiveSigner();
            if (found && _pendingRequestIds.length > 0) {
                uint256 reqId = _pendingRequestIds[idSeed % _pendingRequestIds.length];
                bytes32 digest = vault.digestFor(reqId);
                bytes[] memory pks = new bytes[](vault.threshold());
                bytes[] memory sigs = new bytes[](vault.threshold());
                pks[0] = _signerPks[inactiveIdx];
                sigs[0] = abi.encodePacked(digest);
                for (uint256 i = 1; i < pks.length; ++i) {
                    pks[i] = _signerPks[_activeSignerIndices[i % _activeSignerIndices.length]];
                    sigs[i] = abi.encodePacked(digest);
                }
                (bool ok,) = address(vault).call(abi.encodeCall(PqVault.executeWithdrawal, (reqId, pks, sigs)));
                if (ok) _fail("removed signer executed withdrawal");
            }
            if (found && _pendingRecoveryIds.length > 0) {
                uint256 recId = _pendingRecoveryIds[idSeed % _pendingRecoveryIds.length];
                bytes32 vetoDigest = vault.recoveryVetoDigest(recId);
                (bool ok,) = address(vault)
                    .call(
                        abi.encodeCall(
                            PqVault.vetoRecovery, (recId, _signerPks[inactiveIdx], abi.encodePacked(vetoDigest))
                        )
                    );
                if (ok) _fail("removed signer vetoed recovery");
            }
        } else if (kind == 11) {
            // Guardians cannot execute withdrawal by passing invalid recovery configuration either.
            bytes32[] memory empty = new bytes32[](0);
            (bytes[] memory gPks, bytes[] memory gSigs) = _guardianQuorum(saltSeed, bytes32(0));
            (bool ok1,) = address(vault).call(abi.encodeCall(PqVault.initiateRecovery, (empty, 1, gPks, gSigs)));
            if (ok1) _fail("invalid empty recovery set accepted");

            bytes32[] memory one = new bytes32[](1);
            one[0] = _signerHashes[0];
            bytes32 recDigest = vault.recoveryDigest(vault.recoveryCount(), one, 1);
            (bytes[] memory sPks, bytes[] memory sSigs) = _activeQuorum(vault.threshold(), recDigest);
            (bool ok2,) = address(vault).call(abi.encodeCall(PqVault.initiateRecovery, (one, 1, sPks, sSigs)));
            if (ok2) _fail("owner signers initiated recovery");
        } else if (kind == 12) {
            // Unauthorized requestWithdrawal (stranger or guardian) must fail without consuming policy budget.
            address asset = vault.balanceOf(ETH) > 0 ? ETH : address(usdc);
            if (vault.balanceOf(asset) == 0) return;
            uint64 d = uint64(vm.getBlockTimestamp() + 1 hours);
            bytes32 reqDigest = vault.requestDigest(vault.requestCount(), asset, recipient, 1, d);
            (bool ok1,) = address(vault)
                .call(
                    abi.encodeCall(
                        PqVault.requestWithdrawal, (asset, recipient, 1, d, _strangerPk, abi.encodePacked(reqDigest))
                    )
                );
            (bool ok2,) = address(vault)
                .call(
                    abi.encodeCall(
                        PqVault.requestWithdrawal,
                        (asset, recipient, 1, d, _guardianPks[0], abi.encodePacked(reqDigest))
                    )
                );
            if (ok1 || ok2) _fail("unauthorized requestWithdrawal succeeded");
        }
    }

    // -------------------------------------------------------------- view helpers

    function pendingRequestCount() external view returns (uint256) {
        return _pendingRequestIds.length;
    }

    function pendingRequestAt(uint256 index) external view returns (uint256) {
        return _pendingRequestIds[index];
    }

    function closedRequestCount() external view returns (uint256) {
        return _closedRequestIds.length;
    }

    function closedRequestAt(uint256 index) external view returns (uint256) {
        return _closedRequestIds[index];
    }

    function pendingRecoveryCount() external view returns (uint256) {
        return _pendingRecoveryIds.length;
    }

    function pendingRecoveryAt(uint256 index) external view returns (uint256) {
        return _pendingRecoveryIds[index];
    }

    function closedRecoveryCount() external view returns (uint256) {
        return _closedRecoveryIds.length;
    }

    function closedRecoveryAt(uint256 index) external view returns (uint256) {
        return _closedRecoveryIds[index];
    }

    function initialGuardianHashAt(uint256 index) external view returns (bytes32) {
        return _guardianHashes[index];
    }

    // ----------------------------------------------------------- internal helpers

    function _activeQuorum(uint256 count, bytes32 digest)
        private
        view
        returns (bytes[] memory pks, bytes[] memory sigs)
    {
        pks = new bytes[](count);
        sigs = new bytes[](count);
        for (uint256 i; i < count; ++i) {
            pks[i] = _signerPks[_activeSignerIndices[i]];
            sigs[i] = abi.encodePacked(digest);
        }
    }

    function _guardianQuorum(uint256 comboSeed, bytes32 digest)
        private
        view
        returns (bytes[] memory pks, bytes[] memory sigs)
    {
        pks = new bytes[](2);
        sigs = new bytes[](2);
        uint256 first = comboSeed % 3;
        uint256 second = (first + 1 + (comboSeed / 3) % 2) % 3;
        pks[0] = _guardianPks[first];
        pks[1] = _guardianPks[second];
        sigs[0] = abi.encodePacked(digest);
        sigs[1] = abi.encodePacked(digest);
    }

    function _hashesFor(uint8[] storage indices) private view returns (bytes32[] memory hashes) {
        hashes = new bytes32[](indices.length);
        for (uint256 i; i < indices.length; ++i) {
            hashes[i] = _signerHashes[indices[i]];
        }
    }

    function _setActiveSignerIndices(uint8[] storage indices) private {
        delete _activeSignerIndices;
        for (uint256 i; i < indices.length; ++i) {
            _activeSignerIndices.push(indices[i]);
        }
    }

    function _removePendingRequest(uint256 slot) private {
        uint256 last = _pendingRequestIds.length - 1;
        if (slot != last) _pendingRequestIds[slot] = _pendingRequestIds[last];
        _pendingRequestIds.pop();
    }

    function _removePendingRecovery(uint256 slot) private {
        uint256 last = _pendingRecoveryIds.length - 1;
        if (slot != last) _pendingRecoveryIds[slot] = _pendingRecoveryIds[last];
        _pendingRecoveryIds.pop();
    }

    function _min(uint256 a, uint256 b) private pure returns (uint256) {
        return a < b ? a : b;
    }

    function _findInactiveSigner() private view returns (bool found, uint8 idx) {
        for (uint8 candidate; candidate < 5; ++candidate) {
            bool active;
            for (uint256 j; j < _activeSignerIndices.length; ++j) {
                if (_activeSignerIndices[j] == candidate) {
                    active = true;
                    break;
                }
            }
            if (!active) return (true, candidate);
        }
        return (false, 0);
    }

    function _fail(string memory reason) private {
        if (!ghostViolation) {
            ghostViolation = true;
            ghostViolationReason = reason;
        }
    }
}
