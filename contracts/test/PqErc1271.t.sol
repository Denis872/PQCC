// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {IERC1271} from "../src/interfaces/IERC1271.sol";
import {PqVault} from "../src/PqVault.sol";
import {PqVaultFactory} from "../src/PqVaultFactory.sol";
import {MockERC20, MockVerifier} from "./mocks/Mocks.sol";

/// @notice Minimal Safe v1.4-compatible multisig test double.
/// @dev Mirrors Safe's `checkNSignatures` contract-signature path (`v == 0`), ascending
///      owner deduplication, EIP-712 transaction hashing and message-signing forwarding.
contract TestSafe is IERC1271 {
    bytes32 private constant DOMAIN_SEPARATOR_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 private constant SAFE_TX_TYPEHASH = keccak256(
        "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
    );
    bytes32 private constant SAFE_MSG_TYPEHASH = keccak256("SafeMessage(bytes message)");
    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;

    mapping(address => bool) public isOwner;
    uint256 public threshold;
    uint256 public nonce;

    error InvalidOwners();
    error InvalidSignatureLength();
    error InvalidOwnerOrder();
    error BadContractSignature();
    error BadEcdsaSignature();
    error CallFailed();

    constructor(address[] memory owners_, uint256 threshold_) {
        if (owners_.length == 0 || threshold_ == 0 || threshold_ > owners_.length) revert InvalidOwners();
        for (uint256 i; i < owners_.length; ++i) {
            address owner = owners_[i];
            if (owner == address(0) || isOwner[owner]) revert InvalidOwners();
            isOwner[owner] = true;
        }
        threshold = threshold_;
    }

    receive() external payable {}

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, block.chainid, address(this)));
    }

    function getTransactionHash(address to, uint256 value, bytes calldata data, uint256 _nonce)
        public
        view
        returns (bytes32)
    {
        bytes32 safeTxHash = keccak256(
            abi.encode(
                SAFE_TX_TYPEHASH,
                to,
                value,
                keccak256(data),
                uint8(0),
                uint256(0),
                uint256(0),
                uint256(0),
                address(0),
                address(0),
                _nonce
            )
        );
        return keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator(), safeTxHash));
    }

    function getMessageHash(bytes memory message) public view returns (bytes32) {
        bytes32 safeMsgHash = keccak256(abi.encode(SAFE_MSG_TYPEHASH, keccak256(message)));
        return keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator(), safeMsgHash));
    }

    function execTransaction(address to, uint256 value, bytes calldata data, bytes calldata signatures)
        external
        returns (bool success)
    {
        bytes32 txHash = getTransactionHash(to, value, data, nonce);
        checkNSignatures(txHash, signatures, threshold);
        nonce++;
        (success,) = to.call{value: value}(data);
        if (!success) revert CallFailed();
    }

    /// @notice Safe CompatibilityFallbackHandler-style ERC-1271 forwarding.
    function isValidSignature(bytes32 _dataHash, bytes calldata _signature) external view returns (bytes4) {
        bytes32 messageHash = getMessageHash(abi.encode(_dataHash));
        checkNSignatures(messageHash, _signature, threshold);
        return ERC1271_MAGIC;
    }

    function checkNSignatures(bytes32 dataHash, bytes calldata signatures, uint256 requiredSignatures) public view {
        if (signatures.length < requiredSignatures * 65) revert InvalidSignatureLength();

        address lastOwner;
        for (uint256 i; i < requiredSignatures; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = _signatureSplit(signatures, i);
            address currentOwner;

            if (v == 0) {
                currentOwner = address(uint160(uint256(r)));
                uint256 offset = uint256(s);
                if (offset < requiredSignatures * 65 || offset + 32 > signatures.length) {
                    revert InvalidSignatureLength();
                }
                uint256 sigLen = abi.decode(signatures[offset:offset + 32], (uint256));
                if (offset + 32 + sigLen > signatures.length) revert InvalidSignatureLength();
                bytes calldata contractSig = signatures[offset + 32:offset + 32 + sigLen];
                if (IERC1271(currentOwner).isValidSignature(dataHash, contractSig) != ERC1271_MAGIC) {
                    revert BadContractSignature();
                }
            } else {
                currentOwner = ecrecover(dataHash, v, r, s);
                if (currentOwner == address(0)) revert BadEcdsaSignature();
            }

            if (currentOwner <= lastOwner || !isOwner[currentOwner]) revert InvalidOwnerOrder();
            lastOwner = currentOwner;
        }
    }

    function _signatureSplit(bytes calldata signatures, uint256 pos)
        private
        pure
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        uint256 base = pos * 65;
        r = abi.decode(signatures[base:base + 32], (bytes32));
        s = abi.decode(signatures[base + 32:base + 64], (bytes32));
        v = uint8(signatures[base + 64]);
    }
}

contract PqErc1271Test is Test {
    bytes4 internal constant MAGIC = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;

    PqVaultFactory internal factory;
    PqVault internal vault;
    MockVerifier internal verifier;
    MockERC20 internal token;

    address internal constant RECIPIENT = address(0xBEEF);

    bytes internal pkA = abi.encodePacked("key-a");
    bytes internal pkB = abi.encodePacked("key-b");
    bytes internal pkC = abi.encodePacked("key-c");
    bytes internal pkD = abi.encodePacked("key-d");
    bytes internal pkG1 = abi.encodePacked("guardian-1");
    bytes internal pkG2 = abi.encodePacked("guardian-2");
    bytes internal pkG3 = abi.encodePacked("guardian-3");
    bytes internal pkX = abi.encodePacked("stranger");

    function setUp() public {
        vm.deal(address(this), 100 ether);
        verifier = new MockVerifier(44);
        token = new MockERC20();
        factory = new PqVaultFactory(address(verifier), address(new MockVerifier(65)), address(new MockVerifier(87)));
        vault = PqVault(factory.createVault(uint8(44), bytes32(uint256(1)), _config()));
        token.mint(address(this), 1_000_000e6);
    }

    // ---------------------------------------------------------------- ERC-1271

    function test_erc1271_valid_quorum_returns_magic() public view {
        bytes32 hash = keccak256("dao-order-1");
        bytes memory sig = _encodePair(pkA, pkB, vault.erc1271Digest(hash));
        assertEq(vault.isValidSignature(hash, sig), MAGIC);

        bytes[] memory pks = new bytes[](3);
        bytes[] memory sigs = new bytes[](3);
        bytes32 digest = vault.erc1271Digest(hash);
        pks[0] = pkA;
        pks[1] = pkB;
        pks[2] = pkC;
        sigs[0] = abi.encodePacked(digest);
        sigs[1] = abi.encodePacked(digest);
        sigs[2] = abi.encodePacked(digest);
        assertEq(vault.isValidSignature(hash, abi.encode(pks, sigs)), MAGIC);
    }

    function test_erc1271_rejects_below_quorum() public view {
        bytes32 hash = keccak256("dao-order-2");
        bytes[] memory pks = new bytes[](1);
        bytes[] memory sigs = new bytes[](1);
        pks[0] = pkA;
        sigs[0] = abi.encodePacked(vault.erc1271Digest(hash));

        assertEq(vault.isValidSignature(hash, abi.encode(pks, sigs)), INVALID);
    }

    function test_erc1271_rejects_duplicate_key() public view {
        bytes32 hash = keccak256("dup");
        bytes memory sig = _encodePair(pkA, pkA, vault.erc1271Digest(hash));
        assertEq(vault.isValidSignature(hash, sig), INVALID);
    }

    function test_erc1271_rejects_stranger_and_guardian() public view {
        bytes32 hash = keccak256("stranger");
        bytes32 digest = vault.erc1271Digest(hash);
        assertEq(vault.isValidSignature(hash, _encodePair(pkA, pkX, digest)), INVALID);
        assertEq(vault.isValidSignature(hash, _encodePair(pkG1, pkG2, digest)), INVALID);
    }

    function test_erc1271_rejects_bad_signature() public view {
        bytes32 hash = keccak256("bad-sig");
        bytes memory sig = _encodePair(pkA, pkB, keccak256("wrong"));
        assertEq(vault.isValidSignature(hash, sig), INVALID);
    }

    function test_erc1271_rejects_length_mismatch() public view {
        bytes32 hash = keccak256("mismatch");
        bytes[] memory pks = new bytes[](2);
        bytes[] memory sigs = new bytes[](1);
        pks[0] = pkA;
        pks[1] = pkB;
        sigs[0] = abi.encodePacked(vault.erc1271Digest(hash));

        assertEq(vault.isValidSignature(hash, abi.encode(pks, sigs)), INVALID);
    }

    function testFuzz_erc1271_malformed_bytes_never_revert(bytes32 hash, bytes calldata garbage) public view {
        bytes4 result = vault.isValidSignature(hash, garbage);
        assertTrue(result == INVALID || result == MAGIC);
    }

    function test_erc1271_rejects_crafted_malformed_headers() public view {
        bytes32 hash = keccak256("crafted");

        assertEq(vault.isValidSignature(hash, ""), INVALID);
        assertEq(vault.isValidSignature(hash, new bytes(63)), INVALID);
        assertEq(vault.isValidSignature(hash, abi.encode(type(uint256).max, uint256(64))), INVALID);
        assertEq(vault.isValidSignature(hash, abi.encode(uint256(64), type(uint256).max)), INVALID);

        // Count exceeds signer set size or points past end of payload.
        assertEq(vault.isValidSignature(hash, abi.encodePacked(uint256(64), uint256(64), type(uint256).max)), INVALID);
        assertEq(
            vault.isValidSignature(
                hash,
                abi.encodePacked(uint256(64), uint256(64), uint256(4), uint256(0), uint256(0), uint256(0), uint256(0))
            ),
            INVALID
        );

        // Element relative offset or length overflows.
        assertEq(
            vault.isValidSignature(
                hash, abi.encodePacked(uint256(64), uint256(64), uint256(2), type(uint256).max, uint256(0))
            ),
            INVALID
        );
        assertEq(
            vault.isValidSignature(
                hash,
                abi.encodePacked(uint256(64), uint256(64), uint256(2), uint256(64), uint256(64), type(uint256).max)
            ),
            INVALID
        );
    }

    function test_erc1271_domain_separation_and_replay_protection() public {
        vault.deposit{value: 2 ether}();
        uint64 deadline = uint64(block.timestamp + 7 days);
        bytes32 reqDigest = vault.requestDigest(vault.requestCount(), address(0), RECIPIENT, 0.2 ether, deadline);
        uint256 id =
            vault.requestWithdrawal(address(0), RECIPIENT, 0.2 ether, deadline, pkA, abi.encodePacked(reqDigest));
        bytes32 withdrawDigest = vault.digestFor(id);

        // A valid signature for withdrawDigest is rejected by isValidSignature even if the
        // caller passes withdrawDigest itself as `hash`, because ERC-1271 wraps it in DOMAIN_ERC1271.
        assertEq(vault.isValidSignature(withdrawDigest, _encodePair(pkA, pkB, withdrawDigest)), INVALID);

        // Conversely, an ERC-1271 signature over withdrawDigest cannot execute the withdrawal.
        bytes32 ercDigest = vault.erc1271Digest(withdrawDigest);
        bytes[] memory keys = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        keys[0] = pkA;
        keys[1] = pkB;
        sigs[0] = abi.encodePacked(ercDigest);
        sigs[1] = abi.encodePacked(ercDigest);
        vm.expectRevert(PqVault.BadSignature.selector);
        vault.executeWithdrawal(id, keys, sigs);

        // Cross-vault and cross-chain replay fail.
        PqVault other = PqVault(factory.createVault(uint8(44), bytes32(uint256(2)), _config()));
        bytes32 hash = keccak256("order");
        bytes memory vaultSig = _encodePair(pkA, pkB, vault.erc1271Digest(hash));
        assertEq(other.isValidSignature(hash, vaultSig), INVALID);

        vm.chainId(block.chainid + 1);
        assertEq(vault.isValidSignature(hash, vaultSig), INVALID);
    }

    function test_erc1271_tracks_recovery_signer_rotation() public {
        bytes32[] memory newSigners = new bytes32[](2);
        newSigners[0] = keccak256(pkB);
        newSigners[1] = keccak256(pkD);

        uint256 recoveryId = vault.recoveryCount();
        bytes32 recoveryDigest = vault.recoveryDigest(recoveryId, newSigners, 2);
        bytes[] memory gKeys = new bytes[](2);
        bytes[] memory gSigs = new bytes[](2);
        gKeys[0] = pkG1;
        gKeys[1] = pkG2;
        gSigs[0] = abi.encodePacked(recoveryDigest);
        gSigs[1] = abi.encodePacked(recoveryDigest);

        vault.initiateRecovery(newSigners, 2, gKeys, gSigs);
        vm.warp(vm.getBlockTimestamp() + 7 days + 1);
        vault.executeRecovery(recoveryId, newSigners);

        bytes32 hash = keccak256("post-recovery");
        bytes32 digest = vault.erc1271Digest(hash);
        assertEq(vault.isValidSignature(hash, _encodePair(pkA, pkB, digest)), INVALID);
        assertEq(vault.isValidSignature(hash, _encodePair(pkB, pkD, digest)), MAGIC);
    }

    function test_erc1271_returns_invalid_when_verifier_reverts() public {
        bytes32 hash = keccak256("revert-check");
        bytes32 digest = vault.erc1271Digest(hash);
        bytes memory sig = _encodePair(pkA, pkB, digest);

        vm.mockCallRevert(
            address(verifier), abi.encodeWithSignature("verify(bytes,bytes,bytes32)"), bytes("verifier revert")
        );
        assertEq(vault.isValidSignature(hash, sig), INVALID);
    }

    function test_legacy_safe_1271_bytes_overload() public view {
        bytes memory data = abi.encodePacked("safe-tx-payload");
        bytes32 digest = vault.erc1271Digest(keccak256(data));
        bytes memory sig = _encodePair(pkA, pkB, digest);

        (bool ok, bytes memory ret) =
            address(vault).staticcall(abi.encodeWithSignature("isValidSignature(bytes,bytes)", data, sig));
        assertTrue(ok);
        assertEq(abi.decode(ret, (bytes4)), bytes4(0x20c13b0b));

        (bool badOk, bytes memory badRet) =
            address(vault).staticcall(abi.encodeWithSignature("isValidSignature(bytes,bytes)", data, hex"1234"));
        assertTrue(badOk);
        assertEq(abi.decode(badRet, (bytes4)), INVALID);
    }

    // -------------------------------------------------------- Safe integration

    function test_safe_owned_by_vault_executes_tx() public {
        address[] memory owners = new address[](1);
        owners[0] = address(vault);
        TestSafe safe = new TestSafe(owners, 1);

        vm.deal(address(safe), 5 ether);
        token.transfer(address(safe), 10_000e6);

        bytes memory callData = abi.encodeCall(MockERC20.transfer, (RECIPIENT, 2_500e6));
        bytes32 safeTxHash = safe.getTransactionHash(address(token), 0, callData, safe.nonce());
        bytes memory vaultSig = _encodePair(pkA, pkB, vault.erc1271Digest(safeTxHash));
        bytes memory packedSafeSig = _packSafeContractSig(address(vault), 65, vaultSig);

        bool ok = safe.execTransaction(address(token), 0, callData, packedSafeSig);
        assertTrue(ok);
        assertEq(token.balanceOf(RECIPIENT), 2_500e6);
        assertEq(safe.nonce(), 1);

        // Replaying the same signature fails because the Safe nonce incremented.
        vm.expectRevert(TestSafe.BadContractSignature.selector);
        safe.execTransaction(address(token), 0, callData, packedSafeSig);
    }

    function test_safe_with_vault_and_eoa_co_owners() public {
        uint256 eoaPrivateKey = 0xA11CE;
        address eoa = vm.addr(eoaPrivateKey);

        address[] memory owners = new address[](2);
        bool vaultFirst = address(vault) < eoa;
        owners[0] = vaultFirst ? address(vault) : eoa;
        owners[1] = vaultFirst ? eoa : address(vault);

        TestSafe safe = new TestSafe(owners, 2);
        vm.deal(address(safe), 3 ether);

        bytes32 safeTxHash = safe.getTransactionHash(RECIPIENT, 1 ether, "", safe.nonce());

        (uint8 v, bytes32 r, bytes32 s) = vm.sign(eoaPrivateKey, safeTxHash);
        bytes memory eoaSig = abi.encodePacked(r, s, v);

        bytes memory vaultSig = _encodePair(pkA, pkC, vault.erc1271Digest(safeTxHash));
        bytes memory contractSlot = _packSafeContractSig(address(vault), 130, vaultSig);

        bytes memory combined;
        if (vaultFirst) {
            bytes memory slot0 = _slice65(contractSlot, 0);
            bytes memory dyn0 = _sliceTail(contractSlot, 65);
            combined = abi.encodePacked(slot0, eoaSig, dyn0);
        } else {
            combined = abi.encodePacked(eoaSig, contractSlot);
        }

        uint256 beforeBalance = RECIPIENT.balance;
        assertTrue(safe.execTransaction(RECIPIENT, 1 ether, "", combined));
        assertEq(RECIPIENT.balance - beforeBalance, 1 ether);
    }

    function test_safe_rejects_insufficient_vault_quorum_and_forwards_erc1271_message() public {
        address[] memory owners = new address[](1);
        owners[0] = address(vault);
        TestSafe safe = new TestSafe(owners, 1);
        vm.deal(address(safe), 2 ether);

        // 1 of 3 vault signers is rejected by the Safe.
        bytes32 safeTxHash = safe.getTransactionHash(RECIPIENT, 1 ether, "", safe.nonce());
        bytes[] memory oneKey = new bytes[](1);
        bytes[] memory oneSig = new bytes[](1);
        oneKey[0] = pkA;
        oneSig[0] = abi.encodePacked(vault.erc1271Digest(safeTxHash));
        bytes memory badPacked = _packSafeContractSig(address(vault), 65, abi.encode(oneKey, oneSig));

        vm.expectRevert(TestSafe.BadContractSignature.selector);
        safe.execTransaction(RECIPIENT, 1 ether, "", badPacked);

        // Safe-level ERC-1271 message forwarding (e.g. CoW / Permit2) works via PqVault.
        bytes32 orderHash = keccak256("cow-swap-order");
        bytes32 safeMsgHash = safe.getMessageHash(abi.encode(orderHash));
        bytes memory msgVaultSig = _encodePair(pkB, pkC, vault.erc1271Digest(safeMsgHash));
        bytes memory msgPacked = _packSafeContractSig(address(vault), 65, msgVaultSig);
        assertEq(safe.isValidSignature(orderHash, msgPacked), MAGIC);
    }

    function test_safe_and_vault_treasury_roundtrip() public {
        address[] memory owners = new address[](1);
        owners[0] = address(vault);
        TestSafe safe = new TestSafe(owners, 1);

        // Safe funds the post-quantum vault with USDC, then the vault authorizes sending it
        // back to the Safe via ML-DSA quorum and the Safe forwards a payment via ERC-1271.
        token.transfer(address(safe), 50_000e6);

        bytes memory approveCall = abi.encodeCall(MockERC20.approve, (address(vault), 50_000e6));
        bytes32 approveHash = safe.getTransactionHash(address(token), 0, approveCall, safe.nonce());
        assertTrue(
            safe.execTransaction(
                address(token),
                0,
                approveCall,
                _packSafeContractSig(address(vault), 65, _encodePair(pkA, pkB, vault.erc1271Digest(approveHash)))
            )
        );

        bytes memory depositCall = abi.encodeCall(PqVault.depositToken, (address(token), 50_000e6));
        bytes32 depositHash = safe.getTransactionHash(address(vault), 0, depositCall, safe.nonce());
        assertTrue(
            safe.execTransaction(
                address(vault),
                0,
                depositCall,
                _packSafeContractSig(address(vault), 65, _encodePair(pkA, pkB, vault.erc1271Digest(depositHash)))
            )
        );
        assertEq(vault.balanceOf(address(token)), 50_000e6);

        uint64 deadline = uint64(block.timestamp + 7 days);
        bytes32 reqDigest = vault.requestDigest(vault.requestCount(), address(token), address(safe), 10_000e6, deadline);
        uint256 id = vault.requestWithdrawal(
            address(token), address(safe), 10_000e6, deadline, pkA, abi.encodePacked(reqDigest)
        );
        bytes[] memory keys = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        keys[0] = pkA;
        keys[1] = pkB;
        sigs[0] = abi.encodePacked(vault.digestFor(id));
        sigs[1] = abi.encodePacked(vault.digestFor(id));
        vault.executeWithdrawal(id, keys, sigs);

        assertEq(token.balanceOf(address(safe)), 10_000e6);
        assertEq(vault.balanceOf(address(token)), 40_000e6);
    }

    // ----------------------------------------------------------------- helpers

    function _encodePair(bytes memory first, bytes memory second, bytes32 digest) internal pure returns (bytes memory) {
        bytes[] memory pks = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        pks[0] = first;
        pks[1] = second;
        sigs[0] = abi.encodePacked(digest);
        sigs[1] = abi.encodePacked(digest);
        return abi.encode(pks, sigs);
    }

    function _packSafeContractSig(address signer, uint256 offset, bytes memory contractSig)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            bytes32(uint256(uint160(signer))), bytes32(offset), uint8(0), uint256(contractSig.length), contractSig
        );
    }

    function _slice65(bytes memory data, uint256 start) internal pure returns (bytes memory out) {
        out = new bytes(65);
        for (uint256 i; i < 65; ++i) {
            out[i] = data[start + i];
        }
    }

    function _sliceTail(bytes memory data, uint256 start) internal pure returns (bytes memory out) {
        out = new bytes(data.length - start);
        for (uint256 i; i < out.length; ++i) {
            out[i] = data[start + i];
        }
    }

    function _config() internal view returns (PqVault.Config memory) {
        bytes32[] memory signers_ = new bytes32[](3);
        signers_[0] = keccak256(pkA);
        signers_[1] = keccak256(pkB);
        signers_[2] = keccak256(pkC);

        bytes32[] memory guardians_ = new bytes32[](3);
        guardians_[0] = keccak256(pkG1);
        guardians_[1] = keccak256(pkG2);
        guardians_[2] = keccak256(pkG3);

        address[] memory assets = new address[](2);
        assets[0] = address(0);
        assets[1] = address(token);

        uint256[] memory large = new uint256[](2);
        large[0] = 1 ether;
        large[1] = 100_000e6;

        uint256[] memory txLim = new uint256[](2);
        txLim[0] = 10 ether;
        txLim[1] = 1_000_000e6;

        uint256[] memory dailyLim = new uint256[](2);
        dailyLim[0] = 100 ether;
        dailyLim[1] = 10_000_000e6;

        uint256[] memory monthlyLim = new uint256[](2);
        monthlyLim[0] = 300 ether;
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
            feeRateBps: 0,
            feeRecipient: address(0)
        });
    }
}
