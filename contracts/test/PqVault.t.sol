// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";

import {PqPolicy} from "../src/PqPolicy.sol";
import {PqVault} from "../src/PqVault.sol";
import {PqVaultFactory} from "../src/PqVaultFactory.sol";
import {FeeOnTransferERC20, MockERC20, MockVerifier} from "./mocks/Mocks.sol";

contract ShortReturnVerifier {
    function parameter_set() external pure returns (bytes memory) {
        return hex"2c";
    }
}

contract ReentrantDepositToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    PqVault public target;
    bytes4 public reentryError;

    function setTarget(PqVault target_) external {
        target = target_;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        if (address(target) != address(0)) {
            try target.depositToken(address(this), 1) {}
            catch (bytes memory reason) {
                if (reason.length >= 4) reentryError = bytes4(reason);
            }
        }
        return true;
    }
}

contract PqVaultTest is Test {
    PqVault internal vault;
    MockVerifier internal verifier;
    MockVerifier internal verifier65;
    MockVerifier internal verifier87;
    MockERC20 internal token;
    MockERC20 internal other;

    address internal constant RECIPIENT = address(0xBEEF);

    bytes internal pkA = abi.encodePacked("key-a");
    bytes internal pkB = abi.encodePacked("key-b");
    bytes internal pkC = abi.encodePacked("key-c");
    bytes internal pkG1 = abi.encodePacked("guardian-1");
    bytes internal pkG2 = abi.encodePacked("guardian-2");
    bytes internal pkG3 = abi.encodePacked("guardian-3");
    bytes internal pkX = abi.encodePacked("stranger");

    uint64 internal constant DEADLINE = 30 days;
    uint256 internal constant ETH_LARGE = 1 ether;
    uint256 internal constant TOKEN_LARGE = 1000e6;

    function setUp() public {
        vm.deal(address(this), 100 ether);

        verifier = new MockVerifier(44);
        verifier65 = new MockVerifier(65);
        verifier87 = new MockVerifier(87);
        token = new MockERC20();
        other = new MockERC20();

        vault = new PqVault(address(verifier), _config(address(token)));

        token.mint(address(this), 1_000_000e6);
        token.approve(address(vault), type(uint256).max);
    }

    // ---------------------------------------------------------------- deposits

    function test_deposit_updates_balance() public {
        vault.deposit{value: 3 ether}();
        assertEq(vault.balanceOf(address(0)), 3 ether);
        assertEq(address(vault).balance, 3 ether);
        assertEq(vault.isAsset(address(0)), true);
    }

    function test_deposit_rejects_zero() public {
        vm.expectRevert(PqVault.ZeroAmount.selector);
        vault.deposit{value: 0}();
    }

    function test_deposit_token_and_withdraw() public {
        vault.depositToken(address(token), 5_000e6);
        assertEq(vault.balanceOf(address(token)), 5_000e6);

        uint256 id = _request(vault, address(token), RECIPIENT, 500e6, DEADLINE);
        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        assertEq(token.balanceOf(RECIPIENT), 500e6);
        assertEq(vault.balanceOf(address(token)), 4_500e6);
    }

    function test_deposit_token_rejects_unsupported() public {
        vm.expectRevert(PqVault.NotAsset.selector);
        vault.depositToken(address(other), 1);
    }

    function test_deposit_token_rejects_fee_on_transfer() public {
        FeeOnTransferERC20 feeToken = new FeeOnTransferERC20();
        feeToken.mint(address(this), 10_000);

        address[] memory assets = new address[](1);
        assets[0] = address(feeToken);

        PqVault.Config memory config = PqVault.Config({
            signers: _signers(),
            threshold: 2,
            guardians: _guardians(),
            guardianThreshold: 2,
            assets: assets,
            largeThresholds: _one(1e6),
            txLimits: _one(1e6),
            dailyLimits: _one(1e7),
            monthlyLimits: _one(1e8),
            feeRateBps: 0,
            feeRecipient: address(0)
        });

        PqVault feeVault = new PqVault(address(verifier), config);

        vm.expectRevert(PqVault.TransferFailed.selector);
        feeVault.depositToken(address(feeToken), 1_000);
    }

    // ------------------------------------------------------------------ policy

    function test_policy_is_deployed_by_the_vault() public view {
        assertEq(address(vault.policy()).code.length > 0, true);
        assertEq(vault.policy().vault(), address(vault));
    }

    function test_request_reserves_policy_budget() public {
        vault.deposit{value: 1 ether}();
        (uint256 dailyBefore, uint256 monthlyBefore) = vault.policy().remaining(address(0));

        uint256 id = _request(vault, address(0), RECIPIENT, 0.4 ether, DEADLINE);
        (uint256 dailyAfter, uint256 monthlyAfter) = vault.policy().remaining(address(0));
        assertEq(dailyAfter, dailyBefore - 0.4 ether);
        assertEq(monthlyAfter, monthlyBefore - 0.4 ether);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        (uint256 dailyFinal, uint256 monthlyFinal) = vault.policy().remaining(address(0));
        assertEq(dailyFinal, dailyAfter);
        assertEq(monthlyFinal, monthlyAfter);
    }

    function test_cancel_releases_policy_budget() public {
        vault.deposit{value: 1 ether}();
        (uint256 dailyBefore,) = vault.policy().remaining(address(0));

        uint256 id = _request(vault, address(0), RECIPIENT, 0.4 ether, DEADLINE);
        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkG1, pkG2, vault.cancelDigest(id));
        vault.cancelWithdrawal(id, pks, sigs);

        (uint256 dailyAfter,) = vault.policy().remaining(address(0));
        assertEq(dailyAfter, dailyBefore);
    }

    function test_request_above_policy_transaction_limit_reverts() public {
        PqVault limited = _vaultWithPolicy(_one(0.1 ether), _one(1 ether), _one(3 ether));
        limited.deposit{value: 1 ether}();

        bytes32 d = limited.requestDigest(limited.requestCount(), address(0), RECIPIENT, 0.2 ether, DEADLINE);
        vm.expectRevert(abi.encodeWithSelector(PqPolicy.LimitExceeded.selector, PqPolicy.Kind.Transaction));
        limited.requestWithdrawal(address(0), RECIPIENT, 0.2 ether, DEADLINE, pkA, abi.encodePacked(d));
    }

    function test_request_above_policy_daily_limit_reverts() public {
        PqVault limited = _vaultWithPolicy(_one(0.1 ether), _one(0.2 ether), _one(1 ether));
        limited.deposit{value: 1 ether}();

        _request(limited, address(0), RECIPIENT, 0.1 ether, DEADLINE);
        _request(limited, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        bytes32 d = limited.requestDigest(limited.requestCount(), address(0), RECIPIENT, 0.1 ether, DEADLINE);
        vm.expectRevert(abi.encodeWithSelector(PqPolicy.LimitExceeded.selector, PqPolicy.Kind.Daily));
        limited.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkA, abi.encodePacked(d));
    }

    // ------------------------------------------------------------- withdrawals

    function test_withdraw_executes_with_quorum() public {
        vault.deposit{value: 5 ether}();

        uint256 id = _request(vault, address(0), RECIPIENT, 0.4 ether, DEADLINE);
        uint256 before = RECIPIENT.balance;

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        assertEq(RECIPIENT.balance - before, 0.4 ether);
        assertEq(vault.balanceOf(address(0)), 4.6 ether);
        assertEq(vault.getRequest(id).executed, true);
    }

    function test_withdraw_reverts_below_quorum() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        bytes[] memory pks = new bytes[](1);
        bytes[] memory sigs = new bytes[](1);
        pks[0] = pkA;
        sigs[0] = abi.encodePacked(vault.digestFor(id));

        vm.expectRevert(PqVault.QuorumNotMet.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_withdraw_reverts_on_duplicate_key() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkA, vault.digestFor(id));
        vm.expectRevert(PqVault.DuplicateKey.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_withdraw_reverts_for_stranger() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkX, vault.digestFor(id));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_withdraw_reverts_on_bad_signature() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        sigs[1] = abi.encodePacked(bytes32(uint256(0xdead)));

        vm.expectRevert(PqVault.BadSignature.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_large_withdrawal_waits_for_timelock() public {
        vault.deposit{value: 5 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, ETH_LARGE + 1, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));

        vm.expectRevert(PqVault.NotYetExecutable.selector);
        vault.executeWithdrawal(id, pks, sigs);

        vm.warp(block.timestamp + 48 hours + 1);
        vault.executeWithdrawal(id, pks, sigs);
        assertEq(vault.getRequest(id).executed, true);
    }

    function test_withdrawal_below_threshold_has_no_timelock() public {
        vault.deposit{value: 5 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, ETH_LARGE, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);
        assertEq(vault.getRequest(id).executed, true);
    }

    function test_guardians_can_cancel() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkG1, pkG2, vault.cancelDigest(id));
        vault.cancelWithdrawal(id, pks, sigs);

        (bytes[] memory ownerPks, bytes[] memory ownerSigs) = _pair(pkA, pkB, vault.digestFor(id));
        vm.expectRevert(PqVault.AlreadyClosed.selector);
        vault.executeWithdrawal(id, ownerPks, ownerSigs);
    }

    function test_non_guardian_cannot_cancel() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.cancelDigest(id));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.cancelWithdrawal(id, pks, sigs);
    }

    function test_replay_reverts() public {
        vault.deposit{value: 1 ether}();
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        (bytes[] memory pks, bytes[] memory sigs) = _pair(pkA, pkB, vault.digestFor(id));
        vault.executeWithdrawal(id, pks, sigs);

        vm.expectRevert(PqVault.AlreadyClosed.selector);
        vault.executeWithdrawal(id, pks, sigs);
    }

    function test_unknown_asset_reverts() public {
        vm.expectRevert(PqVault.NotAsset.selector);
        vault.requestWithdrawal(address(other), RECIPIENT, 1, DEADLINE, pkA, hex"");
    }

    function test_zero_amount_reverts() public {
        vm.expectRevert(PqVault.ZeroAmount.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0, DEADLINE, pkA, hex"");
    }

    function test_expired_deadline_reverts() public {
        vault.deposit{value: 1 ether}();
        vm.expectRevert(PqVault.DeadlinePassed.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, uint64(block.timestamp), pkA, hex"");

        vm.expectRevert(PqVault.DeadlinePassed.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, uint64(type(uint48).max) + 1, pkA, hex"");
    }

    function test_request_beyond_balance_reverts() public {
        vault.deposit{value: 1 ether}();
        vm.expectRevert(PqVault.InsufficientBalance.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 2 ether, DEADLINE, pkA, hex"");
    }

    function test_digest_is_bound_to_request() public {
        vault.deposit{value: 4 ether}();
        uint256 first = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);
        uint256 second = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        assertTrue(vault.digestFor(first) != vault.digestFor(second));
    }

    // --------------------------------------------------- security regressions

    function test_request_requires_valid_signer_signature() public {
        vault.deposit{value: 1 ether}();
        bytes32 d = vault.requestDigest(0, address(0), RECIPIENT, 0.1 ether, DEADLINE);

        // Stranger and guardians cannot create requests or spend policy budget.
        vm.prank(address(0xBAD));
        vm.expectRevert(PqVault.NotSigner.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkX, abi.encodePacked(d));

        vm.expectRevert(PqVault.NotSigner.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkG1, abi.encodePacked(d));

        // Wrong signature or signature for a different amount/recipient/nonce is rejected.
        vm.expectRevert(PqVault.BadSignature.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkA, abi.encodePacked(bytes32(uint256(1))));

        // Valid withdrawal execution digest cannot be replayed as a request signature.
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, DEADLINE);
        bytes32 wDigest = vault.digestFor(id);
        vm.expectRevert(PqVault.BadSignature.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, DEADLINE, pkA, abi.encodePacked(wDigest));
    }

    function test_large_request_with_deadline_before_timelock_reverts() public {
        vault.deposit{value: 5 ether}();
        uint64 tooShort = uint64(block.timestamp + 48 hours);
        bytes32 d = vault.requestDigest(0, address(0), RECIPIENT, ETH_LARGE + 1, tooShort);

        vm.expectRevert(PqVault.DeadlinePassed.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, ETH_LARGE + 1, tooShort, pkA, abi.encodePacked(d));
    }

    function test_expire_withdrawal_releases_policy_without_guardians() public {
        vault.deposit{value: 5 ether}();
        (uint256 dailyBefore,) = vault.policy().remaining(address(0));

        uint64 shortDeadline = uint64(block.timestamp + 1 hours);
        uint256 id = _request(vault, address(0), RECIPIENT, 0.4 ether, shortDeadline);

        vm.expectRevert(PqVault.NotExpired.selector);
        vault.expireWithdrawal(id);

        vm.warp(shortDeadline);
        vm.prank(address(0xCAFE));
        vault.expireWithdrawal(id);

        assertEq(vault.getRequest(id).cancelled, true);
        (uint256 dailyAfter,) = vault.policy().remaining(address(0));
        assertEq(dailyAfter, dailyBefore);

        vm.expectRevert(PqVault.AlreadyClosed.selector);
        vault.expireWithdrawal(id);
        vm.expectRevert(PqVault.InvalidId.selector);
        vault.expireWithdrawal(999);
    }

    function test_rejects_zero_or_vault_recipient_and_non_asset_eth_deposit() public {
        vault.deposit{value: 1 ether}();

        vm.expectRevert(PqVault.InvalidRecipient.selector);
        vault.requestWithdrawal(address(0), address(0), 0.1 ether, DEADLINE, pkA, hex"");

        vm.expectRevert(PqVault.InvalidRecipient.selector);
        vault.requestWithdrawal(address(0), address(vault), 0.1 ether, DEADLINE, pkA, hex"");

        // Vault configured only for ERC-20 rejects native ETH deposit with NotAsset.
        address[] memory tokenOnlyAssets = new address[](1);
        tokenOnlyAssets[0] = address(token);
        PqVault tokenOnly = new PqVault(
            address(verifier),
            PqVault.Config({
                signers: _signers(),
                threshold: 2,
                guardians: _guardians(),
                guardianThreshold: 2,
                assets: tokenOnlyAssets,
                largeThresholds: _one(TOKEN_LARGE),
                txLimits: _one(1_000_000e6),
                dailyLimits: _one(10_000_000e6),
                monthlyLimits: _one(30_000_000e6),
                feeRateBps: 0,
                feeRecipient: address(0)
            })
        );
        vm.expectRevert(PqVault.NotAsset.selector);
        tokenOnly.deposit{value: 1 ether}();
    }

    function test_constructor_and_factory_validate_assets_and_verifiers() public {
        // Zero signer hash rejected.
        bytes32[] memory badSigners = _signers();
        badSigners[2] = bytes32(0);
        PqVault.Config memory cfg = _config(address(token));
        cfg.signers = badSigners;
        vm.expectRevert(PqVault.InvalidConfig.selector);
        new PqVault(address(verifier), cfg);

        // Duplicate assets rejected.
        cfg = _config(address(token));
        cfg.assets[1] = address(0);
        vm.expectRevert(PqVault.InvalidConfig.selector);
        new PqVault(address(verifier), cfg);

        // Non-contract token address rejected.
        cfg = _config(address(0x123456));
        vm.expectRevert(PqVault.InvalidConfig.selector);
        new PqVault(address(verifier), cfg);

        // EOA verifier rejected by factory.
        vm.expectRevert(PqVaultFactory.InvalidVerifier.selector);
        new PqVaultFactory(address(0xDEAD), address(verifier65), address(verifier87));

        // Contract missing parameter_set(), returning < 32 bytes, or wrong parameter set is rejected.
        vm.expectRevert(PqVaultFactory.InvalidVerifier.selector);
        new PqVaultFactory(address(token), address(verifier65), address(verifier87));

        ShortReturnVerifier shortVerifier = new ShortReturnVerifier();
        vm.expectRevert(PqVaultFactory.InvalidVerifier.selector);
        new PqVaultFactory(address(shortVerifier), address(verifier65), address(verifier87));

        vm.expectRevert(PqVaultFactory.InvalidVerifier.selector);
        new PqVaultFactory(address(verifier65), address(verifier65), address(verifier87));
    }

    function test_request_enforces_max_request_ttl() public {
        vault.deposit{value: 1 ether}();
        uint64 overTtl = uint64(block.timestamp + vault.MAX_REQUEST_TTL() + 1);
        bytes32 overDigest = vault.requestDigest(0, address(0), RECIPIENT, 0.1 ether, overTtl);

        vm.expectRevert(PqVault.DeadlinePassed.selector);
        vault.requestWithdrawal(address(0), RECIPIENT, 0.1 ether, overTtl, pkA, abi.encodePacked(overDigest));

        uint64 exactMax = uint64(block.timestamp + vault.MAX_REQUEST_TTL());
        uint256 id = _request(vault, address(0), RECIPIENT, 0.1 ether, exactMax);
        assertEq(vault.getRequest(id).deadline, exactMax);
    }

    function test_deposit_token_blocks_reentrant_callback() public {
        ReentrantDepositToken hookToken = new ReentrantDepositToken();
        hookToken.mint(address(this), 1_000);

        address[] memory assets = new address[](1);
        assets[0] = address(hookToken);
        PqVault hookVault = new PqVault(
            address(verifier),
            PqVault.Config({
                signers: _signers(),
                threshold: 2,
                guardians: _guardians(),
                guardianThreshold: 2,
                assets: assets,
                largeThresholds: _one(100),
                txLimits: _one(100),
                dailyLimits: _one(500),
                monthlyLimits: _one(1000),
                feeRateBps: 0,
                feeRecipient: address(0)
            })
        );
        hookToken.approve(address(hookVault), type(uint256).max);
        hookToken.setTarget(hookVault);

        hookVault.depositToken(address(hookToken), 100);
        assertEq(hookToken.reentryError(), PqVault.Reentrant.selector);
        assertEq(hookVault.balanceOf(address(hookToken)), 100);
    }

    // ---------------------------------------------------------------- factory

    function test_factory_deploys_deterministically() public {
        PqVaultFactory factory = new PqVaultFactory(address(verifier), address(verifier65), address(verifier87));

        address predicted = vm.computeCreate2Address(
            bytes32(uint256(1)),
            keccak256(
                bytes.concat(type(PqVault).creationCode, abi.encode(address(verifier65), _config(address(token))))
            ),
            address(factory)
        );

        address deployed = factory.createVault(uint8(65), bytes32(uint256(1)), _config(address(token)));

        assertEq(deployed, predicted);
        assertEq(factory.verifierFor(65), address(verifier65));
    }

    function test_factory_rejects_unknown_parameter_set() public {
        PqVaultFactory factory = new PqVaultFactory(address(verifier), address(verifier65), address(verifier87));
        vm.expectRevert(PqVaultFactory.UnknownParameterSet.selector);
        factory.verifierFor(99);
    }

    // --------------------------------------------------------------- helpers

    function _signers() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkA);
        list[1] = keccak256(pkB);
        list[2] = keccak256(pkC);
    }

    function _guardians() internal view returns (bytes32[] memory list) {
        list = new bytes32[](3);
        list[0] = keccak256(pkG1);
        list[1] = keccak256(pkG2);
        list[2] = keccak256(pkG3);
    }

    function _assets(address token_) internal pure returns (address[] memory list) {
        list = new address[](2);
        list[0] = address(0);
        list[1] = token_;
    }

    function _limits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = ETH_LARGE;
        list[1] = TOKEN_LARGE;
    }

    function _txLimits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = 10 ether;
        list[1] = 1_000_000e6;
    }

    function _dailyLimits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = 100 ether;
        list[1] = 10_000_000e6;
    }

    function _monthlyLimits() internal pure returns (uint256[] memory list) {
        list = new uint256[](2);
        list[0] = 300 ether;
        list[1] = 30_000_000e6;
    }

    function _one(uint256 value) internal pure returns (uint256[] memory list) {
        list = new uint256[](1);
        list[0] = value;
    }

    function _config(address token_) internal view returns (PqVault.Config memory) {
        return PqVault.Config({
            signers: _signers(),
            threshold: 2,
            guardians: _guardians(),
            guardianThreshold: 2,
            assets: _assets(token_),
            largeThresholds: _limits(),
            txLimits: _txLimits(),
            dailyLimits: _dailyLimits(),
            monthlyLimits: _monthlyLimits(),
            feeRateBps: 0,
            feeRecipient: address(0)
        });
    }

    function _vaultWithPolicy(uint256[] memory txLimits, uint256[] memory dailyLimits, uint256[] memory monthlyLimits)
        internal
        returns (PqVault)
    {
        address[] memory assets = new address[](1);
        assets[0] = address(0);

        PqVault.Config memory config = PqVault.Config({
            signers: _signers(),
            threshold: 2,
            guardians: _guardians(),
            guardianThreshold: 2,
            assets: assets,
            largeThresholds: _one(ETH_LARGE),
            txLimits: txLimits,
            dailyLimits: dailyLimits,
            monthlyLimits: monthlyLimits,
            feeRateBps: 0,
            feeRecipient: address(0)
        });

        return new PqVault(address(verifier), config);
    }

    function _request(PqVault target, address asset, address to, uint256 amount, uint64 deadline)
        internal
        returns (uint256)
    {
        bytes32 digest = target.requestDigest(target.requestCount(), asset, to, amount, deadline);
        return target.requestWithdrawal(asset, to, amount, deadline, pkA, abi.encodePacked(digest));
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
}
