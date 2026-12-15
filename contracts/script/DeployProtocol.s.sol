// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";

import {PqVaultFactory} from "../src/PqVaultFactory.sol";

/// @title DeployProtocol
/// @notice Deterministic deployment script for `PqVaultFactory` referencing pre-deployed
///         and ArbOS-cached Stylus ML-DSA verifiers (`44`, `65`, `87`).
/// @dev Uses parameterless `vm.startBroadcast()` so operators sign via hardware wallets
///      (`--ledger` / `--trezor`) or stage calldata for a deployment multisig (`--sender`).
contract DeployProtocol is Script {
    error ZeroVerifierAddress(uint8 parameterSet);
    error EmptyVerifierCode(uint8 parameterSet, address target);
    error VerifierMismatch(uint8 parameterSet, address expected, address actual);

    /// @notice Reads verifier addresses from `PQCC_VERIFIER_44`, `PQCC_VERIFIER_65`, and
    ///         `PQCC_VERIFIER_87`, then deploys `PqVaultFactory`.
    function run() external returns (PqVaultFactory factory) {
        address verifier44 = vm.envAddress("PQCC_VERIFIER_44");
        address verifier65 = vm.envAddress("PQCC_VERIFIER_65");
        address verifier87 = vm.envAddress("PQCC_VERIFIER_87");
        factory = deploy(verifier44, verifier65, verifier87);
    }

    /// @notice Validates verifier deployments and broadcasts `new PqVaultFactory(...)`.
    function deploy(address v44, address v65, address v87) public returns (PqVaultFactory factory) {
        _assertDeployed(44, v44);
        _assertDeployed(65, v65);
        _assertDeployed(87, v87);

        vm.startBroadcast();
        factory = new PqVaultFactory(v44, v65, v87);
        vm.stopBroadcast();

        _assertRegistered(factory, 44, v44);
        _assertRegistered(factory, 65, v65);
        _assertRegistered(factory, 87, v87);

        console2.log("PqVaultFactory:", address(factory));
        console2.log("chainId:", block.chainid);
    }

    function _assertDeployed(uint8 parameterSet, address target) private view {
        if (target == address(0)) revert ZeroVerifierAddress(parameterSet);
        if (target.code.length == 0) revert EmptyVerifierCode(parameterSet, target);
    }

    function _assertRegistered(PqVaultFactory factory, uint8 parameterSet, address expected) private view {
        address actual = factory.verifierFor(parameterSet);
        if (actual != expected) revert VerifierMismatch(parameterSet, expected, actual);
    }
}
