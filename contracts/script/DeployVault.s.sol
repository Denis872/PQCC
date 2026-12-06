// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {console2} from "forge-std/console2.sol";

import {PqVault} from "../src/PqVault.sol";

/// @notice Deploys one vault from environment variables, for the end-to-end scenario.
/// @dev Every parameter comes from the environment so the scenario script controls the
///      signer set, the guardian set and the timelock threshold without editing code.
contract DeployVault is Script {
    function run() external returns (PqVault vault) {
        address verifier = vm.envAddress("VERIFIER");
        uint256 largeThreshold = vm.envUint("LARGE_THRESHOLD");

        bytes32[] memory signers = new bytes32[](3);
        signers[0] = vm.envBytes32("SIGNER_1");
        signers[1] = vm.envBytes32("SIGNER_2");
        signers[2] = vm.envBytes32("SIGNER_3");

        bytes32[] memory guardians = new bytes32[](3);
        guardians[0] = vm.envBytes32("GUARDIAN_1");
        guardians[1] = vm.envBytes32("GUARDIAN_2");
        guardians[2] = vm.envBytes32("GUARDIAN_3");

        address[] memory assets = new address[](1);
        assets[0] = address(0);

        uint256[] memory limits = new uint256[](1);
        limits[0] = largeThreshold;

        vm.startBroadcast();
        vault = new PqVault(verifier, signers, 2, guardians, 2, assets, limits);
        vm.stopBroadcast();

        console2.log("vault", address(vault));
    }
}
