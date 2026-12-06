// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {PqVault} from "./PqVault.sol";

/// @title PqVaultFactory
/// @notice Deploys vaults with CREATE2 and pins the verifier per ML-DSA parameter set.
/// @dev The factory holds no funds and has no owner. A vault's verifier is chosen from
///      the three immutable addresses, so a caller cannot point a vault at arbitrary code.
contract PqVaultFactory {
    address public immutable verifier44;
    address public immutable verifier65;
    address public immutable verifier87;

    event VaultCreated(address indexed vault, uint8 indexed parameterSet, bytes32 salt);

    error UnknownParameterSet();
    error DeploymentFailed();
    error ZeroAddress();

    constructor(address verifier44_, address verifier65_, address verifier87_) {
        if (verifier44_ == address(0) || verifier65_ == address(0) || verifier87_ == address(0)) {
            revert ZeroAddress();
        }
        verifier44 = verifier44_;
        verifier65 = verifier65_;
        verifier87 = verifier87_;
    }

    /// @notice Creates a vault for the given parameter set.
    /// @param parameterSet 44, 65 or 87.
    /// @param salt CREATE2 salt; the same salt and parameters yield the same address.
    function createVault(
        uint8 parameterSet,
        bytes32 salt,
        bytes32[] calldata signers,
        uint8 threshold,
        bytes32[] calldata guardians,
        uint8 guardianThreshold,
        address[] calldata assets,
        uint256[] calldata largeThresholds
    ) external returns (address vault) {
        address verifier = verifierFor(parameterSet);

        bytes memory code = bytes.concat(
            type(PqVault).creationCode,
            abi.encode(verifier, signers, threshold, guardians, guardianThreshold, assets, largeThresholds)
        );

        assembly {
            vault := create2(0, add(code, 0x20), mload(code), salt)
        }
        if (vault == address(0)) revert DeploymentFailed();

        // The address only exists after CREATE2, so the event cannot be emitted earlier.
        // forge-lint: disable-next-line(reentrancy-events)
        emit VaultCreated(vault, parameterSet, salt);
    }

    /// @notice Verifier address for a parameter set.
    function verifierFor(uint8 parameterSet) public view returns (address) {
        if (parameterSet == 44) return verifier44;
        if (parameterSet == 65) return verifier65;
        if (parameterSet == 87) return verifier87;
        revert UnknownParameterSet();
    }
}
