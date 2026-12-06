// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title Verifier interface
/// @notice Implemented by the Stylus contracts, one per ML-DSA parameter set.
interface IPqVerifier {
    /// @notice Verifies an ML-DSA signature over a 32-byte digest.
    /// @dev Never reverts on bad input: returns false. The caller decides what a false means.
    function verify(bytes calldata publicKey, bytes calldata signature, bytes32 digest) external view returns (bool);
}
