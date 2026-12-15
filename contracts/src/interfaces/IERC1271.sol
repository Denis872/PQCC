// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ERC-1271 signature validation interface
/// @notice Standard interface for contracts that verify signatures on behalf of themselves.
interface IERC1271 {
    /// @notice Checks whether `signature` is valid for `hash`.
    /// @return magicValue `0x1626ba7e` when valid, a different value otherwise.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}
