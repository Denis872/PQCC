// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice Test double for the Stylus verifier.
/// @dev Accepts a 32-byte signature that equals the digest being checked. Unit tests
///      cannot produce real ML-DSA signatures, but this rule still makes the vault's
///      digest binding testable: a signature for another vault, request or domain does
///      not verify. The real verifier is covered by the ACVP vectors and the devnode
///      deployment.
contract MockVerifier {
    uint256 public immutable parameter_set;

    constructor(uint256 parameterSet_) {
        parameter_set = parameterSet_;
    }

    function verify(bytes calldata, bytes calldata signature, bytes32 digest) external pure returns (bool) {
        if (signature.length != 32) return false;
        bytes32 value;
        assembly {
            value := calldataload(signature.offset)
        }
        return value == digest;
    }
}

/// @notice Minimal ERC-20 for deposit and transfer tests.
contract MockERC20 {
    string public name = "Mock";
    uint8 public decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 amount);

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            require(allowed >= amount, "allowance");
            allowance[from][msg.sender] = allowed - amount;
        }
        _move(from, to, amount);
        return true;
    }

    function _move(address from, address to, uint256 amount) private {
        require(balanceOf[from] >= amount, "balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}

/// @notice ERC-20 that takes a fee on transfer, used to prove the vault rejects it.
contract FeeOnTransferERC20 {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 fee = amount / 100;
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount - fee;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 fee = amount / 100;
        balanceOf[from] -= amount;
        balanceOf[to] += amount - fee;
        return true;
    }
}
