// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice FIXED: mint enforces an immutable hard cap in the mint path, so
/// even a compromised minter key cannot inflate supply beyond MAX_SUPPLY.
contract CappedToken {
    string public name = "Capped Token";
    string public symbol = "CAP";
    uint8 public decimals = 18;

    address public owner;
    uint256 public totalSupply;
    uint256 public constant MAX_SUPPLY = 21_000_000 ether;

    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        require(totalSupply + amount <= MAX_SUPPLY, "cap exceeded");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }
}
