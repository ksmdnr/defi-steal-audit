// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice FIXED: the call result is captured and required, so a failed
/// payment reverts the whole transaction and the ledger never diverges
/// from actual balances.
contract CheckedPayout {
    address public owner;
    mapping(address => uint256) public paidOut;

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function pay(address target, uint256 amount) external onlyOwner {
        paidOut[target] += amount;
        (bool ok, ) = target.call{value: amount}("");
        require(ok, "call failed");
    }

    receive() external payable {}
}
