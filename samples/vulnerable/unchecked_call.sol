// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice VULNERABLE: the low-level call's success flag is ignored. If the
/// payment fails (receiver reverts, out of gas), the ledger still records
/// the payout as made, so accounting and real balances diverge.
contract UncheckedPayout {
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
        target.call{value: amount}("");
    }

    receive() external payable {}
}
