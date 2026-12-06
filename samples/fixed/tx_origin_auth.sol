// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice FIXED: authorisation compares msg.sender, the immediate caller.
/// A relaying contract cannot pass this check on the owner's behalf.
contract SenderVault {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function emergencyWithdraw(address to) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }

    receive() external payable {}
}
