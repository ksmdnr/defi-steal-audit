// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice VULNERABLE: authorisation compares tx.origin. If the owner is
/// tricked into calling an attacker contract, that contract relays the
/// call here and tx.origin still equals the owner — the vault empties.
contract TxOriginVault {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function emergencyWithdraw(address to) external {
        require(tx.origin == owner, "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }

    receive() external payable {}
}
