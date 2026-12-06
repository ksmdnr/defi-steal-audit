// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice VULNERABLE: execute() delegatecalls into an address supplied by
/// the caller. Foreign code then runs with this contract's storage and
/// balance: it can rewrite the owner slot or selfdestruct the contract.
contract OpenDelegate {
    address public owner;
    uint256 public treasury;

    constructor() {
        owner = msg.sender;
    }

    function execute(address target, bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory result) = target.delegatecall(data);
        require(ok, "delegatecall failed");
        return result;
    }

    receive() external payable {
        treasury += msg.value;
    }
}
