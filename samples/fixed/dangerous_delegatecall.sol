// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice FIXED: delegatecall targets an immutable implementation fixed at
/// deployment, and the entry point is owner-gated. Callers choose the
/// payload, never the code that runs.
contract FixedDelegate {
    address public owner;
    address public immutable implementation;

    constructor(address _implementation) {
        owner = msg.sender;
        implementation = _implementation;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function execute(bytes calldata data) external onlyOwner returns (bytes memory) {
        (bool ok, bytes memory result) = implementation.delegatecall(data);
        require(ok, "delegatecall failed");
        return result;
    }
}
