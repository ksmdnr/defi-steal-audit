// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice FIXED: the implementation constructor disables initialisers, and
/// initialize() carries the initializer modifier so it can run exactly
/// once, in the proxy's storage context only.
contract GuardedVault {
    address public owner;
    bool public paused;
    bool private _initialized;

    constructor() {
        _disableInitializers();
    }

    modifier initializer() {
        require(!_initialized, "already initialized");
        _initialized = true;
        _;
    }

    function initialize(address _owner) public initializer {
        owner = _owner;
        paused = false;
    }

    function _disableInitializers() internal {
        _initialized = true;
    }

    function setPaused(bool _paused) external {
        require(msg.sender == owner, "not owner");
        paused = _paused;
    }

    function withdrawAll(address to) external {
        require(msg.sender == owner, "not owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }

    receive() external payable {}
}
