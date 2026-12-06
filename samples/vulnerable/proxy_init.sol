// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice VULNERABLE: an upgradeable-style contract whose initialize() has
/// no initializer guard and whose constructor never disables initialisers.
/// Anyone can re-run initialize(), overwrite the owner, and take over.
contract HijackableVault {
    address public owner;
    bool public paused;

    function initialize(address _owner) public {
        owner = _owner;
        paused = false;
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
