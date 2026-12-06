// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice FIXED: checks-effects-interactions — the balance is zeroed
/// before the external call — plus a nonReentrant guard as defence in depth.
contract SafeVault {
    mapping(address => uint256) public balances;
    uint256 private _status;

    modifier nonReentrant() {
        require(_status != 2, "reentrant call");
        _status = 2;
        _;
        _status = 1;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "transfer failed");
    }
}
