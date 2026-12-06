// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

/// @notice VULNERABLE: shares are priced from the vault's live token
/// balance. An attacker deposits 1 wei for 1 share, donates a large amount
/// directly to the vault, and the next victim's deposit rounds down to
/// zero shares — the attacker then redeems the victim's funds.
contract DonationVault {
    IERC20 public token;
    uint256 public totalShares;

    mapping(address => uint256) public sharesOf;

    constructor(IERC20 _token) {
        token = _token;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        uint256 balance = token.balanceOf(address(this));
        if (totalShares == 0 || balance == 0) {
            shares = assets;
        } else {
            shares = (assets * totalShares) / balance;
        }
        sharesOf[msg.sender] += shares;
        totalShares += shares;
        require(token.transferFrom(msg.sender, address(this), assets), "transfer failed");
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        uint256 balance = token.balanceOf(address(this));
        assets = (shares * balance) / totalShares;
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        require(token.transfer(msg.sender, assets), "transfer failed");
    }
}
