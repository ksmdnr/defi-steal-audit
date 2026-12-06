// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice FIXED: shares are priced from internal accounting (totalAssets)
/// that only deposit and redeem can move, so direct token donations cannot
/// skew the exchange rate. A virtual offset protects the first deposit.
contract AccountedVault {
    IERC20 public token;
    uint256 public totalAssets;
    uint256 public totalShares;

    uint256 public constant VIRTUAL_SHARES = 1_000;
    uint256 public constant VIRTUAL_ASSETS = 1_000;

    mapping(address => uint256) public sharesOf;

    constructor(IERC20 _token) {
        token = _token;
    }

    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = (assets * (totalShares + VIRTUAL_SHARES)) / (totalAssets + VIRTUAL_ASSETS);
        require(shares > 0, "zero shares");
        sharesOf[msg.sender] += shares;
        totalShares += shares;
        totalAssets += assets;
        require(token.transferFrom(msg.sender, address(this), assets), "transfer failed");
    }

    function redeem(uint256 shares) external returns (uint256 assets) {
        assets = (shares * (totalAssets + VIRTUAL_ASSETS)) / (totalShares + VIRTUAL_SHARES);
        sharesOf[msg.sender] -= shares;
        totalShares -= shares;
        totalAssets -= assets;
        require(token.transfer(msg.sender, assets), "transfer failed");
    }
}
