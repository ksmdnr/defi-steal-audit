// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IPair {
    function getReserves()
        external
        view
        returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice VULNERABLE: collateral is priced from the pair's instantaneous
/// reserves. A flash-loaned swap skews the reserves, borrow() mints debt
/// against the manipulated price, and the loan is repaid in the same
/// transaction — leaving the protocol with the bad debt.
contract SpotPricedLender {
    IPair public pair;
    IERC20 public collateralToken;
    IERC20 public borrowToken;

    mapping(address => uint256) public collateralOf;
    mapping(address => uint256) public debtOf;

    constructor(IPair _pair, IERC20 _collateral, IERC20 _borrow) {
        pair = _pair;
        collateralToken = _collateral;
        borrowToken = _borrow;
    }

    function price() public view returns (uint256) {
        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        require(reserve0 > 0, "no liquidity");
        return (uint256(reserve1) * 1e18) / uint256(reserve0);
    }

    function borrow(uint256 borrowAmount) external {
        uint256 collateralValue = (collateralOf[msg.sender] * price()) / 1e18;
        require(debtOf[msg.sender] + borrowAmount <= collateralValue / 2, "undercollateralised");
        debtOf[msg.sender] += borrowAmount;
        require(borrowToken.transfer(msg.sender, borrowAmount), "transfer failed");
    }
}
