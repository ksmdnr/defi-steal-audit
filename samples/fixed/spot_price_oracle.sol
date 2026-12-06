// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface AggregatorV3Interface {
    function latestRoundData()
        external
        view
        returns (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        );
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice FIXED: collateral is priced from a Chainlink feed with staleness
/// and sanity checks. A flash loan cannot move this price within a
/// transaction.
contract FeedPricedLender {
    AggregatorV3Interface public priceFeed;
    IERC20 public borrowToken;

    uint256 public constant MAX_STALENESS = 3600;

    mapping(address => uint256) public collateralOf;
    mapping(address => uint256) public debtOf;

    constructor(AggregatorV3Interface _feed, IERC20 _borrow) {
        priceFeed = _feed;
        borrowToken = _borrow;
    }

    function price() public view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = priceFeed.latestRoundData();
        require(answer > 0, "invalid price");
        require(block.timestamp - updatedAt <= MAX_STALENESS, "stale price");
        return uint256(answer);
    }

    function borrow(uint256 borrowAmount) external {
        uint256 collateralValue = (collateralOf[msg.sender] * price()) / 1e8;
        require(debtOf[msg.sender] + borrowAmount <= collateralValue / 2, "undercollateralised");
        debtOf[msg.sender] += borrowAmount;
        require(borrowToken.transfer(msg.sender, borrowAmount), "transfer failed");
    }
}
