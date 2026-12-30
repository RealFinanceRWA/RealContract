// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "../RealContract_V3.0.0/MultiTokenTradeEngine.sol";
import "../RealContract_V3.0.0/TradingTokenVault.sol";
import "../RealContract_V3.0.0/IssuerToken.sol";

interface Vm {
    function warp(uint256) external;
    function prank(address) external;
    function expectRevert(bytes calldata) external;
}

/// Regression test: an expired BUY order must not lock reserved vault
/// inventory forever; anyone can prune it after expiry.
contract PruneExpiredOrderTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address owner = address(0xA11CE);
    address guardian = address(0xB0B);
    address creator = address(0xC0FFEE);
    address treasury = address(0x7EA5);
    address anyone = address(0xD00D);

    MultiTokenTradeEngine engine;
    TradingTokenVault vault;
    IssuerToken base;
    IssuerToken quote;
    uint256 baseId;
    uint256 quoteId;

    function setUp() public {
        engine = new MultiTokenTradeEngine(owner, guardian);
        base = new IssuerToken("Base", "BASE", 18, 1_000_000 ether, address(this), address(this), 10_000 ether);
        quote = new IssuerToken("Quote", "USD", 6, 1_000_000_000_000, address(this), address(this), 1_000_000_000);
        vault = new TradingTokenVault(owner, guardian, address(engine), address(base), "BASE", true);
        base.transfer(address(vault), 100 ether);

        vm.prank(guardian);
        baseId = engine.registerTokenContract("BASE", address(base), address(vault), 18);
        vm.prank(guardian);
        engine.setSupportedStablecoin(address(quote), true);
        vm.prank(guardian);
        quoteId = engine.registerStablecoin("USD", address(quote), 6);
        vm.prank(guardian);
        engine.setTreasuryWalletWhitelist(treasury, true);
        vm.prank(guardian);
        engine.setOrderCreatorWhitelist(creator, true);
    }

    function _createBuyOrder(uint256 qty, uint256 durationHours) internal returns (uint256) {
        uint256[] memory quotes = new uint256[](1);
        quotes[0] = quoteId;
        uint256[] memory prices = new uint256[](1);
        prices[0] = 1e6; // $1
        vm.prank(creator);
        return engine.createMarketMakerOrder(
            MultiTokenTradeEngine.OrderType.BUY_ORDER,
            address(0),
            treasury,
            baseId,
            quotes,
            prices,
            qty,
            qty,
            1 ether,
            durationHours
        );
    }

    function testExpiredOrderLocksInventoryUntilPruned() public {
        uint256 orderId = _createBuyOrder(100 ether, 1);
        require(engine.reservedBaseInOrders(baseId) == 100 ether, "reserved");

        // Not yet expired: prune must revert.
        vm.prank(anyone);
        vm.expectRevert(bytes("Order not expired"));
        engine.pruneExpiredOrder(orderId);

        vm.warp(block.timestamp + 2 hours);

        // Expired but unpruned: inventory still fully reserved, a new order
        // against the same vault inventory reverts.
        require(engine.reservedBaseInOrders(baseId) == 100 ether, "still reserved after expiry");
        uint256[] memory quotes = new uint256[](1);
        quotes[0] = quoteId;
        uint256[] memory prices = new uint256[](1);
        prices[0] = 1e6;
        vm.prank(creator);
        vm.expectRevert(bytes("Insufficient free inventory"));
        engine.createMarketMakerOrder(
            MultiTokenTradeEngine.OrderType.BUY_ORDER, address(0), treasury, baseId, quotes, prices, 1 ether, 1 ether, 1 ether, 1
        );

        // Anyone can prune the expired order and release the reservation.
        vm.prank(anyone);
        engine.pruneExpiredOrder(orderId);
        require(engine.reservedBaseInOrders(baseId) == 0, "reserve released");
        require(engine.getAllActiveOrders().length == 0, "active list cleaned");

        // New order now fits the freed inventory.
        _createBuyOrder(100 ether, 1);
        require(engine.reservedBaseInOrders(baseId) == 100 ether, "re-reserved");
    }
}
