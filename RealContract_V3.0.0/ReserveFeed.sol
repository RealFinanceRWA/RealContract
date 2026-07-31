// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title ReserveFeed
 * @dev WS-2 · L2 储备源：存储 ETH 侧 FUIDL 储备真值（**已按 rFUIDL 精度归一**）。
 *
 * 归一约定（链下上报完成，链上不做换算）：
 *   FUIDL 18 位 → rFUIDL 6 位，差 12 位 → reserve = FUIDL余额(wei) / 10^12。
 *   MintGuard 直接用本值与 rFUIDL.totalSupply()(6 位) 比较。
 *
 * 采用 (reserve, updatedAt) 二元读取形状，便于未来平滑切换到 Chainlink Proof of Reserve。
 * 由独立于铸造 Safe 的上报 EOA（REPORTER_ROLE）定时写入；DEFAULT_ADMIN_ROLE 现阶段为 Safe，
 * Timelock 就绪后交权。
 */
contract ReserveFeed is AccessControl {
    bytes32 public constant REPORTER_ROLE = keccak256("REPORTER_ROLE");

    uint256 private _reserve;   // 已按 rFUIDL decimals 归一
    uint256 private _updatedAt; // 上次上报的 block.timestamp

    /// 单次上报最大跳变（基点，10000=100%）。防误报/错值瞬间放开超铸额度。
    uint256 public maxDeltaBps = 500; // 5%

    event ReserveUpdated(uint256 reserve, uint256 updatedAt);
    event MaxDeltaBpsUpdated(uint256 oldVal, uint256 newVal);

    constructor(address admin, address reporter) {
        require(admin != address(0) && reporter != address(0), "zero addr");
        _grantRole(DEFAULT_ADMIN_ROLE, admin);  // 现阶段 Safe，Timelock 后交权
        _grantRole(REPORTER_ROLE, reporter);     // 独立于铸造 Safe 的上报私钥
    }

    /// 上报储备（归一后）。首次(prev==0)不校验跳变；其后单次变动不得超过 maxDeltaBps。
    function updateReserve(uint256 reserve) external onlyRole(REPORTER_ROLE) {
        uint256 prev = _reserve;
        if (prev != 0) {
            uint256 delta = reserve > prev ? reserve - prev : prev - reserve;
            require(delta * 10000 <= prev * maxDeltaBps, "delta too large");
        }
        _reserve = reserve;
        _updatedAt = block.timestamp;
        emit ReserveUpdated(reserve, block.timestamp);
    }

    /// 异常/首灌：管理员（Timelock 就绪后）可越过跳变限制强制置值。
    function forceSetReserve(uint256 reserve) external onlyRole(DEFAULT_ADMIN_ROLE) {
        _reserve = reserve;
        _updatedAt = block.timestamp;
        emit ReserveUpdated(reserve, block.timestamp);
    }

    function setMaxDeltaBps(uint256 v) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(v <= 10000, "bps>100%");
        emit MaxDeltaBpsUpdated(maxDeltaBps, v);
        maxDeltaBps = v;
    }

    function latestReserve() external view returns (uint256 reserve, uint256 updatedAt) {
        return (_reserve, _updatedAt);
    }
}
