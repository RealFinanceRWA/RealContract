// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/governance/TimelockController.sol";

/**
 * @title RealTimelockController
 * @dev WS-3 治理时间锁：直接复用 OpenZeppelin 审计过的 {@link TimelockController}，仅做构造透传，
 *      不自研任何 Timelock 逻辑（安全关键原语，自研风险高）。
 *
 * 作为全体合约的 Tier-3 治理根：引擎/金库的 owner、MintGuard/ReserveFeed/rFUIDL/RSFUIDL 的
 * DEFAULT_ADMIN_ROLE 统一交给本合约。此后一切高危改动（grantRole / setTokenVault /
 * setRewardTreasury / setPermit2 / setParams / setFeed / 换 MINTER 等）都须经
 * 「Safe 提案 → minDelay(建议 48h) → 执行」，即使 Safe 被完全攻陷也须熬过公开延迟。
 *
 * 构造参数（OZ v5 语义）：
 * - minDelay：最小延迟秒数（建议 48h = 172800）。
 * - proposers：可发起/取消提案的地址（= 平台 Safe）。
 * - executors：可执行到期提案的地址；传单个 address(0) 表示「任何人可执行」（延迟已过且公开，推荐）。
 * - admin：Timelock 自身的管理员；**建议传 address(0)**，使角色在部署时即固定、Timelock 自治
 *          （OZ v5：admin!=0 才额外授 DEFAULT_ADMIN_ROLE）。若临时传部署者需事后 renounce。
 */
contract RealTimelockController is TimelockController {
    constructor(
        uint256 minDelay,
        address[] memory proposers,
        address[] memory executors,
        address admin
    ) TimelockController(minDelay, proposers, executors, admin) {}
}
