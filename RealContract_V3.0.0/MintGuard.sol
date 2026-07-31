// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/Pausable.sol";

interface IMintable {
    function mint(address to, uint256 amount) external;
    function totalSupply() external view returns (uint256);
}

interface IReserveFeed {
    function latestReserve() external view returns (uint256 reserve, uint256 updatedAt);
}

/**
 * @title MintGuard
 * @dev WS-2 · rFUIDL 铸造唯一入口：储备门控(L2) + 时间锁/每日限额/单笔上限/暂停(L1)。
 *
 * 上线时把 rFUIDL 的 MINTER_ROLE **只授予本合约**并撤销 Safe 直接 MINTER_ROLE；此后 Safe 只能经本网关铸造。
 *
 * 两段式（request → 延迟 → execute），在 executeMint 一次原子校验：
 *   时间锁满足 + 未超每日窗口 + 未超单笔 + 储备新鲜 + totalSupply()+amount ≤ reserve。
 *
 * 核心不变式（把"人工保证 1:1"变为"合约 revert 强制"）：
 *   rFUIDL.totalSupply()(6 位) + amount  ≤  ReserveFeed.reserve（ETH 侧 FUIDL 归一到 6 位）
 *
 * admin 现阶段为 Safe（构造入参），Timelock 就绪后交权。
 */
contract MintGuard is AccessControl, Pausable {
    bytes32 public constant MINT_ADMIN_ROLE = keccak256("MINT_ADMIN_ROLE"); // Safe 持有
    bytes32 public constant PAUSER_ROLE     = keccak256("PAUSER_ROLE");     // 独立应急组

    IMintable   public immutable token;
    IReserveFeed public feed;

    // ── L1 参数 ──
    uint256 public maxStaleness   = 30 minutes; // 储备数据超时则拒绝铸造
    uint256 public timelockDelay  = 6 hours;    // request 后需等待才可 execute
    uint256 public windowDuration = 24 hours;   // 限流窗口长度
    uint256 public windowCap;                   // 单窗口(每日)铸造上限——主安全边界（rFUIDL 精度）
    uint256 public maxMintPerTx;                // 单笔铸造上限——防手滑（rFUIDL 精度；0=不限）

    uint256 private _windowStart;
    uint256 private _mintedInWindow;
    uint256 private _nonce;

    struct Request { address to; uint256 amount; uint256 eta; bool executed; bool cancelled; }
    mapping(bytes32 => Request) public requests;

    event MintRequested(bytes32 indexed id, address to, uint256 amount, uint256 eta);
    event MintExecuted(bytes32 indexed id, address to, uint256 amount);
    event MintCancelled(bytes32 indexed id);
    event FeedUpdated(address feed);
    event ParamsUpdated(uint256 maxStaleness, uint256 timelockDelay, uint256 windowDuration, uint256 windowCap, uint256 maxMintPerTx);

    constructor(
        address admin,
        address mintAdmin,
        address pauser,
        address token_,
        address feed_,
        uint256 windowCap_,
        uint256 maxMintPerTx_
    ) {
        require(token_ != address(0) && feed_ != address(0), "zero addr");
        require(admin != address(0) && mintAdmin != address(0) && pauser != address(0), "zero role addr");
        token = IMintable(token_);
        feed  = IReserveFeed(feed_);
        windowCap = windowCap_;
        maxMintPerTx = maxMintPerTx_;
        _grantRole(DEFAULT_ADMIN_ROLE, admin);   // 现阶段 Safe，Timelock 后交权
        _grantRole(MINT_ADMIN_ROLE, mintAdmin);  // Safe
        _grantRole(PAUSER_ROLE, pauser);
    }

    // ── 两段式铸造 ──
    function requestMint(address to, uint256 amount)
        external onlyRole(MINT_ADMIN_ROLE) returns (bytes32 id)
    {
        require(to != address(0) && amount > 0, "bad args");
        require(maxMintPerTx == 0 || amount <= maxMintPerTx, "over per-tx cap"); // request 即拦
        id = keccak256(abi.encode(to, amount, _nonce++));
        requests[id] = Request({to: to, amount: amount, eta: block.timestamp + timelockDelay, executed: false, cancelled: false});
        emit MintRequested(id, to, amount, requests[id].eta);
    }

    function executeMint(bytes32 id) external onlyRole(MINT_ADMIN_ROLE) whenNotPaused {
        Request storage r = requests[id];
        require(r.amount > 0, "no such req");
        require(!r.executed && !r.cancelled, "consumed");
        require(block.timestamp >= r.eta, "timelock");                            // L1 时间锁
        require(maxMintPerTx == 0 || r.amount <= maxMintPerTx, "over per-tx cap"); // L1 单笔（execute 再校）

        // L1 限流（每日窗口，主安全边界）
        if (block.timestamp >= _windowStart + windowDuration) {
            _windowStart = block.timestamp;
            _mintedInWindow = 0;
        }
        require(_mintedInWindow + r.amount <= windowCap, "window cap");

        // L2 储备门控
        (uint256 reserve, uint256 updatedAt) = feed.latestReserve();
        require(updatedAt != 0 && block.timestamp - updatedAt <= maxStaleness, "reserve stale"); // 新鲜度（含未初始化）
        require(token.totalSupply() + r.amount <= reserve, "over reserve");                       // 核心不变式

        r.executed = true;
        _mintedInWindow += r.amount;
        token.mint(r.to, r.amount);
        emit MintExecuted(id, r.to, r.amount);
    }

    function cancelMint(bytes32 id) external {
        require(hasRole(MINT_ADMIN_ROLE, msg.sender) || hasRole(PAUSER_ROLE, msg.sender), "forbidden");
        Request storage r = requests[id];
        require(r.amount > 0 && !r.executed && !r.cancelled, "consumed");
        r.cancelled = true;
        emit MintCancelled(id);
    }

    // ── 应急 / 管理 ──
    function pause()   external onlyRole(PAUSER_ROLE) { _pause(); }
    function unpause() external onlyRole(DEFAULT_ADMIN_ROLE) { _unpause(); }

    function setFeed(address feed_) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(feed_ != address(0), "zero addr");
        feed = IReserveFeed(feed_);
        emit FeedUpdated(feed_);
    }

    function setParams(uint256 maxStaleness_, uint256 timelockDelay_, uint256 windowDuration_, uint256 windowCap_, uint256 maxMintPerTx_)
        external onlyRole(DEFAULT_ADMIN_ROLE)
    {
        require(windowDuration_ > 0, "windowDuration=0");
        maxStaleness = maxStaleness_;
        timelockDelay = timelockDelay_;
        windowDuration = windowDuration_;
        windowCap = windowCap_;
        maxMintPerTx = maxMintPerTx_;
        emit ParamsUpdated(maxStaleness_, timelockDelay_, windowDuration_, windowCap_, maxMintPerTx_);
    }
}
