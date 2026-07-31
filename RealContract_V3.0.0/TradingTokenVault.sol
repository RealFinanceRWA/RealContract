// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";

/**
 * @title TradingTokenVault
 * @dev V6 安全加固版本，相对 V5 TradingTokenVault 的变更：
 * - 删除 enginePullFrom（任意 from + operator 单签的高风险接口，Blockaid 红色标签的根源 selector 0x4eab1768）
 * - 删除 setEngine；engine 改为 immutable，构造时一次设定不可改
 * - 引入两级治理：Ownable.owner 走 Tier 3（可选挂 Timelock48h），新增 GUARDIAN_ROLE 走 Tier 1 即时
 * - 引入 Pausable，pause/unpause 由 GUARDIAN 即时控制
 * - emergencyWithdraw 改为 onlyOwner（Tier 3）
 * - grantRole/revokeRole 改为 onlyOwner（Tier 3），防止守护者被即时替换
 *
 * V7 审计整改（RSFUIDL.pdf）：
 * - M2：enginePullFromWithPermit 由 onlyOperator 收紧为仅 immutable engine 可调，
 *       杜绝被授权 operator 抢跑消费用户 permit 却不铸凭证。
 * - Q1 加固：engineTransferOut 同样收紧为仅 immutable engine；彻底删除
 *       authorizedOperators / setOperator / onlyOperator 机制。金库两条出金路径
 *       （拉款 enginePullFromWithPermit + 转出 engineTransferOut）都只认那一个构造时
 *       写死、不可修改的 engine——guardian 也无法通过新增 operator 掏空金库。
 *       ⚠️ 前提：本模型要求每个金库只服务一个引擎（WS-1 金库分离）。旧的"一个金库
 *       经 setOperator 同时挂交易+质押两引擎"（H1/金库混用）的共用拓扑不再支持。
 * - Guard 掏空风险：新增 immutable 构造开关 allowEmergencyWithdraw。
 *       交易金库传 true（保留日常退库存运维）；质押金库传 false（彻底禁用 emergencyWithdraw，
 *       RFUIDL 只能经质押引擎 unstake 流出，强制背书 1:1）。
 *
 * 部署模式（部署参数决定，源码无差异）：
 * 1) pure_eoa:           owner_ = guardian_ = EOA
 * 2) eoa_with_timelock:  owner_ = Timelock48h（EOA 为 proposer/executor），guardian_ = EOA
 * 3) multisig:           owner_ = Timelock48h（Safe 为 proposer/executor），guardian_ = Safe
 */
contract TradingTokenVault is Ownable, AccessControl, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    IERC20 public immutable token;
    uint8 public immutable tokenDecimals;
    address public immutable engine;
    bool public immutable allowEmergencyWithdraw; // V7：false=质押金库(禁用应急提取)，true=交易金库
    string public vaultSymbol;
    mapping(address => bool) public makerWhitelist;

    modifier onlyGuardian() {
        require(hasRole(GUARDIAN_ROLE, msg.sender), "Not guardian");
        _;
    }

    modifier onlyWhitelistedMaker() {
        require(makerWhitelist[msg.sender], "Maker not whitelisted");
        _;
    }

    event MakerWhitelistUpdated(address indexed maker, bool allowed);
    event InventoryProvided(address indexed maker, uint256 amount);
    event InventoryPulled(address indexed from, uint256 amount);
    event InventoryTransferred(address indexed to, uint256 amount);
    event EmergencyWithdrawn(address indexed to, uint256 amount);

    constructor(
        address owner_,
        address guardian_,
        address engine_,
        address tokenAddress_,
        string memory vaultSymbol_,
        bool allowEmergencyWithdraw_
    ) Ownable(owner_) {
        require(owner_ != address(0), "Invalid owner");
        require(guardian_ != address(0), "Invalid guardian");
        require(engine_ != address(0), "Invalid engine");
        require(tokenAddress_ != address(0), "Invalid token");

        token = IERC20(tokenAddress_);
        tokenDecimals = IERC20Metadata(tokenAddress_).decimals();
        engine = engine_;
        vaultSymbol = vaultSymbol_;
        allowEmergencyWithdraw = allowEmergencyWithdraw_;

        _grantRole(GUARDIAN_ROLE, guardian_);
    }

    // ── Tier 3：grantRole / revokeRole 由 owner 控制，自动随 owner 走 Timelock ────
    function grantRole(bytes32 role, address account) public override onlyOwner {
        _grantRole(role, account);
    }

    function revokeRole(bytes32 role, address account) public override onlyOwner {
        _revokeRole(role, account);
    }

    // ── Tier 1：Guardian 即时操作 ─────────────────────────────────────────────
    function setMakerWhitelist(address maker, bool allowed) external onlyGuardian {
        require(maker != address(0), "Invalid maker");
        makerWhitelist[maker] = allowed;
        emit MakerWhitelistUpdated(maker, allowed);
    }

    function pause() external onlyGuardian {
        _pause();
    }

    function unpause() external onlyGuardian {
        _unpause();
    }

    // ── 资金流入：仅保留 permit 路径（selector 0xed536d1d 保持不变）────────────
    function provideInventory(uint256 amount) external nonReentrant whenNotPaused onlyWhitelistedMaker {
        require(amount > 0, "Amount must be > 0");
        token.safeTransferFrom(msg.sender, address(this), amount);
        emit InventoryProvided(msg.sender, amount);
    }

    function enginePullFromWithPermit(
        address from,
        uint256 amount,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant whenNotPaused {
        // M2：permit 拉款只允许 immutable engine 调用，不放开给 authorizedOperators，
        // 杜绝被授权 operator 抢跑消费用户 EIP-2612 签名却不铸凭证。
        require(msg.sender == engine, "Only engine");
        require(from != address(0), "Invalid from");
        require(amount > 0, "Amount must be > 0");
        IERC20Permit(address(token)).permit(from, address(this), amount, deadline, v, r, s);
        token.safeTransferFrom(from, address(this), amount);
        emit InventoryPulled(from, amount);
    }

    // ── 资金流出（Q1：仅 immutable engine，对齐 enginePullFromWithPermit）──────
    function engineTransferOut(address to, uint256 amount) external nonReentrant whenNotPaused {
        require(msg.sender == engine, "Only engine");
        require(to != address(0), "Invalid to");
        require(amount > 0, "Amount must be > 0");
        token.safeTransfer(to, amount);
        emit InventoryTransferred(to, amount);
    }

    function vaultBalance() external view returns (uint256) {
        return token.balanceOf(address(this));
    }

    // ── Tier 1：紧急/运维提取，Guardian 即时执行 ────────────────────────────
    //
    // 设计权衡：原设计为 Tier 3（48h timelock），因为允许任意提走金库代币（任意 to + 任意 amount）。
    // 但实际业务里这是日常运维操作（取消订单时退库存给做市商），48h 延迟无法接受。
    //
    // 改回 Tier 1 的安全模型：
    // - Guardian = Safe 多签（推荐 ≥ 3/5），单个 owner 私钥泄漏不能 drain
    // - 监控所有 EmergencyWithdrawn 事件并告警（Tenderly / Defender / 自建监控）
    // - 如需更进一步限制：可以未来加 `to` 必须是 makerWhitelist 内地址的约束
    //
    function emergencyWithdraw(address to, uint256 amount) external nonReentrant onlyGuardian {
        require(allowEmergencyWithdraw, "Emergency withdraw disabled"); // V7：质押金库永久禁用
        require(to != address(0), "Invalid to");
        require(amount > 0, "Amount must be > 0");
        token.safeTransfer(to, amount);
        emit EmergencyWithdrawn(to, amount);
    }
}
