// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/access/IAccessControl.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import "./TradingTokenVault.sol";
import "./ReceiptToken.sol";

/**
 * @title MultiTokenStakingEngine
 * @dev V6 安全加固版本，相对 V5 MultiTokenStakingEngineV3 的变更：
 * - 删除 stake()（非 permit 路径）——它依赖已删除的 vault.enginePullFrom
 * - 删除 admin 字段与 setAdmin；所有原 onlyAdmin 改为 onlyGuardian（Tier 1 即时）
 * - 引入 Pausable，pause/unpause 由 GUARDIAN 即时控制
 * - 新增 setTokenVault（Tier 3）：未来更换 vault 不必再重部 engine
 * - 新增 adminSeedUserStake / finalizeMigration：一次性迁移老 V3 用户 stake 状态
 * - grantRole/revokeRole 改为 onlyOwner（Tier 3）；REWARD_DISTRIBUTOR_ROLE 切换需走 owner
 *
 * stakeWithPermit selector（0xed536d1d 对应签名 stakeWithPermit(uint256,uint256,uint256,string,uint256,uint8,bytes32,bytes32)）保持字节级一致，
 * 不变更入参顺序与类型，避免后端 MQ 消费侧 selector 失配。
 *
 * V7 审计整改（RSFUIDL.pdf，均不改函数签名/selector，后端零影响）：
 * - M1：distributeReward/distributeRewards 的 fromWallet 强制等于 rewardTreasury（消除任意 from 拉款），入参不变。
 * - L1：getUserStakeSummary 改为返回实时凭证余额（凭证可自由转移，废弃字段不再作为可查询的可伪造质押量）。
 * - L2：registerStakePair 校验凭证代币在质押对间全局唯一。
 * - L3：registerTokenContract/setTokenVault 校验 vault.token() == tokenAddress。
 */
contract MultiTokenStakingEngine is Ownable, AccessControl, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
    bytes32 public constant REWARD_DISTRIBUTOR_ROLE = keccak256("REWARD_DISTRIBUTOR_ROLE");

    // Legacy switch kept for compatibility; user access controlled by blacklist.
    bool public whitelistEnabled = true;
    bool public takerWhitelistEnabled = false;
    bool public integerQuantityEnabled = true;

    struct TokenInfo {
        string symbol;
        address tokenAddress;
        address vaultAddress;
        uint8 decimals;
        bool isActive;
        uint256 creationTime;
    }

    struct StakePairInfo {
        uint256 stakeTokenId;
        address receiptToken;
        uint256 minStakeAmount;
        bool isActive;
    }

    struct UserStakeSummary {
        uint256 totalStaked;
    }

    mapping(uint256 => TokenInfo) public tokenInfos;
    mapping(string => uint256) public symbolToTokenId;
    uint256[] public activeTokenIds;
    uint256 public nextTokenId = 1;

    mapping(address => bool) public userBlacklist;
    mapping(address => bool) public takerWhitelist;

    mapping(uint256 => StakePairInfo) public stakePairs;
    mapping(address => mapping(uint256 => UserStakeSummary)) public userStakeSummaries;
    uint256 public nextStakePairId = 1;

    // 数据迁移一次性开关：true 后 adminSeedUserStake 永久不可用
    bool public migrationComplete;

    // M1：奖励发放唯一合法出资地址；distributeReward(s) 的 fromWallet 必须等于它（Tier 3 由 owner 设置）
    address public rewardTreasury;

    // L2：凭证代币在全局质押对中唯一，防止两对共享同一凭证经 unstake 互相抽干金库
    mapping(address => bool) public receiptTokenUsed;

    modifier onlyGuardian() {
        require(hasRole(GUARDIAN_ROLE, msg.sender), "Not guardian");
        _;
    }

    modifier onlyAllowedUser() {
        require(!userBlacklist[msg.sender], "User is blacklisted");
        if (takerWhitelistEnabled) {
            require(takerWhitelist[msg.sender], "User not whitelisted");
        }
        _;
    }

    // ── 事件 ──────────────────────────────────────────────────────────────────
    event WhitelistEnabledUpdated(bool enabled);
    event TakerWhitelistEnabledUpdated(bool enabled);
    event IntegerQuantityEnabledUpdated(bool enabled);
    event UserBlacklistUpdated(address indexed user, bool blocked);
    event TakerWhitelistUpdated(address indexed user, bool allowed);
    event TokenRegistered(uint256 indexed tokenId, string symbol, address indexed tokenAddress, address indexed vaultAddress);
    event TokenUpdated(uint256 indexed tokenId, bool isActive);
    event TokenVaultUpdated(uint256 indexed tokenId, address indexed oldVault, address indexed newVault);

    event StakePairRegistered(
        uint256 indexed stakePairId,
        uint256 stakeTokenId,
        address indexed receiptToken,
        uint256 minStakeAmount
    );
    event StakePairUpdated(uint256 indexed stakePairId, uint256 minStakeAmount, bool isActive);

    event Staked(
        uint256 indexed stakeId,
        address indexed user,
        uint256 stakePairId,
        uint256 stakeAmount,
        uint256 totalStakedAfter,
        uint256 mintedReceiptAmount,
        string clientOrderId
    );
    event Unstaked(
        uint256 indexed stakeId,
        address indexed user,
        uint256 stakePairId,
        uint256 unstakeAmount,
        uint256 totalStakedAfter,
        uint256 burnedReceiptAmount,
        string clientOrderId
    );
    event RewardDistributed(
        address indexed rewardToken,
        address indexed fromWallet,
        address indexed toUser,
        uint256 amount
    );
    event RewardBatchDistributed(
        address indexed rewardToken,
        address indexed fromWallet,
        uint256 totalAmount,
        uint256 recipientCount
    );

    event UserStakeSeeded(address indexed user, uint256 indexed stakePairId, uint256 totalStaked);
    event MigrationFinalized();
    event RewardTreasuryUpdated(address indexed oldTreasury, address indexed newTreasury);

    // ── 构造函数 ───────────────────────────────────────────────────────────────
    constructor(address owner_, address guardian_) Ownable(owner_) {
        require(owner_ != address(0), "Invalid owner");
        require(guardian_ != address(0), "Invalid guardian");
        _grantRole(GUARDIAN_ROLE, guardian_);
    }

    // ── Tier 3：grantRole / revokeRole 由 owner 控制（自动随 owner 走 Timelock）─
    function grantRole(bytes32 role, address account) public override onlyOwner {
        _grantRole(role, account);
    }

    function revokeRole(bytes32 role, address account) public override onlyOwner {
        _revokeRole(role, account);
    }

    // ── Tier 1：开关与名单（GUARDIAN 即时）─────────────────────────────────────
    function setWhitelistEnabled(bool enabled) external onlyGuardian {
        whitelistEnabled = enabled;
        emit WhitelistEnabledUpdated(enabled);
    }

    function setTakerWhitelistEnabled(bool enabled) external onlyGuardian {
        takerWhitelistEnabled = enabled;
        emit TakerWhitelistEnabledUpdated(enabled);
    }

    function setIntegerQuantityEnabled(bool enabled) external onlyGuardian {
        integerQuantityEnabled = enabled;
        emit IntegerQuantityEnabledUpdated(enabled);
    }

    function setUserBlacklist(address user, bool blocked) external onlyGuardian {
        require(user != address(0), "Invalid user");
        userBlacklist[user] = blocked;
        emit UserBlacklistUpdated(user, blocked);
    }

    // Compatibility API: true => allow user (not blacklisted), false => block user.
    function setUserWhitelist(address user, bool allowed) external onlyGuardian {
        require(user != address(0), "Invalid user");
        userBlacklist[user] = !allowed;
        emit UserBlacklistUpdated(user, !allowed);
    }

    function setTakerWhitelist(address user, bool allowed) external onlyGuardian {
        require(user != address(0), "Invalid user");
        takerWhitelist[user] = allowed;
        emit TakerWhitelistUpdated(user, allowed);
    }

    function setTakerWhitelistBatch(address[] calldata users, bool allowed) external onlyGuardian {
        require(users.length > 0, "Empty users array");
        for (uint256 i = 0; i < users.length; i++) {
            require(users[i] != address(0), "Invalid user address");
            takerWhitelist[users[i]] = allowed;
            emit TakerWhitelistUpdated(users[i], allowed);
        }
    }

    function pause() external onlyGuardian {
        _pause();
    }

    function unpause() external onlyGuardian {
        _unpause();
    }

    // REWARD_DISTRIBUTOR_ROLE 的授予/撤销也属于 Tier 1（与 V5 一致），与 grantRole/revokeRole（Tier 3）相比是受限接口
    function setRewardDistributor(address distributor, bool allowed) external onlyGuardian {
        require(distributor != address(0), "Invalid distributor");
        if (allowed) {
            _grantRole(REWARD_DISTRIBUTOR_ROLE, distributor);
        } else {
            _revokeRole(REWARD_DISTRIBUTOR_ROLE, distributor);
        }
    }

    // ── Tier 1：代币与质押对注册 ───────────────────────────────────────────────
    function registerTokenContract(
        string calldata symbol,
        address tokenAddress,
        address vaultAddress,
        uint8 decimals
    ) external onlyGuardian returns (uint256) {
        require(bytes(symbol).length > 0, "Symbol empty");
        require(symbolToTokenId[symbol] == 0, "Symbol exists");
        require(tokenAddress != address(0), "Invalid token");
        require(vaultAddress != address(0), "Invalid vault");
        require(decimals == IERC20Metadata(tokenAddress).decimals(), "Decimals mismatch with token");
        // L3：金库实际托管的必须正是该 token（防止把代币接到管理别的资产的金库）
        require(address(TradingTokenVault(vaultAddress).token()) == tokenAddress, "Vault token mismatch");

        uint256 tokenId = nextTokenId++;
        tokenInfos[tokenId] = TokenInfo({
            symbol: symbol,
            tokenAddress: tokenAddress,
            vaultAddress: vaultAddress,
            decimals: decimals,
            isActive: true,
            creationTime: block.timestamp
        });
        symbolToTokenId[symbol] = tokenId;
        activeTokenIds.push(tokenId);
        emit TokenRegistered(tokenId, symbol, tokenAddress, vaultAddress);
        return tokenId;
    }

    function updateToken(uint256 tokenId, bool isActive) external onlyGuardian {
        require(_validTokenId(tokenId), "Invalid token ID");
        tokenInfos[tokenId].isActive = isActive;
        emit TokenUpdated(tokenId, isActive);
    }

    function registerStakePair(
        uint256 stakeTokenId,
        address receiptToken,
        uint256 minStakeAmount
    ) external onlyGuardian returns (uint256) {
        require(_validTokenId(stakeTokenId), "Invalid token ID");
        require(tokenInfos[stakeTokenId].isActive, "Token not active");
        require(receiptToken != address(0), "Invalid receipt token");
        require(!receiptTokenUsed[receiptToken], "Receipt already used"); // L2：凭证代币全局唯一
        require(minStakeAmount > 0, "Min stake amount must be > 0");
        require(ReceiptToken(receiptToken).decimals() == tokenInfos[stakeTokenId].decimals, "Receipt decimals mismatch");
        _requireWholeQuantity(minStakeAmount, stakeTokenId);
        require(
            IAccessControl(receiptToken).hasRole(ReceiptToken(receiptToken).MINTER_ROLE(), address(this)),
            "Engine lacks receipt MINTER_ROLE"
        );

        receiptTokenUsed[receiptToken] = true;
        uint256 stakePairId = nextStakePairId++;
        stakePairs[stakePairId] = StakePairInfo({
            stakeTokenId: stakeTokenId,
            receiptToken: receiptToken,
            minStakeAmount: minStakeAmount,
            isActive: true
        });
        emit StakePairRegistered(stakePairId, stakeTokenId, receiptToken, minStakeAmount);
        return stakePairId;
    }

    function updateStakePair(
        uint256 stakePairId,
        uint256 minStakeAmount,
        bool isActive
    ) external onlyGuardian {
        require(stakePairId > 0 && stakePairId < nextStakePairId, "Invalid stake pair ID");
        require(minStakeAmount > 0, "Min stake amount must be > 0");

        StakePairInfo storage stakePair = stakePairs[stakePairId];
        stakePair.minStakeAmount = minStakeAmount;
        stakePair.isActive = isActive;
        emit StakePairUpdated(stakePairId, minStakeAmount, isActive);
    }

    // ── Tier 3：变更代币的 vault 地址（高危，挂 Timelock48h 自动获 48h 延迟）──
    function setTokenVault(uint256 tokenId, address newVault) external onlyOwner {
        require(_validTokenId(tokenId), "Invalid token ID");
        require(newVault != address(0), "Invalid vault");
        // L3：新金库实际托管的必须正是该 token
        require(address(TradingTokenVault(newVault).token()) == tokenInfos[tokenId].tokenAddress, "Vault token mismatch");
        address oldVault = tokenInfos[tokenId].vaultAddress;
        require(oldVault != newVault, "Same vault");
        tokenInfos[tokenId].vaultAddress = newVault;
        emit TokenVaultUpdated(tokenId, oldVault, newVault);
    }

    // ── Tier 3：M1——设置奖励发放唯一合法出资地址（资金路径，挂 Timelock 走 48h）──
    function setRewardTreasury(address newTreasury) external onlyOwner {
        require(newTreasury != address(0), "Invalid treasury");
        emit RewardTreasuryUpdated(rewardTreasury, newTreasury);
        rewardTreasury = newTreasury;
    }

    // ── 用户路径：质押（仅 permit）──────────────────────────────────────────────

    /**
     * @dev 使用 EIP-2612 permit 质押代币（V6 唯一的 stake 路径）。
     * 函数签名保持与 V5/V3 完全一致：
     *   stakeWithPermit(uint256,uint256,uint256,string,uint256,uint8,bytes32,bytes32)
     * 第三个 uint256 入参（原 lockDurationDays 占位）保留以兼容 selector，不参与逻辑。
     */
    function stakeWithPermit(
        uint256 stakePairId,
        uint256 stakeAmount,
        uint256,
        string calldata clientOrderId,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external nonReentrant whenNotPaused onlyAllowedUser returns (uint256) {
        require(stakePairId > 0 && stakePairId < nextStakePairId, "Invalid stake pair ID");
        require(stakeAmount > 0, "Stake amount must be > 0");

        StakePairInfo storage stakePair = stakePairs[stakePairId];
        require(stakePair.isActive, "Stake pair inactive");
        require(stakeAmount >= stakePair.minStakeAmount, "Amount below minimum");
        _requireWholeQuantity(stakeAmount, stakePair.stakeTokenId);

        UserStakeSummary storage summary = userStakeSummaries[msg.sender][stakePairId];
        TradingTokenVault(tokenInfos[stakePair.stakeTokenId].vaultAddress)
            .enginePullFromWithPermit(msg.sender, stakeAmount, deadline, v, r, s);
        summary.totalStaked += stakeAmount;

        ReceiptToken(stakePair.receiptToken).mint(msg.sender, stakeAmount);
        emit Staked(1, msg.sender, stakePairId, stakeAmount, summary.totalStaked, stakeAmount, clientOrderId);
        return 1;
    }

    /**
     * @dev 解押代币。
     */
    function unstake(
        uint256 stakePairId,
        uint256 unstakeAmount,
        string calldata clientOrderId
    ) external nonReentrant whenNotPaused onlyAllowedUser {
        require(stakePairId > 0 && stakePairId < nextStakePairId, "Invalid stake pair ID");
        require(unstakeAmount > 0, "Unstake amount must be > 0");

        StakePairInfo storage stakePair = stakePairs[stakePairId];
        _requireWholeQuantity(unstakeAmount, stakePair.stakeTokenId);

        UserStakeSummary storage summary = userStakeSummaries[msg.sender][stakePairId];

        ReceiptToken receipt = ReceiptToken(stakePair.receiptToken);
        receipt.burnFrom(msg.sender, unstakeAmount);
        // burn 之后直接以剩余 RToken 余额为准
        summary.totalStaked = receipt.balanceOf(msg.sender);

        uint256 remainingStaked = summary.totalStaked;
        if (remainingStaked > 0) {
            require(remainingStaked >= stakePair.minStakeAmount, "Remaining below minimum");
        }

        TradingTokenVault(tokenInfos[stakePair.stakeTokenId].vaultAddress).engineTransferOut(msg.sender, unstakeAmount);

        emit Unstaked(1, msg.sender, stakePairId, unstakeAmount, remainingStaked, unstakeAmount, clientOrderId);
    }

    // ── 奖励分发（M1 加固：fromWallet 强制等于 rewardTreasury）────────────────
    function distributeReward(
        address rewardToken,
        address fromWallet,
        address toUser,
        uint256 amount
    ) external onlyRole(REWARD_DISTRIBUTOR_ROLE) {
        require(rewardToken != address(0), "Invalid token");
        require(fromWallet != address(0), "Invalid wallet");
        require(fromWallet == rewardTreasury, "fromWallet not reward treasury"); // M1
        require(toUser != address(0), "Invalid recipient");
        require(amount > 0, "Amount must be > 0");
        IERC20(rewardToken).safeTransferFrom(fromWallet, toUser, amount);
        emit RewardDistributed(rewardToken, fromWallet, toUser, amount);
    }

    function distributeRewards(
        address rewardToken,
        address fromWallet,
        address[] calldata toUsers,
        uint256[] calldata amounts
    ) external onlyRole(REWARD_DISTRIBUTOR_ROLE) {
        require(rewardToken != address(0), "Invalid token");
        require(fromWallet != address(0), "Invalid wallet");
        require(fromWallet == rewardTreasury, "fromWallet not reward treasury"); // M1
        require(toUsers.length == amounts.length, "Length mismatch");
        require(toUsers.length > 0, "Empty arrays");

        uint256 totalAmount = 0;
        for (uint256 i = 0; i < toUsers.length; i++) {
            require(toUsers[i] != address(0), "Invalid recipient");
            require(amounts[i] > 0, "Amount must be > 0");
            IERC20(rewardToken).safeTransferFrom(fromWallet, toUsers[i], amounts[i]);
            totalAmount += amounts[i];
            emit RewardDistributed(rewardToken, fromWallet, toUsers[i], amounts[i]);
        }
        emit RewardBatchDistributed(rewardToken, fromWallet, totalAmount, toUsers.length);
    }

    // ── 数据迁移：一次性 seed 老 V3 用户 stake 状态 ───────────────────────────
    /**
     * @dev V5 → V6 迁移期使用：写入用户某质押对的累计 totalStaked。
     * 配合后端脚本扫描 V3 Staked/Unstaked 事件计算每用户最终余额后调用。
     * 一旦 finalizeMigration 调用，此接口永久不可用。
     */
    function adminSeedUserStake(
        address user,
        uint256 stakePairId,
        uint256 totalStaked
    ) external onlyGuardian {
        require(!migrationComplete, "Migration already complete");
        require(user != address(0), "Invalid user");
        require(stakePairId > 0 && stakePairId < nextStakePairId, "Invalid stake pair ID");
        userStakeSummaries[user][stakePairId].totalStaked = totalStaked;
        emit UserStakeSeeded(user, stakePairId, totalStaked);
    }

    /**
     * @dev 关闭迁移期（不可逆）。Tier 1：Guardian 即时执行。
     *
     * 这是"收紧"操作（一次性永久禁用 adminSeedUserStake），无攻击价值：
     * 攻击者拿到 Guardian 也最多只能提前关掉迁移窗口，反而阻止后续 seed。
     * 部署完成后调一次即永久无需再用。
     */
    function finalizeMigration() external onlyGuardian {
        require(!migrationComplete, "Migration already complete");
        migrationComplete = true;
        emit MigrationFinalized();
    }

    // ── 查询函数 ───────────────────────────────────────────────────────────────
    /**
     * @dev L1：返回用户当前真实的凭证余额作为质押量，而非可被凭证转移伪造的存储字段。
     * 凭证代币（RSFUIDL 等）业务上必须可自由转移，故不能靠限制转账消除伪造；
     * 改为让权威读取路径直接反映实时余额——谁持有凭证，其质押量即为凭证余额。
     * 存储字段 userStakeSummaries 仅保留供 Staked/Unstaked 事件历史，不再作为权威可查询量。
     */
    function getUserStakeSummary(address user, uint256 stakePairId) external view returns (
        uint256 totalStaked
    ) {
        require(stakePairId > 0 && stakePairId < nextStakePairId, "Invalid stake pair ID");
        return ReceiptToken(stakePairs[stakePairId].receiptToken).balanceOf(user);
    }

    // ── 内部函数 ───────────────────────────────────────────────────────────────
    function _validTokenId(uint256 tokenId) internal view returns (bool) {
        return tokenId > 0 && tokenId < nextTokenId;
    }

    function _requireWholeQuantity(uint256 amount, uint256 tokenId) internal view {
        if (!integerQuantityEnabled) return;
        uint8 dec = tokenInfos[tokenId].decimals;
        if (dec > 0) {
            require(amount % (10 ** dec) == 0, "Amount must be a whole number");
        }
    }
}
