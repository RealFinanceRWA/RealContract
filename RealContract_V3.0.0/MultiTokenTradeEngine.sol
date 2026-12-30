// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import "@openzeppelin/contracts/utils/Pausable.sol";
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Permit.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/IERC20Metadata.sol";
import "./TradingTokenVault.sol";
import "./ISignatureTransfer.sol";

/**
 * @title MultiTokenTradeEngine
 * @dev V6 安全加固版本，业务逻辑与 V5 完全一致；治理改造：
 * - 删除 admin 字段与 setAdmin；所有原 onlyAdmin 改为 onlyGuardian（Tier 1 即时）
 * - 引入 GUARDIAN_ROLE 与 Pausable（pause/unpause 由 GUARDIAN 即时控制）
 * - 新增 setTokenVault（Tier 3）
 * - 高危函数（setTreasuryWallet / setPermit2）下沉到 onlyOwner（Tier 3）
 * - grantRole/revokeRole 改为 onlyOwner（Tier 3）
 * - order 级别函数原 `msg.sender == admin` 改为 `hasRole(GUARDIAN_ROLE, msg.sender)`
 * - 用户买卖入口加 whenNotPaused；cancelMarketMakerOrder 不加（pause 期间做市商可退出）
 *
 * 与 V6 vault 配合：当 vault 删除 enginePullFrom 后，V6 trade engine 受影响为零，
 * 因为 V5 trade engine 本来就不使用 vault.enginePullFrom（所有 quote 拉款走直接 safeTransferFrom）。
 *
 * V7 审计整改（RSFUIDL.pdf）：
 * - 删除 allowance 版 buyFromMarketMaker / sellToMarketMaker（生产仅用 permit 版）。
 * - L5/L6：sellWithPermit 新增 minQuoteReturn 卖出滑点下限（selector 变更，仅影响卖出后端编码/解码）。
 *   买入 buyWithPermit2 天然免疫（Permit2 验签金额=硬上限，价一动即 revert），无需改动。
 * - L8：_prepareBuy/_prepareSell 校验 base/quote 代币 isActive，updateToken 停用可即时止血既有订单。
 * - L4：activeOrdersArray 在订单取消时 swap-pop 移除，数组不再随生命周期只增不减。
 * - L5/L7：新增 opt-in 价格护栏 priceBands（guardian 设 per-base min/max），仅在设价路径
 *   （setOrderQuotePrice / 建单）校验，成交路径零改动、无 selector 变更。maxPrice==0=禁用。
 */
contract MultiTokenTradeEngine is Ownable, AccessControl, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");

    uint256 public constant PRICE_SCALE = 1e6;
    uint256 public constant FEE_RATE_SCALE = 1_000_000;
    uint256 public constant MAX_FEE_RATE = 100_000;

    address public permit2;
    bool public whitelistEnabled = true;
    bool public takerWhitelistEnabled = false;
    bool public integerQuantityEnabled = true;

    enum OrderType { BUY_ORDER, SELL_ORDER }

    struct TokenInfo {
        string symbol;
        address tokenAddress;
        address vaultAddress;
        uint8 decimals;
        bool isActive;
        bool isStablecoin;
        uint256 creationTime;
    }

    struct MarketMakerOrder {
        uint256 id;
        address orderCreator;
        address settlementMaker;
        address treasuryWallet; // BUY_ORDER 才使用
        uint256 baseTokenId;
        uint256 availableQuantity;
        uint256 maxQuantity;
        uint256 minTradeQuantity;
        uint256 totalBought;
        uint256 totalSold;
        uint256 createTime;
        uint256 expireTime;
        bool isActive;
        OrderType orderType;
    }

    struct OrderQuotePrice {
        bool enabled;
        uint256 price;
    }

    struct TokenFeeConfig {
        uint256 buyFeeRate;
        address buyFeeRecipient;
        uint256 sellFeeRate;
        address sellFeeRecipient;
    }

    mapping(uint256 => TokenInfo) public tokenInfos;
    mapping(string => uint256) public symbolToTokenId;
    uint256 public nextTokenId = 1;
    uint256[] public activeTokenIds;

    mapping(address => bool) public supportedStablecoins;
    mapping(address => bool) public userBlacklist;
    mapping(address => bool) public makerWhitelist;
    mapping(address => bool) public treasuryWalletWhitelist;
    mapping(address => bool) public orderCreatorWhitelist;
    mapping(address => bool) public takerWhitelist;

    mapping(uint256 => TokenFeeConfig) public tokenFeeConfigs;

    // L5/L7：每个 base 代币的价格护栏（quote 均为 ~$1 稳定币，故按 base 归一）。
    // opt-in——maxPrice==0 表示未设/禁用，不影响既有流程；仅在"设价"路径校验，不碰成交路径。
    struct PriceBand { uint256 minPrice; uint256 maxPrice; }
    mapping(uint256 => PriceBand) public priceBands;
    event PriceBandUpdated(uint256 indexed baseTokenId, uint256 minPrice, uint256 maxPrice);

    mapping(uint256 => uint256) public reservedBaseInOrders;
    mapping(uint256 => MarketMakerOrder) public marketMakerOrders;
    mapping(uint256 => mapping(uint256 => OrderQuotePrice)) public orderQuotePrices;
    mapping(uint256 => uint256[]) private orderQuoteTokenIds;
    uint256 public nextOrderId = 1;
    uint256[] private activeOrdersArray;
    mapping(uint256 => bool) private isOrderActive;
    mapping(uint256 => uint256) private orderIndexInArray; // L4：orderId → 在 activeOrdersArray 中的下标，用于 O(1) swap-pop 移除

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

    modifier onlyWhitelistedMaker() {
        require(makerWhitelist[msg.sender], "Maker not whitelisted");
        _;
    }

    // ── 事件 ──────────────────────────────────────────────────────────────────
    event WhitelistEnabledUpdated(bool enabled);
    event TakerWhitelistEnabledUpdated(bool enabled);
    event IntegerQuantityEnabledUpdated(bool enabled);
    event UserBlacklistUpdated(address indexed user, bool blocked);
    event TakerWhitelistUpdated(address indexed user, bool allowed);
    event MakerWhitelistUpdated(address indexed maker, bool allowed);
    event TreasuryWalletWhitelistUpdated(address indexed wallet, bool allowed);
    event OrderCreatorWhitelistUpdated(address indexed orderCreator, bool allowed);
    event OrderTreasuryWalletUpdated(uint256 indexed orderId, address indexed oldWallet, address indexed newWallet);
    event SupportedStablecoinUpdated(address indexed stablecoin, bool supported);
    event Permit2Updated(address indexed oldPermit2, address indexed newPermit2);

    event TokenRegistered(uint256 indexed tokenId, string symbol, address indexed tokenAddress, address indexed vaultAddress, bool isStablecoin);
    event TokenUpdated(uint256 indexed tokenId, bool isActive);
    event TokenVaultUpdated(uint256 indexed tokenId, address indexed oldVault, address indexed newVault);

    event TokenFeeConfigUpdated(
        uint256 indexed baseTokenId,
        bool isBuy,
        uint256 oldFeeRate,
        uint256 newFeeRate,
        address oldFeeRecipient,
        address newFeeRecipient
    );
    event FeeCharged(
        uint256 indexed orderId,
        address indexed feeRecipient,
        uint256 indexed quoteTokenId,
        uint256 feeAmount,
        bool isBuy
    );

    event MarketMakerOrderCreated(
        uint256 indexed orderId,
        address indexed orderCreator,
        address settlementMaker,
        address treasuryWallet,
        uint256 baseTokenId,
        OrderType orderType,
        uint256 initialQuantity,
        uint256 maxQuantity,
        uint256 minTradeQuantity,
        uint256 expireTime
    );
    event OrderQuotePriceSet(
        uint256 indexed orderId,
        uint256 indexed quoteTokenId,
        uint256 price,
        bool enabled
    );
    event MarketMakerOrderModified(
        uint256 indexed orderId,
        uint256 newAvailableQuantity,
        uint256 newMaxQuantity,
        uint256 newMinTradeQuantity
    );
    event MarketMakerOrderExpireTimeUpdated(
        uint256 indexed orderId,
        uint256 oldExpireTime,
        uint256 newExpireTime
    );
    event MarketMakerOrderCancelled(uint256 indexed orderId);
    event OrderSettlementMakerUpdated(
        uint256 indexed orderId,
        address indexed oldMaker,
        address indexed newMaker
    );
    event MarketTradeExecuted(
        uint256 indexed orderId,
        address indexed taker,
        uint256 indexed quoteTokenId,
        bool isBuy,
        uint256 price,
        uint256 quantity,
        uint256 value,
        string clientOrderId
    );

    // ── 构造函数 ───────────────────────────────────────────────────────────────
    constructor(address owner_, address guardian_) Ownable(owner_) {
        require(owner_ != address(0), "Invalid owner");
        require(guardian_ != address(0), "Invalid guardian");
        _grantRole(GUARDIAN_ROLE, guardian_);
    }

    // ── Tier 3：grantRole / revokeRole 由 owner 控制 ─────────────────────────
    function grantRole(bytes32 role, address account) public override onlyOwner {
        _grantRole(role, account);
    }

    function revokeRole(bytes32 role, address account) public override onlyOwner {
        _revokeRole(role, account);
    }

    // ── Tier 3：高危配置（资金路径，必须 48h timelock）────────────────────────
    function setPermit2(address permit2_) external onlyOwner {
        require(permit2_ != address(0), "Invalid permit2");
        emit Permit2Updated(permit2, permit2_);
        permit2 = permit2_;
    }

    function setTokenVault(uint256 tokenId, address newVault) external onlyOwner {
        require(_validTokenId(tokenId), "Invalid token ID");
        require(!tokenInfos[tokenId].isStablecoin, "Stablecoin has no vault");
        require(newVault != address(0), "Invalid vault");
        address oldVault = tokenInfos[tokenId].vaultAddress;
        require(oldVault != newVault, "Same vault");
        tokenInfos[tokenId].vaultAddress = newVault;
        emit TokenVaultUpdated(tokenId, oldVault, newVault);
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

    function setMakerWhitelist(address maker, bool allowed) external onlyGuardian {
        require(maker != address(0), "Invalid maker");
        makerWhitelist[maker] = allowed;
        emit MakerWhitelistUpdated(maker, allowed);
    }

    function setTreasuryWalletWhitelist(address wallet, bool allowed) external onlyGuardian {
        require(wallet != address(0), "Invalid wallet");
        treasuryWalletWhitelist[wallet] = allowed;
        emit TreasuryWalletWhitelistUpdated(wallet, allowed);
    }

    function setOrderCreatorWhitelist(address orderCreator, bool allowed) external onlyGuardian {
        require(orderCreator != address(0), "Invalid order creator");
        orderCreatorWhitelist[orderCreator] = allowed;
        emit OrderCreatorWhitelistUpdated(orderCreator, allowed);
    }

    function setSupportedStablecoin(address stablecoin, bool supported) external onlyGuardian {
        require(stablecoin != address(0), "Invalid stablecoin");
        supportedStablecoins[stablecoin] = supported;
        emit SupportedStablecoinUpdated(stablecoin, supported);
    }

    // L5/L7：设置 base 代币价格护栏（guardian）。maxPrice==0 关闭护栏（默认即关，opt-in）。
    function setPriceBand(uint256 baseTokenId, uint256 minPrice, uint256 maxPrice) external onlyGuardian {
        require(_validTokenId(baseTokenId), "Invalid base token ID");
        require(maxPrice == 0 || minPrice <= maxPrice, "Invalid band");
        priceBands[baseTokenId] = PriceBand({minPrice: minPrice, maxPrice: maxPrice});
        emit PriceBandUpdated(baseTokenId, minPrice, maxPrice);
    }

    function setTokenFeeConfig(
        uint256 baseTokenId,
        bool isBuy,
        uint256 feeRate,
        address feeRecipient
    ) external onlyGuardian {
        require(_validTokenId(baseTokenId), "Invalid base token ID");
        require(!tokenInfos[baseTokenId].isStablecoin, "Fee config not for stablecoin");
        require(feeRate <= MAX_FEE_RATE, "Fee rate exceeds maximum");
        if (feeRate > 0) {
            require(feeRecipient != address(0), "Fee recipient required when rate > 0");
        }

        TokenFeeConfig storage cfg = tokenFeeConfigs[baseTokenId];
        uint256 oldRate;
        address oldRecipient;
        if (isBuy) {
            oldRate = cfg.buyFeeRate;
            oldRecipient = cfg.buyFeeRecipient;
            cfg.buyFeeRate = feeRate;
            cfg.buyFeeRecipient = feeRecipient;
        } else {
            oldRate = cfg.sellFeeRate;
            oldRecipient = cfg.sellFeeRecipient;
            cfg.sellFeeRate = feeRate;
            cfg.sellFeeRecipient = feeRecipient;
        }
        emit TokenFeeConfigUpdated(baseTokenId, isBuy, oldRate, feeRate, oldRecipient, feeRecipient);
    }

    function pause() external onlyGuardian {
        _pause();
    }

    function unpause() external onlyGuardian {
        _unpause();
    }

    // ── Tier 1：代币注册 ───────────────────────────────────────────────────────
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

        uint256 tokenId = nextTokenId++;
        tokenInfos[tokenId] = TokenInfo({
            symbol: symbol,
            tokenAddress: tokenAddress,
            vaultAddress: vaultAddress,
            decimals: decimals,
            isActive: true,
            isStablecoin: false,
            creationTime: block.timestamp
        });
        symbolToTokenId[symbol] = tokenId;
        activeTokenIds.push(tokenId);
        emit TokenRegistered(tokenId, symbol, tokenAddress, vaultAddress, false);
        return tokenId;
    }

    function registerStablecoin(
        string calldata symbol,
        address tokenAddress,
        uint8 decimals
    ) external onlyGuardian returns (uint256) {
        require(bytes(symbol).length > 0, "Symbol empty");
        require(symbolToTokenId[symbol] == 0, "Symbol exists");
        require(tokenAddress != address(0), "Invalid token");
        require(supportedStablecoins[tokenAddress], "Stablecoin not supported");
        require(decimals == IERC20Metadata(tokenAddress).decimals(), "Decimals mismatch with token");

        uint256 tokenId = nextTokenId++;
        tokenInfos[tokenId] = TokenInfo({
            symbol: symbol,
            tokenAddress: tokenAddress,
            vaultAddress: address(0),
            decimals: decimals,
            isActive: true,
            isStablecoin: true,
            creationTime: block.timestamp
        });
        symbolToTokenId[symbol] = tokenId;
        activeTokenIds.push(tokenId);
        emit TokenRegistered(tokenId, symbol, tokenAddress, address(0), true);
        return tokenId;
    }

    function updateToken(uint256 tokenId, bool isActive) external onlyGuardian {
        require(_validTokenId(tokenId), "Invalid token ID");
        tokenInfos[tokenId].isActive = isActive;
        emit TokenUpdated(tokenId, isActive);
    }

    // ── 订单管理（订单级运维：GUARDIAN 或 orderCreator/maker，不走 timelock）──
    function createMarketMakerOrder(
        OrderType orderType,
        address settlementMaker,
        address treasuryWallet_,
        uint256 baseTokenId,
        uint256[] calldata quoteTokenIds,
        uint256[] calldata prices,
        uint256 initialQuantity,
        uint256 maxQuantity,
        uint256 minTradeQuantity,
        uint256 durationHours
    ) external returns (uint256) {
        if (whitelistEnabled) {
            require(orderCreatorWhitelist[msg.sender] || hasRole(GUARDIAN_ROLE, msg.sender), "Order creator not whitelisted");
        }
        if (orderType == OrderType.BUY_ORDER) {
            require(treasuryWallet_ != address(0), "Invalid treasury wallet");
            require(treasuryWalletWhitelist[treasuryWallet_], "Treasury wallet not whitelisted");
        } else {
            require(settlementMaker != address(0), "Invalid settlement maker");
            require(makerWhitelist[settlementMaker], "Settlement maker not whitelisted");
        }
        require(_validTokenId(baseTokenId), "Invalid base token ID");
        require(quoteTokenIds.length == prices.length, "Quote config length mismatch");
        require(quoteTokenIds.length > 0, "No quote token configured");
        require(tokenInfos[baseTokenId].isActive, "Base token not active");
        require(tokenInfos[baseTokenId].vaultAddress != address(0), "Base vault missing");
        require(initialQuantity > 0, "Initial quantity must be > 0");
        require(maxQuantity >= initialQuantity, "Max quantity must >= initial");
        require(minTradeQuantity > 0 && minTradeQuantity <= initialQuantity, "Invalid min trade quantity");
        require(durationHours > 0, "Duration must be > 0");
        _requireWholeQuantity(minTradeQuantity, baseTokenId);
        _requireWholeQuantity(initialQuantity, baseTokenId);

        if (orderType == OrderType.BUY_ORDER) {
            require(_availableBaseInventory(baseTokenId) >= initialQuantity, "Insufficient free inventory");
        }

        uint256 orderId = nextOrderId++;
        uint256 expireTime = block.timestamp + durationHours * 1 hours;
        marketMakerOrders[orderId] = MarketMakerOrder({
            id: orderId,
            orderCreator: msg.sender,
            settlementMaker: orderType == OrderType.SELL_ORDER ? settlementMaker : address(0),
            treasuryWallet: orderType == OrderType.BUY_ORDER ? treasuryWallet_ : address(0),
            baseTokenId: baseTokenId,
            availableQuantity: initialQuantity,
            maxQuantity: maxQuantity,
            minTradeQuantity: minTradeQuantity,
            totalBought: 0,
            totalSold: 0,
            createTime: block.timestamp,
            expireTime: expireTime,
            isActive: true,
            orderType: orderType
        });
        _setOrderQuotePrices(orderId, quoteTokenIds, prices);

        if (orderType == OrderType.BUY_ORDER) {
            reservedBaseInOrders[baseTokenId] += initialQuantity;
        }

        if (!isOrderActive[orderId]) {
            isOrderActive[orderId] = true;
            orderIndexInArray[orderId] = activeOrdersArray.length; // L4：记录下标
            activeOrdersArray.push(orderId);
        }

        emit MarketMakerOrderCreated(
            orderId,
            msg.sender,
            orderType == OrderType.SELL_ORDER ? settlementMaker : address(0),
            orderType == OrderType.BUY_ORDER ? treasuryWallet_ : address(0),
            baseTokenId,
            orderType,
            initialQuantity,
            maxQuantity,
            minTradeQuantity,
            expireTime
        );
        return orderId;
    }

    function modifyMarketMakerOrder(
        uint256 orderId,
        int256 quantityAdjustment,
        uint256 newMaxQuantity,
        uint256 newMinTradeQuantity
    ) external onlyWhitelistedMaker {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.isActive, "Order inactive");
        require(order.orderCreator == msg.sender, "Not order creator");
        require(block.timestamp <= order.expireTime, "Order expired");

        if (quantityAdjustment != 0) {
            if (quantityAdjustment > 0) {
                uint256 addAmount = uint256(quantityAdjustment);
                uint256 effectiveMax = newMaxQuantity > 0 ? newMaxQuantity : order.maxQuantity;
                require(order.availableQuantity + addAmount <= effectiveMax, "Exceeds max quantity");
                if (order.orderType == OrderType.BUY_ORDER) {
                    require(_availableBaseInventory(order.baseTokenId) >= addAmount, "Insufficient free inventory");
                    reservedBaseInOrders[order.baseTokenId] += addAmount;
                }
                order.availableQuantity += addAmount;
            } else {
                uint256 reduceAmount = uint256(-quantityAdjustment);
                require(order.availableQuantity >= reduceAmount, "Insufficient available");
                order.availableQuantity -= reduceAmount;
                if (order.orderType == OrderType.BUY_ORDER) {
                    reservedBaseInOrders[order.baseTokenId] -= reduceAmount;
                }
            }
        }

        if (newMaxQuantity > 0) {
            require(newMaxQuantity >= order.availableQuantity, "Max too small");
            order.maxQuantity = newMaxQuantity;
        }
        if (newMinTradeQuantity > 0) {
            require(newMinTradeQuantity <= order.availableQuantity, "Min too large");
            order.minTradeQuantity = newMinTradeQuantity;
        }

        emit MarketMakerOrderModified(
            orderId,
            order.availableQuantity,
            order.maxQuantity,
            order.minTradeQuantity
        );
    }

    function setMarketMakerOrderExpireTime(uint256 orderId, uint256 newExpireTime) external {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.orderCreator == msg.sender || hasRole(GUARDIAN_ROLE, msg.sender), "No permission");

        uint256 oldExpireTime = order.expireTime;
        order.expireTime = newExpireTime;
        emit MarketMakerOrderExpireTimeUpdated(orderId, oldExpireTime, newExpireTime);
    }

    function setOrderQuotePrice(
        uint256 orderId,
        uint256 quoteTokenId,
        uint256 price,
        bool enabled
    ) external onlyWhitelistedMaker {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        require(_validTokenId(quoteTokenId), "Invalid quote token ID");

        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.isActive, "Order inactive");
        require(order.orderCreator == msg.sender, "Not order creator");
        require(tokenInfos[quoteTokenId].isActive, "Quote token not active");
        require(tokenInfos[quoteTokenId].isStablecoin, "Quote token must be stablecoin");
        require(supportedStablecoins[tokenInfos[quoteTokenId].tokenAddress], "Stablecoin not supported");

        if (enabled) {
            require(quoteTokenId != order.baseTokenId, "Base and quote cannot be same");
            require(price > 0, "Price must be > 0");
            _requirePriceInBand(order.baseTokenId, price); // L5/L7 价格护栏
            if (!orderQuotePrices[orderId][quoteTokenId].enabled) {
                orderQuoteTokenIds[orderId].push(quoteTokenId);
            }
            orderQuotePrices[orderId][quoteTokenId] = OrderQuotePrice({
                enabled: true,
                price: price
            });
        } else {
            orderQuotePrices[orderId][quoteTokenId] = OrderQuotePrice({
                enabled: false,
                price: 0
            });
        }

        emit OrderQuotePriceSet(orderId, quoteTokenId, price, enabled);
    }

    /// @dev Pause 期间仍可取消订单（让做市商有退出路径）
    function cancelMarketMakerOrder(uint256 orderId) external {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.isActive, "Order inactive");
        require(order.orderCreator == msg.sender || hasRole(GUARDIAN_ROLE, msg.sender), "No permission");
        _cancelOrder(orderId, order);
    }

    /// @dev Permissionless cleanup for expired orders. Without this, an expired
    ///      BUY order keeps its quantity in reservedBaseInOrders forever
    ///      (until creator/guardian acts), so _availableBaseInventory stays
    ///      reduced and new orders against the same vault inventory revert
    ///      even though the expired order can never trade again.
    function pruneExpiredOrder(uint256 orderId) external {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.isActive, "Order inactive");
        require(block.timestamp > order.expireTime, "Order not expired");
        _cancelOrder(orderId, order);
    }

    function _cancelOrder(uint256 orderId, MarketMakerOrder storage order) internal {

        order.isActive = false;
        isOrderActive[orderId] = false;
        _removeFromActiveArray(orderId); // L4：从活跃数组 O(1) 移除
        if (order.orderType == OrderType.BUY_ORDER) {
            reservedBaseInOrders[order.baseTokenId] -= order.availableQuantity;
        }
        order.availableQuantity = 0;
        emit MarketMakerOrderCancelled(orderId);
    }

    /// @dev L4：swap-pop 从 activeOrdersArray 移除 orderId（调用前 orderId 必在数组内）。
    ///      注：过期/售罄订单因无交易触发不会被移除，仍靠 isOrderActive/expireTime 在读取与交易路径过滤。
    function _removeFromActiveArray(uint256 orderId) internal {
        uint256 idx = orderIndexInArray[orderId];
        uint256 lastIdx = activeOrdersArray.length - 1;
        if (idx != lastIdx) {
            uint256 lastOrderId = activeOrdersArray[lastIdx];
            activeOrdersArray[idx] = lastOrderId;
            orderIndexInArray[lastOrderId] = idx;
        }
        activeOrdersArray.pop();
        delete orderIndexInArray[orderId];
    }

    function setOrderSettlementMaker(uint256 orderId, address newSettlementMaker) external {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.isActive, "Order not active");
        require(order.orderType == OrderType.SELL_ORDER, "Only sell orders support this");
        require(hasRole(GUARDIAN_ROLE, msg.sender) || msg.sender == order.orderCreator, "Not authorized");
        require(newSettlementMaker != address(0), "Invalid maker address");
        require(makerWhitelist[newSettlementMaker], "New maker not whitelisted");

        address old = order.settlementMaker;
        order.settlementMaker = newSettlementMaker;
        emit OrderSettlementMakerUpdated(orderId, old, newSettlementMaker);
    }

    function setOrderTreasuryWallet(uint256 orderId, address newTreasuryWallet) external {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(order.isActive, "Order not active");
        require(order.orderType == OrderType.BUY_ORDER, "Only buy orders support this");
        require(hasRole(GUARDIAN_ROLE, msg.sender) || msg.sender == order.orderCreator, "Not authorized");
        require(newTreasuryWallet != address(0), "Invalid treasury wallet");
        require(treasuryWalletWhitelist[newTreasuryWallet], "New treasury wallet not whitelisted");

        address old = order.treasuryWallet;
        order.treasuryWallet = newTreasuryWallet;
        emit OrderTreasuryWalletUpdated(orderId, old, newTreasuryWallet);
    }

    // ── 交易函数（Buy） ────────────────────────────────────────────────────────
    // 注：V6 的 allowance 版 buyFromMarketMaker 已删除。它依赖 taker 对本合约的常备 ERC20 授权，
    //     是审计 L6"买单多付"的唯一暴露面；生产仅用 buyWithPermit2（签名金额=硬上限，价一动即 revert，
    //     无多付风险）。后端无提交路径依赖它（TransactionHashConsumer 仅做被动 selector 解码）。
    function buyWithPermit2(
        uint256 orderId,
        uint256 quoteTokenId,
        uint256 quantity,
        string calldata clientOrderId,
        uint256 nonce,
        uint256 deadline,
        bytes calldata signature
    ) external nonReentrant whenNotPaused onlyAllowedUser {
        require(permit2 != address(0), "Permit2 not configured");

        (MarketMakerOrder storage order, uint256 price, uint256 quoteAmount, uint256 feeAmount, address feeRecipient) =
            _prepareBuy(orderId, quoteTokenId, quantity);

        _pullAndDistributeBuyQuoteViaPermit2(
            quoteTokenId,
            order.treasuryWallet,
            quoteAmount,
            feeAmount,
            feeRecipient,
            nonce,
            deadline,
            signature
        );

        _settleBuy(orderId, order, quoteTokenId, price, quantity, quoteAmount, feeAmount, feeRecipient, clientOrderId);
    }

    // ── 交易函数（Sell） ───────────────────────────────────────────────────────
    // 注：V6 的 allowance 版 sellToMarketMaker 已删除，生产仅用 sellWithPermit。
    //     卖出侧 taker 少收（审计 L6）待在 sellWithPermit 上补 minQuoteReturn 收口（下一步 WS-3）。
    function sellWithPermit(
        uint256 orderId,
        uint256 quoteTokenId,
        uint256 quantity,
        string calldata clientOrderId,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s,
        uint256 minQuoteReturn
    ) external nonReentrant whenNotPaused onlyAllowedUser {
        (MarketMakerOrder storage order, uint256 price, uint256 quoteAmount, uint256 feeAmount, address feeRecipient) =
            _prepareSell(orderId, quoteTokenId, quantity);

        // L5/L6：卖出滑点下限——taker 收到的净 quote 必须 ≥ minQuoteReturn，否则回滚，
        // 防止做市商在 taker 交易待处理期间压价从其手中攫取价值。传 0 表示不设下限（向后兼容行为）。
        uint256 netReturn = quoteAmount > feeAmount ? quoteAmount - feeAmount : 0;
        require(netReturn >= minQuoteReturn, "Slippage: return below min");

        IERC20Permit(tokenInfos[order.baseTokenId].tokenAddress).permit(
            msg.sender, address(this), quantity, deadline, v, r, s
        );
        IERC20(tokenInfos[order.baseTokenId].tokenAddress).safeTransferFrom(msg.sender, order.settlementMaker, quantity);

        _pullAndDistributeSellQuote(order.settlementMaker, quoteTokenId, quoteAmount, feeAmount, feeRecipient);

        _settleSell(orderId, order, quoteTokenId, price, quantity, quoteAmount, feeAmount, feeRecipient, clientOrderId);
    }

    // ── 查询函数 ───────────────────────────────────────────────────────────────
    function getOrderQuoteTokenIds(uint256 orderId) external view returns (uint256[] memory) {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        return orderQuoteTokenIds[orderId];
    }

    function getAllActiveOrders() external view returns (uint256[] memory) {
        uint256 count = 0;
        for (uint256 i = 0; i < activeOrdersArray.length; i++) {
            if (isOrderActive[activeOrdersArray[i]]) {
                count++;
            }
        }
        uint256[] memory result = new uint256[](count);
        uint256 index = 0;
        for (uint256 j = 0; j < activeOrdersArray.length; j++) {
            uint256 orderId = activeOrdersArray[j];
            if (isOrderActive[orderId]) {
                result[index] = orderId;
                index++;
            }
        }
        return result;
    }

    function previewTradeAmounts(
        uint256 orderId,
        uint256 quoteTokenId,
        uint256 quantity
    )
        external
        view
        returns (uint256 quoteAmount, uint256 feeAmount, uint256 totalForBuy, uint256 netForSell)
    {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        require(_validTokenId(quoteTokenId), "Invalid quote token ID");
        MarketMakerOrder storage order = marketMakerOrders[orderId];
        require(orderQuotePrices[orderId][quoteTokenId].enabled, "Quote token not enabled in order");

        uint256 price = orderQuotePrices[orderId][quoteTokenId].price;
        quoteAmount = _calculateQuoteAmount(price, quantity, order.baseTokenId, quoteTokenId);
        bool isBuyOrder = (order.orderType == OrderType.BUY_ORDER);
        feeAmount = _calculateFee(quoteAmount, order.baseTokenId, isBuyOrder);
        totalForBuy = quoteAmount + feeAmount;
        netForSell = quoteAmount > feeAmount ? quoteAmount - feeAmount : 0;
    }

    // ── 内部函数 ───────────────────────────────────────────────────────────────
    function _availableBaseInventory(uint256 tokenId) internal view returns (uint256) {
        TokenInfo storage tokenInfo = tokenInfos[tokenId];
        if (tokenInfo.vaultAddress == address(0)) {
            return 0;
        }
        uint256 balance = TradingTokenVault(tokenInfo.vaultAddress).vaultBalance();
        uint256 reserved = reservedBaseInOrders[tokenId];
        return balance > reserved ? balance - reserved : 0;
    }

    function _validTokenId(uint256 tokenId) internal view returns (bool) {
        return tokenId > 0 && tokenId < nextTokenId;
    }

    function _requireWholeQuantity(uint256 quantity, uint256 tokenId) internal view {
        if (!integerQuantityEnabled) return;
        uint8 dec = tokenInfos[tokenId].decimals;
        if (dec > 0) {
            require(quantity % (10 ** dec) == 0, "Quantity must be a whole number");
        }
    }

    // L5/L7：若该 base 设了价格护栏，则 price 必须落在 [minPrice, maxPrice] 内。opt-in，仅设价路径调用。
    function _requirePriceInBand(uint256 baseTokenId, uint256 price) internal view {
        PriceBand storage b = priceBands[baseTokenId];
        if (b.maxPrice != 0) {
            require(price >= b.minPrice && price <= b.maxPrice, "Price out of band");
        }
    }

    function _setOrderQuotePrices(
        uint256 orderId,
        uint256[] calldata quoteTokenIds,
        uint256[] calldata prices
    ) internal {
        for (uint256 i = 0; i < quoteTokenIds.length; i++) {
            uint256 quoteTokenId = quoteTokenIds[i];
            require(_validTokenId(quoteTokenId), "Invalid quote token ID");
            require(tokenInfos[quoteTokenId].isActive, "Quote token not active");
            require(tokenInfos[quoteTokenId].isStablecoin, "Quote token must be stablecoin");
            require(supportedStablecoins[tokenInfos[quoteTokenId].tokenAddress], "Stablecoin not supported");
            require(quoteTokenId != marketMakerOrders[orderId].baseTokenId, "Base and quote cannot be same");
            require(prices[i] > 0, "Price must be > 0");
            _requirePriceInBand(marketMakerOrders[orderId].baseTokenId, prices[i]); // L5/L7 价格护栏
            for (uint256 j = 0; j < i; j++) {
                require(quoteTokenId != quoteTokenIds[j], "Duplicate quote token");
            }

            orderQuoteTokenIds[orderId].push(quoteTokenId);
            orderQuotePrices[orderId][quoteTokenId] = OrderQuotePrice({
                enabled: true,
                price: prices[i]
            });
            emit OrderQuotePriceSet(orderId, quoteTokenId, prices[i], true);
        }
    }

    function _calculateQuoteAmount(
        uint256 price,
        uint256 quantity,
        uint256 baseTokenId,
        uint256 quoteTokenId
    ) internal view returns (uint256) {
        uint8 baseDecimals = tokenInfos[baseTokenId].decimals;
        uint8 quoteDecimals = tokenInfos[quoteTokenId].decimals;
        return (price * quantity * (10 ** quoteDecimals)) / (10 ** baseDecimals) / PRICE_SCALE;
    }

    function _calculateFee(uint256 quoteAmount, uint256 baseTokenId, bool isBuy) internal view returns (uint256) {
        TokenFeeConfig storage cfg = tokenFeeConfigs[baseTokenId];
        uint256 rate = isBuy ? cfg.buyFeeRate : cfg.sellFeeRate;
        address recipient = isBuy ? cfg.buyFeeRecipient : cfg.sellFeeRecipient;
        if (rate == 0 || recipient == address(0)) {
            return 0;
        }
        return (quoteAmount * rate) / FEE_RATE_SCALE;
    }

    function _prepareBuy(uint256 orderId, uint256 quoteTokenId, uint256 quantity)
        internal
        view
        returns (
            MarketMakerOrder storage order,
            uint256 price,
            uint256 quoteAmount,
            uint256 feeAmount,
            address feeRecipient
        )
    {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        require(_validTokenId(quoteTokenId), "Invalid quote token ID");
        require(quantity > 0, "Quantity must be > 0");

        order = marketMakerOrders[orderId];
        require(order.orderType == OrderType.BUY_ORDER, "Not a buy order");
        require(order.isActive && block.timestamp <= order.expireTime, "Order invalid");
        require(tokenInfos[order.baseTokenId].isActive, "Base token inactive"); // L8
        require(tokenInfos[quoteTokenId].isActive, "Quote token inactive");     // L8
        require(quantity >= order.minTradeQuantity, "Quantity below minimum");
        require(order.availableQuantity >= quantity, "Insufficient quantity");
        require(orderQuotePrices[orderId][quoteTokenId].enabled, "Quote token not enabled in order");
        require(order.treasuryWallet != address(0), "Treasury wallet not configured");
        _requireWholeQuantity(quantity, order.baseTokenId);

        price = orderQuotePrices[orderId][quoteTokenId].price;
        quoteAmount = _calculateQuoteAmount(price, quantity, order.baseTokenId, quoteTokenId);
        feeAmount = _calculateFee(quoteAmount, order.baseTokenId, true);
        feeRecipient = tokenFeeConfigs[order.baseTokenId].buyFeeRecipient;
    }

    function _prepareSell(uint256 orderId, uint256 quoteTokenId, uint256 quantity)
        internal
        view
        returns (
            MarketMakerOrder storage order,
            uint256 price,
            uint256 quoteAmount,
            uint256 feeAmount,
            address feeRecipient
        )
    {
        require(orderId > 0 && orderId < nextOrderId, "Invalid order ID");
        require(_validTokenId(quoteTokenId), "Invalid quote token ID");
        require(quantity > 0, "Quantity must be > 0");

        order = marketMakerOrders[orderId];
        require(order.orderType == OrderType.SELL_ORDER, "Not a sell order");
        require(order.isActive && block.timestamp <= order.expireTime, "Order invalid");
        require(tokenInfos[order.baseTokenId].isActive, "Base token inactive"); // L8
        require(tokenInfos[quoteTokenId].isActive, "Quote token inactive");     // L8
        require(quantity >= order.minTradeQuantity, "Quantity below minimum");
        require(order.availableQuantity >= quantity, "Insufficient available quantity");
        require(orderQuotePrices[orderId][quoteTokenId].enabled, "Quote token not enabled in order");
        _requireWholeQuantity(quantity, order.baseTokenId);

        price = orderQuotePrices[orderId][quoteTokenId].price;
        quoteAmount = _calculateQuoteAmount(price, quantity, order.baseTokenId, quoteTokenId);
        feeAmount = _calculateFee(quoteAmount, order.baseTokenId, false);
        feeRecipient = tokenFeeConfigs[order.baseTokenId].sellFeeRecipient;
    }

    function _pullAndDistributeBuyQuoteViaPermit2(
        uint256 quoteTokenId,
        address treasuryWallet_,
        uint256 quoteAmount,
        uint256 feeAmount,
        address feeRecipient,
        uint256 nonce,
        uint256 deadline,
        bytes calldata signature
    ) internal {
        uint256 totalAmount = quoteAmount + feeAmount;
        address quoteTokenAddress = tokenInfos[quoteTokenId].tokenAddress;

        ISignatureTransfer(permit2).permitTransferFrom(
            ISignatureTransfer.PermitTransferFrom({
                permitted: ISignatureTransfer.TokenPermissions({
                    token: quoteTokenAddress,
                    amount: totalAmount
                }),
                nonce: nonce,
                deadline: deadline
            }),
            ISignatureTransfer.SignatureTransferDetails({
                to: address(this),
                requestedAmount: totalAmount
            }),
            msg.sender,
            signature
        );

        IERC20 quoteToken = IERC20(quoteTokenAddress);
        quoteToken.safeTransfer(treasuryWallet_, quoteAmount);
        if (feeAmount > 0) {
            quoteToken.safeTransfer(feeRecipient, feeAmount);
        }
    }

    function _pullAndDistributeSellQuote(
        address maker,
        uint256 quoteTokenId,
        uint256 quoteAmount,
        uint256 feeAmount,
        address feeRecipient
    ) internal {
        IERC20 quoteToken = IERC20(tokenInfos[quoteTokenId].tokenAddress);
        quoteToken.safeTransferFrom(maker, address(this), quoteAmount);
        uint256 userAmount = quoteAmount - feeAmount;
        quoteToken.safeTransfer(msg.sender, userAmount);
        if (feeAmount > 0) {
            quoteToken.safeTransfer(feeRecipient, feeAmount);
        }
    }

    function _settleBuy(
        uint256 orderId,
        MarketMakerOrder storage order,
        uint256 quoteTokenId,
        uint256 price,
        uint256 quantity,
        uint256 quoteAmount,
        uint256 feeAmount,
        address feeRecipient,
        string calldata clientOrderId
    ) internal {
        order.availableQuantity -= quantity;
        order.totalSold += quantity;
        reservedBaseInOrders[order.baseTokenId] -= quantity;

        TradingTokenVault(tokenInfos[order.baseTokenId].vaultAddress).engineTransferOut(msg.sender, quantity);

        if (feeAmount > 0) {
            emit FeeCharged(orderId, feeRecipient, quoteTokenId, feeAmount, true);
        }
        emit MarketTradeExecuted(orderId, msg.sender, quoteTokenId, true, price, quantity, quoteAmount, clientOrderId);
    }

    function _settleSell(
        uint256 orderId,
        MarketMakerOrder storage order,
        uint256 quoteTokenId,
        uint256 price,
        uint256 quantity,
        uint256 quoteAmount,
        uint256 feeAmount,
        address feeRecipient,
        string calldata clientOrderId
    ) internal {
        order.availableQuantity -= quantity;
        order.totalBought += quantity;

        if (feeAmount > 0) {
            emit FeeCharged(orderId, feeRecipient, quoteTokenId, feeAmount, false);
        }
        emit MarketTradeExecuted(orderId, msg.sender, quoteTokenId, false, price, quantity, quoteAmount, clientOrderId);
    }
}
