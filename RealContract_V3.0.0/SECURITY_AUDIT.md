# Security Audit — RealContract V3.0.0

> 内部技术审计文档 · 仅作工程参考，不构成对外披露或免责依据。
> 审计范围：`RealContract_V3.0.0/` 下 9 个 Solidity 合约（编译器 `^0.8.19`，基于 OpenZeppelin v5.x）。
> 审计基线：V6 + V7 修复后状态（参考 `RSFUIDL.pdf` 审计整改清单 + `WS-1/2/3` 工作流）。
> 审计方法：源码静态分析 + 角色/资金流路径走查 + 与 OpenZeppelin v5 行为对比。
> 不包含：模糊测试、形式化验证、上线前动态运行时分析（建议另外跑 Slither / Mythril / Echidna）。

---

## 1. 总体评价

V6 → V7 的整改质量很高，已经把几个高危攻击面堵上了：

- `TradingTokenVault.enginePullFrom`（任意 `from` + operator 单签）已经彻底删除，对应 Blockaid 红色标签的 `selector 0x4eab1768` 攻击面消除。
- 金库两条出金路径（`enginePullFromWithPermit` + `engineTransferOut`）都收口到 `immutable engine`，运营侧无法通过新增 operator 掏空金库。
- `MultiTokenStakingEngine` 的非 permit 质押路径已删除。
- `MultiTokenTradeEngine` 治理分层清晰：**Tier 1 Guardian**（即时风控）+ **Tier 3 Owner/Timelock**（48h 延迟）+ **REWARD_DISTRIBUTOR_ROLE**（受限接口）。
- 储备金 `1:1` 背书由合约强制（`MintGuard` 校验 `totalSupply + amount ≤ reserve`），不再是"人工保证"。
- 价格护栏 `priceBands` 是 opt-in 但位置合理（仅设价路径校验，价一动即 revert）。

**剩余需要关注的不是新攻击面，而是治理可演进性、运维安全姿态、跨合约一致性与少量边界语义。** 下面按严重度展开。

严重度等级沿用 Trail of Bits / OpenZeppelin 习惯：

| 等级 | 含义 |
| --- | --- |
| **Critical** | 资金直接损失或合约完全失能 |
| **High** | 治理或信任假设被破坏、特定场景可被利用 |
| **Medium** | 需要前置条件或仅在边缘场景触发，但影响可放大 |
| **Low** | 代码质量、UX、可读性、可维护性问题 |
| **Informational** | 文档/约定/最佳实践建议 |

---

## 2. 风险概览

| # | 严重度 | 合约 | 简述 |
| --- | --- | --- | --- |
| H1 | High | `MintGuard` | `setParams` 允许 `windowCap = 0`，执行路径上等价于永久 revert（语义未定义） |
| H2 | High | `MintGuard`, `ReserveFeed` | 无 `transferAdmin` / `renounceRole(DEFAULT_ADMIN_ROLE)` 路径，admin 一旦设为 EOA 即无法平滑迁移到 Timelock |
| H3 | High | `MultiTokenTradeEngine` | `setTokenFeeConfig`（买/卖费率）由 Guardian 即时生效，无 48h 延迟；影响所有成交成本 |
| H4 | High | `MultiTokenTradeEngine` | `setOrderTreasuryWallet` 允许 orderCreator 在白名单范围内**事后**切换 BUY 订单的收款钱包，无 taker 侧再确认 |
| M1 | Medium | `MultiTokenTradeEngine` | `setTokenVault` 缺少 `vault.token() == tokenInfos[tokenId].tokenAddress` 校验（与 `MultiTokenStakingEngine` V7-L3 不一致） |
| M2 | Medium | `MultiTokenTradeEngine` | `modifyMarketMakerOrder` 修改 `newMinTradeQuantity` 时未做整数校验，可绕过 `_requireWholeQuantity` |
| M3 | Medium | `MultiTokenTradeEngine` | `getAllActiveOrders` 不按 `expireTime` 过滤，返回中可能混入大量过期订单，链下/前端需自行清理，且 gas 随数量线性增长 |
| M4 | Medium | `ReserveFeed` | `setMaxDeltaBps` 允许设到 `10000`（=禁用跳变保护），与 `maxDeltaBps = 500` 默认值的语义边界未在合约层固化 |
| M5 | Medium | `MultiTokenTradeEngine` | `createMarketMakerOrder` 对 `initialQuantity` / `maxQuantity` 不做整数校验，只校验 `minTradeQuantity` |
| M6 | Medium | `MultiTokenTradeEngine` | `_calculateFee` 中 `quoteAmount * rate` 理论可达 `uint256` 上限；当前业务规模下不会触发，但属于无 fail-safe 的纵深防御缺口 |
| M7 | Medium | `MintGuard` | `setParams` 一次性设 5 个参数但只发一个 `ParamsUpdated` 事件，监控粒度差，事后取证难 |
| M8 | Medium | `MultiTokenTradeEngine` | `_requirePriceInBand` 只在设价路径调用，成交路径依赖"价格已锁定"语义；如果未来引入"价格滑动"机制会破窗 |
| L1 | Low | 多处 | 整数校验错误文案不一致（`"Quantity must be a whole number"` vs `"Amount must be a whole number"`） |
| L2 | Low | `ReceiptToken` | `burnFrom` 命名误导（实际是 `_burn(account, amount)`，不消耗 allowance）；用户缺少主动销毁路径 |
| L3 | Low | `ReceiptToken` | 无 `Pausable`；铸造/销毁在异常情况下无法冻结 |
| L4 | Low | `ISignatureTransfer` | 未与官方 Permit2 完整 ABI 校验；接口瘦身后某些上游校验函数会静默失败 |
| I1 | Info | `MultiTokenTradeEngine` | `SELL_ORDER` 路径**不**经过 vault（base 直接 `taker → settlementMaker`），与 `BUY_ORDER` 路径不对称，应在 README/NatSpec 显式说明 |
| I2 | Info | `MintGuard` | `windowCap = 0` 的"禁用限流"语义未在合约注释/NatSpec 明确，目前等同于永久 revert |
| I3 | Info | `MultiTokenTradeEngine` | `priceBands` 是 opt-in（`maxPrice == 0` 表示关闭），未设即无任何价格护栏——文档要写清楚"默认无护栏" |
| I4 | Info | `RealTimelockController` | 构造时未校验 `minDelay` 最低值（如 1h / 24h），部署者传入 0 即可令 Timelock 等于直连 |
| I5 | Info | `ReceiptToken` | `setMetadata` 改 name/symbol 不发 `Transfer` 事件，链下行情/钱包缓存刷新滞后 |
| I6 | Info | `IssuerToken` | `decimals` 参数无范围校验（`0` 是允许的，与原生 `ERC20.decimals()` 一致，但需要在初始化脚本里显式约定） |

---

## 3. 各合约详细发现

### 3.1 `TradingTokenVault.sol`

**整体评价** — V7 修复后是这套代码里最干净的合约之一。两层治理（`onlyOwner` Tier 3 + `onlyGuardian` Tier 1）拆分合理；`engine`/`token`/`allowEmergencyWithdraw` 全部 `immutable` 是关键防御。

**亮点**
- 彻底删除 `enginePullFrom`（Blockaid 红色标签的 `0x4eab1768` 攻击面）。
- `enginePullFromWithPermit` + `engineTransferOut` 都收口到 `immutable engine`，消除授权 operator 抢跑问题。
- `allowEmergencyWithdraw` 构造开关：交易金库 `true`、质押金库 `false`，是 1:1 背书的关键防线。
- `grantRole / revokeRole` 都限定 `onlyOwner`，Guardian 不能替换自己。
- `nonReentrant` 覆盖了所有资金路径。

**建议（详见 §2 编号）**
- L4（事件粒度补充）— 可考虑 `EmergencyWithdrawn` 之外再补一个 `EmergencyWithdrawDisabled` 或 `EmergencyWithdrawConfigChecked` 事件，方便监控。
- 在 `emergencyWithdraw` 中**强制 `to` 必须 `makerWhitelist[to] == true`**，把"任意 to"这一攻击面再压一层。这能解决"Guardian 签到攻击者地址"风险中的被动场景。
- 监控建议：所有 `EmergencyWithdrawn` 事件必须接入 7×24 告警（Tenderly / Forta / 自建 watcher），单笔超阈值触发 page。

---

### 3.2 `MintGuard.sol`

**整体评价** — 1:1 背书的不变式写得不错（`totalSupply + amount ≤ reserve`），两段式 `request → timelock → execute` 与储备门控结合形成纵深。但**治理可演进性**和**限流参数语义**是当前主要风险。

#### H1 — `windowCap = 0` 语义未定义（High）

- **位置**：`executeMint`（`MintGuard.sol:96-100`）
- **现状**：
  ```solidity
  if (block.timestamp >= _windowStart + windowDuration) {
      _windowStart = block.timestamp;
      _mintedInWindow = 0;
  }
  require(_mintedInWindow + r.amount <= windowCap, "window cap");
  ```
  当 `setParams(... windowCap_ = 0 ...)` 后，`_mintedInWindow + r.amount <= 0` 永远 revert。语义上既不是"禁用限流"也不是"启用限流"，是"自锁死"。
- **影响**：Guardian 一旦误操作把 `windowCap` 改 0（且 `requestMint` 时 `_mintedInWindow` 也为 0），整个铸造路径永久 revert，业务停摆。
- **修复建议**：
  ```solidity
  require(windowCap_ == 0 || maxMintPerTx_ == 0 || windowCap_ >= maxMintPerTx_, "cap < per-tx cap");
  // 与 maxMintPerTx 保持一致：0 = 不限流，非 0 = 上限
  if (windowCap_ == 0) {
      // 跳过限流检查
      ...
  } else {
      require(_mintedInWindow + r.amount <= windowCap_, "window cap");
  }
  ```
  或在 `setParams` 顶部加 `require(windowCap_ == 0 || windowCap_ >= some_min, ...)`。

#### H2 — 无 `transferAdmin` 路径，admin 永久固化（High）

- **位置**：`MintGuard.sol:72-75`（`DEFAULT_ADMIN_ROLE` 一次性 grant 给构造入参 admin）
- **现状**：合约**没有** `renounceRole(DEFAULT_ADMIN_ROLE, address(this))` 之外的"admin 转移"路径。`AccessControl.renounceRole` 可以由 admin 自己调用撤销自身，但要把角色交给新地址需要 admin 主动 `_grantRole`。如果 admin=EOA 且私钥丢失/被攻陷，没有 Timelock 兜底。
- **影响**：与代码注释"Timelock 就绪后交权"的口径不一致——技术上能 grant 也能 revoke，但**没有"自动迁移到 Timelock"的明确流程**。审计层面这是个 governance continuity 风险。
- **修复建议**：增加显式 `transferAdmin(address newAdmin) external onlyRole(DEFAULT_ADMIN_ROLE)`，并在流程文档里强制要求：
  1. 部署时 admin = EOA（应急）；
  2. Timelock 部署后，EOA 调 `transferAdmin(Timelock)`；
  3. EOA 私钥冷存 / 销毁。

#### M7 — `setParams` 事件粒度过粗（Medium）

- **位置**：`MintGuard.sol:131-141`
- **现状**：5 个参数（`maxStaleness, timelockDelay, windowDuration, windowCap, maxMintPerTx`）一次性修改，只发一个 `ParamsUpdated` 事件。
- **影响**：监控/告警无法区分"哪个参数变了"和"变了多少"，事后定位困难。
- **修复建议**：拆为 5 个 setter（每个发独立事件），或者保留 `setParams` 但额外发 5 个 `ParamUpdated` 子事件。

#### I2 — `windowCap = 0` 语义需文档化（Info）

- 跟随 H1。建议在 NatSpec 显式写明 `0 = 禁用限流`，避免运营误读。

---

### 3.3 `ReserveFeed.sol`

**整体评价** — 设计简洁，归一化在链下做（reserve 已按 rFUIDL 精度 6 位归一）避免了链上精度问题。`maxDeltaBps` 默认 5% 是合理基线。

#### H2（见上）— admin 转移路径缺失

#### M4 — `setMaxDeltaBps` 上限只到 10000（Medium）

- **位置**：`ReserveFeed.sol:55-59`
- **现状**：
  ```solidity
  function setMaxDeltaBps(uint256 v) external onlyRole(DEFAULT_ADMIN_ROLE) {
      require(v <= 10000, "bps>100%");
      ...
  }
  ```
  `v = 10000` 等于完全禁用跳变保护。
- **影响**：Guardian 误操作或被攻陷后，单次上报可以把 `reserve` 改成任何值（受 uint256 上限），绕过所有 MintGuard 储备校验。
- **修复建议**：
  ```solidity
  require(v > 0 && v <= 1000, "bps must be in (0, 10%]"); // 强制保留至少 10% 跳变保护
  ```
  或者把"完全禁用"做成显式 `disableJumpGuard()` 单独函数，配合独立事件 `JumpGuardDisabled`，便于监控识别。

#### I5 — `forceSetReserve` 是高危旁路

- 没有具体问题，但建议在 NatSpec 显式标注"绕过 `maxDeltaBps`，仅在紧急救援时使用，调用后必须立即修复 reporter 上报"。

---

### 3.4 `ReceiptToken.sol`

**整体评价** — 标准 OZ ERC20 + AccessControl。`setMetadata` 是为了兼容可能的"业务改名"，但风险面有限（仅影响展示，不影响资金流）。

#### L2 — `burnFrom` 命名误导（Low）

- **位置**：`ReceiptToken.sol:69-71`
  ```solidity
  function burnFrom(address account, uint256 amount) external onlyRole(MINTER_ROLE) {
      _burn(account, amount);
  }
  ```
- **现状**：命名跟 OZ `ERC20Burnable.burnFrom(account, amount)` 一致，但 OZ 版的 `burnFrom` 是从 `msg.sender` 的 allowance 扣；这里走的是 `_burn(account, amount)`，完全不看 allowance / caller 授权。
- **影响**：MINTER_ROLE 持有者（质押引擎）从任意账户扣余额——**这是预期行为**（用于 unstake 时销毁用户凭证），但函数名容易让 reviewer 误以为是 OZ 的语义。
- **修复建议**：重命名为 `burnFor(address account, uint256 amount)` 或在 NatSpec 显式说明"该函数不检查 allowance，仅由质押引擎在 unstake 时调用"。

#### L3 — 无 `Pausable`（Low）

- 看业务需求。如果未来需要"冻结所有凭证转移"，加 `Pausable` 即可。注：加了 pause 后 `unstake` 会被 `whenNotPaused` 卡住，需要谨慎设计 pause 范围（只暂停 transfer，不暂停 burn）。

---

### 3.5 `IssuerToken.sol`

**整体评价** — 标准 OZ 五件套组合（ERC20 + Capped + Burnable + Pausable + Permit + AccessControl）。代码量小，风险面小。

#### I6 — `decimals_` 无范围校验（Info）

- **位置**：`IssuerToken.sol:25-37`
- **现状**：`_customDecimals` 可以是 `0` 到 `255` 任意值，存为 `immutable`。
- **影响**：技术上不构成安全风险（与原生 `ERC20.decimals()` 语义一致），但部署脚本里必须明确约定。`0` 位精度代币在跨链桥、CEX 接入时会有兼容性问题。
- **修复建议**：在 `require(decimals_ <= 18, "decimals > 18 not supported")`，对齐主流 ERC20 范围（USDC=6, USDT=6, WETH=18）。

#### 治理建议

- admin 在构造时拿到 `DEFAULT_ADMIN_ROLE / MINTER_ROLE / PAUSER_ROLE` 三个角色——单地址权力集中。建议在初始化阶段**用不同地址**持有 `MINTER_ROLE`（如质押引擎）和 `PAUSER_ROLE`（如独立应急组），不要全给同一个 Safe。
- 同样的 H2：`renounceRole(DEFAULT_ADMIN_ROLE, ...)` 之外的 admin 转移需要显式 `transferAdmin` 函数。

---

### 3.6 `MultiTokenStakingEngine.sol`

**整体评价** — V6/V7 整改力度大。`onlyOwner`（Tier 3，Timelock）vs `onlyGuardian`（Tier 1，即时）的拆分、`receiptTokenUsed` 防止凭证串对、`M1` 奖励发放唯一合法出资地址、`L1` 凭证余额作为权威质押量——都是高质量修复。

**亮点**
- `L3` 校验 `vault.token() == tokenAddress`（`MultiTokenStakingEngine.sol:243, 314`）——防止错配金库。
- `L2` 凭证代币全局唯一（`receiptTokenUsed[receiptToken]`）。
- `M1` 奖励发放 `fromWallet == rewardTreasury` 强校验。
- `L1` `getUserStakeSummary` 改为返回实时 `receiptToken.balanceOf`——彻底废弃伪造面。

**建议**

#### H2（适用）— admin 转移路径缺失

继承于 `Ownable`，`transferOwnership` 是 OZ 自带功能，OK。但 `AccessControl` 部分的 `DEFAULT_ADMIN_ROLE` 仍没有显式 transfer 路径（这里实际上 `DEFAULT_ADMIN_ROLE` 没被使用，所有 role 通过 `Ownable` 控制；OK，但建议在文档里说明这一点）。

#### `setRewardTreasury` 语义（无编号，建议）

- `setRewardTreasury` 是 `onlyOwner`（Tier 3），但**没有"先发后等"语义**——直接覆盖 `rewardTreasury`，没有"pendingTreasury → 等待期 → accept"的二段式。
- 影响：如果 owner 是 Timelock 本身，Timelock 内的提案是公开审计的，48h 窗口足够社区发现恶意 treasury 变更。但**当前 owner 可能仍是 EOA**（注释里说"现 admin 阶段为 Safe，Timelock 就绪后交权"）。
- 修复建议：在 owner 是 EOA 的过渡期，临时加 `setPendingRewardTreasury` + `acceptRewardTreasury` 二段式。

#### `adminSeedUserStake` 不可逆（设计预期，但需注意）

- 一旦 `finalizeMigration()` 调用，adminSeedUserStake 永久不可用。设计上 OK，但部署文档需要强制要求"先 seed 完所有 V3 数据，再 finalize"。

#### `distributeRewards` 事件累积 `totalAmount` 溢出

- 0.8+ 默认 checked arithmetic，`totalAmount += amounts[i]` 在累加超过 `uint256` 时会 revert。当前业务规模不可能触发，但属于无 fail-safe。

#### `userBlacklist` vs `takerWhitelist` 关系

- `onlyAllowedUser` 同时检查 `userBlacklist`（始终生效）和 `takerWhitelist`（`takerWhitelistEnabled == true` 时生效）。`whitelistEnabled` 这个变量虽然存在，但 `onlyAllowedUser` 没用它——这意味着"白名单模式"开关（`whitelistEnabled`）是死代码。
- 建议：要么删 `whitelistEnabled`，要么在 `onlyAllowedUser` 里加 `if (whitelistEnabled) require(takerWhitelist[msg.sender])`。否则代码语义混乱。

---

### 3.7 `MultiTokenTradeEngine.sol`

**整体评价** — 体量最大、路径最多的合约。V7 做了 L4/L5/L6/L7/L8 修复，治理拆层清晰。但仍有**治理可演进性、跨合约一致性、配置/校验盲点**几类问题。

#### H3 — `setTokenFeeConfig` 无 Timelock（High）

- **位置**：`MultiTokenTradeEngine.sol:327-355`
- **现状**：费率（买/卖）和收款人由 `onlyGuardian` 即时修改。
- **影响**：Guardian（部署初期是 EOA，过渡期可能仍是 Safe 多签）可瞬时把费率拉到 `MAX_FEE_RATE = 10%`、把 `feeRecipient` 改为自己控制的地址，从所有后续交易抽水。
- **修复建议**：把 `setTokenFeeConfig` 下沉到 `onlyOwner`（Tier 3，自动挂 48h Timelock）。Guardian 只保留"调单价"和"开关"，不碰费率。

#### H4 — `setOrderTreasuryWallet` 事后切换无 taker 侧再确认（High）

- **位置**：`MultiTokenTradeEngine.sol:652-664`
- **现状**：
  ```solidity
  require(order.orderCreator == msg.sender || hasRole(GUARDIAN_ROLE, msg.sender), "Not authorized");
  require(newTreasuryWallet != address(0), "Invalid treasury wallet");
  require(treasuryWalletWhitelist[newTreasuryWallet], "New treasury wallet not whitelisted");
  ```
  已有白名单校验，但**没有"切换后通知 taker 重新签名 permit2"机制**——permit2 签名金额是硬上限，taker 签名后短时间内市场无变化即可成交；如果 maker 在 taker 签名后切换 treasury，且 taker 不知道，款项会进新 treasury。
- **影响**：白名单内的地址是受控的，所以攻击场景是"已经白名单内"或"Guardian 被攻陷"。前者风险较低，后者是 governance 风险。
- **修复建议**：
  1. `setOrderTreasuryWallet` 强制 24h 延迟（`block.timestamp >= order.lastUpdateTime + 24h`），给 taker 端足够时间同步订单状态；
  2. 发 `OrderTreasuryWalletUpdated` 事件，前端/索引器订阅并告警 taker "订单 X 的 treasury 已变，请重新评估"；
  3. 考虑加 `mapping(uint256 => uint256) orderLastTreasuryChangeTime`，超过 N 次/单位时间后禁止再切。

#### M1 — `setTokenVault` 缺 vault.token() 校验（Medium）

- **位置**：`MultiTokenTradeEngine.sol:242-250`
- **现状**：
  ```solidity
  function setTokenVault(uint256 tokenId, address newVault) external onlyOwner {
      ...
      tokenInfos[tokenId].vaultAddress = newVault;
      emit TokenVaultUpdated(tokenId, oldVault, newVault);
  }
  ```
  与 `MultiTokenStakingEngine.setTokenVault`（`MultiTokenStakingEngine.sol:310-319`）相比，**少了**：
  ```solidity
  require(address(TradingTokenVault(newVault).token()) == tokenInfos[tokenId].tokenAddress, "Vault token mismatch");
  ```
- **影响**：Owner（Tier 3，Timelock）误操作或被攻陷后，可以把 `tokenId=A` 的 vault 指向托管 `token=B` 的金库。`buyWithPermit2` 走 `_settleBuy` → `engineTransferOut(msg.sender, quantity)` 会转出 tokenB 而不是 tokenA。
- **修复建议**：直接复用 staking engine 的校验，保持跨合约一致。

#### M2 — `modifyMarketMakerOrder` 不校验 `newMinTradeQuantity` 整数性（Medium）

- **位置**：`MultiTokenTradeEngine.sol:511-558`
- **现状**：trade 路径 `_requireWholeQuantity(quantity, baseTokenId)` 校验 user 传入的 quantity 是 whole number，但**修改 `minTradeQuantity` 时不校验**。Maker 可以把 `minTradeQuantity` 设为非整数，绕过 `integerQuantityEnabled` 限制。
- **影响**：`minTradeQuantity` 是 order 的最低成交数量；被设为非整数后，user 即使传入 whole number 也会被卡（`quantity >= minTradeQuantity` 仍可过，但 `integerQuantityEnabled=true` 模式下 `quantity` 必须整数，等于"二者都要求整数"，无直接绕过）。**实际风险是 order 的"最小单位"语义被破坏**——做市商对账时无法保证 trade amount 必为整数 base 单元。
- **修复建议**：
  ```solidity
  if (newMinTradeQuantity > 0) {
      _requireWholeQuantity(newMinTradeQuantity, order.baseTokenId);
      ...
  }
  ```

#### M3 — `getAllActiveOrders` 不过滤 expireTime（Medium）

- **位置**：`MultiTokenTradeEngine.sol:736-753`
- **现状**：
  ```solidity
  for (uint256 i = 0; i < activeOrdersArray.length; i++) {
      if (isOrderActive[activeOrdersArray[i]]) {  // 只查 isOrderActive
          count++;
      }
  }
  ```
  `cancelMarketMakerOrder` 会 `isOrderActive[orderId] = false`，但**过期订单不会自动设 isOrderActive=false**——只有"取消"会。
- **影响**：返回中混杂大量过期订单，链下/前端要再过滤；gas 随订单数线性增长。
- **修复建议**：
  1. `getAllActiveOrders` 内部加 `MarketMakerOrder storage order = marketMakerOrders[orderId]; if (isOrderActive[orderId] && block.timestamp <= order.expireTime) ...`；
  2. 长期看应该把"过期"做成事件驱动清理（`order.expireTime < block.timestamp` 时 anyone 可调 `pruneExpiredOrder(orderId)`）。

#### M4（适用）— ReserveFeed 跳变保护可被设到 100%

#### M5 — `createMarketMakerOrder` 不校验 `initialQuantity` / `maxQuantity` 整数性（Medium）

- **位置**：`MultiTokenTradeEngine.sol:455-457, 459`
- **现状**：只校验 `minTradeQuantity` 是 whole number。`initialQuantity` 和 `maxQuantity` 不校验。
- **影响**：order 的可成交数量可以是 1.5 token 这种非整数。`integerQuantityEnabled` 模式下 trade 路径会 revert，所以 user 实际无法成交；但**order 数据本身已经是非法的**，链下索引器可能错算 reserveBaseInOrders。
- **修复建议**：在 `createMarketMakerOrder` 加：
  ```solidity
  _requireWholeQuantity(initialQuantity, baseTokenId);
  _requireWholeQuantity(maxQuantity, baseTokenId);
  ```

#### M6 — `_calculateFee` 中间值溢出风险（Medium）

- **位置**：`MultiTokenTradeEngine.sol:846-854`
- **现状**：
  ```solidity
  return (quoteAmount * rate) / FEE_RATE_SCALE;
  ```
  `quoteAmount` 来自真实交易金额，受业务规模限制，理论不会接近 `uint256` 上限。但**没有"超过 N 视为配置错误"的 fail-safe**。
- **影响**：业务规模扩到极端值时，0.8 默认 checked arithmetic 会 revert——但 revert 信息不明确（`SafeMath` panic 0x11），运维难定位。
- **修复建议**：在 `_calculateFee` 入口加：
  ```solidity
  if (quoteAmount > type(uint256).max / rate) revert("Fee overflow");
  ```

#### M8 — `_requirePriceInBand` 成交路径不调用（Medium）

- **位置**：`MultiTokenTradeEngine.sol:800-806`
- **现状**：价格护栏只在 `setOrderQuotePrice` / `_setOrderQuotePrices` 调用。成交路径依赖"价格已锁定"。
- **影响**：当前设计 OK。但如果未来加入"动态价格"（如 oracle-driven price），必须把护栏搬到成交路径。
- **修复建议**：在 `_prepareBuy` / `_prepareSell` 里加注释：
  ```solidity
  // 假设：price 在 order 生命周期内已锁定（仅 setOrderQuotePrice 修改）
  // 成交路径不做 band 校验；若未来引入动态价格，必须在此处加 _requirePriceInBand
  ```

#### I1 — SELL_ORDER 不走 vault（Info）

- **位置**：`MultiTokenTradeEngine.sol:701-728`
- **现状**：
  ```solidity
  IERC20(tokenInfos[order.baseTokenId].tokenAddress).safeTransferFrom(msg.sender, order.settlementMaker, quantity);
  ```
  taker 通过 permit 授权后，base 直接从 taker 转给 settlementMaker，**vault 不参与**。
- **影响**：与 BUY_ORDER（`TradingTokenVault(...).engineTransferOut(msg.sender, quantity)`）不对称。设计上是合理的（taker 把 base 卖给 maker），但需要在 README/NatSpec 显式说明。
- **修复建议**：在 `sellWithPermit` 上方加：
  ```solidity
  /// @notice SELL 路径不经过 vault；base 从 taker 直转 settlementMaker
  /// @dev 与 BUY 路径不对称：BUY 通过 vault 出金，SELL 不经过 vault
  ```

#### 其它

- `priceBands` 是 opt-in（`maxPrice == 0` 表示关闭），I3 建议在文档/前端明示"未设即无价格护栏"。
- `setOrderQuotePrice` / `_setOrderQuotePrices` 在 set 路径用了 O(n²) 的去重检查（`for j in 0..i`）；n 通常很小（< 10），可接受。

---

### 3.8 `RealTimelockController.sol`

**整体评价** — 简洁的 OZ 透传包装，正确选择。**不自研 Timelock 逻辑**是关键决策。

#### I4 — 构造时未校验 `minDelay` 最低值（Info）

- **位置**：`RealTimelockController.sol:24-29`
- **现状**：
  ```solidity
  constructor(uint256 minDelay, address[] memory proposers, address[] memory executors, address admin)
      TimelockController(minDelay, proposers, executors, admin) {}
  ```
  没限制 `minDelay > 0` 或 `minDelay >= 1 hours`。
- **影响**：部署者传 `minDelay = 0` 即可让 Timelock 等于直连。
- **修复建议**：
  ```solidity
  require(minDelay >= 1 hours, "minDelay too small");
  require(minDelay <= 30 days, "minDelay too large");
  ```
  1h 下限防止误操作，30d 上限防止锁死（虽然 OZ 自身有 `updateDelay` 调整机制）。

---

### 3.9 `ISignatureTransfer.sol`

**整体评价** — 最小接口，selector 保持与官方 Permit2 一致。设计上 OK。

#### L4 — 缺少与官方 Permit2 完整 ABI 校验（Low）

- **位置**：`ISignatureTransfer.sol:6-29`
- **现状**：只声明了 `permitTransferFrom` 单代币 overload。如果未来业务侧需要 multi-token 或 `permit` 等其他函数，会静默失败（编译过、运行 revert）。
- **修复建议**：在 `ISignatureTransfer` 上方加 `/// @dev 完整 ABI 参见 https://github.com/Uniswap/permit2/blob/main/src/interfaces/ISignatureTransfer.sol`，并在部署脚本里做一次"接口与官方 Permit2 对比"的自动化校验（可用 `cast interface` 或自写脚本）。

---

## 4. 跨合约一致性 / 治理建议

### 4.1 治理角色矩阵

| 角色 | 期望 | 实际 |
| --- | --- | --- |
| `DEFAULT_ADMIN_ROLE`（MintGuard, ReserveFeed） | 部署期 EOA，Timelock 就绪后转 Timelock | **无 transferAdmin 路径**（H2） |
| `Ownable.owner`（Vault, Staking, Trade） | Timelock（Tier 3） | OZ `transferOwnership` 走 Timelock 即 OK |
| `GUARDIAN_ROLE`（Vault, Staking, Trade） | Safe 多签 | 构造时一次性 grant，无撤销机制（设计上：grantRole/revokeRole 走 onlyOwner，OK） |
| `REWARD_DISTRIBUTOR_ROLE`（Staking） | 运营 EOA / 多签 | setRewardDistributor 由 Guardian 控制（Tier 1），OK |

### 4.2 资金流关键路径

```
[用户 EOA]
  │  permit (EIP-2612)
  ▼
[TradingTokenVault] ─── pull (engine only)
  │  engineTransferOut
  ▼
[MultiTokenStakingEngine]
  │  mint
  ▼
[ReceiptToken]

[用户 EOA] ─── permit2 ──► [MultiTokenTradeEngine]
                                   │
                                   ├── BUY: vault.engineTransferOut → user
                                   └── SELL: user.safeTransferFrom → settlementMaker
```

不变式：
1. `ReceiptToken.totalSupply(stakePair) ≤ TradingTokenVault(token).balanceOf()` — 1:1 背书。
2. `MintGuard.totalSupply() + amount ≤ ReserveFeed.reserve` — ETH 侧 1:1 背书。
3. `TradingTokenVault.balanceOf(token) ≥ reservedBaseInOrders[token]` — 库存足够所有 BUY 订单。

**M1（trade engine setTokenVault）破坏不变式 3 的可能性**：vault 切换后新 vault 可能没有足够的 base 库存，BUY 订单成交时 `_settleBuy` 调 `engineTransferOut` 会因金库存款不足 revert（safeTransfer 失败），订单部分执行——需要前端处理"挂单失败"事件。

### 4.3 部署 checklist（建议）

- [ ] 部署顺序：1) ERC20s 2) Vaults 3) Engines 4) MintGuard + ReserveFeed 5) Timelock 6) 角色迁移
- [ ] 部署后第一步：把 Vault/Engine/Staking/Trade 的 `Ownable.owner` 转给 Timelock
- [ ] 第二步：把 MintGuard/ReserveFeed 的 `DEFAULT_ADMIN_ROLE` grant 给 Timelock，EOA 自己 renounce
- [ ] 第三步：MintGuard 部署时 `MINT_ADMIN_ROLE = Safe`，铸造走 Safe → MintGuard.requestMint → execute
- [ ] 第四步：`priceBands` 按业务需要 opt-in 设置
- [ ] 第五步：监控配置（Tenderly / Forta / 自建）覆盖所有 `*Updated` / `*Cancelled` / `EmergencyWithdrawn` / `forceSetReserve` 事件
- [ ] 第六步：跑一遍"取消 maker 白名单中的可疑地址"演练
- [ ] 第七步：跑一遍"Guardian pause 全部合约"演练
- [ ] 第八步：跑一遍"MintGuard admin 转移到 Timelock"演练（依赖 H2 修复）

---

## 5. 后续建议

1. **补 Slither / Mythril 自动化扫描**到 CI，每次 push 跑一遍，CRITICAL/HIGH 必须为 0。
2. **跑 Echidna / Foundry invariant testing** 覆盖关键不变式：
   - `Σ(receiptToken.totalSupply) ≤ Σ(vault.balanceOf)` per stakePair
   - `MintGuard.totalSupply() + windowMinted ≤ reserve`
   - `reservedBaseInOrders[tokenId] ≤ vault.balanceOf()`
3. **第三方审计**：在主网部署前必须经独立审计机构复核（重点：治理可演进性、跨合约资金流、Permit2 集成）。
4. **Bug Bounty**：主网 + 前 6 个月，建议 Immunefi 平台 minimum payout $50k+。
5. **监控 + 告警**：所有 `EmergencyWithdrawn` / `forceSetReserve` / `setOrderTreasuryWallet` / `setRewardTreasury` / `setPermit2` / `setTokenVault` 必须 7×24 告警，5 分钟内 page。
6. **文档同步**：本审计文档是 V7 状态基线；每次合约升级（V8 / V8.1...）必须重新审计并更新本文档。
7. **Testnet 演练**：Guardian pause 流程、Timelock 48h 流程、ReserveFeed reporter 跳变上限场景、vault 紧急提取 5 个场景，部署前在测试网完整跑过。

---

## 6. 修订历史

| 版本 | 日期 | 范围 | 变更 |
| --- | --- | --- | --- |
| 1.0 | 2026-07-31 | V7 全量 | 首次发布 |

---

> 本文档由内部工程团队基于源码静态分析产出，未跑模糊测试 / 形式化验证 / 第三方复核。
> 主网部署前必须完成 §5 第 3 项。
