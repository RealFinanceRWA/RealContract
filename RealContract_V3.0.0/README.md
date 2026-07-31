# RealContract

RealFinance RWA 业务合约集合（Solidity ^0.8.19），基于 OpenZeppelin 与 Permit2 构建。

## 目录结构

本仓库目前只包含 `RealContract_V3.0.0/` 子目录，对应 V3.0.0 版本合约源码。

```
RealContract_V3.0.0/
├── ISignatureTransfer.sol          # Uniswap Permit2 SignatureTransfer 最小接口
├── IssuerToken.sol                 # 业务代币发行合约（RWA Token）
├── MintGuard.sol                   # 铸造守卫 / 限流
├── MultiTokenStakingEngine.sol     # 多代币质押引擎
├── MultiTokenTradeEngine.sol       # 多代币交易引擎
├── RealTimelockController.sol      # Timelock 控制器（封装 OZ AccessControlTimelock）
├── ReceiptToken.sol                # 凭证代币（存款凭证 / 收益凭证）
├── ReserveFeed.sol                 # 储备金喂价
└── TradingTokenVault.sol           # 交易代币金库
```

## 合约简介

| 合约 | 角色 |
| --- | --- |
| `IssuerToken` | 业务代币发行。继承 `ERC20 / ERC20Capped / ERC20Burnable / ERC20Pausable / ERC20Permit / AccessControl`，支持角色化 mint、可暂停、设有硬顶、链下 EIP-2612 permit 授权。 |
| `ReceiptToken` | 存款 / 收益凭证代币，对底层资产按 1:1 或按比例记账。 |
| `TradingTokenVault` | 交易金库。负责托管底层资产并对 `MultiTokenTradeEngine` 提供存取。 |
| `MultiTokenTradeEngine` | 多代币撮合 / 交易引擎。`onlyGuardian` 守护权限替代原 `onlyAdmin`（Tier 1 即时）。 |
| `MultiTokenStakingEngine` | 多代币质押引擎，提供质押、解除质押、收益计算。 |
| `MintGuard` | 铸造守卫，对 `IssuerToken.mint` 等关键操作施加额外约束（速率 / 频率 / 上限联动）。 |
| `ReserveFeed` | 储备金喂价，为 `ReceiptToken` 与 `IssuerToken` 提供链下 / 跨链储备金数据。 |
| `RealTimelockController` | Timelock 控制器，**不自研**任何 Timelock 逻辑，直接封装 OpenZeppelin 的 `AccessControlTimelock` 模式。 |
| `ISignatureTransfer` | 最小化 `Permit2.SignatureTransfer` 接口，便于业务侧做无 gas 授权。 |

## 安全要点（V3.0.0）

- 删除 `vault.enginePullFrom`（任意 from + operator 单签的高风险接口；Blockaid 红色标签的根源 selector `0x4eab1768`）。
- 删除 `stake()` 的非 permit 路径（依赖已删除的 `vault.enginePullFrom`）。
- 删除 `MultiTokenTradeEngine` 的 `admin` 字段与 `setAdmin`；原 `onlyAdmin` 改为 `onlyGuardian`（Tier 1 即时风控）。
- `IssuerToken` 默认启用 `ERC20Pausable`、硬顶 `cap`、EIP-2612 permit。
- `RealTimelockController` 复用 OZ 实现，避免自研安全关键原语。

## 依赖

- Solidity `^0.8.19`
- [OpenZeppelin Contracts](https://github.com/OpenZeppelin/openzeppelin-contracts) v5.x
- [Uniswap Permit2](https://github.com/Uniswap/permit2)（仅消费接口，不强依赖部署）

## 编译

```bash
forge build
# 或
npx hardhat compile
```

## 许可

仓库根目录的 `LICENSE` 文件适用。
