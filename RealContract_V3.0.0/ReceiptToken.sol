// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title ReceiptToken
 * @dev 质押凭证代币（RToken），由质押引擎 mint/burn。
 */
contract ReceiptToken is ERC20, AccessControl {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    uint8 private immutable _customDecimals;

    string private _nameOverride;
    string private _symbolOverride;

    event MetadataUpdated(string newName, string newSymbol);

    constructor(
        string memory name_,
        string memory symbol_,
        uint8 decimals_,
        address admin_
    ) ERC20(name_, symbol_) {
        require(admin_ != address(0), "Invalid admin");
        require(bytes(name_).length > 0, "Name empty");
        require(bytes(symbol_).length > 0, "Symbol empty");

        _customDecimals = decimals_;
        _nameOverride = name_;
        _symbolOverride = symbol_;

        _grantRole(DEFAULT_ADMIN_ROLE, admin_);
        _grantRole(MINTER_ROLE, admin_);
    }

    function name() public view override returns (string memory) {
        return _nameOverride;
    }

    function symbol() public view override returns (string memory) {
        return _symbolOverride;
    }

    function decimals() public view override returns (uint8) {
        return _customDecimals;
    }

    /**
     * @dev 修改凭证代币的 name 与 symbol。仅 DEFAULT_ADMIN_ROLE 可调。
     * 注意：链下（钱包、浏览器、行情 API）通常有缓存，链上改完不会立刻生效。
     */
    function setMetadata(string calldata newName, string calldata newSymbol)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        require(bytes(newName).length > 0, "Name empty");
        require(bytes(newSymbol).length > 0, "Symbol empty");
        _nameOverride = newName;
        _symbolOverride = newSymbol;
        emit MetadataUpdated(newName, newSymbol);
    }

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _mint(to, amount);
    }

    function burnFrom(address account, uint256 amount) external onlyRole(MINTER_ROLE) {
        _burn(account, amount);
    }
}
