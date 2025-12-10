// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title Token2 Token-0x ERC20 Token
 * @author NFTeria Inc.
 * @notice Standard ERC20 token with proper access controls
 * @dev Inherits from OpenZeppelin's battle-tested ERC20 base
 */
contract Token2 is ERC20, Ownable {
    /*//////////////////////////////////////////////////////////////
                                 CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Maximum supply cap (1 billion tokens)
    uint256 public constant MAX_SUPPLY = 1_000_000_000e18;

    /*//////////////////////////////////////////////////////////////
                                  ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice Thrown when minting would exceed MAX_SUPPLY
    error ExceedsMaxSupply();

    /*//////////////////////////////////////////////////////////////
                               CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Deploys token with configurable name and symbol
     * @param name_ The token name
     * @param symbol_ The token symbol
     */
    constructor(
        string memory name_,
        string memory symbol_
    ) ERC20(name_, symbol_) Ownable(msg.sender) {}

    /*//////////////////////////////////////////////////////////////
                            MINT FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Mints tokens to specified account
     * @dev Only callable by contract owner, respects MAX_SUPPLY
     * @param account The recipient address
     * @param value The amount to mint
     */
    function mint(address account, uint256 value) external onlyOwner {
        if (totalSupply() + value > MAX_SUPPLY) revert ExceedsMaxSupply();
        _mint(account, value);
    }

    /*//////////////////////////////////////////////////////////////
                            BURN FUNCTIONS
    //////////////////////////////////////////////////////////////*/

    /**
     * @notice Burns tokens from caller's own account
     * @param value The amount to burn
     */
    function burn(uint256 value) external {
        _burn(msg.sender, value);
    }

    /**
     * @notice Burns tokens from another account (requires approval)
     * @dev Spends allowance before burning
     * @param account The account to burn from
     * @param value The amount to burn
     */
    function burnFrom(address account, uint256 value) external {
        _spendAllowance(account, msg.sender, value);
        _burn(account, value);
    }
}
