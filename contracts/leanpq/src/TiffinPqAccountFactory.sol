// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {LeanSphincs} from "./LeanSphincs.sol";
import {IEntryPoint, TiffinPqAccount} from "./TiffinPqAccount.sol";

/**
 * @title TiffinPqAccountFactory
 * @notice Makes TiffinPqAccounts: EIP-1167 clones at an address that commits to the key and a salt, so an
 *         account's address is known before it exists (a user operation's initCode makes it). Anyone may make
 *         an account for any key; it is that key's either way.
 */
contract TiffinPqAccountFactory {
    TiffinPqAccount public immutable accountImplementation;

    constructor(IEntryPoint anEntryPoint, LeanSphincs aVerifier) {
        accountImplementation = new TiffinPqAccount(anEntryPoint, aVerifier);
    }

    /// The account of `publicKey` (40 bytes) and `salt`, made if it isn't there yet.
    function createAccount(bytes calldata publicKey, uint256 salt) external returns (TiffinPqAccount) {
        address a = getAddress(publicKey, salt);
        if (a.code.length == 0) {
            a = _clone(_salt(publicKey, salt));
            TiffinPqAccount(payable(a)).initialize(publicKey);
        }
        return TiffinPqAccount(payable(a));
    }

    /// Where the account of `publicKey` and `salt` is, or will be.
    function getAddress(bytes calldata publicKey, uint256 salt) public view returns (address predicted) {
        require(publicKey.length == 40, TiffinPqAccount.BadKey());
        address implementation = address(accountImplementation);
        bytes32 s = _salt(publicKey, salt);
        // OpenZeppelin's Clones.predictDeterministicAddress (MIT)
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(add(ptr, 0x38), address())
            mstore(add(ptr, 0x24), 0x5af43d82803e903d91602b57fd5bf3ff)
            mstore(add(ptr, 0x14), implementation)
            mstore(ptr, 0x3d602d80600a3d3981f3363d3d373d3d3d363d73)
            mstore(add(ptr, 0x58), s)
            mstore(add(ptr, 0x78), keccak256(add(ptr, 0x0c), 0x37))
            predicted := and(keccak256(add(ptr, 0x43), 0x55), 0xffffffffffffffffffffffffffffffffffffffff)
        }
    }

    function _salt(bytes calldata publicKey, uint256 salt) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(publicKey, salt));
    }

    /// OpenZeppelin's Clones.cloneDeterministic (MIT).
    function _clone(bytes32 salt) internal returns (address instance) {
        address implementation = address(accountImplementation);
        assembly ("memory-safe") {
            mstore(0x00, or(shr(0xe8, shl(0x60, implementation)), 0x3d602d80600a3d3981f3363d3d373d3d3d363d73000000))
            mstore(0x20, or(shl(0x78, implementation), 0x5af43d82803e903d91602b57fd5bf3))
            instance := create2(0, 0x09, 0x37, salt)
        }
        require(instance != address(0), "clone failed");
    }
}
