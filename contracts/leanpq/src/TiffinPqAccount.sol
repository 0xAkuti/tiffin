// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {LeanSphincs} from "./LeanSphincs.sol";

/// An ERC-4337 (v0.7 and later) user operation, as the EntryPoint packs it.
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// What the account uses of the EntryPoint.
interface IEntryPoint {
    function depositTo(address account) external payable;
    function withdrawTo(address payable withdrawAddress, uint256 withdrawAmount) external;
    function balanceOf(address account) external view returns (uint256);
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

/**
 * @title TiffinPqAccount
 * @notice A smart account that a leanSPHINCS key owns: post-quantum signatures from hashes only, as
 *         ethereum/lean-sphincs specifies them and its verifier checks them. Tiffin's PQ Account app
 *         keeps the key on a Dabao and signs with a touch.
 *
 *  The key (40 bytes: P, then the root) signs a 32-byte hash as the 40-byte message `hash || 0x00 * 8`.
 *
 *  ERC-4337: `userOp.signature = 0x00 || signature` (6,773 bytes) over `userOpHash`.
 *  ERC-1271: `signature = 0x00 || signature` over `replaySafeHash(hash)`: `hash` bound to this account and
 *  chain as EIP-712 typed data, so a signature for one account is never valid for another with the same key.
 *
 *  Accounts are EIP-1167 clones of one implementation, made by TiffinPqAccountFactory: the key is kept in
 *  storage, written once.
 */
contract TiffinPqAccount {
    uint256 public constant SIG_LEN = 6772;
    uint8 public constant SIG_TYPE = 0x00;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("TiffinPqAccount");
    bytes32 internal constant VERSION_HASH = keccak256("1");
    bytes32 public constant MESSAGE_TYPEHASH = keccak256("TiffinPqAccountMessage(bytes32 hash)");

    IEntryPoint public immutable entryPoint;
    LeanSphincs public immutable verifier;

    /// The key's halves, P and the root: 20 bytes each, at the start of their words.
    bytes32 public keySeed;
    bytes32 public keyRoot;

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    event TiffinPqAccountInitialized(IEntryPoint indexed entryPoint, bytes publicKey);

    error NotFromEntryPoint();
    error AlreadyInitialized();
    error BadKey();
    error ExecuteError(uint256 index, bytes error);

    constructor(IEntryPoint anEntryPoint, LeanSphincs aVerifier) {
        entryPoint = anEntryPoint;
        verifier = aVerifier;
        // the implementation itself is never anyone's
        keySeed = bytes32(type(uint256).max);
    }

    /// @param publicKey the leanSPHINCS key: P (20 bytes), then the root (20)
    function initialize(bytes calldata publicKey) external {
        require(keySeed == 0, AlreadyInitialized());
        require(publicKey.length == 40 && bytes20(publicKey[:20]) != 0, BadKey());
        keySeed = bytes32(bytes20(publicKey[:20]));
        keyRoot = bytes32(bytes20(publicKey[20:]));
        emit TiffinPqAccountInitialized(entryPoint, publicKey);
    }

    /// @notice The key, 40 bytes.
    function publicKey() external view returns (bytes memory) {
        return abi.encodePacked(bytes20(keySeed), bytes20(keyRoot));
    }

    receive() external payable {}

    // ------------------------------------------------------------------ signatures

    /// Whether `sig` is `0x00 ||` the key's signature of `hash`.
    function _signed(bytes32 hash, bytes calldata sig) internal view returns (bool) {
        if (sig.length != 1 + SIG_LEN || uint8(sig[0]) != SIG_TYPE) return false;
        try verifier.verify(keySeed, keyRoot, hash, bytes32(0), sig[1:]) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    /// ERC-4337: checks the operation's signature and pays the EntryPoint what it asks for.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData)
    {
        require(msg.sender == address(entryPoint), NotFromEntryPoint());
        validationData = _signed(userOpHash, userOp.signature) ? 0 : SIG_VALIDATION_FAILED;
        if (missingAccountFunds != 0) {
            // the EntryPoint checks what it got
            (bool ok,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (ok);
        }
    }

    /// @notice The digest the key signs for ERC-1271: `hash` bound to this account and chain.
    function replaySafeHash(bytes32 hash) public view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        return keccak256(abi.encodePacked("\x19\x01", domain, keccak256(abi.encode(MESSAGE_TYPEHASH, hash))));
    }

    /// ERC-1271.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _signed(replaySafeHash(hash), signature) ? this.isValidSignature.selector : bytes4(0xffffffff);
    }

    // ------------------------------------------------------------------ calls

    function _requireForExecute() internal view {
        require(msg.sender == address(entryPoint) || msg.sender == address(this), NotFromEntryPoint());
    }

    /// One call; its failure is the operation's, with its reason.
    function execute(address target, uint256 value, bytes calldata data) external {
        _requireForExecute();
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }

    /// Calls in order; the first that fails stops them all (ExecuteError: which, and its reason).
    function executeBatch(Call[] calldata calls) external {
        _requireForExecute();
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert ExecuteError(i, ret);
        }
    }

    // ------------------------------------------------------------------ the deposit for gas at the EntryPoint

    function getDeposit() external view returns (uint256) {
        return entryPoint.balanceOf(address(this));
    }

    function addDeposit() external payable {
        entryPoint.depositTo{value: msg.value}(address(this));
    }

    /// Through an operation of the account's own.
    function withdrawDepositTo(address payable to, uint256 amount) external {
        _requireForExecute();
        entryPoint.withdrawTo(to, amount);
    }

    // ------------------------------------------------------------------ tokens sent with a callback

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 id) external pure returns (bool) {
        // ERC-165, ERC-721 and ERC-1155 receivers, ERC-1271
        return id == 0x01ffc9a7 || id == 0x150b7a02 || id == 0x4e2312e0 || id == 0x1626ba7e;
    }
}
