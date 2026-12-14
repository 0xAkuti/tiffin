// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.39;

import {LeanSphincs} from "../src/LeanSphincs.sol";
import {IEntryPoint, PackedUserOperation, TiffinPqAccount} from "../src/TiffinPqAccount.sol";
import {TiffinPqAccountFactory} from "../src/TiffinPqAccountFactory.sol";
import {Vectors} from "./Vectors.sol";

interface Vm {
    function prank(address) external;
    function deal(address, uint256) external;
    function expectRevert(bytes4) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
    function toString(bytes32) external pure returns (string memory);
}

contract Target {
    uint256 public last;

    function set(uint256 x) external payable {
        require(x != 13, "unlucky");
        last = x;
    }
}

/// Signatures of lean-sphincs' key 0 (seed 09 x 32), made by tiffin-leanpq-core (examples/sign.rs), which matches
/// lean-sphincs' reference byte for byte. Without forge-std: the few cheatcodes it needs.
contract TiffinPqAccountTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    IEntryPoint constant EP = IEntryPoint(address(0xE4));

    LeanSphincs verifier;
    TiffinPqAccountFactory factory;
    TiffinPqAccount account;
    Target target;

    function setUp() public {
        verifier = new LeanSphincs();
        factory = new TiffinPqAccountFactory(EP, verifier);
        account = factory.createAccount(Vectors.KEY, 0);
        target = new Target();
    }

    function op(bytes memory sig) internal view returns (PackedUserOperation memory o) {
        o.sender = address(account);
        o.signature = sig;
    }

    function test_address_is_known_before() public {
        address a = factory.getAddress(Vectors.KEY, 7);
        require(a.code.length == 0, "made already");
        require(address(factory.createAccount(Vectors.KEY, 7)) == a, "elsewhere");
        require(address(factory.createAccount(Vectors.KEY, 7)) == a, "made twice");
        require(keccak256(TiffinPqAccount(payable(a)).publicKey()) == keccak256(Vectors.KEY), "another key");
        require(factory.getAddress(Vectors.KEY, 8) != a, "salt ignored");
    }

    function test_validates_the_keys_signature() public {
        vm.prank(address(EP));
        require(account.validateUserOp(op(Vectors.SIG_OP), Vectors.OP_HASH, 0) == 0, "refused");
    }

    function test_refuses_others() public {
        bytes memory sig = Vectors.SIG_OP;
        bytes32 h = Vectors.OP_HASH;
        vm.prank(address(EP));
        require(account.validateUserOp(op(sig), bytes32(uint256(h) ^ 1), 0) == 1, "another hash");
        sig[100] ^= 0x01;
        vm.prank(address(EP));
        require(account.validateUserOp(op(sig), h, 0) == 1, "a changed signature");
        sig[100] ^= 0x01;
        sig[0] = 0x01;
        vm.prank(address(EP));
        require(account.validateUserOp(op(sig), h, 0) == 1, "another type");
        vm.prank(address(EP));
        require(account.validateUserOp(op(Vectors.SIG_1271), h, 0) == 1, "another digest's");
        bytes memory short = new bytes(6772);
        vm.prank(address(EP));
        require(account.validateUserOp(op(short), h, 0) == 1, "short");
    }

    function test_only_the_entry_point_validates() public {
        vm.expectRevert(TiffinPqAccount.NotFromEntryPoint.selector);
        account.validateUserOp(op(Vectors.SIG_OP), Vectors.OP_HASH, 0);
    }

    function test_pays_the_entry_point() public {
        vm.deal(address(account), 1 ether);
        vm.prank(address(EP));
        account.validateUserOp(op(Vectors.SIG_OP), Vectors.OP_HASH, 0.25 ether);
        require(address(EP).balance == 0.25 ether && address(account).balance == 0.75 ether, "not paid");
    }

    function test_erc1271() public view {
        require(account.replaySafeHash(Vectors.MSG_HASH) == Vectors.SAFE_HASH, "another digest");
        require(account.isValidSignature(Vectors.MSG_HASH, Vectors.SIG_1271) == 0x1626ba7e, "refused");
        require(account.isValidSignature(Vectors.SAFE_HASH, Vectors.SIG_1271) == 0xffffffff, "the digest itself");
        require(account.isValidSignature(Vectors.MSG_HASH, Vectors.SIG_OP) == 0xffffffff, "another's");
    }

    function test_executes_for_the_entry_point_only() public {
        vm.deal(address(account), 1 ether);
        vm.expectRevert(TiffinPqAccount.NotFromEntryPoint.selector);
        account.execute(address(target), 0, abi.encodeCall(Target.set, (1)));
        vm.prank(address(EP));
        account.execute(address(target), 5, abi.encodeCall(Target.set, (2)));
        require(target.last() == 2 && address(target).balance == 5, "not called");
        vm.prank(address(EP));
        vm.expectRevert();
        account.execute(address(target), 0, abi.encodeCall(Target.set, (13)));
    }

    function test_batch_stops_at_the_first_failure() public {
        TiffinPqAccount.Call[] memory calls = new TiffinPqAccount.Call[](2);
        calls[0] = TiffinPqAccount.Call(address(target), 0, abi.encodeCall(Target.set, (3)));
        calls[1] = TiffinPqAccount.Call(address(target), 0, abi.encodeCall(Target.set, (4)));
        vm.prank(address(EP));
        account.executeBatch(calls);
        require(target.last() == 4, "not both");
        calls[0].data = abi.encodeCall(Target.set, (13));
        vm.prank(address(EP));
        bytes memory unlucky = abi.encodeWithSignature("Error(string)", "unlucky");
        vm.expectRevert(abi.encodeWithSelector(TiffinPqAccount.ExecuteError.selector, 0, unlucky));
        account.executeBatch(calls);
    }

    function test_keys_are_set_once() public {
        vm.expectRevert(TiffinPqAccount.AlreadyInitialized.selector);
        account.initialize(Vectors.KEY);
        TiffinPqAccount impl = factory.accountImplementation();
        vm.expectRevert(TiffinPqAccount.AlreadyInitialized.selector);
        impl.initialize(Vectors.KEY);
    }

    /// For making the vectors: the digest test_erc1271 signs.
    function test_safe_hash() public view {
        bytes32 h = account.replaySafeHash(Vectors.MSG_HASH);
        if (h != Vectors.SAFE_HASH) revert(vm.toString(h));
    }
}
