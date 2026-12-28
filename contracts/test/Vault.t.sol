// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Token} from "./Base.sol";
import {RescueVault} from "../src/RescueVault.sol";
import {IRescueSignatureVerifier} from "../src/SlhDsaVerifiers.sol";

contract Refuser {
    receive() external payable {
        revert();
    }
}

/// What the vault is supposed to do when nobody is attacking it.
contract VaultTest is Base {
    function test_groupSpendsSmallAmountsAtOnce() public {
        _spend(SAFE, 0.4 ether);
        _spend(SAFE, 0.6 ether);
        assertEq(SAFE.balance, 1 ether);
    }

    function test_dailyLimitStopsAndResets() public {
        _spend(SAFE, 1 ether);
        bytes memory sig = _groupSign(vault.spendDigest(SAFE, 1, vault.groupNonce(), NEVER));
        vm.expectRevert(RescueVault.OverDailyLimit.selector);
        vault.spend(payable(SAFE), 1, NEVER, sig);
        skip(1 days - 1);
        vm.expectRevert(RescueVault.OverDailyLimit.selector);
        vault.spend(payable(SAFE), 1, NEVER, sig);
        skip(1);
        _spend(SAFE, 1 ether);
        assertEq(SAFE.balance, 2 ether);
    }

    function testFuzz_limitCannotOverflow(uint256 amount) public {
        amount = bound(amount, 1 ether + 1, type(uint256).max);
        _spend(SAFE, 0.5 ether);
        bytes memory sig = _groupSign(vault.spendDigest(SAFE, amount, vault.groupNonce(), NEVER));
        vm.expectRevert(RescueVault.OverDailyLimit.selector);
        vault.spend(payable(SAFE), amount, NEVER, sig);
    }

    function test_largeTransferWaitsThenAnyoneRunsIt() public {
        RescueVault.Call[] memory calls = _one(SAFE, 50 ether, "");
        (, uint256 nonce) = _queue(calls);
        skip(2 days - 1);
        vm.expectRevert(RescueVault.TooEarly.selector);
        vault.executeQueued(calls, nonce);
        skip(1);
        vm.prank(address(0x1234));
        vault.executeQueued(calls, nonce);
        assertEq(SAFE.balance, 50 ether);
        vm.expectRevert(RescueVault.NotQueued.selector);
        vault.executeQueued(calls, nonce);
    }

    function test_queuedBatchGoesStale() public {
        RescueVault.Call[] memory calls = _one(SAFE, 50 ether, "");
        (, uint256 nonce) = _queue(calls);
        skip(2 days + 14 days + 1);
        vm.expectRevert(RescueVault.Expired.selector);
        vault.executeQueued(calls, nonce);
    }

    function test_groupCancelsItsOwnBatch() public {
        RescueVault.Call[] memory calls = _one(SAFE, 50 ether, "");
        (bytes32 id, uint256 nonce) = _queue(calls);
        vault.cancel(id, NEVER, _groupSign(vault.cancelDigest(id, vault.groupNonce(), NEVER)));
        skip(3 days);
        vm.expectRevert(RescueVault.NotQueued.selector);
        vault.executeQueued(calls, nonce);
    }

    function test_quorumActsAtOnceWithoutLocking() public {
        _quorum(_one(SAFE, 50 ether, ""));
        assertEq(SAFE.balance, 50 ether);
        _spend(SAFE, 1 ether); // the everyday key still works
    }

    function test_quorumMovesTokens() public {
        Token token = new Token(address(vault), 1000);
        _quorum(_one(address(token), 0, abi.encodeCall(Token.transfer, (SAFE, 1000))));
        assertEq(token.balanceOf(SAFE), 1000);
    }

    /// The group lost its backup keys but not its wallet. It can start over, slowly and in public.
    function test_groupReplacesALostQuorumAfterTheLongWait() public {
        bytes32[] memory fresh = _makeKeys("fresh", 5);
        RescueVault.Call[] memory calls = _self(abi.encodeCall(vault.setQuorum, (3, fresh)));
        (, uint256 nonce) = _queue(calls);
        skip(30 days - 1);
        vm.expectRevert(RescueVault.TooEarly.selector);
        vault.executeQueued(calls, nonce);
        skip(1);
        vault.executeQueued(calls, nonce);
        assertEq(vault.quorumHash(), keccak256(abi.encode(uint256(3), fresh)));
    }

    function test_settingsWaitEvenInsideAMixedBatch() public {
        RescueVault.Call[] memory calls = new RescueVault.Call[](2);
        calls[0] = RescueVault.Call(SAFE, 1, "");
        calls[1] = RescueVault.Call(address(vault), 0, abi.encodeCall(vault.setGroupKey, (THIEF)));
        (bytes32 id,) = _queue(calls);
        assertEq(vault.readyAt(id), block.timestamp + 30 days);
    }

    function test_newGroupKeyDropsWhatTheOldOneQueued() public {
        RescueVault.Call[] memory calls = _one(SAFE, 50 ether, "");
        (, uint256 nonce) = _queue(calls);
        _quorum(_self(abi.encodeCall(vault.setGroupKey, (address(0xCAFE)))));
        skip(3 days);
        vm.expectRevert(RescueVault.NotQueued.selector);
        vault.executeQueued(calls, nonce);
    }

    function test_failedCallUndoesTheBatch() public {
        RescueVault.Call[] memory calls = new RescueVault.Call[](2);
        calls[0] = RescueVault.Call(SAFE, 1 ether, "");
        calls[1] = RescueVault.Call(address(new Refuser()), 1 ether, "");
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, NEVER), 0, 1);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.CallFailed.selector, 1));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
        assertEq(SAFE.balance, 0);
        assertEq(vault.quorumNonce(), 0);
    }

    function test_drillProvesKeysAndMovesNothing() public view {
        bytes32 note = "march drill";
        assertTrue(vault.drill(note, 2, keys, _positions(1, 2), _quorumSigs(vault.drillDigest(note), 1, 2)));
    }

    function test_badSetupsAreRefused() public {
        bytes32[] memory seven = _makeKeys("many", 7);
        bytes32[] memory twice = new bytes32[](2);
        (twice[0], twice[1]) = (keys[0], keys[0]);
        bytes32[] memory unsorted = new bytes32[](2);
        (unsorted[0], unsorted[1]) = (keys[1], keys[0]);

        _refuse(group, 1, keys, _policy()); // one person could rescue alone
        _refuse(group, 5, seven, _policy()); // would not fit in a transaction
        _refuse(group, 3, seven, _policy()); // two groups of three could both act
        _refuse(group, 2, twice, _policy());
        _refuse(group, 2, unsorted, _policy());
        _refuse(group, 2, new bytes32[](2), _policy()); // zero keys
        _refuse(address(0), 2, keys, _policy());
        _refuse(group, 2, keys, RescueVault.Policy(1 days - 1, 30 days, 1 ether));
        _refuse(group, 2, keys, RescueVault.Policy(2 days, 14 days - 1, 1 ether));
        _refuse(group, 2, keys, RescueVault.Policy(20 days, 15 days, 1 ether));
        _refuse(group, 2, keys, RescueVault.Policy(2 days, 91 days, 1 ether));
        vm.expectRevert(RescueVault.BadConfig.selector);
        new RescueVault(group, 2, keys, _policy(), IRescueSignatureVerifier(address(0xdead)));
    }

    function _refuse(address g, uint256 m, bytes32[] memory list, RescueVault.Policy memory p) internal {
        vm.expectRevert(RescueVault.BadConfig.selector);
        new RescueVault(g, m, list, p, verifier);
    }
}
