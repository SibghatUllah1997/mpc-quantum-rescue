// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Token} from "./Base.sol";
import {RescueVault} from "../src/RescueVault.sol";

/// Calls back into the vault while the vault is calling it.
contract Reenterer {
    RescueVault internal vault;
    bytes internal again;
    bool public tried;
    bool public worked;

    function arm(RescueVault vault_, bytes calldata again_) external {
        (vault, again) = (vault_, again_);
    }

    receive() external payable {
        if (tried) return;
        tried = true;
        (worked,) = address(vault).call(again);
    }
}

/// The attacker here has the entire group key, as if a quantum computer had read it off the chain.
/// Everything in this file must leave them with at most the daily limit.
contract AttacksTest is Base {
    // ── The forged group key ────────────────────────────────────────────────

    function test_forgerIsStoppedBeforeTheWaitEnds() public {
        RescueVault.Call[] memory theft = _one(THIEF, 100 ether, "");
        (, uint256 nonce) = _queue(theft);
        skip(1 days);
        _lock();
        skip(1 days);
        vm.expectRevert(RescueVault.GroupKeyIsLocked.selector);
        vault.executeQueued(theft, nonce);
        assertEq(address(vault).balance, 100 ether);
        _quorum(_one(SAFE, 100 ether, ""));
        assertEq(SAFE.balance, 100 ether);
    }

    function test_lockIsForever() public {
        _lock();
        bytes memory sig = _groupSign(vault.spendDigest(THIEF, 1, 0, NEVER));
        vm.expectRevert(RescueVault.GroupKeyIsLocked.selector);
        vault.spend(payable(THIEF), 1, NEVER, sig);

        RescueVault.Call[] memory calls = _one(THIEF, 1, "");
        sig = _groupSign(vault.queueDigest(calls, 0, NEVER));
        vm.expectRevert(RescueVault.GroupKeyIsLocked.selector);
        vault.queue(calls, NEVER, sig);

        // Not even a new group key from the quorum reopens the old door.
        _quorum(_self(abi.encodeCall(vault.setGroupKey, (address(0xCAFE)))));
        assertTrue(vault.groupKeyLocked());
    }

    /// If both sides shared one counter, a forger could spend dust forever and keep the quorum's slow,
    /// hand-collected signatures out of date.
    function test_forgerCannotMakeTheRescueStale() public {
        RescueVault.Call[] memory calls = _self(abi.encodeCall(vault.lockGroupKey, ()));
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, NEVER), 0, 1);
        for (uint256 i; i < 20; ++i) _spend(THIEF, 1);
        _queue(_one(THIEF, 1, ""));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
        assertTrue(vault.groupKeyLocked());
    }

    /// Why the lock is sent alone and first. A batch that also moves an exact amount can be broken by
    /// spending one wei ahead of it, as often as the forger likes.
    function test_lockGoesFirstBecauseAFixedAmountCanBeBroken() public {
        RescueVault.Call[] memory both = new RescueVault.Call[](2);
        both[0] = RescueVault.Call(address(vault), 0, abi.encodeCall(vault.lockGroupKey, ()));
        both[1] = RescueVault.Call(SAFE, 100 ether, "");
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(both, 0, NEVER), 0, 1);
        _spend(THIEF, 1);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.CallFailed.selector, 1));
        vault.executeByQuorum(both, NEVER, 2, keys, _positions(0, 1), sigs);
        assertFalse(vault.groupKeyLocked());

        _lock();
        _quorum(_one(SAFE, address(vault).balance, ""));
        assertEq(SAFE.balance, 100 ether - 1);
    }

    function test_forgerCannotSwapTheQuorumInTime() public {
        RescueVault.Call[] memory calls = _self(abi.encodeCall(vault.setQuorum, (2, _makeKeys("thief", 3))));
        (bytes32 id,) = _queue(calls);
        assertEq(vault.readyAt(id), block.timestamp + 30 days);
        _quorum(_self(abi.encodeCall(vault.drop, (id))));
        assertEq(vault.readyAt(id), 0);
    }

    function test_settingsCannotBeCalledDirectly() public {
        vm.startPrank(group);
        vm.expectRevert(RescueVault.OnlySelf.selector);
        vault.setGroupKey(THIEF);
        vm.expectRevert(RescueVault.OnlySelf.selector);
        vault.setQuorum(2, keys);
        vm.expectRevert(RescueVault.OnlySelf.selector);
        vault.setPolicy(_policy());
        vm.expectRevert(RescueVault.OnlySelf.selector);
        vault.lockGroupKey();
        vm.expectRevert(RescueVault.OnlySelf.selector);
        vault.drop(0);
    }

    /// The usual way around a transfer delay is a signed approval. The vault never vouches for one.
    function test_vaultSignsNoPermits() public view {
        (bool ok, bytes memory out) =
            address(vault).staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", bytes32(0), ""));
        assertFalse(ok);
        assertEq(out.length, 0);
    }

    function test_approvalsWaitToo() public {
        Token token = new Token(address(vault), 1000);
        RescueVault.Call[] memory calls = _one(address(token), 0, abi.encodeCall(Token.approve, (THIEF, 1000)));
        (, uint256 nonce) = _queue(calls);
        vm.expectRevert(RescueVault.TooEarly.selector);
        vault.executeQueued(calls, nonce);
    }

    // ── The quorum path ─────────────────────────────────────────────────────

    function test_oneSignerCannotCountTwice() public {
        RescueVault.Call[] memory calls = _one(THIEF, 100 ether, "");
        bytes32 digest = vault.quorumDigest(calls, 0, NEVER);
        vm.expectRevert(RescueVault.BadQuorum.selector);
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(1, 1), _quorumSigs(digest, 1, 1));
    }

    function test_callerCannotLowerTheThresholdOrBringTheirOwnKeys() public {
        RescueVault.Call[] memory calls = _one(THIEF, 100 ether, "");
        bytes32 digest = vault.quorumDigest(calls, 0, NEVER);
        uint256[] memory one = new uint256[](1);
        bytes[] memory sig = new bytes[](1);
        sig[0] = _backupSign(keys[0], digest);
        vm.expectRevert(RescueVault.BadQuorum.selector);
        vault.executeByQuorum(calls, NEVER, 1, keys, one, sig);
        vm.expectRevert(RescueVault.BadQuorum.selector);
        vault.executeByQuorum(calls, NEVER, 2, keys, one, sig);

        bytes32[] memory theirs = _makeKeys("thief", 3);
        bytes[] memory sigs = new bytes[](2);
        (sigs[0], sigs[1]) = (_backupSign(theirs[0], digest), _backupSign(theirs[1], digest));
        vm.expectRevert(RescueVault.BadQuorum.selector);
        vault.executeByQuorum(calls, NEVER, 2, theirs, _positions(0, 1), sigs);
    }

    function test_forgedGroupSignatureIsNoBackupSignature() public {
        RescueVault.Call[] memory calls = _one(THIEF, 100 ether, "");
        bytes32 digest = vault.quorumDigest(calls, 0, NEVER);
        bytes[] memory sigs = _quorumSigs(digest, 0, 1);
        sigs[1] = _groupSign(digest);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 1));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
    }

    function test_positionOffTheListIsRefused() public {
        RescueVault.Call[] memory calls = _one(THIEF, 1, "");
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, NEVER), 0, 1);
        vm.expectRevert(RescueVault.BadQuorum.selector);
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 3), sigs);
    }

    // ── Replay ──────────────────────────────────────────────────────────────

    function test_rescueCannotBeReplayed() public {
        RescueVault.Call[] memory calls = _one(SAFE, 10 ether, "");
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, NEVER), 0, 1);
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 0));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
    }

    function test_groupSignaturesCannotBeReplayed() public {
        bytes memory sig = _groupSign(vault.spendDigest(SAFE, 0.1 ether, 0, NEVER));
        vault.spend(payable(SAFE), 0.1 ether, NEVER, sig);
        vm.expectRevert(RescueVault.BadGroupSignature.selector);
        vault.spend(payable(SAFE), 0.1 ether, NEVER, sig);
    }

    function test_rescueIsBoundToVaultAndChain() public {
        RescueVault other = new RescueVault(group, 2, keys, _policy(), verifier);
        vm.deal(address(other), 100 ether);
        RescueVault.Call[] memory calls = _one(SAFE, 10 ether, "");
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, NEVER), 0, 1);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 0));
        other.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
        vm.chainId(10);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 0));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
    }

    function test_drillSignaturesAuthorizeNothing() public {
        RescueVault.Call[] memory calls = _one(THIEF, 1, "");
        bytes[] memory sigs = _quorumSigs(vault.drillDigest("hello"), 0, 1);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 0));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
    }

    /// Lists go A, B, A, changed through the slow group path, which does not use the quorum's counter.
    /// A message signed under the first A must not wake up under the second.
    function test_oldQuorumSignaturesDieWithTheList() public {
        RescueVault.Call[] memory stale = _one(THIEF, 100 ether, "");
        bytes[] memory old = _quorumSigs(vault.quorumDigest(stale, 0, NEVER), 0, 1);
        _groupSetsQuorum(_makeKeys("b", 3));
        _groupSetsQuorum(keys);
        assertEq(vault.quorumHash(), keccak256(abi.encode(uint256(2), keys)));
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 0));
        vault.executeByQuorum(stale, NEVER, 2, keys, _positions(0, 1), old);
    }

    function _groupSetsQuorum(bytes32[] memory list) internal {
        RescueVault.Call[] memory calls = _self(abi.encodeCall(vault.setQuorum, (2, list)));
        (, uint256 nonce) = _queue(calls);
        skip(30 days);
        vault.executeQueued(calls, nonce);
    }

    function test_deadlinesHold() public {
        RescueVault.Call[] memory calls = _one(SAFE, 1, "");
        uint256 deadline = block.timestamp + 1 hours;
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, deadline), 0, 1);
        bytes memory sig = _groupSign(vault.spendDigest(SAFE, 1, 0, deadline));
        skip(1 hours + 1);
        vm.expectRevert(RescueVault.Expired.selector);
        vault.executeByQuorum(calls, deadline, 2, keys, _positions(0, 1), sigs);
        vm.expectRevert(RescueVault.Expired.selector);
        vault.spend(payable(SAFE), 1, deadline, sig);
    }

    function testFuzz_nobodyElsesSignatureWorks(uint256 secret) public {
        secret = bound(secret, 1, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140);
        vm.assume(secret != groupSecret);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(secret, vault.spendDigest(THIEF, 1, 0, NEVER));
        vm.expectRevert(RescueVault.BadGroupSignature.selector);
        vault.spend(payable(THIEF), 1, NEVER, abi.encodePacked(r, s, v));
    }

    // ── Reentrancy ──────────────────────────────────────────────────────────

    function test_reentryCannotRunABatchTwice() public {
        Reenterer r = new Reenterer();
        RescueVault.Call[] memory calls = _one(address(r), 10 ether, "");
        (, uint256 nonce) = _queue(calls);
        r.arm(vault, abi.encodeCall(vault.executeQueued, (calls, nonce)));
        skip(2 days);
        vault.executeQueued(calls, nonce);
        assertTrue(r.tried());
        assertFalse(r.worked());
        assertEq(address(r).balance, 10 ether);
    }

    function test_reentryCannotReuseASpendOrARescue() public {
        Reenterer r = new Reenterer();
        bytes memory sig = _groupSign(vault.spendDigest(address(r), 1 ether, 0, NEVER));
        r.arm(vault, abi.encodeCall(vault.spend, (payable(address(r)), 1 ether, NEVER, sig)));
        vault.spend(payable(address(r)), 1 ether, NEVER, sig);
        assertFalse(r.worked());

        r = new Reenterer();
        RescueVault.Call[] memory calls = _one(address(r), 10 ether, "");
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, 0, NEVER), 0, 1);
        r.arm(vault, abi.encodeCall(vault.executeByQuorum, (calls, NEVER, 2, keys, _positions(0, 1), sigs)));
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 1), sigs);
        assertFalse(r.worked());
        assertEq(address(r).balance, 10 ether);
    }

    // ── After a fork that retires secp256k1 ─────────────────────────────────

    /// Draft EIP-8425 removes the ecrecover precompile. Calls to it then succeed and return nothing.
    function test_rescueStillWorksWithoutEcrecover() public {
        vm.mockCall(address(1), bytes(""), bytes(""));
        assertEq(ecrecover(bytes32(uint256(1)), 27, bytes32(uint256(1)), bytes32(uint256(1))), address(0));

        bytes memory sig = _groupSign(vault.spendDigest(THIEF, 1, 0, NEVER));
        vm.expectRevert(RescueVault.BadGroupSignature.selector);
        vault.spend(payable(THIEF), 1, NEVER, sig);

        _quorum(_one(SAFE, 100 ether, ""));
        assertEq(SAFE.balance, 100 ether);
    }
}
