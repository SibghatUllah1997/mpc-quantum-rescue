// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {RescueVault} from "../src/RescueVault.sol";

contract Delegate {
    receive() external payable {}
}

contract Drainer {
    function drain(address payable to) external {
        to.transfer(address(this).balance);
    }

    receive() external payable {}
}

/// Attacks that SUCCEED. Each one is a promise this project does not make. See docs/LIMITS.md.
contract LimitsTest is Base {
    /// A normal account has no code to say no. The key is the account.
    function test_LIMIT_plainAccountIsLost() public {
        vm.deal(group, 100 ether);
        vm.prank(group); // what a transaction signed with the recovered key does
        payable(THIEF).transfer(100 ether);
        assertEq(THIEF.balance, 100 ether);
    }

    /// Pointing the old address at smart account code (EIP-7702) does not help. The old key can always
    /// point it somewhere else.
    function test_LIMIT_delegatedAccountIsLost() public {
        vm.deal(group, 100 ether);
        vm.signAndAttachDelegation(address(new Delegate()), groupSecret);
        (bool ok,) = group.call("");
        assertTrue(ok);
        assertEq(group.code.length, 23);

        vm.signAndAttachDelegation(address(new Drainer()), groupSecret);
        Drainer(payable(group)).drain(payable(THIEF));
        assertEq(THIEF.balance, 100 ether);
    }

    /// The wait only helps if somebody is watching.
    function test_LIMIT_unwatchedVaultIsLost() public {
        RescueVault.Call[] memory theft = _one(THIEF, 100 ether, "");
        (, uint256 nonce) = _queue(theft);
        skip(2 days);
        vault.executeQueued(theft, nonce);
        assertEq(THIEF.balance, 100 ether);
    }

    /// The daily limit is the price of convenience: a forger gets it once a day until the lock.
    function test_LIMIT_dailyAllowanceIsLostUntilTheLock() public {
        _spend(THIEF, 1 ether);
        skip(1 days);
        _spend(THIEF, 1 ether);
        assertEq(THIEF.balance, 2 ether);
    }

    /// The backup quorum is the root of trust. Enough stolen backup keys take everything, at once.
    function test_LIMIT_stolenBackupQuorumTakesEverything() public {
        _quorum(_one(THIEF, 100 ether, ""));
        assertEq(THIEF.balance, 100 ether);
    }

    /// Lose too many backup keys after the lock and the funds stay where they are, for good.
    function test_LIMIT_lostQuorumAfterTheLockFreezesTheVault() public {
        _lock();
        RescueVault.Call[] memory calls = _self(abi.encodeCall(vault.setQuorum, (2, _makeKeys("new", 3))));
        bytes memory sig = _groupSign(vault.queueDigest(calls, 0, NEVER));
        vm.expectRevert(RescueVault.GroupKeyIsLocked.selector);
        vault.queue(calls, NEVER, sig);
    }
}
