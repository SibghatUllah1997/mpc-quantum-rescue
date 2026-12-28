// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base} from "./Base.sol";
import {RescueVault} from "../src/RescueVault.sol";

/// A forger with the whole group key, making random moves. The signers look once a day.
contract Forger is Base {
    uint256 public immutable start;
    uint256 public oldestPending;
    RescueVault.Call[][] internal batches;
    uint256[] internal nonces;

    constructor() {
        super.setUp();
        start = block.timestamp;
    }

    function setUp() public override {}

    function theVault() external view returns (RescueVault) {
        return vault;
    }

    function takeAllowance(uint256 amount) external {
        _spend(THIEF, bound(amount, 0, 2 ether));
    }

    function queueTheft(uint256 kind) external {
        RescueVault.Call[] memory calls;
        if (kind % 4 == 0) calls = _one(THIEF, address(vault).balance, "");
        else if (kind % 4 == 1) calls = _self(abi.encodeCall(vault.setQuorum, (2, _makeKeys("thief", 3))));
        else if (kind % 4 == 2) calls = _self(abi.encodeCall(vault.setGroupKey, (THIEF)));
        else calls = _self(abi.encodeCall(vault.setPolicy, (RescueVault.Policy(1 days, 14 days, 100 ether))));
        (, uint256 nonce) = _queue(calls);
        batches.push();
        batches[batches.length - 1].push(calls[0]);
        nonces.push(nonce);
        if (oldestPending == 0) oldestPending = block.timestamp;
    }

    function runTheft(uint256 which) external {
        which = bound(which, 0, batches.length - 1);
        vault.executeQueued(batches[which], nonces[which]);
    }

    function wait(uint256 time) external {
        skip(bound(time, 0, 1 days));
        // The daily look: anything unknown in the queue for a day means lock.
        if (oldestPending != 0 && block.timestamp - oldestPending >= 1 days && !vault.groupKeyLocked()) _lock();
    }
}

contract InvariantTest is Base {
    Forger internal forger;

    function setUp() public override {
        forger = new Forger();
        targetContract(address(forger));
        bytes4[] memory moves = new bytes4[](4);
        moves[0] = Forger.takeAllowance.selector;
        moves[1] = Forger.queueTheft.selector;
        moves[2] = Forger.runTheft.selector;
        moves[3] = Forger.wait.selector;
        targetSelector(FuzzSelector(address(forger), moves));
    }

    /// Whatever the forger does, in any order, they get at most one allowance per day.
    function invariant_lossStaysWithinTheDailyLimit() public view {
        uint256 windows = (block.timestamp - forger.start()) / 1 days + 1;
        assertLe(THIEF.balance, windows * 1 ether);
        assertEq(address(forger.theVault()).balance + THIEF.balance, 100 ether);
    }
}
