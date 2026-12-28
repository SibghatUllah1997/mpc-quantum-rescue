// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IRescueSignatureVerifier} from "./SlhDsaVerifiers.sol";

/// @title A vault for threshold (MPC) wallets with a quantum-safe way out
/// @notice Two authorities can act on the vault.
///
///   1. The group key: the ordinary secp256k1 address of a threshold wallet. It is what the signers use
///      every day, and it is what a quantum computer breaks. So it may only spend a small native amount
///      per day at once. Everything else it asks for waits in public first.
///   2. The backup quorum: `threshold` of the signers' own SLH-DSA (FIPS 205) keys. It acts at once, and
///      it can veto what is waiting or switch the group key off for good.
///
/// @dev The quorum is the root of trust. Whoever holds `threshold` backup keys owns the vault.
///      The vault does not implement ERC-1271 on purpose: if the group key could sign for the vault, a
///      forged permit would move tokens without ever passing through the queue.
contract RescueVault is EIP712 {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct Policy {
        uint48 delay; // wait for anything the group key queues
        uint48 configDelay; // wait when the queued calls touch the vault's own settings
        uint256 dailyLimit; // native amount the group key may spend at once, per day
    }

    uint256 public constant MIN_THRESHOLD = 2;
    /// @dev Above this, one approval no longer fits under the 16,777,216 gas cap per transaction
    ///      (EIP-7825), and the rescue path would be dead. Measured in test/Gas.t.sol.
    uint256 public constant MAX_THRESHOLD = 4;
    uint256 public constant MAX_SIGNERS = 7;
    uint48 public constant MIN_DELAY = 1 days;
    uint48 public constant MIN_CONFIG_DELAY = 14 days;
    uint48 public constant MAX_DELAY = 90 days;
    uint48 public constant EXECUTION_WINDOW = 14 days;

    bytes32 private constant CALL_TYPEHASH = keccak256("Call(address target,uint256 value,bytes data)");
    bytes32 private constant SPEND_TYPEHASH =
        keccak256("Spend(address to,uint256 amount,uint256 nonce,uint256 deadline)");
    bytes32 private constant QUEUE_TYPEHASH = keccak256(
        "Queue(Call[] calls,uint256 nonce,uint256 deadline)Call(address target,uint256 value,bytes data)"
    );
    bytes32 private constant CANCEL_TYPEHASH = keccak256("Cancel(bytes32 id,uint256 nonce,uint256 deadline)");
    bytes32 private constant QUORUM_TYPEHASH = keccak256(
        "QuorumExecute(Call[] calls,uint256 nonce,uint256 deadline)Call(address target,uint256 value,bytes data)"
    );
    bytes32 private constant DRILL_TYPEHASH = keccak256("Drill(bytes32 note)");

    IRescueSignatureVerifier public immutable verifier;

    address public groupKey;
    bool public groupKeyLocked;
    /// @notice keccak256(abi.encode(threshold, keys)). The keys stay off the chain's state until used.
    bytes32 public quorumHash;
    Policy public policy;

    /// @dev Two separate counters. If they shared one, whoever forged the group key could keep using it
    ///      to make the quorum's collected signatures stale.
    uint256 public groupNonce;
    uint256 public quorumNonce;
    /// @dev Part of every queue id, so replacing the group key drops everything it had queued.
    uint256 public groupEpoch;
    mapping(bytes32 id => uint48) public readyAt;

    uint256 public dayStart;
    uint256 public spentToday;

    event Received(address indexed from, uint256 amount);
    event Spent(address indexed to, uint256 amount);
    event Queued(bytes32 indexed id, uint256 nonce, uint48 readyAt, Call[] calls);
    event Dropped(bytes32 indexed id);
    event QueueExecuted(bytes32 indexed id);
    event QuorumExecuted(uint256 indexed nonce);
    event GroupKeyLocked();
    event GroupKeyChanged(address groupKey);
    event QuorumChanged(uint256 threshold, bytes32[] keys);
    event PolicyChanged(Policy policy);

    error Expired();
    error GroupKeyIsLocked();
    error BadGroupSignature();
    error OverDailyLimit();
    error NotQueued();
    error TooEarly();
    error BadQuorum();
    error BadQuorumSignature(uint256 position);
    error BadConfig();
    error OnlySelf();
    error EmptyBatch();
    error CallFailed(uint256 position);

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(
        address groupKey_,
        uint256 threshold,
        bytes32[] memory keys,
        Policy memory policy_,
        IRescueSignatureVerifier verifier_
    ) EIP712("RescueVault", "1") {
        if (address(verifier_).code.length == 0) revert BadConfig();
        verifier = verifier_;
        _setGroupKey(groupKey_);
        _setQuorum(threshold, keys);
        _setPolicy(policy_);
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ── The group key: small amounts now, everything else later ─────────────

    /// @notice Sends a small native amount at once, inside the daily limit.
    function spend(address payable to, uint256 amount, uint256 deadline, bytes calldata groupSignature) external {
        _useGroupKey(
            keccak256(abi.encode(SPEND_TYPEHASH, to, amount, groupNonce, deadline)), deadline, groupSignature
        );
        if (to == address(this)) revert BadConfig();

        if (block.timestamp >= dayStart + 1 days) {
            dayStart = block.timestamp;
            spentToday = 0;
        }
        if (amount > policy.dailyLimit || spentToday > policy.dailyLimit - amount) revert OverDailyLimit();
        spentToday += amount;

        emit Spent(to, amount);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert CallFailed(0);
    }

    /// @notice Queues any batch of calls. It is public from here on, and the quorum can veto it.
    function queue(Call[] calldata calls, uint256 deadline, bytes calldata groupSignature)
        external
        returns (bytes32 id)
    {
        if (calls.length == 0) revert EmptyBatch();
        uint256 nonce = groupNonce;
        bytes32 callsHash = _hashCalls(calls);
        _useGroupKey(keccak256(abi.encode(QUEUE_TYPEHASH, callsHash, nonce, deadline)), deadline, groupSignature);

        uint48 wait = policy.delay;
        for (uint256 i; i < calls.length; ++i) {
            if (calls[i].target == address(this)) wait = policy.configDelay;
        }
        id = _queueId(callsHash, nonce);
        uint48 at = uint48(block.timestamp) + wait;
        readyAt[id] = at;
        emit Queued(id, nonce, at, calls);
    }

    /// @notice Runs a queued batch once its wait is over. Anyone may call it: the group already signed.
    function executeQueued(Call[] calldata calls, uint256 nonce) external {
        if (groupKeyLocked) revert GroupKeyIsLocked();
        bytes32 id = _queueId(_hashCalls(calls), nonce);
        uint48 at = readyAt[id];
        if (at == 0) revert NotQueued();
        if (block.timestamp < at) revert TooEarly();
        if (block.timestamp > at + EXECUTION_WINDOW) revert Expired();
        delete readyAt[id];
        emit QueueExecuted(id);
        _run(calls);
    }

    /// @notice Lets the group drop its own queued batch.
    function cancel(bytes32 id, uint256 deadline, bytes calldata groupSignature) external {
        _useGroupKey(keccak256(abi.encode(CANCEL_TYPEHASH, id, groupNonce, deadline)), deadline, groupSignature);
        _drop(id);
    }

    // ── The backup quorum: anything, at once ────────────────────────────────

    /// @notice Runs a batch approved by the backup quorum. No secp256k1 is involved, so it still works
    ///         after a quantum computer exists, and after a fork that removes ecrecover.
    /// @param deadline Use type(uint256).max for a stored, ready-to-send emergency lock.
    /// @param keys The full registered list, in its registered (ascending) order.
    /// @param positions Which keys signed, strictly ascending, exactly `threshold` of them.
    function executeByQuorum(
        Call[] calldata calls,
        uint256 deadline,
        uint256 threshold,
        bytes32[] calldata keys,
        uint256[] calldata positions,
        bytes[] calldata signatures
    ) external {
        if (calls.length == 0) revert EmptyBatch();
        if (block.timestamp > deadline) revert Expired();
        uint256 nonce = quorumNonce++;
        bytes32 digest = _hashTypedDataV4(
            keccak256(abi.encode(QUORUM_TYPEHASH, _hashCalls(calls), nonce, deadline))
        );
        _checkQuorum(digest, threshold, keys, positions, signatures);
        emit QuorumExecuted(nonce);
        _run(calls);
    }

    /// @notice A fire drill. Shows that enough signers can still use their backup keys, with a message
    ///         that can never move anything. Meant for eth_call.
    function drill(
        bytes32 note,
        uint256 threshold,
        bytes32[] calldata keys,
        uint256[] calldata positions,
        bytes[] calldata signatures
    ) external view returns (bool) {
        _checkQuorum(drillDigest(note), threshold, keys, positions, signatures);
        return true;
    }

    // ── Settings, reached only through one of the two paths above ───────────

    /// @notice Switches the group key off. There is no way back, so nobody can be talked into undoing it.
    function lockGroupKey() external onlySelf {
        groupKeyLocked = true;
        emit GroupKeyLocked();
    }

    function drop(bytes32 id) external onlySelf {
        _drop(id);
    }

    function setQuorum(uint256 threshold, bytes32[] calldata keys) external onlySelf {
        _setQuorum(threshold, keys);
        ++quorumNonce; // Signatures collected under an earlier list must not come back to life.
    }

    function setGroupKey(address groupKey_) external onlySelf {
        _setGroupKey(groupKey_);
        ++groupEpoch;
    }

    function setPolicy(Policy calldata policy_) external onlySelf {
        _setPolicy(policy_);
    }

    // ── Digests, for signers and tests ──────────────────────────────────────

    function spendDigest(address to, uint256 amount, uint256 nonce, uint256 deadline) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(SPEND_TYPEHASH, to, amount, nonce, deadline)));
    }

    function queueDigest(Call[] calldata calls, uint256 nonce, uint256 deadline) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(QUEUE_TYPEHASH, _hashCalls(calls), nonce, deadline)));
    }

    function cancelDigest(bytes32 id, uint256 nonce, uint256 deadline) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(CANCEL_TYPEHASH, id, nonce, deadline)));
    }

    function quorumDigest(Call[] calldata calls, uint256 nonce, uint256 deadline) external view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(QUORUM_TYPEHASH, _hashCalls(calls), nonce, deadline)));
    }

    function drillDigest(bytes32 note) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(DRILL_TYPEHASH, note)));
    }

    function queueId(Call[] calldata calls, uint256 nonce) external view returns (bytes32) {
        return _queueId(_hashCalls(calls), nonce);
    }

    // ── Internals ───────────────────────────────────────────────────────────

    function _useGroupKey(bytes32 structHash, uint256 deadline, bytes calldata signature) private {
        if (groupKeyLocked) revert GroupKeyIsLocked();
        if (block.timestamp > deadline) revert Expired();
        ++groupNonce;
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(_hashTypedDataV4(structHash), signature);
        if (err != ECDSA.RecoverError.NoError || signer != groupKey) revert BadGroupSignature();
    }

    function _checkQuorum(
        bytes32 digest,
        uint256 threshold,
        bytes32[] calldata keys,
        uint256[] calldata positions,
        bytes[] calldata signatures
    ) private view {
        if (keccak256(abi.encode(threshold, keys)) != quorumHash) revert BadQuorum();
        if (positions.length != threshold || signatures.length != threshold) revert BadQuorum();
        for (uint256 i; i < threshold; ++i) {
            // Strictly ascending positions over a strictly ascending list: one signer counts once.
            if (positions[i] >= keys.length || (i != 0 && positions[i] <= positions[i - 1])) revert BadQuorum();
            if (!verifier.verify(keys[positions[i]], digest, signatures[i])) revert BadQuorumSignature(i);
        }
    }

    function _setGroupKey(address groupKey_) private {
        if (groupKey_ == address(0) || groupKey_ == address(this)) revert BadConfig();
        groupKey = groupKey_;
        emit GroupKeyChanged(groupKey_);
    }

    /// @dev Requires a strict majority, so two disjoint groups of signers can never both act.
    function _setQuorum(uint256 threshold, bytes32[] memory keys) private {
        if (threshold < MIN_THRESHOLD || threshold > MAX_THRESHOLD) revert BadConfig();
        if (keys.length < threshold || keys.length > MAX_SIGNERS || 2 * threshold <= keys.length) revert BadConfig();
        bytes32 previous;
        for (uint256 i; i < keys.length; ++i) {
            if (keys[i] <= previous) revert BadConfig();
            previous = keys[i];
        }
        quorumHash = keccak256(abi.encode(threshold, keys));
        emit QuorumChanged(threshold, keys);
    }

    function _setPolicy(Policy memory policy_) private {
        if (policy_.delay < MIN_DELAY || policy_.configDelay < MIN_CONFIG_DELAY) revert BadConfig();
        if (policy_.configDelay < policy_.delay || policy_.configDelay > MAX_DELAY) revert BadConfig();
        policy = policy_;
        emit PolicyChanged(policy_);
    }

    function _drop(bytes32 id) private {
        if (readyAt[id] == 0) revert NotQueued();
        delete readyAt[id];
        emit Dropped(id);
    }

    function _queueId(bytes32 callsHash, uint256 nonce) private view returns (bytes32) {
        return keccak256(abi.encode(groupEpoch, nonce, callsHash));
    }

    function _hashCalls(Call[] calldata calls) private pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            hashes[i] = keccak256(abi.encode(CALL_TYPEHASH, calls[i].target, calls[i].value, keccak256(calls[i].data)));
        }
        return keccak256(abi.encodePacked(hashes));
    }

    function _run(Call[] calldata calls) private {
        for (uint256 i; i < calls.length; ++i) {
            (bool ok,) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert CallFailed(i);
        }
    }
}
