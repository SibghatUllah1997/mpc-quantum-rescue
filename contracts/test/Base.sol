// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {RescueVault} from "../src/RescueVault.sol";
import {IRescueSignatureVerifier} from "../src/SlhDsaVerifiers.sol";

/// Stands in for SLH-DSA where a test is about the vault's rules, not about the signature scheme.
/// A signature is keccak256(secret, digest) and the key is keccak256(secret).
contract StubVerifier is IRescueSignatureVerifier {
    mapping(bytes32 key => bytes32 secret) internal secretOf;

    function add(bytes32 secret) external returns (bytes32 key) {
        key = keccak256(abi.encode(secret));
        secretOf[key] = secret;
    }

    function verify(bytes32 key, bytes32 digest, bytes calldata signature) external view returns (bool) {
        bytes32 secret = secretOf[key];
        return secret != 0 && keccak256(signature) == keccak256(abi.encode(keccak256(abi.encode(secret, digest))));
    }
}

contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    constructor(address to, uint256 amount) {
        balanceOf[to] = amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// A 2-of-3 wallet with a 2-of-3 backup quorum, 100 ether, a 1 ether daily limit and a 2 day wait.
abstract contract Base is Test {
    uint256 internal constant NEVER = type(uint256).max;
    address internal constant SAFE = address(0xBEEF);
    address internal constant THIEF = address(0xBAD);

    StubVerifier internal verifier;
    RescueVault internal vault;
    address internal group;
    /// The whole group key. The real signers never hold it. A quantum computer would.
    uint256 internal groupSecret;
    bytes32[] internal keys;
    mapping(bytes32 key => bytes32) internal secrets;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        verifier = new StubVerifier();
        (group, groupSecret) = makeAddrAndKey("group");
        keys = _makeKeys("signer", 3);
        vault = new RescueVault(group, 2, keys, _policy(), verifier);
        vm.deal(address(vault), 100 ether);
    }

    function _policy() internal pure returns (RescueVault.Policy memory) {
        return RescueVault.Policy({delay: 2 days, configDelay: 30 days, dailyLimit: 1 ether});
    }

    function _makeKeys(string memory label, uint256 n) internal returns (bytes32[] memory list) {
        list = new bytes32[](n);
        for (uint256 i; i < n; ++i) {
            bytes32 secret = keccak256(abi.encode(label, i));
            list[i] = verifier.add(secret);
            secrets[list[i]] = secret;
        }
        for (uint256 i = 1; i < n; ++i) {
            for (uint256 j = i; j > 0 && list[j] < list[j - 1]; --j) (list[j], list[j - 1]) = (list[j - 1], list[j]);
        }
    }

    function _one(address target, uint256 value, bytes memory data) internal pure returns (RescueVault.Call[] memory c) {
        c = new RescueVault.Call[](1);
        c[0] = RescueVault.Call(target, value, data);
    }

    function _self(bytes memory data) internal view returns (RescueVault.Call[] memory) {
        return _one(address(vault), 0, data);
    }

    function _groupSign(bytes32 digest) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(groupSecret, digest);
        return abi.encodePacked(r, s, v);
    }

    function _spend(address to, uint256 amount) internal {
        bytes memory sig = _groupSign(vault.spendDigest(to, amount, vault.groupNonce(), NEVER));
        vault.spend(payable(to), amount, NEVER, sig);
    }

    function _queue(RescueVault.Call[] memory calls) internal returns (bytes32 id, uint256 nonce) {
        nonce = vault.groupNonce();
        id = vault.queue(calls, NEVER, _groupSign(vault.queueDigest(calls, nonce, NEVER)));
    }

    function _backupSign(bytes32 key, bytes32 digest) internal view returns (bytes memory) {
        return abi.encode(keccak256(abi.encode(secrets[key], digest)));
    }

    function _positions(uint256 a, uint256 b) internal pure returns (uint256[] memory p) {
        p = new uint256[](2);
        (p[0], p[1]) = (a, b);
    }

    function _quorumSigs(bytes32 digest, uint256 a, uint256 b) internal view returns (bytes[] memory sigs) {
        sigs = new bytes[](2);
        (sigs[0], sigs[1]) = (_backupSign(keys[a], digest), _backupSign(keys[b], digest));
    }

    function _quorum(RescueVault.Call[] memory calls) internal {
        bytes[] memory sigs = _quorumSigs(vault.quorumDigest(calls, vault.quorumNonce(), NEVER), 0, 2);
        vault.executeByQuorum(calls, NEVER, 2, keys, _positions(0, 2), sigs);
    }

    function _lock() internal {
        _quorum(_self(abi.encodeCall(vault.lockGroupKey, ())));
    }
}
