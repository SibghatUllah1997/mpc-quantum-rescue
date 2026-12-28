// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, console} from "forge-std/Test.sol";
import {RescueVault} from "../src/RescueVault.sol";
import {RescueVaultFactory} from "../src/RescueVaultFactory.sol";
import {DualSlhDsaVerifier, IPureSlhDsaVerifier, IRescueSignatureVerifier} from "../src/SlhDsaVerifiers.sol";

/// Nothing is stubbed here. The group signatures come from a real CGGMP24 threshold wallet and the
/// backup signatures from real SLH-DSA keys, both made by ../ceremony. That tool encodes every message
/// by itself, so equal digests also mean two independent EIP-712 encoders agree.
abstract contract RealSignatures is Test {
    uint256 internal constant NEVER = type(uint256).max;
    uint256 internal constant TX_GAS_CAP = 16_777_216; // EIP-7825
    address payable internal constant VAULT = payable(address(0xa0175));
    address internal constant FACTORY = address(0xfac70);
    address internal constant VERIFIER = address(0xd0a1);
    address internal constant SAFE = address(0xBEEF);

    string internal json;
    RescueVault internal vault = RescueVault(VAULT);
    address internal group;
    uint256 internal threshold;
    bytes32[] internal keys;

    function _file() internal pure virtual returns (string memory);

    function setUp() public {
        json = vm.readFile(_file());
        group = vm.parseJsonAddress(json, ".groupKey");
        threshold = vm.parseJsonUint(json, ".threshold");
        keys = vm.parseJsonBytes32Array(json, ".rescue.keys");
        address glaux = deployCode("GlauxSlhVerifier.sol:GlauxSlhVerifier");
        deployCodeTo("SlhDsaVerifiers.sol:DualSlhDsaVerifier", abi.encode(glaux), VERIFIER);
        deployCodeTo("RescueVault.sol:RescueVault", abi.encode(group, threshold, keys, _policy(), VERIFIER), VAULT);
        deployCodeTo("RescueVaultFactory.sol:RescueVaultFactory", abi.encode(VERIFIER), FACTORY);
        vm.deal(VAULT, 101 ether);
    }

    function _policy() internal pure returns (RescueVault.Policy memory) {
        return RescueVault.Policy({delay: 2 days, configDelay: 30 days, dailyLimit: 1 ether});
    }

    function _call(address target, uint256 value, bytes memory data) internal pure returns (RescueVault.Call[] memory c) {
        c = new RescueVault.Call[](1);
        c[0] = RescueVault.Call(target, value, data);
    }

    function test_registrationOpensTheVaultTheSignersApproved() public {
        RescueVaultFactory factory = RescueVaultFactory(FACTORY);
        bytes32 transcript = vm.parseJsonBytes32(json, ".registration.transcript");
        bytes memory sig = vm.parseJsonBytes(json, ".registration.signature");
        assertEq(
            factory.registrationDigest(group, threshold, keys, _policy(), transcript),
            vm.parseJsonBytes32(json, ".registration.digest")
        );
        address expected = factory.vaultAddress(group, threshold, keys, _policy(), transcript);

        // The same approval opens nothing else: other limits, or a list with one key swapped.
        RescueVault.Policy memory looser = _policy();
        looser.dailyLimit = 50 ether;
        vm.expectRevert(RescueVaultFactory.BadGroupSignature.selector);
        factory.open(group, threshold, keys, looser, transcript, sig);
        bytes32[] memory swapped = keys;
        swapped[swapped.length - 1] = bytes32(type(uint256).max);
        vm.expectRevert(RescueVaultFactory.BadGroupSignature.selector);
        factory.open(group, threshold, swapped, _policy(), transcript, sig);

        assertEq(address(factory.open(group, threshold, keys, _policy(), transcript, sig)), expected);
    }

    function test_wholeRescue() public {
        assertEq(vault.spendDigest(SAFE, 1 ether, 0, NEVER), vm.parseJsonBytes32(json, ".spend.digest"));
        vault.spend(payable(SAFE), 1 ether, NEVER, vm.parseJsonBytes(json, ".spend.signature"));
        assertEq(SAFE.balance, 1 ether);

        RescueVault.Call[] memory sweep = _call(SAFE, 100 ether, "");
        assertEq(vault.queueDigest(sweep, 1, NEVER), vm.parseJsonBytes32(json, ".queue.digest"));
        vault.queue(sweep, NEVER, vm.parseJsonBytes(json, ".queue.signature"));

        _run("lock", _call(VAULT, 0, abi.encodeCall(vault.lockGroupKey, ())), 0);
        assertTrue(vault.groupKeyLocked());
        _run("rescue", sweep, 1);
        assertEq(SAFE.balance, 101 ether);
        assertEq(VAULT.balance, 0);
    }

    function test_drill() public view {
        (uint256[] memory positions, bytes[] memory sigs) = _load("drill");
        bytes32 note = keccak256("drill 1");
        assertEq(vault.drillDigest(note), vm.parseJsonBytes32(json, ".drill.digest"));
        assertTrue(vault.drill(note, threshold, keys, positions, sigs));
    }

    function test_swappedSignaturesFail() public {
        (uint256[] memory positions, bytes[] memory sigs) = _load("lock");
        (sigs[0], sigs[1]) = (sigs[1], sigs[0]);
        vm.expectRevert(abi.encodeWithSelector(RescueVault.BadQuorumSignature.selector, 0));
        vault.executeByQuorum(
            _call(VAULT, 0, abi.encodeCall(vault.lockGroupKey, ())), NEVER, threshold, keys, positions, sigs
        );
    }

    function _load(string memory what) internal view returns (uint256[] memory positions, bytes[] memory sigs) {
        positions = vm.parseJsonUintArray(json, string.concat(".", what, ".positions"));
        sigs = vm.parseJsonBytesArray(json, string.concat(".", what, ".signatures"));
    }

    function _run(string memory what, RescueVault.Call[] memory calls, uint256 nonce) internal {
        (uint256[] memory positions, bytes[] memory sigs) = _load(what);
        assertEq(vault.quorumDigest(calls, nonce, NEVER), vm.parseJsonBytes32(json, string.concat(".", what, ".digest")));
        bytes memory data =
            abi.encodeCall(vault.executeByQuorum, (calls, NEVER, threshold, keys, positions, sigs));
        uint256 before = gasleft();
        (bool ok,) = VAULT.call(data);
        uint256 execution = before - gasleft();
        assertTrue(ok);

        // Prague: 4 gas per calldata token, or a floor of 10 per token if that is more (EIP-7623).
        uint256 tokens;
        for (uint256 i; i < data.length; ++i) tokens += data[i] == 0 ? 1 : 4;
        uint256 total = 21_000 + (4 * tokens + execution > 10 * tokens ? 4 * tokens + execution : 10 * tokens);
        console.log(string.concat(what, ": bytes, execution gas, whole transaction gas"), data.length, execution, total);
        // Leave a quarter free: the work depends on the digest, and no signer can choose it.
        assertLt(total * 5 / 4, TX_GAS_CAP);
    }
}

contract RealTwoOfThree is RealSignatures {
    function _file() internal pure override returns (string memory) {
        return "test/fixtures/ceremony-2of3.json";
    }
}

/// The largest quorum the vault allows, held by the signers of a 3-of-7 wallet.
contract RealFourOfSeven is RealSignatures {
    function _file() internal pure override returns (string memory) {
        return "test/fixtures/ceremony-4of7.json";
    }
}
