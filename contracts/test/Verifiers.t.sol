// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {SLHDSA} from "../src/vendor/skale/SLHDSA.sol";
import {DualSlhDsaVerifier, IPureSlhDsaVerifier} from "../src/SlhDsaVerifiers.sol";

contract SkaleHarness is IPureSlhDsaVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool)
    {
        return SLHDSA.verifyWithContext(0, pk, ctx, m, sig);
    }
}

contract YesVerifier is IPureSlhDsaVerifier {
    function verifyPure(bytes calldata, bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
    }
}

contract NoVerifier is IPureSlhDsaVerifier {
    function verifyPure(bytes calldata, bytes calldata, bytes calldata, bytes calldata) external pure returns (bool) {
        return false;
    }
}

/// Both vendored verifiers against NIST's published ACVP cases, and against each other.
contract VerifiersTest is Test {
    string internal json;
    IPureSlhDsaVerifier internal skale;
    IPureSlhDsaVerifier internal glaux;

    function setUp() public {
        json = vm.readFile("test/fixtures/fips205-sha2-128s.json");
        skale = new SkaleHarness();
        glaux = IPureSlhDsaVerifier(deployCode("GlauxSlhVerifier.sol:GlauxSlhVerifier"));
    }

    /// The bytecode its author published and tested, so our build settings did not change it.
    function test_glauxMatchesItsPublishedCodehash() public view {
        assertEq(address(glaux).codehash, 0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039);
    }

    function test_bothAgreeWithNist() public view {
        uint256 checked;
        uint256 valid;
        for (uint256 i; i < 28; ++i) {
            string memory at = string.concat(".acvp[", vm.toString(i), "]");
            if (vm.parseJsonBool(json, string.concat(at, ".internal"))) continue; // not the pure interface
            bool expected = vm.parseJsonBool(json, string.concat(at, ".passed"));
            (bool a, bool b) = _both(at);
            assertEq(a, expected, "skale");
            assertEq(b, expected, "glaux");
            ++checked;
            if (expected) ++valid;
        }
        assertEq(checked, 14);
        assertGt(valid, 0);
    }

    function test_bothAcceptAnotherImplementationsSignatures() public view {
        for (uint256 i; i < 4; ++i) {
            (bool a, bool b) = _both(string.concat(".diff[", vm.toString(i), "]"));
            assertTrue(a && b);
        }
    }

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_bothRejectAnyFlippedBit(uint256 bit) public view {
        bytes memory sig = vm.parseJsonBytes(json, ".diff[1].signature");
        bytes memory pk = vm.parseJsonBytes(json, ".diff[1].pk");
        bytes memory m = vm.parseJsonBytes(json, ".diff[1].message");
        bytes memory ctx = vm.parseJsonBytes(json, ".diff[1].context");
        bit = bound(bit, 0, sig.length * 8 - 1);
        sig[bit / 8] ^= bytes1(uint8(1 << (bit % 8)));
        assertFalse(skale.verifyPure(pk, ctx, m, sig));
        assertFalse(glaux.verifyPure(pk, ctx, m, sig));
    }

    /// One broken verifier is not enough, whichever one it is.
    function test_dualNeedsBoth() public {
        bytes memory junk = new bytes(7856);
        assertFalse(new DualSlhDsaVerifier(new YesVerifier()).verify(bytes32(uint256(1)), bytes32(0), junk));
        (bytes32 key, bytes32 digest, bytes memory sig) = _digestCase();
        assertTrue(new DualSlhDsaVerifier(glaux).verify(key, digest, sig));
        assertFalse(new DualSlhDsaVerifier(new NoVerifier()).verify(key, digest, sig));
    }

    function test_dualRejectsWrongLengths() public {
        DualSlhDsaVerifier dual = new DualSlhDsaVerifier(glaux);
        (bytes32 key, bytes32 digest, bytes memory sig) = _digestCase();
        assertFalse(dual.verify(key, digest, ""));
        assertFalse(dual.verify(key, digest, abi.encodePacked(sig, uint8(0))));
        assertFalse(dual.verify(key, digest, new bytes(7855)));
    }

    function test_dualNeedsCodeBehindTheSecond() public {
        vm.expectRevert(DualSlhDsaVerifier.SecondVerifierHasNoCode.selector);
        new DualSlhDsaVerifier(IPureSlhDsaVerifier(address(0xdead)));
    }

    /// A real signature over a 32-byte digest, from the ceremony tool.
    function _digestCase() internal view returns (bytes32 key, bytes32 digest, bytes memory sig) {
        string memory f = vm.readFile("test/fixtures/ceremony-2of3.json");
        uint256 position = vm.parseJsonUintArray(f, ".drill.positions")[0];
        key = vm.parseJsonBytes32Array(f, ".drill.keys")[position];
        digest = vm.parseJsonBytes32(f, ".drill.digest");
        sig = vm.parseJsonBytesArray(f, ".drill.signatures")[0];
    }

    function _both(string memory at) internal view returns (bool, bool) {
        bytes memory pk = vm.parseJsonBytes(json, string.concat(at, ".pk"));
        bytes memory m = vm.parseJsonBytes(json, string.concat(at, ".message"));
        bytes memory ctx = vm.parseJsonBytes(json, string.concat(at, ".context"));
        bytes memory sig = vm.parseJsonBytes(json, string.concat(at, ".signature"));
        return (skale.verifyPure(pk, ctx, m, sig), glaux.verifyPure(pk, ctx, m, sig));
    }
}
