// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {SLHDSA} from "./vendor/skale/SLHDSA.sol";

/// @notice Answers whether `signature` is `key`'s signature over the 32-byte `digest`.
interface IRescueSignatureVerifier {
    function verify(bytes32 key, bytes32 digest, bytes calldata signature) external view returns (bool);
}

/// @dev The external surface of the second implementation, src/vendor/glaux.
interface IPureSlhDsaVerifier {
    function verifyPure(bytes calldata pk, bytes calldata ctx, bytes calldata m, bytes calldata sig)
        external
        view
        returns (bool);
}

/// @title Two independent SLH-DSA-SHA2-128s verifiers that must agree
/// @notice Neither Solidity implementation has been audited. A forgery has to get past both, so a
///         soundness bug in one of them is not enough to move funds. The price is about 1.4 times the
///         gas of one check, and that a bug which rejects good signatures in either one stops both.
/// @dev Pure SLH-DSA (FIPS 205 Algorithm 24) with an empty context string. Callers must pass a digest
///      that already binds the chain, the contract, the action and a nonce.
contract DualSlhDsaVerifier is IRescueSignatureVerifier {
    uint256 private constant SLH_DSA_SHA2_128S = 0;

    IPureSlhDsaVerifier public immutable second;

    error SecondVerifierHasNoCode();

    constructor(IPureSlhDsaVerifier second_) {
        if (address(second_).code.length == 0) revert SecondVerifierHasNoCode();
        second = second_;
    }

    function verify(bytes32 key, bytes32 digest, bytes calldata signature) external view returns (bool) {
        bytes memory pk = abi.encodePacked(key);
        bytes memory message = abi.encodePacked(digest);
        // The cheaper one goes first, so a bad signature costs less to reject.
        return second.verifyPure(pk, "", message, signature)
            && SLHDSA.verify(SLH_DSA_SHA2_128S, pk, message, signature);
    }
}
