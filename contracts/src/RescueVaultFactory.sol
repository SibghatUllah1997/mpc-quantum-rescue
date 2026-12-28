// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {IRescueSignatureVerifier} from "./SlhDsaVerifiers.sol";
import {RescueVault} from "./RescueVault.sol";

/// @title Registers a threshold wallet's backup quorum and opens its vault
/// @notice The group key signs the whole setup once, while its signatures still mean something. Because
///         that signature needs a threshold of the MPC signers, a lone signer cannot register a list.
/// @dev The vault's address is derived from every setting, so a vault opened with a different list has a
///      different address. Signers check `vaultAddress` themselves before they move any funds.
contract RescueVaultFactory is EIP712 {
    bytes32 private constant REGISTRATION_TYPEHASH = keccak256(
        "Registration(address groupKey,uint256 threshold,bytes32[] keys,uint48 delay,uint48 configDelay,uint256 dailyLimit,address verifier,bytes32 transcript)"
    );

    IRescueSignatureVerifier public immutable verifier;

    /// @param transcript Hash of the ceremony record, which holds each signer's proof that they control
    ///        their backup key. The chain does not check those proofs, the signers do.
    event VaultOpened(address indexed groupKey, address vault, bytes32 quorumHash, bytes32 transcript);

    error BadGroupSignature();

    constructor(IRescueSignatureVerifier verifier_) EIP712("RescueVaultFactory", "1") {
        verifier = verifier_;
    }

    function open(
        address groupKey,
        uint256 threshold,
        bytes32[] calldata keys,
        RescueVault.Policy calldata policy,
        bytes32 transcript,
        bytes calldata groupSignature
    ) external returns (RescueVault vault) {
        bytes32 digest = registrationDigest(groupKey, threshold, keys, policy, transcript);
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, groupSignature);
        if (err != ECDSA.RecoverError.NoError || signer != groupKey) revert BadGroupSignature();

        vault = new RescueVault{salt: transcript}(groupKey, threshold, keys, policy, verifier);
        emit VaultOpened(groupKey, address(vault), vault.quorumHash(), transcript);
    }

    function registrationDigest(
        address groupKey,
        uint256 threshold,
        bytes32[] calldata keys,
        RescueVault.Policy calldata policy,
        bytes32 transcript
    ) public view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    REGISTRATION_TYPEHASH,
                    groupKey,
                    threshold,
                    keccak256(abi.encodePacked(keys)),
                    policy.delay,
                    policy.configDelay,
                    policy.dailyLimit,
                    address(verifier),
                    transcript
                )
            )
        );
    }

    function vaultAddress(
        address groupKey,
        uint256 threshold,
        bytes32[] calldata keys,
        RescueVault.Policy calldata policy,
        bytes32 transcript
    ) external view returns (address) {
        bytes32 initCodeHash = keccak256(
            abi.encodePacked(
                type(RescueVault).creationCode, abi.encode(groupKey, threshold, keys, policy, verifier)
            )
        );
        return address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), transcript, initCodeHash))))
        );
    }
}
