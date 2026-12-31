# What this cannot protect

Tests named `test_LIMIT_...` in `contracts/test/Limits.t.sol` run the attack and show that it succeeds.

## Funds outside the vault

- **Normal accounts.** The key is the account, and there is no code that could say no. Registering a backup key somewhere changes nothing until Ethereum itself stops accepting secp256k1 signatures and decides to honor that registration. No such rule exists today. (`test_LIMIT_plainAccountIsLost`)
- **Accounts using EIP-7702.** Pointing an old address at smart account code does not retire its key. The key can point it somewhere else at any time. Draft EIP-7851 would allow retiring it, but it is not live. (`test_LIMIT_delegatedAccountIsLost`)
- **Approvals left on the old address.** Moving the balance does not move or cancel them.

## Funds in the vault

- **Nobody watching.** The two day wait is only useful if somebody reads the queue. If nobody does, a forged transfer goes through. The watcher helps with this and has limits of its own, listed in [WATCHER.md](WATCHER.md). (`test_LIMIT_unwatchedVaultIsLost`)
- **The daily limit.** A forger gets it every day until the lock. Set it to an amount the group can lose, or to zero. (`test_LIMIT_dailyAllowanceIsLostUntilTheLock`)
- **Stolen backup keys.** `m` of them take everything, with no wait and no veto. Keep them away from the MPC shares. If a signer's share and backup key sit on the same machine, one break-in gets both. (`test_LIMIT_stolenBackupQuorumTakesEverything`)
- **Lost backup keys.** After the lock, losing more than `n - m` of them freezes the funds forever. Run the drill regularly. (`test_LIMIT_lostQuorumAfterTheLockFreezesTheVault`)
- **A late start.** The list must be registered while secp256k1 is still safe. Afterwards a registration proves nothing.
- **The issuer of a token.** If a token's owner key is secp256k1, a forger can mint, freeze or upgrade it, wherever it is held.
- **The chain.** Validators sign with BLS, which a quantum computer also breaks. If the chain fails, the vault fails with it.

## Things that could be wrong in the code

- The vault, the factory, the ceremony tool and the watcher are not audited.
- Neither SLH-DSA verifier is audited. Both pass NIST's published ACVP cases for this parameter set and reject every flipped bit tried here, but that is testing, not proof. A bug in either one that rejects good signatures would block a rescue.
- The Rust `slh-dsa` crate used for signing says it has never been independently audited. The `cggmp24` crate says it was audited by Kudelski.
- The ceremony tool runs all parties in one process and keeps every key in one file. That is fine for a demo and wrong for anything else.
- SLH-DSA-SHA2-128s is NIST's security category 1, the lowest. The higher sets need SHA-512, which the EVM has no cheap way to compute, and their published gas figures are above the transaction cap.
- Tokens sent with `safeTransferFrom` (ERC-721, ERC-1155) are rejected, because the vault has no receiver hooks.
- Gas prices can change. Newer proposals charge more for calldata, and each backup signature is 7,856 bytes.

## How the tests were checked

I broke the vault's rules one at a time in 16 ways, such as counting one signer twice, skipping the wait or sharing one counter. The first run missed three of them, so I added or fixed tests. All 16 are now caught.

I did the same to the watcher in 13 ways. The first run missed one, and all 13 are now caught.
