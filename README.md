# Quantum rescue for MPC wallets

A vault that a threshold (MPC) wallet can move into today, so its signers can still save the funds after a quantum computer breaks the wallet's key.

**Status: research prototype. Not audited. Local chain and test keys only.**

## The problem

An MPC wallet splits one secp256k1 key between several people, but on chain it is still one key. A quantum computer works out that key from the public key alone, so it does not matter how many people hold a share.

The rescue plans being discussed for Ethereum mostly ask owners to prove they know their seed phrase (draft [EIP-8425](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8425.md)). An MPC wallet never had a seed phrase. That draft says owners like these must move before the change, or already have a spending path that keeps working after it. This project builds that spending path.

## How it works

Two authorities can act on the vault:

| | Group key | Backup quorum |
|---|---|---|
| What it is | The secp256k1 key the MPC signers already share | `m` of the signers' own SLH-DSA keys (NIST FIPS 205) |
| Everyday spending | At once, up to a small daily limit | |
| Anything larger | Waits 2 days in public | At once |
| Changing settings | Waits 30 days in public | At once |
| Can be switched off | Yes, forever, by the backup quorum | No |
| Broken by a quantum computer | Yes | Not by any known attack |

If a forged transfer shows up in the queue, the signers have two days to lock the group key with their backup keys. After that only the backup keys can move anything.

Every signer makes their own backup key on their own machine. There is no dealer, no shared backup secret, and no moment when one person could rescue the funds alone.

## Try it

You need Foundry, Rust, a C compiler with `m4` (for GMP), Python 3 and `jq`.

```sh
cd contracts && forge test -vv      # 58 tests
cd ../ceremony && cargo test --release   # 7 tests
cd ../watcher && cargo test --release    # 14 tests
cd .. && demo/rescue.sh             # register, get attacked, get warned, rescue, on a local chain
```

The demo makes a real 2-of-3 key with CGGMP24, so the first run takes a minute or two.

## The watcher

The two day wait only helps if somebody notices the forged transfer. `watcher/` does the noticing. It holds no keys.

The chain cannot tell a forged group signature from a real one, but a signer can: they know what they agreed to. So each signer keeps a folder with the requests they approved. Anything the vault did that is not in that folder raises the alarm.

```sh
watcher once config.json   # exit 0: fine, 2: alarm, 3: could not see the chain
watcher run config.json    # keeps looking, and starts your own program when something is wrong
```

It reads several nodes and believes the worst of what they say. If a node hides the forged transfer, the vault's counters still give it away. How it works and where it fails is in [docs/WATCHER.md](docs/WATCHER.md).

## Measured cost

Gas for whole transactions, Prague rules. The rescue figures move a few percent with the message, because the signature check does.

| Action | Gas |
|---|---|
| Register the backup keys and open the vault (2 of 3) | 1.73 million |
| Everyday spend | 0.14 million |
| Lock or rescue with 2 backup signatures | 5.8 to 6.1 million |
| Lock or rescue with 4 backup signatures | 11.5 to 11.7 million |

One transaction may use at most 16,777,216 gas ([EIP-7825](https://eips.ethereum.org/EIPS/eip-7825)). That is why the vault accepts at most 4 required signers: a quorum that cannot fit in a transaction could never rescue anything.

## What it does not do

- It does not protect a normal account, with or without EIP-7702. Funds have to move into the vault first.
- It does not help if nobody watches the queue, or if nobody answers the watcher's alarm in time.
- It does not protect against `m` stolen backup keys. They own the vault.
- No Solidity SLH-DSA verifier I found has been audited. The vault asks two separately written ones and needs both to agree, which lowers that risk but does not remove it.

The full list, with a test for each main point, is in [docs/LIMITS.md](docs/LIMITS.md). The design and its reasons are in [docs/DESIGN.md](docs/DESIGN.md).

## What is new here and what is not

The parts exist. Quantum-safe smart accounts exist, on-chain SLH-DSA verifiers exist, delays and vetoes are old ideas. For plain accounts there is a draft registry, [ERC-8543](https://github.com/ethereum/ERCs/pull/2313), that lets an account commit to one quantum-safe key today, and it names MPC wallets as a case it wants to help.

What I did not find elsewhere is the threshold part: one key per account, held by one person or on one machine, takes away the reason for using MPC. Here the way out needs as many people as the wallet does, the group approves it with a real threshold signature, and every signer can check it before agreeing.

## Layout

- `contracts/src/RescueVault.sol`: the vault
- `contracts/src/RescueVaultFactory.sol`: registration
- `contracts/src/SlhDsaVerifiers.sol`: the pair of verifiers
- `contracts/src/vendor/`: third-party verifiers, unchanged, with their licenses
- `ceremony/`: threshold signing, backup keys and the checks each signer makes
- `watcher/`: warns a signer about anything they did not approve
- `demo/rescue.sh`: the whole story end to end
