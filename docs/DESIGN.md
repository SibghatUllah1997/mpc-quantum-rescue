# Design

## Who is trusted with what

| Party | Trusted for | Can do if dishonest or broken |
|---|---|---|
| Group key (any `t` MPC signers) | Everyday use | Take the daily limit each day. Queue anything, in public. Nothing after the lock |
| Backup quorum (any `m` backup keys) | Everything | Take everything at once. This is the root of trust |
| Fewer than `m` backup keys | Nothing | Nothing. If enough keys are withheld, they can block a rescue |
| Whoever sends the transaction | Nothing | Delay it. The contents are signed |
| The two SLH-DSA verifiers | Together, for rejecting forgeries | One alone that accepts forgeries: nothing. Either one that rejects good signatures: blocks the rescue |
| The chain | Ordering and finality | Out of scope, see LIMITS |

The line that matters: before the lock, the vault trusts the group key for one daily limit per day, plus whatever nobody objects to for two days. After the lock it trusts only hash functions and `m` people.

## Registration

1. Each signer makes an SLH-DSA key alone and signs an enrolment message that names the wallet, the session, their place in the group and the key. This shows that the key has a living owner.
2. Each signer checks the proposal on their own machine (`ceremony::review`): their own key is there, there is exactly one key per person, every proof is valid, the registered list matches the proofs, and `m >= t`.
3. A threshold of them signs the registration with the group key.
4. The factory checks that signature and opens the vault. The vault's address is derived from every setting, so a changed list or a changed limit gives a different address. Signers compare the address before sending funds.

**The chain cannot check `m >= t`.** A 2-of-3 wallet and a 5-of-9 wallet both look like one address. If the backup quorum is smaller than the wallet's threshold, the rescue path is the easier way to steal. Only the signers can see this, so the check is in the ceremony tool, and a signer refuses to sign if it fails.

`t` signers can register a list that leaves the others out. That is not a new power, since `t` signers can already move all the funds.

## What is signed

Everything is EIP-712 typed data. The domain holds the contract's name, version, chain id and address, so a signature works on one vault on one chain.

| Message | Signed by | Bound to |
|---|---|---|
| `Registration` | group key | wallet, threshold, keys, policy, verifier, ceremony transcript |
| `Spend`, `Queue`, `Cancel` | group key | action, group counter, deadline |
| `QuorumExecute` | each backup key | the exact calls, quorum counter, deadline |
| `Drill` | each backup key | a note. It can never authorize anything |
| `Enrolment` | each backup key | wallet, session, signer, key. Checked off chain |

Hashed, not signed: the vault stores only `keccak256(threshold, keys)`. The caller brings the list and the vault compares. The keys do appear in an event, which is fine, because an SLH-DSA public key gives nothing away.

Backup keys sign the 32-byte EIP-712 digest with pure SLH-DSA-SHA2-128s and an empty context string. The ceremony tool encodes each message itself instead of asking a node for the digest. The tests compare its digests with the contract's.

## Replay

- **Two counters.** The group key and the quorum each have their own. With one shared counter, a forger could spend one wei again and again and make the quorum's collected signatures stale each time.
- **Changing the quorum also advances its counter.** Without that, a message signed under list A would work again if the list went from A to B and back to A.
- **Changing the group key starts a new epoch.** Everything the old key had queued is dropped.

## Changing or withdrawing

| Change | By the quorum | By the group key |
|---|---|---|
| Replace the backup keys | At once | After 30 days, if nobody objects |
| Replace the group key | At once | After 30 days, if nobody objects |
| Change the waits or the limit | At once | After 30 days, if nobody objects |
| Switch the group key off | At once, forever | After 30 days, if nobody objects |

The slow group path is there for one case: the signers lost too many backup keys while secp256k1 was still safe.

A backup list cannot be removed, only replaced. A vault without one would be a normal account with extra steps. To leave, send the funds somewhere else.

## Choices and what they cost

**SLH-DSA, one signature per signer.** It rests only on SHA-256, and it has no state, so restoring a key from a backup is safe. With one-time or stateful hash signatures, a restored copy could reuse a key and leak it. Combining the shares into one short signature would need a threshold protocol for a hash-based scheme, which means running SHA-256 inside MPC. Separate signatures cost more gas and need no new cryptography.

**Two verifiers.** Both are unaudited, so both must agree. This costs about 1.4 times the gas of the larger one alone.

**A strict majority (`2m > n`).** Any two quorums share a member, so two separate groups cannot fight over the vault.

**No objection from the group key.** It is tempting to let the group key delay a rescue, in case backup keys are stolen. But the vault cannot tell a real group signature from a forged one, so a forger could then block every rescue. Somebody has to win, and it is the side a quantum computer cannot imitate.

**No ERC-1271.** If the group key could sign on behalf of the vault, a forged Permit2 message would move tokens without touching the queue. Token approvals go through the queue like everything else.

**The lock goes out alone.** If the lock and a transfer of the exact balance were in one batch, a forger could spend one wei first, the transfer would fail, and the lock would be undone with it. So: lock first, then move. Signers can prepare the lock ahead of time with no deadline and keep it ready. It stops being valid when the quorum's counter moves, so it has to be signed again after each quorum action.

**The rescue path never calls `ecrecover`.** A fork that removes it stops the group key and leaves the rescue working. There is a test for this.
