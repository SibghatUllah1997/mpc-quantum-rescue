# The watcher

## The idea

A forged group signature is valid. No contract and no node can tell it from a real one. The only place that knows the difference is a signer's own memory of what they agreed to, so the watcher compares the chain with that.

Each signer runs their own watcher with their own folder of approved requests, called the book. The files have the same format the ceremony tool signs. Copy the request into the book before giving your part of the signature. A signer who did not take part in a signature should hear about it from the others, away from the machines that hold the shares, and add it by hand.

## What raises the alarm

| On chain | Why it matters |
|---|---|
| A queued batch that is not in the book | The theft itself. The alarm says when it can run |
| A small payment that is not in the book | Often the first sign, before anybody tries for more |
| One approved payment that happened twice | One approval covers one payment |
| An approved number that something else used | A forger took its place |
| A counter that moved with no event to explain it | A node is hiding something |
| A use of the backup keys that is not in the book | Worse than a forged group key |
| An event the tool does not know | Wrong tool or wrong vault |

After the group key is locked, forged batches that never ran are shown as past and no longer raise the alarm. A forged batch that did run always does.

## Not trusting one node

The watcher asks every node in the config and takes the worst answer: every event any of them shows, the highest counters, and "locked" only if all of them say so. One honest node is enough to see the theft.

Even with no honest node, hiding is not simple. Every use of a key moves a counter in the vault. A node that leaves out the event also has to lie about the counter.

A node that is on another chain, is behind, keeps no old logs, or finds no contract at the address counts as not answering. If too few nodes answer, the watcher is **blind**, and says so. It never treats "I could not look" as "nothing happened".

## Config

```json
{
  "chainId": 1,
  "vault": "0x...",
  "fromBlock": 0,
  "nodes": ["https://first-operator.example", "https://second-operator.example"],
  "book": "book",
  "onAlarm": ["/usr/local/bin/tell-me"]
}
```

Use the vault's opening block for `fromBlock`. An earlier one works and is slower, and a later one is refused.

| Optional | Default | Meaning |
|---|---|---|
| `need` | 2 | How many nodes must answer |
| `every` | 60 | Seconds between looks |
| `staleAfter` | 600 | A newest block older than this many seconds counts as no answer. Being blind for this long is reported too |
| `remind` | 3600 | Repeat an open alarm this often |
| `alive` | 86400 | Say "still here" this often |
| `logStep` | 5000 | Blocks per log request. Lower it if a node complains |

`onAlarm` is your own program, which sends the mail, the message or the page. It gets one JSON message on standard input, with `kind` set to `alarm`, `blind` or `alive`. The watcher starts it directly and not through a shell, because an attacker chooses parts of that text. If it fails, the watcher tries again on the next look.

## Where it fails

- **It warns, people act.** Collecting the backup signatures has to fit inside the wait. Practice with the drill.
- **A dead watcher is silent.** That is what the `alive` message is for. Somebody has to notice when it stops coming.
- **Whoever can write to the book can hide a theft.** Keep it away from the MPC shares and from any shared drive.
- **All nodes lying in the same way.** If every node hides the event and the counter, the watcher sees nothing. Use different operators, and your own node if you can.
- **A use of the backup keys is matched by its number only.** The event does not say what was done. If a thief with enough backup keys uses a number that is in the book, the watcher stays quiet. By then the vault is already theirs.
- **False alarms.** A signer who was not told about an approval gets one, and so can two nodes that briefly disagree about the newest blocks. A false alarm costs a phone call. The lock cannot be undone, so talk before using it.

## Why it does not lock by itself

It could hold a lock that the signers prepared earlier and send it the moment something looks wrong. I left that out. The lock is forever, and then one forgotten approval, or one node that invents an event, would switch off the wallet's everyday key.
