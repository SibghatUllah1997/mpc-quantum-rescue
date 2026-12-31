#!/usr/bin/env bash
# The whole story on a local chain: register, live normally, get attacked, rescue.
# Needs forge, cast, anvil, jq, python3 and a Rust toolchain. Test keys only.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT=${PORT:-8547}
RPC=http://127.0.0.1:$PORT
WORK=$(mktemp -d)
KEYS=${KEYS:-$WORK/keys.json}   # set KEYS to reuse a key file, making one takes a minute or two
TOOL=ceremony/target/release/ceremony
WATCH=watcher/target/release/watcher
# Anvil's first public test account pays the gas. It has no rights over the vault.
RELAYER=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
SAFE=0x000000000000000000000000000000000000bEEF
THIEF=0x0000000000000000000000000000000000000bad
NEVER=115792089237316195423570985008687907853269984665640564039457584007913129639935
CALLS='(address,uint256,bytes)[]'

gas() { local r; r=$(cat); [ "$(jq -r .status <<<"$r")" = 0x1 ] && printf 'done, gas %d\n' "$(jq -r .gasUsed <<<"$r")"; }
say() { printf '\n== %s\n' "$*"; }
send() { cast send --rpc-url "$RPC" --private-key "$RELAYER" --json "$@"; }
view() { cast call --rpc-url "$RPC" "$@"; }
eth() { cast balance --rpc-url "$RPC" --ether "$1"; }
deploy() {
  (cd contracts && forge create --rpc-url "$RPC" --private-key "$RELAYER" --broadcast --json "$@") | jq -r .deployedTo
}

(cd ceremony && cargo build --release --quiet) & (cd watcher && cargo build --release --quiet) & wait
(cd contracts && forge build --quiet)
anvil --port "$PORT" --hardfork prague --silent &
ANVIL=$!
OTHERS=()
trap 'kill $ANVIL "${OTHERS[@]}" 2>/dev/null; rm -rf "$WORK"' EXIT
until cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; do sleep 0.2; done

[ -f "$KEYS" ] || { say "Making a 2-of-3 group key and three backup keys"; $TOOL keys "$KEYS" 2 3; }

say "Deploying the two verifiers and the factory"
GLAUX=$(deploy src/vendor/glaux/GlauxSlhVerifier.sol:GlauxSlhVerifier)
VERIFIER=$(deploy src/SlhDsaVerifiers.sol:DualSlhDsaVerifier --constructor-args "$GLAUX")
FACTORY=$(deploy src/RescueVaultFactory.sol:RescueVaultFactory --constructor-args "$VERIFIER")

say "Each signer proves their backup key, checks the list, and two of them sign it as the group"
jq -n --arg f "$FACTORY" --arg v "$VERIFIER" '{chainId: 31337, factory: $f, verifier: $v, threshold: 2,
  delay: 172800, configDelay: 2592000, dailyLimit: "0xde0b6b3a7640000"}' > "$WORK/setup.json"
$TOOL register "$KEYS" "$WORK/setup.json" > "$WORK/reg.json"
GROUP=$(jq -r .registration.groupKey "$WORK/reg.json")
LIST=[$(jq -r '.registration.keys | join(",")' "$WORK/reg.json")]
TRANSCRIPT=$(jq -r .registration.transcript "$WORK/reg.json")
OPEN=("$GROUP" 2 "$LIST" "(172800,2592000,1000000000000000000)" "$TRANSCRIPT")
VAULT=$(view "$FACTORY" "vaultAddress(address,uint256,bytes32[],(uint48,uint48,uint256),bytes32)(address)" "${OPEN[@]}")
send "$FACTORY" "open(address,uint256,bytes32[],(uint48,uint48,uint256),bytes32,bytes)" "${OPEN[@]}" \
  "$(jq -r .signature "$WORK/reg.json")" | gas
send "$VAULT" --value 100ether >/dev/null
echo "vault $VAULT holds $(eth "$VAULT") ether"

say "Signer 1 starts a watcher. It reads two nodes, and one of them is lying."
LIAR_PORT=$((PORT + 1))
python3 demo/lying-node.py "$LIAR_PORT" "$RPC" "$(cast keccak 'Queued(bytes32,uint256,uint48,(address,uint256,bytes)[])')" &
OTHERS+=($!)
mkdir "$WORK/book"
printf '#!/bin/sh\ncat >> "%s/told"; echo >> "%s/told"\n' "$WORK" "$WORK" > "$WORK/tell-me.sh"
chmod +x "$WORK/tell-me.sh"
jq -n --arg v "$VAULT" --arg a "http://127.0.0.1:$LIAR_PORT" --arg b "$RPC" --arg t "$WORK/tell-me.sh" \
  '{chainId: 31337, vault: $v, fromBlock: 0, nodes: [$a, $b], book: "book", every: 1, onAlarm: [$t]}' > "$WORK/watch.json"
approve() { cp "$WORK/r.json" "$WORK/book/$1.json"; } # signer 1 writes down what the group agreed on
look() { # expected exit code, config
  local code=0
  $WATCH once "${2:-$WORK/watch.json}" || code=$?
  [ "$code" = "$1" ] || { echo "THE WATCHER GAVE $code, NOT $1"; exit 1; }
}
until curl -s -o /dev/null "http://127.0.0.1:$LIAR_PORT" || [ $? = 52 ]; do sleep 0.2; done
look 0

group() { # kind, message, signers
  jq -n --arg v "$VAULT" --arg k "$1" --argjson m "$2" '{chainId: 31337, vault: $v, message: {($k): $m}}' > "$WORK/r.json"
  $TOOL group "$KEYS" "$WORK/r.json" "$3" | jq -r .signature
}
quorum() { # target, value, data, nonce, signers
  jq -n --arg v "$VAULT" --arg t "$1" --arg a "$2" --arg d "$3" --arg n "$4" --arg e "$NEVER" \
    '{chainId: 31337, vault: $v, message: {quorum: {calls: [{target: $t, value: $a, data: $d}], nonce: $n, deadline: $e}}}' > "$WORK/r.json"
  $TOOL quorum "$KEYS" "$WORK/r.json" "$5" > "$WORK/q.json"
  send "$VAULT" "executeByQuorum($CALLS,uint256,uint256,bytes32[],uint256[],bytes[])" "[($1,$2,$3)]" "$NEVER" 2 "$LIST" \
    "[$(jq -r '.positions | join(",")' "$WORK/q.json")]" "[$(jq -r '.signatures | join(",")' "$WORK/q.json")]" |
    gas
}

say "Everyday use: signers 0 and 2 spend half an ether"
SIG=$(group spend "$(jq -n --arg t "$SAFE" --arg e "$NEVER" '{to: $t, amount: "500000000000000000", nonce: "0", deadline: $e}')" 0,2)
approve spend-0
send "$VAULT" "spend(address,uint256,uint256,bytes)" "$SAFE" 500000000000000000 "$NEVER" "$SIG" | gas
look 0
$WATCH run "$WORK/watch.json" > /dev/null &
OTHERS+=($!)

say "A forged group signature asks for everything. On chain it looks exactly like a real one."
LOOT=99500000000000000000
SIG=$(group queue "$(jq -n --arg t "$THIEF" --arg a "$LOOT" --arg e "$NEVER" '{calls: [{target: $t, value: $a, data: "0x"}], nonce: "1", deadline: $e}')" 0,1)
send "$VAULT" "queue($CALLS,uint256,bytes)" "[($THIEF,$LOOT,0x)]" "$NEVER" "$SIG" >/dev/null
echo "queued, thief has $(eth "$THIEF") ether and must wait two days"

say "Signer 1 never approved that"
look 2
for _ in $(seq 50); do grep -q '"alarm"' "$WORK/told" 2>/dev/null && break; sleep 0.2; done
grep -q '"alarm"' "$WORK/told" || { echo "THE WATCHER TOLD NOBODY"; exit 1; }
echo "and the running watcher has sent the alarm by itself"
echo "with only the lying node, which hides the batch:"
jq '.nodes |= .[:1] | .need = 1' "$WORK/watch.json" > "$WORK/watch-liar.json"
look 2 "$WORK/watch-liar.json"

say "One day later signers 1 and 2 lock the group key with their backup keys"
cast rpc --rpc-url "$RPC" evm_increaseTime 86400 >/dev/null
quorum "$VAULT" 0 "$(cast sig 'lockGroupKey()')" 0 1,2
approve lock
look 0

say "The two days are over. The thief tries to collect."
cast rpc --rpc-url "$RPC" evm_increaseTime 90000 >/dev/null
cast rpc --rpc-url "$RPC" evm_mine >/dev/null
if view "$VAULT" "executeQueued($CALLS,uint256)" "[($THIEF,$LOOT,0x)]" 1 >/dev/null 2>"$WORK/err"; then
  echo "THE THEFT WORKED"; exit 1
fi
grep -qi "$(cast sig 'GroupKeyIsLocked()' | cut -c3-)\|GroupKeyIsLocked" "$WORK/err"
echo "refused: the group key is locked"

say "Signers 0 and 1 move the funds with their backup keys"
quorum "$SAFE" "$LOOT" 0x 1 0,1

say "Result"
echo "safe  $(eth "$SAFE") ether"
echo "thief $(eth "$THIEF") ether"
echo "vault $(eth "$VAULT") ether"
