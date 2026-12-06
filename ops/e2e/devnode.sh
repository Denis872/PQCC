#!/usr/bin/env bash
# End-to-end scenario on a Nitro devnode with the real Stylus verifier and real
# ML-DSA signatures.
#
# Stages:
#   0. derive three signer keys and three guardian keys from seeds
#   1. deploy  the vault with those keys, threshold 2 of 3, timelock above 1 ETH
#   2. deposit native ETH into the vault
#   3. pay     below the threshold, signed by two of three signers
#   4. queue   above the threshold and prove the timelock holds it
#   5. wait    out the timelock and execute
#   6. cancel  a fresh request with two of three guardian keys
#   7. invariants: what the vault owes equals what it holds
#
# Requires: RPC_URL, PRIVATE_KEY, VERIFIER.
set -euo pipefail

: "${RPC_URL:?RPC_URL is required}"
: "${PRIVATE_KEY:?PRIVATE_KEY is required}"
: "${VERIFIER:?VERIFIER is required}"

here=$(cd "$(dirname "$0")" && pwd)
contracts=$(cd "$here/../../contracts" && pwd)
SIGNER_BIN="${SIGNER_BIN:-$(cd "$here/../../verifier" && pwd)/target/release/pqcc-sign}"
REPORT_DIR="${REPORT_DIR:-$here/../../e2e}"
LARGE_THRESHOLD="${LARGE_THRESHOLD:-1000000000000000000}"
VENDOR="${VENDOR:-0x0000000000000000000000000000000000000b0b}"
TREASURY="${TREASURY:-0x000000000000000000000000000000000000a11c}"
TIMELOCK_SECONDS=172800
ZERO_ASSET=0x0000000000000000000000000000000000000000

[ -x "$SIGNER_BIN" ] || { echo "signer binary not found: $SIGNER_BIN"; exit 1; }

mkdir -p "$REPORT_DIR"
stages="$REPORT_DIR/stages.tsv"
: > "$stages"

seed_for() { printf '%062d%02x' 0 "$1"; }

sign() { "$SIGNER_BIN" --param 44 --seed "$1" --digest "$2"; }
field() { jq -r ".$2" <<<"$1"; }

stage() {
  local name="$1" hash="$2" gas
  gas=$(cast receipt "$hash" gasUsed --rpc-url "$RPC_URL" | awk '{print $1}')
  printf '%s\t%s\t%s\n' "$name" "$hash" "$gas" >> "$stages"
  echo "stage $name: $hash gas=$gas"
}

send_json() { cast send "$@" --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --json | jq -r '.transactionHash'; }

read_id() { cast call "$VAULT" "requestCount()(uint256)" --rpc-url "$RPC_URL" | awk '{print $1 - 1}'; }

echo "== stage 0: derive keys"
S1=$(sign "$(seed_for 1)" "0x$(printf '00%.0s' {1..32})")
S2=$(sign "$(seed_for 2)" "0x$(printf '00%.0s' {1..32})")
S3=$(sign "$(seed_for 3)" "0x$(printf '00%.0s' {1..32})")
G1=$(sign "$(seed_for 4)" "0x$(printf '00%.0s' {1..32})")
G2=$(sign "$(seed_for 5)" "0x$(printf '00%.0s' {1..32})")
G3=$(sign "$(seed_for 6)" "0x$(printf '00%.0s' {1..32})")
echo "signer 1 pk_hash: $(field "$S1" pk_hash)"

echo "== stage 1: deploy the vault"
export VERIFIER LARGE_THRESHOLD
export SIGNER_1=$(field "$S1" pk_hash)
export SIGNER_2=$(field "$S2" pk_hash)
export SIGNER_3=$(field "$S3" pk_hash)
export GUARDIAN_1=$(field "$G1" pk_hash)
export GUARDIAN_2=$(field "$G2" pk_hash)
export GUARDIAN_3=$(field "$G3" pk_hash)

deploy_log="$REPORT_DIR/deploy.log"
(
  cd "$contracts"
  forge script script/DeployVault.s.sol --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" \
    --broadcast --gas-limit 8000000 -q
) > "$deploy_log" 2>&1 || { cat "$deploy_log"; exit 1; }

VAULT=$(grep -oE 'vault 0x[0-9a-fA-F]{40}' "$deploy_log" | tail -1 | awk '{print $2}')
[ -n "${VAULT:-}" ] || { echo "could not read the vault address"; cat "$deploy_log"; exit 1; }
echo "vault: $VAULT"
printf 'deploy\t%s\t\t%s\n' "$VAULT" "$VERIFIER" >> "$stages"

echo "== stage 2: deposit 5 ETH"
stage deposit "$(send_json "$VAULT" "deposit()" --value 5ether)"

echo "== stage 3: routine payment of 0.5 ETH, two of three signers"
deadline=$(( $(date +%s) + 432000 ))
stage request-payment "$(send_json "$VAULT" "requestWithdrawal(address,address,uint256,uint64)" \
  "$ZERO_ASSET" "$VENDOR" 500000000000000000 "$deadline")"

PAYMENT_ID=$(read_id)
digest=$(cast call "$VAULT" "digestFor(uint256)(bytes32)" "$PAYMENT_ID" --rpc-url "$RPC_URL")
p1=$(sign "$(seed_for 1)" "$digest"); p2=$(sign "$(seed_for 2)" "$digest")
stage execute-payment "$(send_json "$VAULT" "executeWithdrawal(uint256,bytes[],bytes[])" "$PAYMENT_ID" \
  "[$(field "$p1" public_key),$(field "$p2" public_key)]" \
  "[$(field "$p1" signature),$(field "$p2" signature)]")"

echo "== stage 4: 2 ETH is above the threshold, the timelock must hold it"
stage request-large "$(send_json "$VAULT" "requestWithdrawal(address,address,uint256,uint64)" \
  "$ZERO_ASSET" "$TREASURY" 2000000000000000000 "$deadline")"

LARGE_ID=$(read_id)
digest=$(cast call "$VAULT" "digestFor(uint256)(bytes32)" "$LARGE_ID" --rpc-url "$RPC_URL")
l1=$(sign "$(seed_for 1)" "$digest"); l2=$(sign "$(seed_for 2)" "$digest")
if cast send "$VAULT" "executeWithdrawal(uint256,bytes[],bytes[])" "$LARGE_ID" \
  "[$(field "$l1" public_key),$(field "$l2" public_key)]" \
  "[$(field "$l1" signature),$(field "$l2" signature)]" \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" > /dev/null 2>&1; then
  echo "the timelock did not hold"; exit 1
fi
echo "timelock held as expected"

echo "== stage 5: advance 48 hours and execute"
cast rpc evm_increaseTime "$TIMELOCK_SECONDS" --rpc-url "$RPC_URL" > /dev/null
cast rpc evm_mine --rpc-url "$RPC_URL" > /dev/null
stage execute-large "$(send_json "$VAULT" "executeWithdrawal(uint256,bytes[],bytes[])" "$LARGE_ID" \
  "[$(field "$l1" public_key),$(field "$l2" public_key)]" \
  "[$(field "$l1" signature),$(field "$l2" signature)]")"

echo "== stage 6: cancel a fresh request with two guardians"
stage request-cancelled "$(send_json "$VAULT" "requestWithdrawal(address,address,uint256,uint64)" \
  "$ZERO_ASSET" "$VENDOR" 100000000000000000 "$deadline")"

CANCEL_ID=$(read_id)
cancel_digest=$(cast call "$VAULT" "cancelDigest(uint256)(bytes32)" "$CANCEL_ID" --rpc-url "$RPC_URL")
g1=$(sign "$(seed_for 4)" "$cancel_digest"); g2=$(sign "$(seed_for 5)" "$cancel_digest")
stage cancel "$(send_json "$VAULT" "cancelWithdrawal(uint256,bytes[],bytes[])" "$CANCEL_ID" \
  "[$(field "$g1" public_key),$(field "$g2" public_key)]" \
  "[$(field "$g1" signature),$(field "$g2" signature)]")"

echo "== stage 7: invariants"
balance=$(cast call "$VAULT" "balanceOf(address)(uint256)" "$ZERO_ASSET" --rpc-url "$RPC_URL" | awk '{print $1}')
held=$(cast balance "$VAULT" --rpc-url "$RPC_URL")
vendor_balance=$(cast balance "$VENDOR" --rpc-url "$RPC_URL")
large_state=$(cast call "$VAULT" "getRequest(uint256)" "$LARGE_ID" --rpc-url "$RPC_URL")

echo "vault owes $balance, holds $held"
echo "vendor received $vendor_balance"
echo "large request: $large_state"

[ "$balance" = "$held" ] || { echo "invariant broken: owes $balance, holds $held"; exit 1; }
[ "$vendor_balance" = "500000000000000000" ] || { echo "vendor balance is $vendor_balance, expected 0.5 ETH"; exit 1; }
case "$large_state" in *true*) ;; *) echo "the large withdrawal is not marked executed"; exit 1;; esac
echo "invariants hold"

awk -F'\t' 'BEGIN { print "[" } { printf "%s{\"stage\":\"%s\",\"ref\":\"%s\",\"gas\":\"%s\"}", (NR>1?",":""), $1, $2, $3 } END { print "]" }' "$stages" > "$REPORT_DIR/stages.json"
jq -n --arg vault "$VAULT" --arg verifier "$VERIFIER" --arg rpc "$RPC_URL" \
  --slurpfile stages "$REPORT_DIR/stages.json" \
  '{vault: $vault, verifier: $verifier, rpc: $rpc, stages: $stages[0]}' > "$REPORT_DIR/e2e-report.json"

echo "report written to $REPORT_DIR/e2e-report.json"
