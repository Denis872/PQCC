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
#   4b. advance 48 hours and execute the same request when the node supports it
#   5. cancel  a fresh request with two of three guardian keys
#   5b. recovery: guardians propose a new signer set, a current signer vetoes it
#   5c. erc1271: validate an ML-DSA quorum signature and reject malformed bytes
#   6. invariants: what the vault owes equals what it holds
#
# Nitro devnodes do not expose evm_increaseTime, so stage 4b is recorded as skipped
# there; contracts/test/Scenario.t.sol still covers the post-timelock path with vm.warp.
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
TX_LIMIT="${TX_LIMIT:-10000000000000000000}"
DAILY_LIMIT="${DAILY_LIMIT:-100000000000000000000}"
MONTHLY_LIMIT="${MONTHLY_LIMIT:-300000000000000000000}"
VENDOR="${VENDOR:-0x0000000000000000000000000000000000000b0b}"
TREASURY="${TREASURY:-0x000000000000000000000000000000000000a11c}"
TIMELOCK_SECONDS=172800
ZERO_ASSET=0x0000000000000000000000000000000000000000

[ -x "$SIGNER_BIN" ] || { echo "signer binary not found: $SIGNER_BIN"; exit 1; }

mkdir -p "$REPORT_DIR"
stages="$REPORT_DIR/stages.tsv"
: > "$stages"

seed_for() { printf '%062d%02x' 0 "$1"; }

WALLET_SIGN="${WALLET_SIGN:-$(cd "$here/../../wallet" && pwd)/sign.mjs}"

# SIGN_WITH=wasm signs with the browser module through Node, so the scenario can prove the
# page's exact code path. The default keeps the native CLI.
sign() {
  if [ "${SIGN_WITH:-cli}" = "wasm" ]; then
    node "$WALLET_SIGN" --param 44 --seed "$1" --digest "$2"
  else
    "$SIGNER_BIN" --param 44 --seed "$1" --digest "$2"
  fi
}
field() { jq -r ".$2" <<<"$1"; }

stage() {
  local name="$1" hash="$2" gas
  gas=$(cast receipt "$hash" gasUsed --rpc-url "$RPC_URL" | awk '{print $1}')
  printf '%s\t%s\t%s\n' "$name" "$hash" "$gas" >> "$stages"
  echo "stage $name: $hash gas=$gas"
}

send_json() { cast send "$@" --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --json | jq -r '.transactionHash'; }

read_id() { cast call "$VAULT" "requestCount()(uint256)" --rpc-url "$RPC_URL" | awk '{print $1 - 1}'; }

req_withdraw() {
  local asset=$1 to=$2 amount=$3 deadline=$4 seed=$5
  local req_id req_digest signed
  req_id=$(cast call "$VAULT" "requestCount()(uint256)" --rpc-url "$RPC_URL" | awk '{print $1}')
  req_digest=$(cast call "$VAULT" "requestDigest(uint256,address,address,uint256,uint64)(bytes32)" \
    "$req_id" "$asset" "$to" "$amount" "$deadline" --rpc-url "$RPC_URL")
  signed=$(sign "$seed" "$req_digest")
  send_json "$VAULT" "requestWithdrawal(address,address,uint256,uint64,bytes,bytes)" \
    "$asset" "$to" "$amount" "$deadline" "$(field "$signed" public_key)" "$(field "$signed" signature)"
}

echo "== stage 0: derive keys"
S1=$(sign "$(seed_for 1)" "0x$(printf '00%.0s' {1..32})")
S2=$(sign "$(seed_for 2)" "0x$(printf '00%.0s' {1..32})")
S3=$(sign "$(seed_for 3)" "0x$(printf '00%.0s' {1..32})")
G1=$(sign "$(seed_for 4)" "0x$(printf '00%.0s' {1..32})")
G2=$(sign "$(seed_for 5)" "0x$(printf '00%.0s' {1..32})")
G3=$(sign "$(seed_for 6)" "0x$(printf '00%.0s' {1..32})")
echo "signer 1 pk_hash: $(field "$S1" pk_hash)"

echo "== stage 1: deploy the vault"
# The constructor takes the verifier and the derived key hashes; forge script used to read
# these from the environment, cast abi-encode takes them as arguments.
signer_1=$(field "$S1" pk_hash)
signer_2=$(field "$S2" pk_hash)
signer_3=$(field "$S3" pk_hash)
guardian_1=$(field "$G1" pk_hash)
guardian_2=$(field "$G2" pk_hash)
guardian_3=$(field "$G3" pk_hash)
bytecode=$(cd "$contracts" && forge inspect src/PqVault.sol:PqVault bytecode)
config="([$signer_1,$signer_2,$signer_3],2,[$guardian_1,$guardian_2,$guardian_3],2,[$ZERO_ASSET],[$LARGE_THRESHOLD],[$TX_LIMIT],[$DAILY_LIMIT],[$MONTHLY_LIMIT],0,$ZERO_ASSET)"
encoded=$(cast abi-encode \
  "constructor(address,(bytes32[],uint8,bytes32[],uint8,address[],uint256[],uint256[],uint256[],uint256[],uint16,address))" \
  "$VERIFIER" "$config")
# Arbitrum charges a transaction's compressed data as L1 poster gas before the EVM runs,
# which forge script's estimate missed. The devnode starts with a 50 gwei L1 base fee and
# a 0.1 gwei L2 base fee, so the ~22 KB vault initcode + constructor calldata (~12.3 KB
# brotli-fast) costs ~98M gas of poster cost alone plus ~4.4M L2 deployment gas (~102.5M
# total, exceeding the old 100M cap): 8M was rejected with "intrinsic gas too low". 150M
# covers the poster cost plus deployment; Nitro caps only the compute part at its per-tx limit.
#
# All options must precede --create: it is a clap subcommand, and anything after it is
# parsed as its code/signature/arguments, not as a cast option.
if ! receipt=$(cast send --gas-limit 150000000 \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" --json \
  --create "${bytecode}${encoded#0x}"); then
  echo "$receipt" >&2
  exit 1
fi
VAULT=$(jq -r '.contractAddress' <<<"$receipt")
deploy_tx=$(jq -r '.transactionHash' <<<"$receipt")
[ -n "${VAULT:-}" ] && [ "$VAULT" != "null" ] || { echo "could not read the vault address: $receipt"; exit 1; }
[ "$(jq -r '.status' <<<"$receipt")" = "0x1" ] || { echo "the vault deployment did not succeed: $receipt"; exit 1; }
echo "vault: $VAULT"
printf 'deploy\t%s\t%s\n' "$deploy_tx" "" >> "$stages"

echo "== stage 1b: prepare the node and cache the verifier"
# The node starts with a non-zero L1 data price and without a cache manager. These are
# the same calls the deploy workflow makes before measuring, and they are what turns the
# first-call cost (loading the wasm) into the actual verification cost.
# Tolerate an already prepared node: the scenario may run twice on one devnode.
cast send 0x00000000000000000000000000000000000000FF "becomeChainOwner()" \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" > /dev/null 2>&1 || true
cast send 0x0000000000000000000000000000000000000070 "setL1PricePerUnit(uint256)" 0 \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" > /dev/null 2>&1 || true
cast send 0x0000000000000000000000000000000000000070 "addWasmCacheManager(address)" \
  0x2F8Bd4EaB69764c105aDd7dE7CB0402557a44E6f \
  --rpc-url "$RPC_URL" --private-key "$PRIVATE_KEY" > /dev/null 2>&1 || true
cargo stylus cache bid "$VERIFIER" 0 --endpoint "$RPC_URL" --private-key "$PRIVATE_KEY" \
  | tee "$REPORT_DIR/cache-bid.log" | tail -3

echo "== stage 2: deposit 5 ETH"
stage deposit "$(send_json "$VAULT" "deposit()" --value 5ether)"

echo "== stage 3: routine payment of 0.5 ETH, two of three signers"
VENDOR_BEFORE=$(cast balance "$VENDOR" --rpc-url "$RPC_URL")
chain_now=$(cast block latest --field timestamp --rpc-url "$RPC_URL" | awk '{print $1}')
deadline=$(( chain_now + 432000 ))
stage request-payment "$(req_withdraw "$ZERO_ASSET" "$VENDOR" 500000000000000000 "$deadline" "$(seed_for 1)")"

PAYMENT_ID=$(read_id)
digest=$(cast call "$VAULT" "digestFor(uint256)(bytes32)" "$PAYMENT_ID" --rpc-url "$RPC_URL")
p1=$(sign "$(seed_for 1)" "$digest"); p2=$(sign "$(seed_for 2)" "$digest")
stage execute-payment "$(send_json "$VAULT" "executeWithdrawal(uint256,bytes[],bytes[])" "$PAYMENT_ID" \
  "[$(field "$p1" public_key),$(field "$p2" public_key)]" \
  "[$(field "$p1" signature),$(field "$p2" signature)]")"

echo "== stage 4: 2 ETH is above the threshold, the timelock must hold it"
stage request-large "$(req_withdraw "$ZERO_ASSET" "$TREASURY" 2000000000000000000 "$deadline" "$(seed_for 1)")"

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

large_executed=0
if cast rpc evm_increaseTime "$TIMELOCK_SECONDS" --rpc-url "$RPC_URL" > /dev/null 2>&1 \
  && cast rpc evm_mine --rpc-url "$RPC_URL" > /dev/null 2>&1; then
  echo "== stage 4b: 48 hours later the same withdrawal executes"
  stage execute-large "$(send_json "$VAULT" "executeWithdrawal(uint256,bytes[],bytes[])" "$LARGE_ID" \
    "[$(field "$l1" public_key),$(field "$l2" public_key)]" \
    "[$(field "$l1" signature),$(field "$l2" signature)]")"
  large_executed=1
else
  # Nitro devnodes do not all expose time travel. The post-timelock path is then covered
  # only by the Foundry test, and saying so is better than pretending it ran.
  echo "SKIP execute-large: the node does not expose evm_increaseTime"
  printf 'execute-large\t%s\t%s\n' "skipped: no time travel" "" >> "$stages"
fi

echo "== stage 5: cancel a fresh request with two guardians"
stage request-cancelled "$(req_withdraw "$ZERO_ASSET" "$VENDOR" 100000000000000000 "$deadline" "$(seed_for 1)")"

CANCEL_ID=$(read_id)
cancel_digest=$(cast call "$VAULT" "cancelDigest(uint256)(bytes32)" "$CANCEL_ID" --rpc-url "$RPC_URL")
g1=$(sign "$(seed_for 4)" "$cancel_digest"); g2=$(sign "$(seed_for 5)" "$cancel_digest")
stage cancel "$(send_json "$VAULT" "cancelWithdrawal(uint256,bytes[],bytes[])" "$CANCEL_ID" \
  "[$(field "$g1" public_key),$(field "$g2" public_key)]" \
  "[$(field "$g1" signature),$(field "$g2" signature)]")"

echo "== stage 5b: recovery initiation and owner veto"
new_signers="[$signer_2,$signer_3]"
recovery_id=$(cast call "$VAULT" "recoveryCount()(uint256)" --rpc-url "$RPC_URL")
recovery_digest=$(cast call "$VAULT" "recoveryDigest(uint256,bytes32[],uint8)(bytes32)" \
  "$recovery_id" "$new_signers" 2 --rpc-url "$RPC_URL")
rg1=$(sign "$(seed_for 4)" "$recovery_digest"); rg2=$(sign "$(seed_for 5)" "$recovery_digest")
stage recovery-init "$(send_json "$VAULT" "initiateRecovery(bytes32[],uint8,bytes[],bytes[])" \
  "$new_signers" 2 \
  "[$(field "$rg1" public_key),$(field "$rg2" public_key)]" \
  "[$(field "$rg1" signature),$(field "$rg2" signature)]")"

veto_digest=$(cast call "$VAULT" "recoveryVetoDigest(uint256)(bytes32)" "$recovery_id" --rpc-url "$RPC_URL")
v1=$(sign "$(seed_for 1)" "$veto_digest")
stage recovery-veto "$(send_json "$VAULT" "vetoRecovery(uint256,bytes,bytes)" "$recovery_id" \
  "$(field "$v1" public_key)" "$(field "$v1" signature)")"
recovery_state=$(cast call "$VAULT" "getRecovery(uint256)((bytes32,uint8,uint64,bool,bool))" \
  "$recovery_id" --rpc-url "$RPC_URL")
case "$recovery_state" in *true*) ;; *) echo "the recovery was not vetoed"; exit 1;; esac

echo "== stage 5c: ERC-1271 signature check"
erc_hash="0x$(printf '11%.0s' {1..32})"
erc_digest=$(cast call "$VAULT" "erc1271Digest(bytes32)(bytes32)" "$erc_hash" --rpc-url "$RPC_URL")
e1=$(sign "$(seed_for 1)" "$erc_digest"); e2=$(sign "$(seed_for 2)" "$erc_digest")
erc_sig=$(cast abi-encode "f(bytes[],bytes[])" \
  "[$(field "$e1" public_key),$(field "$e2" public_key)]" \
  "[$(field "$e1" signature),$(field "$e2" signature)]")
erc_res=$(cast call "$VAULT" "isValidSignature(bytes32,bytes)(bytes4)" "$erc_hash" "$erc_sig" --rpc-url "$RPC_URL")
[ "$erc_res" = "0x1626ba7e" ] || { echo "ERC-1271 check failed: $erc_res"; exit 1; }
bad_erc_res=$(cast call "$VAULT" "isValidSignature(bytes32,bytes)(bytes4)" "$erc_hash" "0x1234" --rpc-url "$RPC_URL")
[ "$bad_erc_res" = "0xffffffff" ] || { echo "ERC-1271 accepted malformed input: $bad_erc_res"; exit 1; }
echo "erc1271: valid=$erc_res malformed=$bad_erc_res"

echo "== stage 6: invariants"
balance=$(cast call "$VAULT" "balanceOf(address)(uint256)" "$ZERO_ASSET" --rpc-url "$RPC_URL" | awk '{print $1}')
held=$(cast balance "$VAULT" --rpc-url "$RPC_URL")
vendor_balance=$(cast balance "$VENDOR" --rpc-url "$RPC_URL")
large_state=$(cast call "$VAULT" "getRequest(uint256)((address,uint64,address,uint256,uint256,uint64,uint64,uint64,bool,bool))" \
  "$LARGE_ID" --rpc-url "$RPC_URL")

echo "vault owes $balance, holds $held"
echo "vendor received $vendor_balance"
echo "large request: $large_state"

[ "$balance" = "$held" ] || { echo "invariant broken: owes $balance, holds $held"; exit 1; }
[ "$vendor_balance" = "$((VENDOR_BEFORE + 500000000000000000))" ] \
  || { echo "vendor got $((vendor_balance - VENDOR_BEFORE)) wei, expected 0.5 ETH"; exit 1; }
if [ "$large_executed" = "1" ]; then
  case "$large_state" in *true*) ;; *) echo "the large withdrawal is not marked executed"; exit 1;; esac
else
  case "$large_state" in *true*) echo "the large withdrawal should still be pending, but is closed"; exit 1;; esac
fi
echo "invariants hold"

awk -F'\t' 'BEGIN { print "[" } { printf "%s{\"stage\":\"%s\",\"ref\":\"%s\",\"gas\":\"%s\"}", (NR>1?",":""), $1, $2, $3 } END { print "]" }' "$stages" > "$REPORT_DIR/stages.json"
jq -n --arg vault "$VAULT" --arg verifier "$VERIFIER" --arg rpc "$RPC_URL" \
  --slurpfile stages "$REPORT_DIR/stages.json" \
  '{vault: $vault, verifier: $verifier, rpc: $rpc, stages: $stages[0]}' > "$REPORT_DIR/e2e-report.json"

echo "report written to $REPORT_DIR/e2e-report.json"
