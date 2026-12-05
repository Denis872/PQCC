# Security policy

## What is in scope

- Solidity contracts in `contracts/`: vault, factory, policy, fee;
- the ML-DSA verifier in `verifier/` and its measurement claims;
- the wallet signer in `wallet/`, including the air-gapped QR exchange;
- documentation that states security guarantees, when the statement is wrong.

## What is out of scope

- Arbitrum, Ethereum, the bridge, the sequencer and L1 consensus — PQCC does not
  claim to protect settlement;
- phishing that steals a seed phrase before any key exists;
- denial of service against a public RPC provider;
- vulnerabilities in third-party wallets or hardware that PQCC does not ship.

## How to report

Write to **hello@pqcc.xyz** with a subject starting `SECURITY`. Encrypt if you
can; the public key will be published with the first external audit.

Include: affected commit or file, reproduction steps, impact, and whether the
issue is already public.

## What happens next

| Step | Window |
|---|---|
| acknowledgement | 48 hours |
| initial assessment and severity | 5 business days |
| fix or mitigation plan | 30 days for high and critical |
| coordinated disclosure | 90 days after the report, or earlier by agreement |

The 90-day window is a commitment, not a suggestion. If a fix takes longer, the
report is disclosed with the mitigation status attached.

## Safe harbour

Good-faith research that stays inside the scope above will not be pursued. Do not
test against mainnet deployments with other people's funds, do not move funds,
and do not publish details before the disclosure date. A bug bounty programme is
planned after the first external audit.

## Non-custody as a security boundary

PQCC does not hold keys and cannot move funds; a report that assumes an
administrative backdoor exists is out of scope. If you find such a path, it is a
critical finding — report it.
