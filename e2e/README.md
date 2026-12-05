# e2e/

End-to-end scenarios that exercise the product the way a client does: deploy a
vault, deposit, request a withdrawal, collect a quorum of ML-DSA signatures,
execute after the timelock, cancel with guardians, recover a lost key.

## Planned stack

- Playwright against the wallet UI;
- anvil with an Arbitrum One fork for real USDC and ARB behaviour;
- deployment scripts from `contracts/script/`;
- deterministic ML-DSA keys stored in test fixtures, never reused outside tests.

## Scenarios

| # | Scenario | Expected |
|---|---|---|
| 1 | deposit ETH and USDC, read balances | balances match, events emitted |
| 2 | withdraw 2-of-3 below the limit | executes after quorum, no timelock |
| 3 | withdraw above $1M | waits 48 hours, guardian can cancel |
| 4 | guardian cancel during timelock | funds stay, request closed |
| 5 | recovery with 2-of-3 guardians and 7-day timelock | signer set replaced, owner can veto |
| 6 | ERC-1271 signature from a Safe | vault accepts the Safe as owner |
| 7 | replay of a used signature | rejected |
| 8 | malformed signature input | rejected, no panic |

## Status

Not implemented. Scenarios start at week 4 and run nightly from week 6.
