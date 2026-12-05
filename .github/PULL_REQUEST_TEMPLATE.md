## What changed

<!-- One paragraph: what this PR does and does not do. -->

## Why

<!-- Link the issue, ADR, register ID or dev-plan task. Delete what does not apply. -->

Refs:

## How it was verified

<!-- Commands, test names, measurement numbers. "Tests pass" is not enough. -->

- [ ] unit tests
- [ ] invariant / fuzz tests
- [ ] gas snapshot unchanged or explained
- [ ] compressed WASM within the 22 KB gate
- [ ] manual check on a local fork, if the change touches funds

## Checklist

- [ ] no administrative path that can move funds
- [ ] no secret, key or seed in the diff
- [ ] decision register updated (columns N–Q), if behavior changed
- [ ] ADR added or updated, if the change is expensive or irreversible
- [ ] docs updated where a guarantee or number is stated
- [ ] rollback is possible without a contract upgrade

## Risk

<!-- What breaks if this is wrong, who is affected, how it is detected. -->

## Screenshots or measurements

<!-- Wallet, UI and gas changes: before and after. -->
