# UTXORA Sentinel: vulnerability lab

Four small protocols, each in a vulnerable and a fixed version. They are the
targets Sentinel attacks and the regression suite for its findings.

**The vulnerable versions are deliberately insecure. Run them only on a local
devnet or a testnet, never with real funds.**

Code: `on-chain/validators/vulnerable/` and `on-chain/validators/fixed/`.
Shared types: `on-chain/lib/sentinel/types.ak`.

A finding is **Confirmed** only when an executed transaction breaks the
invariant stated below. Reading the code is not enough.

## 1. Datum hijacking: savings vault

- **Actors:** owner (withdraws), anyone (deposits), attacker.
- **Datum:** `owner` key hash.
- **Redeemers:**
  - `Deposit`: the vault continues at the same address.
  - `Withdraw`: requires the owner's signature.
- **Invariant:** only the original owner can ever withdraw. A deposit never
  changes the datum or reduces the value.
- **Flaw:** `Deposit` does not compare the continuing datum.
- **Fix:** the continuing output keeps the datum, keeps every token, does not
  lose lovelace, and only one vault input is allowed per transaction.

## 2. Missing UTxO authentication: pausable release

- **Parameters:** `config_policy`, `config_name` (the NFT that marks the genuine
  config UTxO).
- **Datum:** `beneficiary` key hash. **Reference input datum:** `paused`.
- **Rule:** the beneficiary signs and the config says `paused = False`.
- **Invariant:** nothing is released while the genuine config is paused.
- **Flaw:** any reference input with a config-shaped datum is trusted.
- **Fix:** the reference input must hold the config NFT.
- **Assumption:** the NFT is minted once and held where only the administrator
  can change the datum. This lab does not implement that policy.

## 3. Double satisfaction: sale order

- **Datum:** `seller` key hash, `price` in lovelace.
- **Rule:** an output pays the seller at least `price`.
- **Invariant:** each spent order is paid for separately.
- **Flaw:** one payment output satisfies several orders.
- **Fix:** the payment carries, as inline datum, the reference of the order it
  pays, so no output can count twice.
- **Limit:** a tagged output can still satisfy a *different* protocol that does
  not check tags. This is the starting case for Attack Composition.

## 4. Unchecked inputs: allowance vault

- **Datum:** `spender` key hash, `limit` in lovelace.
- **Rule:** the spender signs, and the vault continues with the same datum,
  having lost at most `limit`.
- **Invariant:** one transaction removes at most `limit` from the vault address.
- **Flaw:** the rule is checked against the first input found at the script
  address, not the input being spent, and other inputs are not restricted.
- **Fix:** check the input being spent and allow only one vault input.
