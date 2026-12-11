# UTXORA pausable vesting

The DeFi protocol of this project: linear vesting that an administrator can
freeze in an emergency. It composes two contracts-library components:

- **Linear vesting** (`contracts_library/vesting/linear`): schedule, claim and
  cancel rules. Its behaviour is specified upstream in `docs/vesting/spec.md`
  of contracts-library and is not repeated here.
- **Settings**: the `pause_protocol` flag, read from a reference input that is
  authenticated by the settings NFT.

The library is pre-release and not audited.

## Validator

`on-chain/validators/vesting.ak`, `pausable_vesting`.

- **Parameters:** `settings_policy`, `settings_token_name`.
- **Datum and redeemer:** the library's `VestingDatum` and `VestingRedeemer`.
- **Rule:** the Settings UTxO says `pause_protocol = False`, and the library's
  `validate_claim` or `validate_cancel` accepts the transaction.

## Actors and trust

- **Locker** locks funds; recovers what is left after `recovery_time`.
- **Beneficiary** claims what has vested.
- **Administrator** (owner of the Settings instance) pauses and unpauses.
  They cannot move funds, but they **can freeze them indefinitely**.

## Invariants

1. Nothing moves while the protocol is paused, neither `Claim` nor `Cancel`.
2. A forged Settings UTxO (without the NFT) is never accepted.
3. A claim never removes more than what has vested.
4. A claim never changes the datum of what stays locked.
5. Each spent vesting position keeps its own remainder.

## Why the pause also blocks Cancel

If only `Claim` were paused, an administrator colluding with the locker could
keep the pause on until `recovery_time` and let the locker cancel, taking funds
that had already vested to the beneficiary. Freezing both avoids that: the
beneficiary can still claim once unpaused. The locker may race that claim after
`recovery_time`; unpausing well before it removes the risk.
