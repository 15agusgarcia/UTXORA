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

## Verification on Preprod

Invariant 1 (the `Claim` case) was checked against the validator itself, not
the frontend, with `just -f off-chain/Justfile paused-claim <beneficiary>`. The
script builds the beneficiary's honest claim and evaluates it, without signing
or submitting it. Instance: vesting script hash
`1368ee61c9446a444b78a282ad1ed8959b99988ff5962f97ac13eb04`, Settings policy
`23326edceb0eeb50e4405b6c8fdabcf4de5368121ea2c966b767d29c` (`off-chain/settings.json`).

On 2026-12-11, with the same position,
`1b0b3a541409d992a5d05666153619958bc2f234dc490c441fc2b0ee5eeaeba8#0`:

| Protocol | Result |
|----------|--------|
| Live (control) | The claim evaluates successfully. |
| Paused | `PASS`: the claim fails evaluation in script `1368ee61…`, the vesting validator. |

The pause was proposed in tx
`e93539b7552bc9ed66d5350a9b479320fc4d414ccb01dd098bff5ccd9af1b5a3` and applied in
tx `ee7cbf5879aa1f9c0e2bb6384dd9e35058ffeae1342b8fbe9c9a479ab98fc726`.

After unpausing, the same claim evaluated successfully again, and the
position was then claimed in full.

Invariant 1 for `Cancel` was checked the same way, the same day, with
`just -f off-chain/Justfile paused-cancel <locker>`. The position
`e0cc065399f6ce14ae679a3bc7e14437889e1adcde039ab7052ed6a1f7952a0d#0` was locked
with a 1-minute vesting and a 1-minute recovery delay, so it was past its
`recovery_time` when tested:

| Protocol | Result |
|----------|--------|
| Live (control) | The cancel evaluates successfully. |
| Paused | `PASS`: the cancel fails evaluation in script `1368ee61…`, the vesting validator. |

That pause was applied in tx
`9601801f6f3fdc31bfb01f3ea5b788de881c828637ad35850d3cdd583f2cfa4b`.

## Pre-Transaction Security Gate

`off-chain/src/gate.ts`. Before the wallet is asked to sign a lock, claim or
cancel, the app runs the Gate. It checks the transaction against the
invariants above **before** the validator ever sees it, and it reads the
transaction **decoded from its bytes** (`TxBuilder.fromCbor`), not the parts
the app meant to build, so a tampered builder or wallet is caught too. A
transaction with a failed check is never sent to the wallet.

| Check | Invariant | Blocks |
|---|---|---|
| Protocol state, read again just before signing | 1 | a claim or cancel while paused (a lock only warns: the funds would stay frozen) |
| The Settings reference input holds this deployment's NFT | 2 | a forged Settings |
| Exactly the chosen position is spent | 5 | several positions sharing one remainder |
| No more than what has vested leaves | 3 | a remainder under `requiredRemainder` at the validity start |
| The remainder's datum is the spent datum, byte for byte | 4 | a rewritten beneficiary, locker or schedule |
| The lock is what was asked for | | another datum, or less than the datum's total |
| Signed by the beneficiary (claim) or locker (cancel) | | |
| Funds go only to the wallet and the script | | an output to a third party |
| The wallet's balance changes as expected | | any difference from the expected net flow |
| Fee | | (warns above 3 ADA) |
| Evaluated by a Preprod node (Ogmios via Demeter) | | a script failure; an unreachable node only warns |

The Gate is a second line of defence. The validator still enforces every rule,
and a transaction the Gate passes can still fail on chain.

Checked 2026-12-11:

- **Unit tests:** 13 tests on hand-made transactions. Honest claim, cancel and
  lock pass; each of the attacks above is blocked.
- **Preprod:** with `just -f off-chain/Justfile gate-check <address> [--tamper
  beneficiary|amount|recipient]`, which builds a real lock and never signs or
  submits it. The honest lock was allowed. All three tampered ones were
  blocked: another beneficiary in the datum; 2 ADA locked instead of 5; an
  extra 3 ADA output to a stranger.
- **Not yet run on Preprod:** the claim and cancel paths. `gate-check
  <address> --claim|--cancel [txHash#index]` (added in f7f97da, with `--tamper
  recipient`) checks them on an open position of `<address>`, but none is open
  now, and opening one needs a signature from the app. A cancel is only honest
  after the position's recovery time. The node-evaluation path is covered by
  the lock checks above.
