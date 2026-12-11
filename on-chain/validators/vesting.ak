// UTXORA pausable linear vesting: the contracts-library vesting rules, gated by
// the Settings pause flag. See spec/vesting.md.

use aiken/interval
use cardano/address.{VerificationKey, from_script}
use cardano/assets.{AssetName, PolicyId, from_lovelace}
use cardano/transaction.{
  InlineDatum, Input, Output, OutputReference, Transaction, find_input,
  placeholder,
}
use contracts_library/vesting/linear
use contracts_library/vesting/types.{
  Cancel, Claim, VestedAsset, VestingDatum, VestingRedeemer,
}
use helpers.{test_settings_policy, test_settings_token_name, with_settings}
use protocol_settings
use sentinel/fixtures.{alice, mallory, ref, script_hash}

validator pausable_vesting(
  settings_policy: PolicyId,
  settings_token_name: AssetName,
) {
  spend(
    datum: Option<VestingDatum>,
    redeemer: VestingRedeemer,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(vesting) = datum
    let settings = protocol_settings.read(
      tx,
      settings_policy,
      settings_token_name,
    )
    // The pause freezes claims and cancels alike.
    !settings.pause_protocol && when redeemer is {
      Claim -> {
        expect Some(own) = find_input(tx.inputs, own_ref)
        linear.validate_claim(vesting, own.output, tx)
      }
      Cancel -> linear.validate_cancel(vesting, tx)
    }
  }

  else(_) {
    fail
  }
}

// --------------------------------- TESTS --------------------------------------
// 100 ADA from alice (locker) to mallory (beneficiary), vesting from t=1000 to
// t=2000, recoverable after t=3000.

fn schedule() -> VestingDatum {
  VestingDatum {
    beneficiary: VerificationKey(mallory),
    locker: VerificationKey(alice),
    vesting: [VestedAsset { policy: "", name: "", total: 100_000_000 }],
    start_time: 1000,
    end_time: 2000,
    recovery_time: 3000,
  }
}

fn locked(datum: VestingDatum, lovelace: Int) -> Output {
  Output {
    address: from_script(script_hash),
    value: from_lovelace(lovelace),
    datum: InlineDatum(datum),
    reference_script: None,
  }
}

fn position(index: Int) -> Input {
  Input {
    output_reference: ref(index),
    output: locked(schedule(), 100_000_000),
  }
}

/// A claim at the schedule's midpoint, leaving `outputs` behind.
fn claim_tx(outputs: List<Output>) -> Transaction {
  Transaction {
    ..placeholder,
    inputs: [position(0)],
    outputs,
    validity_range: interval.after(1500),
    extra_signatories: [mallory],
  }
}

fn run(redeemer: VestingRedeemer, index: Int, tx: Transaction) -> Bool {
  pausable_vesting.spend(
    test_settings_policy,
    test_settings_token_name,
    Some(schedule()),
    redeemer,
    ref(index),
    tx,
  )
}

fn half_claim() -> Transaction {
  claim_tx([locked(schedule(), 50_000_000)])
}

test claim_of_the_vested_half_is_accepted() {
  run(Claim, 0, half_claim() |> with_settings(False))
}

test claim_while_paused_is_rejected() {
  !run(Claim, 0, half_claim() |> with_settings(True))
}

test claim_without_settings_fails() fail {
  run(Claim, 0, half_claim())
}

test claim_above_the_vested_amount_is_rejected() {
  !run(
    Claim,
    0,
    claim_tx([locked(schedule(), 49_999_999)]) |> with_settings(False),
  )
}

test claim_rewriting_the_schedule_is_rejected() {
  let rewritten = VestingDatum { ..schedule(), end_time: 1001 }
  !run(
    Claim,
    0,
    claim_tx([locked(rewritten, 50_000_000)]) |> with_settings(False),
  )
}

test one_remainder_for_two_positions_is_rejected() {
  let tx = Transaction { ..half_claim(), inputs: [position(0), position(1)] }
    |> with_settings(False)
  !run(Claim, 0, tx)
}

fn cancel_tx(from: Int) -> Transaction {
  Transaction {
    ..placeholder,
    inputs: [position(0)],
    validity_range: interval.after(from),
    extra_signatories: [alice],
  }
}

test cancel_after_recovery_is_accepted() {
  run(Cancel, 0, cancel_tx(3001) |> with_settings(False))
}

test cancel_before_recovery_is_rejected() {
  !run(Cancel, 0, cancel_tx(1500) |> with_settings(False))
}

test cancel_while_paused_is_rejected() {
  !run(Cancel, 0, cancel_tx(3001) |> with_settings(True))
}

test claim_with_forged_settings_fails() fail {
  let forged = from_lovelace(2_000_000)
  let genuine = half_claim() |> with_settings(False)
  expect [settings] = genuine.reference_inputs
  let tx =
    Transaction {
      ..genuine,
      reference_inputs: [
        Input {
          ..settings,
          output: Output { ..settings.output, value: forged },
        },
      ],
    }
  run(Claim, 0, tx)
}
