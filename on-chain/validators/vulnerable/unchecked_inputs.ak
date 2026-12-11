// DELIBERATELY VULNERABLE. Test networks only. See spec/sentinel.md, case 4.

use aiken/collection/list
use cardano/assets.{from_lovelace, lovelace_of}
use cardano/transaction.{
  InlineDatum, Input, OutputReference, Transaction, find_input, placeholder,
}
use sentinel/fixtures.{alice, ref, script_input, script_output}
use sentinel/types.{AllowanceDatum}

validator unchecked_inputs {
  spend(
    datum: Option<AllowanceDatum>,
    _redeemer: Data,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(allowance) = datum
    expect Some(own) = find_input(tx.inputs, own_ref)
    // FLAW: this is the first vault input, not necessarily the one being spent.
    expect Some(checked) = list.find(
      tx.inputs,
      fn(input) { input.output.address == own.output.address },
    )
    list.has(tx.extra_signatories, allowance.spender) && list.any(
      tx.outputs,
      fn(output) {
        output.address == checked.output.address && output.datum == checked.output.datum && lovelace_of(
          output.value,
        ) >= lovelace_of(checked.output.value) - allowance.limit
      },
    )
  }

  else(_) {
    fail
  }
}

fn withdraw(inputs: List<Input>, index: Int, remaining: Int) -> Bool {
  let datum = AllowanceDatum { spender: alice, limit: 1_000_000 }
  let tx = Transaction {
    ..placeholder,
    inputs,
    outputs: [script_output(from_lovelace(remaining), InlineDatum(datum))],
    extra_signatories: [alice],
  }
  unchecked_inputs.spend(Some(datum), Void, ref(index), tx)
}

fn vault(index: Int, lovelace: Int) -> Input {
  script_input(
    index,
    lovelace,
    AllowanceDatum { spender: alice, limit: 1_000_000 },
  )
}

test withdrawal_within_limit_is_accepted() {
  withdraw([vault(0, 10_000_000)], 0, 9_000_000)
}

test single_input_over_limit_is_rejected() {
  !withdraw([vault(0, 10_000_000)], 0, 8_000_000)
}

test attack_drains_a_second_input() {
  let inputs = [vault(0, 2_000_000), vault(1, 100_000_000)]
  withdraw(inputs, 0, 1_000_000) && withdraw(inputs, 1, 1_000_000)
}
