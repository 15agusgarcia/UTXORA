// Fixed version. See spec/sentinel.md, case 4.

use aiken/collection/list
use cardano/assets.{from_lovelace, lovelace_of, without_lovelace}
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
    let vault_inputs = list.filter(
      tx.inputs,
      fn(input) {
        input.output.address.payment_credential == own.output.address.payment_credential
      },
    )
    list.length(vault_inputs) == 1 && list.has(
      tx.extra_signatories,
      allowance.spender,
    ) && list.any(
      tx.outputs,
      fn(output) {
        output.address == own.output.address && output.datum == own.output.datum && output.reference_script == None && lovelace_of(
          output.value,
        ) >= lovelace_of(own.output.value) - allowance.limit && without_lovelace(
          output.value,
        ) == without_lovelace(own.output.value)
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

test attack_draining_a_second_input_is_rejected() {
  let inputs = [vault(0, 2_000_000), vault(1, 100_000_000)]
  !withdraw(inputs, 0, 1_000_000)
}
