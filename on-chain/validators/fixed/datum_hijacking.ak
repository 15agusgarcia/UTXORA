// Fixed version. See spec/sentinel.md, case 1.

use aiken/collection/list
use cardano/assets.{from_lovelace, lovelace_of, without_lovelace}
use cardano/transaction.{
  InlineDatum, OutputReference, Transaction, find_input, placeholder,
}
use sentinel/fixtures.{alice, mallory, ref, script_input, script_output}
use sentinel/types.{Deposit, VaultAction, VaultDatum, Withdraw}

validator datum_hijacking {
  spend(
    datum: Option<VaultDatum>,
    redeemer: VaultAction,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(vault) = datum
    expect Some(own) = find_input(tx.inputs, own_ref)
    when redeemer is {
      Withdraw -> list.has(tx.extra_signatories, vault.owner)
      Deposit -> {
        let vault_inputs = list.filter(
          tx.inputs,
          fn(input) {
            input.output.address.payment_credential == own.output.address.payment_credential
          },
        )
        list.length(vault_inputs) == 1 && list.any(
          tx.outputs,
          fn(output) {
            output.address == own.output.address && output.datum == own.output.datum && output.reference_script == None && lovelace_of(
              output.value,
            ) >= lovelace_of(own.output.value) && without_lovelace(output.value) == without_lovelace(
              own.output.value,
            )
          },
        )
      }
    }
  }

  else(_) {
    fail
  }
}

fn deposit(new_owner: ByteArray) -> Bool {
  let datum = VaultDatum { owner: alice }
  let tx = Transaction {
    ..placeholder,
    inputs: [script_input(0, 10_000_000, datum)],
    outputs: [
      script_output(
        from_lovelace(10_000_000),
        InlineDatum(VaultDatum { owner: new_owner }),
      ),
    ],
  }
  datum_hijacking.spend(Some(datum), Deposit, ref(0), tx)
}

test honest_deposit_is_accepted() {
  deposit(alice)
}

test attack_rewriting_the_owner_is_rejected() {
  !deposit(mallory)
}

test withdraw_without_owner_signature_is_rejected() {
  let datum = VaultDatum { owner: alice }
  let tx = Transaction {
    ..placeholder,
    inputs: [script_input(0, 10_000_000, datum)],
    extra_signatories: [mallory],
  }
  !datum_hijacking.spend(Some(datum), Withdraw, ref(0), tx)
}
