// DELIBERATELY VULNERABLE. Test networks only. See spec/sentinel.md, case 1.

use aiken/collection/list
use cardano/assets.{from_lovelace, lovelace_of}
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
      Deposit ->
        // FLAW: the continuing datum is never compared.
        list.any(
          tx.outputs,
          fn(output) {
            output.address == own.output.address && lovelace_of(output.value) >= lovelace_of(
              own.output.value,
            )
          },
        )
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

test attack_rewrites_the_owner() {
  deposit(mallory)
}
