// DELIBERATELY VULNERABLE. Test networks only. See spec/sentinel.md, case 3.

use aiken/collection/list
use cardano/address.{VerificationKey}
use cardano/assets.{lovelace_of}
use cardano/transaction.{OutputReference, Transaction, placeholder}
use sentinel/fixtures.{alice, ref, script_input, untagged, wallet_output}
use sentinel/types.{OrderDatum}

validator double_satisfaction {
  spend(
    datum: Option<OrderDatum>,
    _redeemer: Data,
    _own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(order) = datum
    // FLAW: nothing ties the payment to this particular order.
    list.any(
      tx.outputs,
      fn(output) {
        output.address.payment_credential == VerificationKey(order.seller) && lovelace_of(
          output.value,
        ) >= order.price
      },
    )
  }

  else(_) {
    fail
  }
}

fn buy_two_orders(paid: Int) -> Bool {
  let order = OrderDatum { seller: alice, price: 5_000_000 }
  let tx = Transaction {
    ..placeholder,
    inputs: [
      script_input(0, 2_000_000, order),
      script_input(1, 2_000_000, order),
    ],
    outputs: [wallet_output(alice, paid, untagged())],
  }
  double_satisfaction.spend(Some(order), Void, ref(0), tx) && double_satisfaction.spend(
    Some(order),
    Void,
    ref(1),
    tx,
  )
}

test underpayment_is_rejected() {
  !buy_two_orders(4_000_000)
}

test attack_pays_once_for_two_orders() {
  buy_two_orders(5_000_000)
}
