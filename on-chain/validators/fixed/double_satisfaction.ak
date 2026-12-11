// Fixed version. See spec/sentinel.md, case 3.

use aiken/collection/list
use cardano/address.{VerificationKey}
use cardano/assets.{lovelace_of}
use cardano/transaction.{InlineDatum, OutputReference, Transaction, placeholder}
use sentinel/fixtures.{alice, ref, script_input, untagged, wallet_output}
use sentinel/types.{OrderDatum}

validator double_satisfaction {
  spend(
    datum: Option<OrderDatum>,
    _redeemer: Data,
    own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(order) = datum
    let own_tag: Data = own_ref
    list.any(
      tx.outputs,
      fn(output) {
        output.address.payment_credential == VerificationKey(order.seller) && lovelace_of(
          output.value,
        ) >= order.price && output.datum == InlineDatum(own_tag)
      },
    )
  }

  else(_) {
    fail
  }
}

fn spend_both(tx: Transaction) -> Bool {
  let order = OrderDatum { seller: alice, price: 5_000_000 }
  double_satisfaction.spend(Some(order), Void, ref(0), tx) && double_satisfaction.spend(
    Some(order),
    Void,
    ref(1),
    tx,
  )
}

fn two_orders() -> Transaction {
  let order = OrderDatum { seller: alice, price: 5_000_000 }
  Transaction {
    ..placeholder,
    inputs: [
      script_input(0, 2_000_000, order),
      script_input(1, 2_000_000, order),
    ],
  }
}

test two_tagged_payments_are_accepted() {
  spend_both(
    Transaction {
      ..two_orders(),
      outputs: [
        wallet_output(alice, 5_000_000, InlineDatum(ref(0))),
        wallet_output(alice, 5_000_000, InlineDatum(ref(1))),
      ],
    },
  )
}

test attack_paying_once_for_two_orders_is_rejected() {
  !spend_both(
    Transaction {
      ..two_orders(),
      outputs: [wallet_output(alice, 5_000_000, InlineDatum(ref(0)))],
    },
  )
}

test untagged_payment_is_rejected() {
  !spend_both(
    Transaction {
      ..two_orders(),
      outputs: [wallet_output(alice, 10_000_000, untagged())],
    },
  )
}
