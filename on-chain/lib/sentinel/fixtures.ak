//// Test fixtures for the Sentinel lab validators.

use cardano/address.{from_script, from_verification_key}
use cardano/assets.{Assets, from_asset, from_lovelace}
use cardano/transaction.{
  Datum, InlineDatum, Input, NoDatum, Output, OutputReference,
}

pub const alice = #"a11ce000000000000000000000000000000000000000000000000000"

pub const mallory = #"ba0000000000000000000000000000000000000000000000000000ff"

pub const script_hash =
  #"5c000000000000000000000000000000000000000000000000000001"

pub const config_policy =
  #"cf000000000000000000000000000000000000000000000000000001"

pub const config_name = "CONFIG"

pub fn ref(index: Int) -> OutputReference {
  OutputReference {
    transaction_id: #"0000000000000000000000000000000000000000000000000000000000000000",
    output_index: index,
  }
}

pub fn script_output(value: Assets, datum: Datum) -> Output {
  Output {
    address: from_script(script_hash),
    value,
    datum,
    reference_script: None,
  }
}

pub fn script_input(index: Int, lovelace: Int, datum: Data) -> Input {
  Input {
    output_reference: ref(index),
    output: script_output(from_lovelace(lovelace), InlineDatum(datum)),
  }
}

pub fn wallet_output(key: ByteArray, lovelace: Int, datum: Datum) -> Output {
  Output {
    address: from_verification_key(key),
    value: from_lovelace(lovelace),
    datum,
    reference_script: None,
  }
}

pub fn config_input(paused: Data, authentic: Bool) -> Input {
  let value = if authentic {
    assets.merge(
      from_lovelace(2_000_000),
      from_asset(config_policy, config_name, 1),
    )
  } else {
    from_lovelace(2_000_000)
  }
  Input {
    output_reference: ref(99),
    output: Output {
      address: from_verification_key(mallory),
      value,
      datum: InlineDatum(paused),
      reference_script: None,
    },
  }
}

pub fn untagged() -> Datum {
  NoDatum
}
