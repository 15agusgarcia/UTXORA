// DELIBERATELY VULNERABLE. Test networks only. See spec/sentinel.md, case 2.

use aiken/collection/list
use cardano/assets.{AssetName, PolicyId}
use cardano/transaction.{
  InlineDatum, Input, OutputReference, Transaction, placeholder,
}
use sentinel/fixtures.{alice, config_input, config_name, config_policy, ref}
use sentinel/types.{ConfigDatum, ReleaseDatum}

validator missing_utxo_auth(_config_policy: PolicyId, _config_name: AssetName) {
  spend(
    datum: Option<ReleaseDatum>,
    _redeemer: Data,
    _own_ref: OutputReference,
    tx: Transaction,
  ) {
    expect Some(release) = datum
    // FLAW: whoever builds the transaction chooses which config is read.
    expect [config_utxo, ..] = tx.reference_inputs
    expect InlineDatum(raw) = config_utxo.output.datum
    expect config: ConfigDatum = raw
    !config.paused && list.has(tx.extra_signatories, release.beneficiary)
  }

  else(_) {
    fail
  }
}

fn release(config: Input) -> Bool {
  let datum = ReleaseDatum { beneficiary: alice }
  let tx = Transaction {
    ..placeholder,
    reference_inputs: [config],
    extra_signatories: [alice],
  }
  missing_utxo_auth.spend(
    config_policy,
    config_name,
    Some(datum),
    Void,
    ref(0),
    tx,
  )
}

test honest_release_is_accepted() {
  release(config_input(ConfigDatum { paused: False }, True))
}

test genuine_pause_is_respected() {
  !release(config_input(ConfigDatum { paused: True }, True))
}

test attack_uses_a_forged_config() {
  release(config_input(ConfigDatum { paused: False }, False))
}
