//// Datum and redeemer types shared by the Sentinel lab validators.
//// See `spec/sentinel.md`.

use aiken/crypto.{VerificationKeyHash}

pub type VaultDatum {
  owner: VerificationKeyHash,
}

pub type VaultAction {
  Deposit
  Withdraw
}

pub type ReleaseDatum {
  beneficiary: VerificationKeyHash,
}

pub type ConfigDatum {
  paused: Bool,
}

pub type OrderDatum {
  seller: VerificationKeyHash,
  price: Int,
}

pub type AllowanceDatum {
  spender: VerificationKeyHash,
  limit: Int,
}
