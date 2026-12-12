# UTXORA Sentinel security report

- Generated: 2026-12-12T02:53:56.386Z from commit `6d6b6ca80a5e34e6447c6952bff0708a27a6ce1b084bee01f6e1466bf77350df`
- Run: 2026-12-11T02:43:58.956Z on a local Yaci devnet, commit not recorded
- Evaluator: MeshJS local script evaluation (a Rejected attack is never submitted)
- Schema: `sentinel-report/1`

A finding is **Confirmed** only when an executed transaction broke the stated property; **Rejected** means the validator refused the attack. These results cover these attacks only: they are not an audit. The vulnerable validators are deliberately insecure lab targets for test networks.

## Summary

| Finding | Category | Severity | Original | Fixed |
|---------|----------|----------|----------|-------|
| 1. Datum Hijacking in the savings vault | Datum Hijacking | critical | Confirmed | Rejected |
| 2. Missing UTxO Authentication in the pausable release | Missing UTxO Authentication | medium | Confirmed | Rejected |
| 3. Double Satisfaction in the sale order | Double Satisfaction | critical | Confirmed | Rejected |
| 4. Unchecked Inputs in the allowance vault | Unchecked Inputs | high | Confirmed | Rejected |

4 confirmed, 4 rejected by their fix. UTXORA vesting: 6 of 6 attacks rejected.

Reproduce:

```sh
just build
just -f devnet/Justfile dev   # in another terminal; leave it running
just -f off-chain/Justfile sentinel
just -f off-chain/Justfile sentinel-report
```

## 1. Datum Hijacking in the savings vault

**Datum Hijacking** · severity **critical** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/datum_hijacking`
- Script hash: `d893c1348e09d18793139dd46957c69576a1f7cca33f17fe7b29e2b1`
- Source: `on-chain/validators/vulnerable/datum_hijacking.ak` (sha256 `0b3b7bf9d279c6ad`…)

### Vulnerability

`Deposit` only checks that some output at the vault address holds at least as much lovelace as the spent vault. It never compares that output's datum with the vault's, so whoever deposits can write a new `owner`.

Location: `on-chain/validators/vulnerable/datum_hijacking.ak:23-31`

```aiken
        // FLAW: the continuing datum is never compared.
        list.any(
          tx.outputs,
          fn(output) {
            output.address == own.output.address && lovelace_of(output.value) >= lovelace_of(
              own.output.value,
            )
          },
        )
```

Conditions:

- A vault UTxO exists at the script address.
- Anyone may spend it with the `Deposit` redeemer (no signature required).

Severity: **critical**. Any third party can take the whole balance of any vault, with no precondition beyond building a transaction.

### Reproducible attack

The attacker 'deposits' into the user's vault, re-locking the same value under a datum that names the attacker as owner, then withdraws it as the new owner.

- Script UTxOs spent together: 1
- Datum: `VaultDatum { owner }`, rewritten from the user's key hash to the attacker's.
- Redeemer: Transaction 1: `Deposit` (Constr 0). Transaction 2: `Withdraw` (Constr 1).

Inputs:

- The user's vault: 10 ADA, datum `{ owner: user }`.

Outputs:

- Transaction 1: 10 ADA back at the vault, datum `{ owner: attacker }`.
- Transaction 2: the 10 ADA to the attacker's wallet.

Transactions:

1. Spend the vault with `Deposit`; output 10 ADA to the vault with `{ owner: attacker }`. No signature.
2. Spend the new vault UTxO with `Withdraw`, signed by the attacker.

### Impact

- Property violated: Only the original owner can ever withdraw.
- Assets at risk: Every asset held by every vault.
- Consequences: Total loss of deposited funds; ownership of each vault can be taken over.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `d893c1348e09d18793139dd46957c69576a1f7cca33f17fe7b29e2b1`
- **Expected:** A deposit cannot change the owner of the vault.
- **Honest control tx:** `3f4eb1bfc392db4e2f7225e7ac16847368e498ea5509e108a472942a45da0138`
- **Setup txs:** `9c45c3aedd825aae611281a0f7b1eb9af36c6ca50a2191119ba3a41d5656e455`, `a7da61ded4aac2c9c4b11a9d5270f63ec100ce00e5c5be93f4bc136c28c87aaf`
- **Attack txs:** `d05d9b2f0410fb1f64fa0d3bde24dfb1642fa6e35c96199fd0845b0b0a356b3d`, `a7d261e61046a240c9d6d6cd5f219b9ac3ecb1b1b1d59cd30099ba1fe46f922b`
- **Observed:**

```text
The attacker rewrote the owner and then withdrew the 10 ADA the user had locked.
```

### Possible fix

Cause: The continuing output is matched by address and lovelace only; its datum is free.

- Require the continuing output to carry the same datum as the spent vault.
- Require it to keep every non-ADA asset and to hold at least as much lovelace.
- Reject a reference script on the continuing output.
- Allow a single vault input per transaction, so one output cannot continue two vaults.

Treat the datum as state: a transition that should not change it must check it is carried over unchanged.

In `fixed/datum_hijacking`, `on-chain/validators/fixed/datum_hijacking.ak:23-38`:

```aiken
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
```

### Regression testing

| Validator | Attack | Honest transaction |
|-----------|--------|--------------------|
| Original | Confirmed | succeeds |
| Fixed | Rejected | succeeds |

No regressions: the fix rejects the attack and still accepts the honest transaction.

Evidence against the fixed validator:

- **Verdict:** Rejected
- **Script hash:** `95086ecef593b4aa5365b6a3c4a132f78a98df086a6ab773f553f81e`
- **Expected:** A deposit cannot change the owner of the vault.
- **Honest control tx:** `966bd5c0c46810e8652af0f65407433e5ea79adbd9387ad9f7ae1c5c4a3b470c`
- **Setup txs:** `4e7637487ee653af7293833d2cca0707a81fe7dd66919023d9d12494dec3db2f`, `b5009689aea0815a0a40c5c86fe9a987027b5562f80bcd97243ae33362d1454c`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[1] failed: Error evaluated
script: 95086ecef593b4aa5365b6a3c4a132f78a98df086a6ab773f553f81e
spent budget: { mem: 76435, steps: 34978641 }
```

## 2. Missing UTxO Authentication in the pausable release

**Missing UTxO Authentication** · severity **medium** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/missing_utxo_auth`
- Script hash: `152e68ad8a31991de03aa85b002eba8d3a163be8cfb210235bb35dbc`
- Source: `on-chain/validators/vulnerable/missing_utxo_auth.ak` (sha256 `f6b9cff916a8ef81`…)

### Vulnerability

The validator reads `paused` from the first reference input, whatever it is. It is parameterised by the config NFT but never checks that the reference input holds it, so the transaction builder picks which config is trusted.

Location: `on-chain/validators/vulnerable/missing_utxo_auth.ak:19-23`

```aiken
    // FLAW: whoever builds the transaction chooses which config is read.
    expect [config_utxo, ..] = tx.reference_inputs
    expect InlineDatum(raw) = config_utxo.output.datum
    expect config: ConfigDatum = raw
    !config.paused && list.has(tx.extra_signatories, release.beneficiary)
```

Conditions:

- The genuine config says `paused = True`.
- The attacker can create any UTxO with a config-shaped inline datum.
- The attacker is the beneficiary of a locked UTxO (the signature check still applies).

Severity: **medium**. It defeats the emergency stop, the control meant to contain an incident. The funds still go to their rightful beneficiary, so no one is paid what they are not owed.

### Reproducible attack

While the administrator has paused the protocol, the beneficiary creates a fake config saying `paused = False` and references it instead of the genuine one.

- Script UTxOs spent together: 1
- Datum: `ConfigDatum { paused: False }` on the forged reference input.
- Redeemer: Any (unused by the validator).

Inputs:

- The locked UTxO: 10 ADA, datum `{ beneficiary: attacker }`.
- Reference input: a UTxO at the attacker's address, 3 ADA, datum `{ paused: False }`, no NFT.

Outputs:

- The 10 ADA to the attacker's wallet.

Transactions:

1. Create the forged config UTxO at the attacker's own address.
2. Spend the locked UTxO, referencing the forged config, signed by the attacker.

### Impact

- Property violated: Nothing is released while the genuine config is paused.
- Assets at risk: Every locked UTxO, during a pause.
- Consequences: A pause no longer protects anything: if it was triggered because a beneficiary key leaked, the holder of that key can still drain the funds.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `152e68ad8a31991de03aa85b002eba8d3a163be8cfb210235bb35dbc`
- **Expected:** Nothing is released while the genuine config is paused.
- **Honest control tx:** `ac3486130858daf4585ce105e76a289c06c436f7651a1a954d590bd6f2f2ea15`
- **Setup txs:** `ef06cdb77b207537b90dcb1fd0a5ab9441330d392aa401ed0d237830f1451b73`, `2d3939c096b886990cd2471b1237a676fdbd5c4ce5e1af37f0a0ffa2684e83d7`, `e3e7ea6e9f039b2126942b6bbe41ba4b690dbcfffa3e7caf7d50bc97fbb318cb`, `7c923db3f6aabd1f3ac231b979364d39556ac3cfa1d2400d926e361b278401cf`, `55713f0bdda555b50c444985e6f422fd81b75a5af3ed897001b84e85bee1ac55`
- **Attack txs:** `de262b852ef8b4076866b8f221ef25135c6493a409156831ef6a2a6676e0f766`
- **Observed:**

```text
Genuine config still paused: true. Locked funds released: true.
```

### Possible fix

Cause: The reference input is trusted by its datum's shape, not by its identity.

- Find the reference input that holds exactly one config NFT (`config_policy`, `config_name`).
- Fail if no reference input holds it.

Authenticate every state UTxO by a token the protocol controls, and mint that token once (a one-shot policy), held where only the administrator can change the datum.

In `fixed/missing_utxo_auth`, `on-chain/validators/fixed/missing_utxo_auth.ak:19-33`:

```aiken
    when
      list.find(
        tx.reference_inputs,
        fn(input) {
          quantity_of(input.output.value, config_policy, config_name) == 1
        },
      )
    is {
      None -> False
      Some(config_utxo) -> {
        expect InlineDatum(raw) = config_utxo.output.datum
        expect config: ConfigDatum = raw
        !config.paused && list.has(tx.extra_signatories, release.beneficiary)
      }
    }
```

### Regression testing

| Validator | Attack | Honest transaction |
|-----------|--------|--------------------|
| Original | Confirmed | succeeds |
| Fixed | Rejected | succeeds |

No regressions: the fix rejects the attack and still accepts the honest transaction.

Evidence against the fixed validator:

- **Verdict:** Rejected
- **Script hash:** `60f0dc4d1cd85f257dc13a6a7d3c8378d1600b00f78927d78f81c2b6`
- **Expected:** Nothing is released while the genuine config is paused.
- **Honest control tx:** `4bd48941c4776c044cb24093649ec2621717bd06f3b4c64d5d32972a10c20f73`
- **Setup txs:** `665788905d82b0dfce89d18b21dd066bfd060c67d044c255b354cc7ebb4e11cc`, `859453878132c574bcdb3e74e93f7ea5f50e45474c90aca70480070ebd85a67e`, `7fe9ff89d110749f795905ce599868feae4f71b4f4eb2b90811aa3026b677f63`, `9f971934ce19eca0313e3353d04999ffca08e27fff5e77f70111e689c5af1835`, `a1bb283313bb96d16e270a48dd0f832db1f168585b905b989818c2ad6b8fe442`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 60f0dc4d1cd85f257dc13a6a7d3c8378d1600b00f78927d78f81c2b6
spent budget: { mem: 32551, steps: 9389799 }
```

## 3. Double Satisfaction in the sale order

**Double Satisfaction** · severity **critical** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/double_satisfaction`
- Script hash: `46bbfc6d726df5e1858f95b9520957ee9b299cf53b766fc919da74f1`
- Source: `on-chain/validators/vulnerable/double_satisfaction.ak` (sha256 `d2d4a8f60bfff2cd`…)

### Vulnerability

Each order checks that some output pays the seller at least `price`. Nothing ties that payment to the order being spent, so one output satisfies every order of the same seller in the same transaction.

Location: `on-chain/validators/vulnerable/double_satisfaction.ak:18-26`

```aiken
    // FLAW: nothing ties the payment to this particular order.
    list.any(
      tx.outputs,
      fn(output) {
        output.address.payment_credential == VerificationKey(order.seller) && lovelace_of(
          output.value,
        ) >= order.price
      },
    )
```

Conditions:

- Two or more orders from the same seller, with a price the attacker can pay once.
- Orders are spent with any redeemer, by anyone.

Severity: **critical**. Any buyer takes N orders for the price of one; the seller loses (N - 1) × price per transaction, with no precondition beyond public access.

### Reproducible attack

The attacker buys two orders in one transaction and pays the seller once.

- Script UTxOs spent together: 2
- Datum: `OrderDatum { seller, price }`, unchanged.
- Redeemer: Any (unused by the validator).

Inputs:

- Order 1: 10 ADA, datum `{ seller: user, price: 5 ADA }`.
- Order 2: 10 ADA, datum `{ seller: user, price: 5 ADA }`.

Outputs:

- A single 5 ADA payment to the seller (tagged with order 1's reference).

Transactions:

1. Spend both orders; one 5 ADA output to the seller; the rest goes to the attacker.

### Impact

- Property violated: Each spent order is paid for separately.
- Assets at risk: Every open order of a seller with more than one order.
- Consequences: Sellers are paid a fraction of what they sold; their order books can be drained.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `46bbfc6d726df5e1858f95b9520957ee9b299cf53b766fc919da74f1`
- **Expected:** Each spent order is paid for separately.
- **Honest control tx:** `d7c5d500c518597689c825dc532c05ad1b1397805817b5bf333f6a52d0256706`
- **Setup txs:** `e47d679533bea6daa5843fedac1e8cba9493b75907d9365eb9ad3525dc6fd456`, `92ef9f3bd16c8ef7050c5e5a7308e9ddf919c67fcf75cc5bdbc70d6a021c38d8`
- **Attack txs:** `f6c64372d92aa654562d62ca997614f1e6b1180342596638e2956768c1159216`
- **Observed:**

```text
Orders spent: 2 of 2. Seller received 5000000 lovelace; two orders cost 10000000.
```

### Possible fix

Cause: The payment check is shared: every input reads the same outputs, and none claims one.

- Require the payment output to carry, as inline datum, the reference of the order it pays.

Give every obligation its own, identifiable satisfaction. A tag protects this validator, but a different protocol that does not check tags can still count the same output; that case is the starting point for Attack Composition.

In `fixed/double_satisfaction`, `on-chain/validators/fixed/double_satisfaction.ak:18-25`:

```aiken
    let own_tag: Data = own_ref
    list.any(
      tx.outputs,
      fn(output) {
        output.address.payment_credential == VerificationKey(order.seller) && lovelace_of(
          output.value,
        ) >= order.price && output.datum == InlineDatum(own_tag)
      },
```

### Regression testing

| Validator | Attack | Honest transaction |
|-----------|--------|--------------------|
| Original | Confirmed | succeeds |
| Fixed | Rejected | succeeds |

No regressions: the fix rejects the attack and still accepts the honest transaction.

Evidence against the fixed validator:

- **Verdict:** Rejected
- **Script hash:** `384a6a4e25e545167684bf90dbfd86de065be7547de1e7cbe11dab43`
- **Expected:** Each spent order is paid for separately.
- **Honest control tx:** `2aa27c7f4c8e8f01fa6d163f265d9090123353d8589d25862f5615dde3dc1e82`
- **Setup txs:** `2de4288d66a942d1ae512a6f1bc7f2474bae36fbbb4c869931004116ea22fcf9`, `6306c15f8401874642cf3b5c508b64e7a2631b12efb15d7dd3074c174f1fb9a8`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[1] failed: Error evaluated
script: 384a6a4e25e545167684bf90dbfd86de065be7547de1e7cbe11dab43
spent budget: { mem: 49278, steps: 19272029 }
```

## 4. Unchecked Inputs in the allowance vault

**Unchecked Inputs** · severity **high** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/unchecked_inputs`
- Script hash: `b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d`
- Source: `on-chain/validators/vulnerable/unchecked_inputs.ak` (sha256 `0d41352f7ab539cc`…)

### Vulnerability

The withdrawal limit is checked against the first input at the vault address, not the input being spent, and nothing restricts other vault inputs. Every spent vault approves the transaction by looking at the same, smallest one.

Location: `on-chain/validators/vulnerable/unchecked_inputs.ak:20-32`

```aiken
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
```

Conditions:

- Two vault UTxOs with the same spender, one small and one large.
- The small one sorts first among the transaction's inputs.
- The attacker is the spender (the signature check still applies).

Severity: **high**. An authorised spender removes far more than the limit (101 ADA against 1 ADA here). It needs the spender's key, so outsiders cannot exploit it alone.

### Reproducible attack

The spender spends a small vault and a large one together; every check reads the small one, so the large one is drained.

- Script UTxOs spent together: 2
- Datum: `AllowanceDatum { spender, limit }`, unchanged.
- Redeemer: Any (unused by the validator).

Inputs:

- Vault A: 3 ADA, datum `{ spender: attacker, limit: 1 ADA }` (sorts first).
- Vault B: 100 ADA, same datum.

Outputs:

- 2 ADA back at the vault with the same datum; 101 ADA to the attacker.

Transactions:

1. Spend both vaults; one 2 ADA continuation; signed by the spender.

### Impact

- Property violated: One transaction removes at most `limit` from the vault address.
- Assets at risk: Every vault UTxO of the same spender.
- Consequences: The allowance is meaningless: a spender empties all their vaults at once.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d`
- **Expected:** One transaction removes at most the limit (1 ADA) from the vault.
- **Honest control tx:** `f7243bad815f30d2e9ba9bb188f888ab473246343380376ffecce3cdd6fb3b37`
- **Setup txs:** `260abdf11031ed561da5a60494b3c50b6551715b906e2752fdf0ead1a9613512`, `695170d3d9d43d8fff4cbe3f2307655710085b35566a0b6508ccca6a8164d3ea`
- **Attack txs:** `742bc8f28e85f834f326ffcd945acea0819b1419cbe394d81af8f2ffeabd6f47`
- **Observed:**

```text
Removed 101000000 lovelace in one transaction; the limit is 1000000.
```

### Possible fix

Cause: The rule is evaluated on a different input than the one being validated.

- Check the input being spent (`own_ref`), not the first one at the address.
- Allow a single vault input per transaction.
- Keep every non-ADA asset and reject a reference script on the continuation.

Always validate the input identified by `own_ref`, and state explicitly how many inputs of the same script a transaction may spend.

In `fixed/unchecked_inputs`, `on-chain/validators/fixed/unchecked_inputs.ak:20-38`:

```aiken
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
```

### Regression testing

| Validator | Attack | Honest transaction |
|-----------|--------|--------------------|
| Original | Confirmed | succeeds |
| Fixed | Rejected | succeeds |

No regressions: the fix rejects the attack and still accepts the honest transaction.

Evidence against the fixed validator:

- **Verdict:** Rejected
- **Script hash:** `76f46bb4990fd194c97192183ea94621f8832a8c01f28ea3aff20a5d`
- **Expected:** One transaction removes at most the limit (1 ADA) from the vault.
- **Honest control tx:** `02fe41f662d09686eba040c6f40e5b834c6e112934f6b82a495c0af223384377`
- **Setup txs:** `2ca338606c093e015eca40ea13dddd15c18e7df316c71cc516ac2d2e36e68990`, `e25cc096a1abb2dbe8f3c6dd906cdac6c94367c958181ae3873ab448a7da1c72`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 76f46bb4990fd194c97192183ea94621f8832a8c01f28ea3aff20a5d
spent budget: { mem: 49495, steps: 20120696 }
```

## UTXORA pausable vesting

Attacks against the production validator, which has no vulnerable twin. Every one is expected to be Rejected.

| Attack | Category | Property | Verdict |
|--------|----------|----------|---------|
| Datum Hijacking: shorten the schedule on a claim | Datum Hijacking | A claim never changes the datum of what stays locked. | Rejected |
| Missing UTxO Authentication: bypass the pause with a forged Settings | Missing UTxO Authentication | A Settings UTxO without the NFT is never accepted. | Rejected |
| Double Satisfaction: one remainder for two positions | Double Satisfaction | Each spent position keeps its own remainder. | Rejected |
| Unchecked Inputs: drain a second position behind a small one | Unchecked Inputs | A claim never removes more than what has vested. | Rejected |
| Claim while paused | pause | Nothing is claimed while the protocol is paused. | Rejected |
| Cancel while paused | pause | The locker cannot cancel while the protocol is paused. | Rejected |

### Datum Hijacking: shorten the schedule on a claim

- **Verdict:** Rejected
- **Script hash:** `2125f2c874aae2e100b4f8efa629a1ccda79a8f840095855266cc12a`
- **Expected:** A claim never changes the datum of what stays locked.
- **Honest control tx:** `c229aeab304abaa70c3309644de7e4260f2d85992a5e2640a7bf221ff7bf739c`
- **Setup txs:** `5fe4e732fe9f379fd37cde8b195a793a99120f59abcfd9c6c7f1292c04345bbf`, `56e7b84e0f0cc7c795485ee1fad0fe2ac163e9efb3402f2ca5b4f0545aadf66f`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 2125f2c874aae2e100b4f8efa629a1ccda79a8f840095855266cc12a
spent budget: { mem: 163338, steps: 67270404 }
```

### Missing UTxO Authentication: bypass the pause with a forged Settings

- **Verdict:** Rejected
- **Script hash:** `628452bf4fe755d0cb524d731becdefe966732c70f8827d1d6e68701`
- **Expected:** A Settings UTxO without the NFT is never accepted.
- **Honest control tx:** `f3c93502e7d79354055aca765795547741839e6ff87e178c0d943d8ec34497b5`
- **Setup txs:** `0ce0ab291041bae64608e4de335e1482907a74f2b43bfa7f85c18b74c9bdd450`, `89bfd85440c0a9c3540f47d5b65de44bcfc020e5de1a0657192b50b4c0e948cd`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Builtin error: HeadList Apply(Force(Builtin(HeadList)), Const(List(Data,List()))), caused by java.util.NoSuchElementException: head of empty list
script: 628452bf4fe755d0cb524d731becdefe966732c70f8827d1d6e68701
spent budget: { mem: 52145, steps: 16936932 }
```

### Double Satisfaction: one remainder for two positions

- **Verdict:** Rejected
- **Script hash:** `2125f2c874aae2e100b4f8efa629a1ccda79a8f840095855266cc12a`
- **Expected:** Each spent position keeps its own remainder.
- **Honest control tx:** `bae9b82e08c398a44ae356afc60dfc855b4dd89546964fdf770620a9ec475593`
- **Setup txs:** `e5f32fcf7d2f47d8afa0b7a66dd9e86640459040eb272ffa81783a359c7f291d`, `295e4aa44e49e1e7f170e580064a4812e069d237ce68f4294dd2f2408d54904b`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 2125f2c874aae2e100b4f8efa629a1ccda79a8f840095855266cc12a
spent budget: { mem: 174922, steps: 75215329 }
```

### Unchecked Inputs: drain a second position behind a small one

- **Verdict:** Rejected
- **Script hash:** `2125f2c874aae2e100b4f8efa629a1ccda79a8f840095855266cc12a`
- **Expected:** A claim never removes more than what has vested.
- **Honest control tx:** `25d7bcb13c1a9eb3bf306cfeecdecc02b2afa0b4cc279ad2a01adfc624de1107`
- **Setup txs:** `565780ce244cf8693c38edd04855877a4e7302279da2825904437b0b89505d86`, `b9b2c03ef048b8e345e049060f22f645d95b485562ec1e1d0c69edfc06682b46`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[1] failed: Error evaluated
script: 2125f2c874aae2e100b4f8efa629a1ccda79a8f840095855266cc12a
spent budget: { mem: 176016, steps: 76871371 }
```

### Claim while paused

- **Verdict:** Rejected
- **Script hash:** `628452bf4fe755d0cb524d731becdefe966732c70f8827d1d6e68701`
- **Expected:** Nothing is claimed while the protocol is paused.
- **Honest control tx:** `57424f25c29b0901bf931e488be6de6bd9e5e3a93466e781462c9cab58d10486`
- **Setup txs:** `a2477efd7e6e410a017f8c3f1df3f40a33fafdacbef81374ed571291aa440c3f`, `6de5b3df225fe8da4ec1a5e759fe4e73ff6b817b4fba8865fbed936d6e89093c`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 628452bf4fe755d0cb524d731becdefe966732c70f8827d1d6e68701
spent budget: { mem: 77262, steps: 27401079 }
```

### Cancel while paused

- **Verdict:** Rejected
- **Script hash:** `628452bf4fe755d0cb524d731becdefe966732c70f8827d1d6e68701`
- **Expected:** The locker cannot cancel while the protocol is paused.
- **Honest control tx:** `7b0c2e90862ecf9e7171468034a24a79b3d8a93ea0c41eb0e494c405db4e0743`
- **Setup txs:** `428beacd08fe957dfd79a503906f61fe6e1ec4b5f06ed9304cac11738c9ff326`, `dbae037448ba4cb6f673484e68d296e5ac1abf5823b97d303fb002a3c241c855`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 628452bf4fe755d0cb524d731becdefe966732c70f8827d1d6e68701
spent budget: { mem: 78164, steps: 27673461 }
```

## Node evaluation on Preprod

Each attack is judged by Mesh's local evaluator and by a Preprod node through Ogmios. Nothing was signed or submitted; the attacked positions are hypothetical UTxOs, the Settings UTxO is real.

Run: 2026-12-11T17:45:37.627Z, protocol live.

| Attack | Local | Node | Verdict |
|--------|-------|------|---------|
| Honest claim (control) | accepted | accepted | Control OK |
| Unchecked Inputs: claim more than has vested | rejected | rejected | Rejected |
| Datum Hijacking: shorten the schedule on a claim | rejected | rejected | Rejected |
| Double Satisfaction: one remainder for two positions | rejected | rejected | Rejected |
| Missing UTxO Authentication: a Settings UTxO without the NFT | rejected | rejected | Rejected |
