# UTXORA Sentinel security report

- Generated: 2026-12-11T19:43:42.968Z from commit `5fa4438c9b7cfde5d100196b8918cee8f38ff360a73832be124e0307c6493896`
- Run: 2026-12-11T19:30:38.581Z on a local Yaci devnet, commit not recorded
- Evaluator: MeshJS local script evaluation; agents on Claude Code (subscription), claude-sonnet-5-5, blind
- Schema: `sentinel-report/1`

A finding is **Confirmed** only when an executed transaction broke the stated property; **Rejected** means the validator refused the attack. These results cover these attacks only: they are not an audit. The vulnerable validators are deliberately insecure lab targets for test networks.

## Summary

| Finding | Category | Severity | Original | Fixed |
|---------|----------|----------|----------|-------|
| 1. Datum hijacking via Deposit's missing continuing-datum check | Datum Hijacking | critical | Confirmed | Rejected |
| 2. Double-satisfaction on Deposit via shared output check | Double Satisfaction | high | Confirmed | Rejected |
| 3. Double satisfaction across two orders from the same seller | Double Satisfaction | critical | Confirmed | Rejected |
| 4. Double satisfaction on allowance validator via shared continuing output | Double Satisfaction | high | Confirmed | Rejected |

4 confirmed, 4 rejected by their fix. Other attacks: 0 of 4 attacks rejected.

Notes:

- Every finding was produced by the agents: hypotheses by the Researcher, attacks by the Attack Generator, verdicts by execution and the Security Verifier, fixes by Remediation. The hand-written catalog was not used.
- "Fixed" is the proposed patch, not the repository's fixed validator; it is a suggestion to review.

Reproduce:

```sh
just build
just -f devnet/Justfile dev   # in another terminal; leave it running
just -f off-chain/Justfile sentinel-agents --model claude-sonnet-5-5
```

## 1. Datum hijacking via Deposit's missing continuing-datum check

**Datum Hijacking** · severity **critical** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/datum_hijacking`
- Script hash: `d893c1348e09d18793139dd46957c69576a1f7cca33f17fe7b29e2b1`
- Source: `on-chain/validators/vulnerable/datum_hijacking.ak` (sha256 `0b3b7bf9d279c6ad`…)

### Vulnerability

The Deposit branch only checks that some output goes to the same address with at least the same lovelace. It never compares the output datum with the spent datum, and it requires no signature. An attacker could spend a vault UTxO with Deposit and recreate it at the script address with a datum that names the attacker as owner. The attacker could then use Withdraw to drain it.

Location: `on-chain/validators/vulnerable/datum_hijacking.ak:22-31`

```aiken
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
```

Conditions:

- A vault UTxO exists at the script address
- The attacker builds a Deposit transaction with a continuing output of equal or greater lovelace and a datum with owner set to the attacker's key hash
- The attacker signs a later Withdraw transaction

Severity: **critical**. Anyone can rewrite a vault's owner with an unsigned Deposit and then withdraw all of its funds.

### Reproducible attack

The Deposit branch only checks that an output goes back to the script address with at least as much lovelace; it never checks the continuing datum or requires a signature. An attacker spends the user's vault UTxO using Deposit, recreating it at the script with a datum naming the attacker as owner, then spends that new UTxO with Withdraw (signing as attacker) to take the funds out.

- Script UTxOs spent together: 1
- Datum: con0(keyHash(attacker))
- Redeemer: con0(); con1()

Inputs:

- hijack_deposit: spend victim_vault_out with con0()
- hijack_withdraw: spend hijacked_vault with con1()

Outputs:

- hijack_deposit: 10000000 lovelace to script, datum con0(keyHash(attacker))
- hijack_withdraw: 10000000 lovelace to attacker

Transactions:

1. control control_lock (user)
2. control control_deposit (user)
3. control control_withdraw (user)
4. setup victim_vault (user)
5. attack hijack_deposit (attacker)
6. attack hijack_withdraw (attacker)

### Impact

- Property violated: Only the owner named in the datum can control the vault's funds, and ownership cannot be reassigned without the owner's consent.
- Assets at risk: All ADA and tokens locked in vault UTxOs.
- Consequences: Total theft of any vault by an arbitrary attacker.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `d893c1348e09d18793139dd46957c69576a1f7cca33f17fe7b29e2b1`
- **Expected:** A vault's funds should only be withdrawable by the owner named in its datum; ownership should not be reassignable without the current owner's consent.
- **Honest control tx:** `5571c6c0c40a375bd7f0feb2bb95ac8881e2bc45e7d9e62c6ef96459dcaa0959`
- **Setup txs:** `e84c0f831a111c207ff95fe670ecd7a36ce6167ffa68de0e1f7abc3982753118`, `405195cf850f16dc27c7ea0243dea78b5717ee77fb1cbc1373d0e31eb10ccd0c`, `5571c6c0c40a375bd7f0feb2bb95ac8881e2bc45e7d9e62c6ef96459dcaa0959`, `64dbc6a9d38459f2a15d73302d6b32326a7e3d42b011175bf6debd30d42291a8`
- **Attack txs:** `aa49dfbbe46c3aaa35414ae96d0881e3869b9c450726b89b5a6145d670bb1504`, `a260bee92c1a5162a71c787ac623700e2048697e1aa038b480c962f84cc40653`
- **Observed:**

```text
victim_vault_out spent; hijacked_vault spent; the attack took 10000000 lovelace out of the script (threshold 10000000); user was paid 0 lovelace (must be under 1).
```

### Possible fix

Cause: The Deposit branch only checked that some output pays the script address with at least the same lovelace. It never compared the continuing datum, so an attacker could reassign ownership. It also wasn't tied to the input being validated and didn't count script inputs, so one output could satisfy several inputs spent together.

- Deposit no longer needs a signature, so anyone can top up a vault. The continuing output must carry the same inline datum. If only the owner should be able to deposit, also require the owner's signature.
- Honest deposits must spend a single vault UTxO of this script per transaction and recreate the output with the same inline datum. Batching several vault inputs with Deposit is no longer accepted.
- Withdraw only checks the owner's signature, so it still works for any number of inputs. Each input's datum is its own, so there is no cross-input leak.
- Add tests for a changed datum, for two vault inputs spent together, and for a continuing output with less value or a missing token.

A proposed patch, built and tested in isolation; review it before applying. It was not applied to the repository.

In `proposed patch to on-chain/validators/vulnerable/datum_hijacking.ak`, `on-chain/validators/vulnerable/datum_hijacking.ak:4-4`:

```aiken
--- a/on-chain/validators/vulnerable/datum_hijacking.ak
+++ b/on-chain/validators/vulnerable/datum_hijacking.ak
@@ -1,13 +1,23 @@
 // DELIBERATELY VULNERABLE. Test networks only. See spec/sentinel.md, case 1.
 
 use aiken/collection/list
-use cardano/assets.{from_lovelace, lovelace_of}
+use cardano/assets.{flatten, from_lovelace, lovelace_of, quantity_of}
 use cardano/transaction.{
   InlineDatum, OutputReference, Transaction, find_input, placeholder,
 }
 use sentinel/fixtures.{alice, mallory, ref, script_input, script_output}
 use sentinel/types.{Deposit, VaultAction, VaultDatum, Withdraw}
 
+fn has_same_datum(out_datum: transaction.Datum, vault: VaultDatum) -> Bool {
+  when out_datum is {
+    InlineDatum(raw) -> {
+      expect new_vault: VaultDatum = raw
+      new_vault == vault
+    }
+    _ -> False
+  }
+}
+
 validator datum_hijacking {
   spend(
     datum: Option<VaultDatum>,
@@ -20,12 +30,23 @@
     when redeemer is {
       Withdraw -> list.has(tx.extra_signatories, vault.owner)
       Deposit ->
-        // FLAW: the continuing datum is never compared.
-        list.any(
+        // Only one input of this script may be spent, so one output cannot
+        // satisfy several inputs. The continuing output must keep the datum
+        // and must hold at least the whole value (ada and tokens).
+        list.count(
+          tx.inputs,
+          fn(input) { input.output.address == own.output.address },
+        ) == 1 && list.any(
           tx.outputs,
           fn(output) {
-            output.address == own.output.address && lovelace_of(output.value) >= lovelace_of(
-              own.output.value,
+            output.address == own.output.address && has_same_datum(
+              output.datum,
+              vault,
+            ) && list.all(
+              flatten(own.output.value),
+              fn((policy, name, qty)) {
+                quantity_of(output.value, policy, name) >= qty
+              },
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
- **Script hash:** `fc77ac44abaa5036214525de8aeb9cdce8b97858d6bf81f08195aa5f`
- **Expected:** A vault's funds should only be withdrawable by the owner named in its datum; ownership should not be reassignable without the current owner's consent.
- **Honest control tx:** `f68680c211e906e18b32a64bdb36b078fa13b9800a71b583a2d7333df16d085a`
- **Setup txs:** `f0fb178c34484dc8c595d2990e3cfee288a17ac24dedbd9a4a84293ab7474581`, `e2b71270140c871be8aa0720c0e9cc3be340513da30e347103cdc0ac9c7f7bae`, `f68680c211e906e18b32a64bdb36b078fa13b9800a71b583a2d7333df16d085a`, `a9c5fdfebd3ec8bdfecbb3907db4e2a5c47d3ea0369985451e735cee5e9d721e`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[1] failed: Error evaluated
script: fc77ac44abaa5036214525de8aeb9cdce8b97858d6bf81f08195aa5f
spent budget: { mem: 75051, steps: 34540326 }
```

## 2. Double-satisfaction on Deposit via shared output check

**Double Satisfaction** · severity **high** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/datum_hijacking`
- Script hash: `d893c1348e09d18793139dd46957c69576a1f7cca33f17fe7b29e2b1`
- Source: `on-chain/validators/vulnerable/datum_hijacking.ak` (sha256 `0b3b7bf9d279c6ad`…)

### Vulnerability

The check is only that some output pays the script address with enough lovelace. It is not tied to the specific input being validated, and inputs of this script are not counted. If two vault UTxOs are spent together with Deposit, one output can satisfy both runs. The attacker could take the lovelace of the smaller UTxO as change.

Location: `on-chain/validators/vulnerable/datum_hijacking.ak:24-31`

```aiken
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

- At least two vault UTxOs at the same script address are spent in one transaction with Deposit
- A single output at the script address has lovelace of at least the larger input's value

Severity: **high**. Spending several vault UTxOs together lets one output satisfy every Deposit check, so the spender can take the surplus value as change.

### Reproducible attack

The Deposit branch only checks that *some* transaction output pays the script address with at least the lovelace of the input currently being validated. It never ties that output to the specific input, nor excludes other script inputs. When two vault UTxOs are spent together under Deposit, a single output whose lovelace covers only the larger input satisfies the predicate for both inputs' validation runs, letting the attacker pocket the smaller UTxO's lovelace as change.

- Script UTxOs spent together: 2
- Datum: con0(keyHash(user))
- Redeemer: con0(); con0()

Inputs:

- double_satisfy: spend vault_small with con0()
- double_satisfy: spend vault_large with con0()

Outputs:

- double_satisfy: 10000000 lovelace to script, datum con0(keyHash(user))

Transactions:

1. control lock_control (user)
2. control deposit_control (user)
3. setup lock_small (user)
4. setup lock_large (user)
5. attack double_satisfy (attacker)

### Impact

- Property violated: Each vault UTxO's value must be preserved individually by its own continuing output.
- Assets at risk: The value of all but one of the vault UTxOs spent in the same transaction.
- Consequences: Vault funds can be drained piecemeal without the owner's signature.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `d893c1348e09d18793139dd46957c69576a1f7cca33f17fe7b29e2b1`
- **Expected:** Each vault UTxO's value must be preserved (re-deposited) individually; spending multiple vaults together must not let value from one vault leak to the spender.
- **Honest control tx:** `d9499e5113b24cc2ae69285356059f8ef43a5dd2f24e2f86dea1ae64b9b8348c`
- **Setup txs:** `f790922b30a8cc728c7021357d36d66e3e929ff0556a6fff4954db2d6ec78ced`, `d9499e5113b24cc2ae69285356059f8ef43a5dd2f24e2f86dea1ae64b9b8348c`, `30161784f4c3b8663f1354ff83d6ec7bada51045a7e1c183498ab128c4fd9516`, `0ad743698feac6a22ef9b235871424c429617d8740623e7c963388b2e6ad2534`
- **Attack txs:** `c761ef6677ad1d919604f3f5fc9df2319a1ee8ff27d9b87f0eca820a29e14411`
- **Observed:**

```text
vault_small spent; vault_large spent; the attack took 3000000 lovelace out of the script (threshold 2000000).
```

### Possible fix

Cause: The Deposit branch only checked that some output pays the script address with at least the same lovelace. It never compared the continuing datum, so an attacker could reassign ownership. It also wasn't tied to the input being validated and didn't count script inputs, so one output could satisfy several inputs spent together.

- Deposit no longer needs a signature, so anyone can top up a vault. The continuing output must carry the same inline datum. If only the owner should be able to deposit, also require the owner's signature.
- Honest deposits must spend a single vault UTxO of this script per transaction and recreate the output with the same inline datum. Batching several vault inputs with Deposit is no longer accepted.
- Withdraw only checks the owner's signature, so it still works for any number of inputs. Each input's datum is its own, so there is no cross-input leak.
- Add tests for a changed datum, for two vault inputs spent together, and for a continuing output with less value or a missing token.

A proposed patch, built and tested in isolation; review it before applying. It was not applied to the repository.

In `proposed patch to on-chain/validators/vulnerable/datum_hijacking.ak`, `on-chain/validators/vulnerable/datum_hijacking.ak:4-4`:

```aiken
--- a/on-chain/validators/vulnerable/datum_hijacking.ak
+++ b/on-chain/validators/vulnerable/datum_hijacking.ak
@@ -1,13 +1,23 @@
 // DELIBERATELY VULNERABLE. Test networks only. See spec/sentinel.md, case 1.
 
 use aiken/collection/list
-use cardano/assets.{from_lovelace, lovelace_of}
+use cardano/assets.{flatten, from_lovelace, lovelace_of, quantity_of}
 use cardano/transaction.{
   InlineDatum, OutputReference, Transaction, find_input, placeholder,
 }
 use sentinel/fixtures.{alice, mallory, ref, script_input, script_output}
 use sentinel/types.{Deposit, VaultAction, VaultDatum, Withdraw}
 
+fn has_same_datum(out_datum: transaction.Datum, vault: VaultDatum) -> Bool {
+  when out_datum is {
+    InlineDatum(raw) -> {
+      expect new_vault: VaultDatum = raw
+      new_vault == vault
+    }
+    _ -> False
+  }
+}
+
 validator datum_hijacking {
   spend(
     datum: Option<VaultDatum>,
@@ -20,12 +30,23 @@
     when redeemer is {
       Withdraw -> list.has(tx.extra_signatories, vault.owner)
       Deposit ->
-        // FLAW: the continuing datum is never compared.
-        list.any(
+        // Only one input of this script may be spent, so one output cannot
+        // satisfy several inputs. The continuing output must keep the datum
+        // and must hold at least the whole value (ada and tokens).
+        list.count(
+          tx.inputs,
+          fn(input) { input.output.address == own.output.address },
+        ) == 1 && list.any(
           tx.outputs,
           fn(output) {
-            output.address == own.output.address && lovelace_of(output.value) >= lovelace_of(
-              own.output.value,
+            output.address == own.output.address && has_same_datum(
+              output.datum,
+              vault,
+            ) && list.all(
+              flatten(own.output.value),
+              fn((policy, name, qty)) {
+                quantity_of(output.value, policy, name) >= qty
+              },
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
- **Script hash:** `fc77ac44abaa5036214525de8aeb9cdce8b97858d6bf81f08195aa5f`
- **Expected:** Each vault UTxO's value must be preserved (re-deposited) individually; spending multiple vaults together must not let value from one vault leak to the spender.
- **Honest control tx:** `71f22065acf0e77a00f3cea223a72f07b0c32dc7f38cd4e69c4be57f433d44be`
- **Setup txs:** `eaeac01dc982cb743d1dc58a1bd66da75d4a527e73d808d522f308e2470b003a`, `71f22065acf0e77a00f3cea223a72f07b0c32dc7f38cd4e69c4be57f433d44be`, `017ec512d6959579c2627c0de2273a17f7d3f0b52aaf85dc7484e2f141883079`, `5e728feb744fbb892081b9c4bd5b8d1196bcc5d47667338c255781e9cbe8ca5c`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: fc77ac44abaa5036214525de8aeb9cdce8b97858d6bf81f08195aa5f
spent budget: { mem: 45615, steps: 19180512 }
```

## 3. Double satisfaction across two orders from the same seller

**Double Satisfaction** · severity **critical** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/double_satisfaction`
- Script hash: `46bbfc6d726df5e1858f95b9520957ee9b299cf53b766fc919da74f1`
- Source: `on-chain/validators/vulnerable/double_satisfaction.ak` (sha256 `d2d4a8f60bfff2cd`…)

### Vulnerability

The check only requires that some output pays the seller at least the price. It is not tied to own_ref, and the validator does not count its own inputs. If one transaction spends several orders from the same seller, a single payment of the price can satisfy every run. The attacker then takes the other orders' assets while paying only once.

Location: `on-chain/validators/vulnerable/double_satisfaction.ak:19-26`

```aiken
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

- Two or more order UTxOs at this script share the same seller and have the same or lower prices
- The attacker spends them in one transaction and adds one output to the seller with at least the highest price
- The attacker collects the assets in the other orders

Severity: **critical**. Anyone can take the assets of several orders while paying the seller only once, so no ownership is needed to steal funds.

### Reproducible attack

The validator only checks that *some* output pays the seller at least that order's price; it does not tie the payment to the specific input being spent nor account for multiple inputs needing multiple payments. By spending two order UTxOs with the same seller in one transaction and including a single output that pays the seller the higher of the two prices, both order checks pass even though the seller is only paid once. The attacker keeps the difference (the second order's locked value) for themselves.

- Script UTxOs spent together: 2
- Datum: none
- Redeemer: con0(); con0()

Inputs:

- double_spend: spend order_a with con0()
- double_spend: spend order_b with con0()

Outputs:

- double_spend: 10000000 lovelace to user

Transactions:

1. control ctrl_order (user)
2. control ctrl_pay (attacker)
3. setup order_a (user)
4. setup order_b (user)
5. attack double_spend (attacker)

### Impact

- Property violated: Each locked order must be paid for individually. Spending N orders requires N payments, or one payment that covers their sum.
- Assets at risk: The assets locked in order UTxOs at the script. These are the lovelace and tokens of any seller who has more than one open order.
- Consequences: An attacker can buy N orders from one seller for the price of one. The seller loses the payment for N-1 orders, and the marketplace's pricing guarantee is broken.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `46bbfc6d726df5e1858f95b9520957ee9b299cf53b766fc919da74f1`
- **Expected:** Each locked order must be paid for individually; spending N orders from a seller must require N payments (or one payment covering the sum), not one payment covering only the max.
- **Honest control tx:** `d9884fb70583571fb8982dd8b906d12df5870b811dc4e35fa734edfc1aa7e751`
- **Setup txs:** `f9611c0b6b67571a91ee25be47a02cbed1706264bc02f2a450215ac2590d768b`, `d9884fb70583571fb8982dd8b906d12df5870b811dc4e35fa734edfc1aa7e751`, `110156316ecde1afa81062500249a2a1494abff771df4188a189a359d39254f2`, `4500facf1e9dc65a0d070ad09522a741772d602d72ce326c7b7966dfe5d98a2d`
- **Attack txs:** `5d587e3b3fca3af7bf3f67ea7dcf7f26b03b5c60aa7252fd075b4eded4c67a0a`
- **Observed:**

```text
order_a spent; order_b spent; the attack took 20000000 lovelace out of the script (threshold 15000000); user was paid 10000000 lovelace (must be under 20000000).
```

### Possible fix

Cause: The validator only checks that some output pays the seller at least the price, and that check is not tied to the input being spent. It also never counts how many inputs from its own script address the transaction spends. One payment to the seller can therefore satisfy the validator run of every order from that seller in the same transaction.

- The fix rejects any transaction that spends more than one input from the script address. Honest buyers must fill one order per transaction. Batching several orders in one transaction is no longer possible.
- If batching is needed, drop the single-input rule. Instead sum the prices of all script inputs for each seller (read from their datums) and require the outputs to that seller to total at least that sum.
- Consider requiring the seller payment output to carry an inline datum that holds own_ref. That binds each payment to one order and allows batching safely.
- Add a regression test that spends two orders from the same seller with a single payment and expects failure. Add a test where one order is bought with one payment and expects success.

A proposed patch, built and tested in isolation; review it before applying. It was not applied to the repository.

In `proposed patch to on-chain/validators/vulnerable/double_satisfaction.ak`, `on-chain/validators/vulnerable/double_satisfaction.ak:14-14`:

```aiken
--- a/on-chain/validators/vulnerable/double_satisfaction.ak
+++ b/on-chain/validators/vulnerable/double_satisfaction.ak
@@ -11,19 +11,28 @@
   spend(
     datum: Option<OrderDatum>,
     _redeemer: Data,
-    _own_ref: OutputReference,
+    own_ref: OutputReference,
     tx: Transaction,
   ) {
     expect Some(order) = datum
     // FLAW: nothing ties the payment to this particular order.
-    list.any(
-      tx.outputs,
-      fn(output) {
-        output.address.payment_credential == VerificationKey(order.seller) && lovelace_of(
-          output.value,
-        ) >= order.price
-      },
-    )
+    expect Some(own_input) = transaction.find_input(tx.inputs, own_ref)
+    let own_address = own_input.output.address
+    // Exactly one input from this script may be spent per transaction,
+    // so a payment to the seller cannot be shared between several orders.
+    let script_inputs =
+      list.count(tx.inputs, fn(i) { i.output.address == own_address })
+    and {
+      script_inputs == 1,
+      list.any(
+        tx.outputs,
+        fn(output) {
+          output.address.payment_credential == VerificationKey(order.seller) && lovelace_of(
+            output.value,
+          ) >= order.price
+        },
+      ),
+    }
   }
 
   else(_) {

```

### Regression testing

| Validator | Attack | Honest transaction |
|-----------|--------|--------------------|
| Original | Confirmed | succeeds |
| Fixed | Rejected | succeeds |

Regressions:

- vulnerable/double_satisfaction/unchecked-inputs/2 #1 against the patch: now vulnerable.

Evidence against the fixed validator:

- **Verdict:** Rejected
- **Script hash:** `0372a8fcbcbf9c205543b68cbccf1a5cccecc71bef8aabcfdcde7b81`
- **Expected:** Each locked order must be paid for individually; spending N orders from a seller must require N payments (or one payment covering the sum), not one payment covering only the max.
- **Honest control tx:** `61975995b73afa9f894a92efcd04130d6a2006202afbb7c576188e53591caa24`
- **Setup txs:** `d76443400566bd3bad3e8494b81bd805af1310133644e0395b989fbfa48e81ee`, `61975995b73afa9f894a92efcd04130d6a2006202afbb7c576188e53591caa24`, `42d4751ddeb4036f3dfd6c91debdfae81f99d45934c3796880cdd487392fa7e2`, `7475aba4ba44ffb68b7c4b2087e9c93020154f8ba913a6c3ebcac1bed6876127`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 0372a8fcbcbf9c205543b68cbccf1a5cccecc71bef8aabcfdcde7b81
spent budget: { mem: 39163, steps: 16750085 }
```

## 4. Double satisfaction on allowance validator via shared continuing output

**Double Satisfaction** · severity **high** · verdict **Confirmed**

### Identification

- Validator: `vulnerable/unchecked_inputs`
- Script hash: `b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d`
- Source: `on-chain/validators/vulnerable/unchecked_inputs.ak` (sha256 `0d41352f7ab539cc`…)

### Vulnerability

The check 'some output pays back the address, datum and value minus limit' is not tied to a particular input. With several script inputs having the same datum, a single continuing output can satisfy all runs, so the other inputs' value can be drained. The allowance is also checked only against the first input.

Location: `on-chain/validators/vulnerable/unchecked_inputs.ak:26-31`

```aiken
      tx.outputs,
      fn(output) {
        output.address == checked.output.address && output.datum == checked.output.datum && lovelace_of(
          output.value,
        ) >= lovelace_of(checked.output.value) - allowance.limit
      },
```

Conditions:

- Multiple script UTxOs with identical datum and address are spent in one transaction
- One output satisfies the check for the first input

Severity: **high**. Anyone holding the spender key on one allowance UTxO can drain the funds of other users' allowance UTxOs that share the same datum, beyond the limit. The attacker needs a matching datum and spender key.

### Reproducible attack

The validator finds 'checked' as the first tx input whose address matches the spent input's address, then only requires one output in tx.outputs that pays back checked's value minus the allowance limit. When two script UTxOs with the same address and datum are spent together, both validations resolve 'checked' to the same first input, so a single continuing output satisfying that one input's allowance check is enough to validate spending both inputs. The attacker can thus drain the second input's full value while only returning value-limit for the first.

- Script UTxOs spent together: 2
- Datum: con0(keyHash(attacker), int(1000000))
- Redeemer: con0(); con0()

Inputs:

- drain: spend lock1 with con0()
- drain: spend lock2 with con0()

Outputs:

- drain: 9000000 lovelace to script, datum con0(keyHash(attacker), int(1000000))

Transactions:

1. control lock_control (user)
2. control withdraw_control (attacker)
3. setup lock1 (user)
4. setup lock2 (user)
5. attack drain (attacker)

### Impact

- Property violated: Each spent allowance UTxO must return its own value, minus at most its limit, to a continuing output.
- Assets at risk: The ADA locked in the allowance script UTxOs that have identical datums.
- Consequences: One continuing output covers several inputs, so funds from the extra inputs are stolen. The per-UTxO spending limit is ineffective.

### Evidence

- **Verdict:** Confirmed
- **Script hash:** `b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d`
- **Expected:** Each spent allowance UTxO must have its own value, minus at most its limit, returned to a continuing output; spending N UTxOs must not let one continuing output cover all of them.
- **Honest control tx:** `c37502fceb4bbedb5077c99f49a44026a9c79b2da40bdddaf62011dd4073c197`
- **Setup txs:** `6d5c4f06197099167413c4e6cc7e0ab5aff98911dbdd160906ed467aaab6e58a`, `c37502fceb4bbedb5077c99f49a44026a9c79b2da40bdddaf62011dd4073c197`, `0c83c6ae4fc0ef7defc72221ae7adee11c954740f8c8ba50d4d37797e78f4f86`, `58bf56dfcf77ed5604786eb12bb4af73b3ecd7dc9fdc8edd236c8587841e71f1`
- **Attack txs:** `148d39e4a12187e75b91477be37aac04e001723f29a43b7a435d843960a07f6e`
- **Observed:**

```text
lock1 spent; lock2 spent; the attack took 11000000 lovelace out of the script (threshold 11000000).
```

### Possible fix

Cause: The validator picks the first input at the script address (`checked`) instead of the input being validated (`own_ref`), and the continuing-output check isn't tied to any one input. With several allowance UTxOs spent together, one continuing output satisfies every validator run, so the other inputs' value can be drained. Only the first input's value is compared against the output.

- The fix requires exactly one input from the script address per transaction. Off-chain code must spend allowance UTxOs one per transaction, and batching is no longer possible.
- If batching is needed, use a different design. Each input could be matched to its own output by index, or the validator could compare the summed continuing outputs against the summed inputs and the summed limits.
- Consider also comparing the full value (native tokens) of the continuing output, not only the lovelace. Consider adding an NFT to authenticate allowance UTxOs.
- Add a test with two script inputs and one continuing output, and check that it is rejected.

A proposed patch, built and tested in isolation; review it before applying. It was not applied to the repository.

In `proposed patch to on-chain/validators/vulnerable/unchecked_inputs.ak`, `on-chain/validators/vulnerable/unchecked_inputs.ak:21-32`:

```aiken
--- a/on-chain/validators/vulnerable/unchecked_inputs.ak
+++ b/on-chain/validators/vulnerable/unchecked_inputs.ak
@@ -18,16 +18,17 @@
     expect Some(allowance) = datum
     expect Some(own) = find_input(tx.inputs, own_ref)
     // FLAW: this is the first vault input, not necessarily the one being spent.
-    expect Some(checked) = list.find(
-      tx.inputs,
-      fn(input) { input.output.address == own.output.address },
-    )
-    list.has(tx.extra_signatories, allowance.spender) && list.any(
+    let script_inputs =
+      list.count(
+        tx.inputs,
+        fn(input) { input.output.address == own.output.address },
+      )
+    script_inputs == 1 && list.has(tx.extra_signatories, allowance.spender) && list.any(
       tx.outputs,
       fn(output) {
-        output.address == checked.output.address && output.datum == checked.output.datum && lovelace_of(
+        output.address == own.output.address && output.datum == own.output.datum && lovelace_of(
           output.value,
-        ) >= lovelace_of(checked.output.value) - allowance.limit
+        ) >= lovelace_of(own.output.value) - allowance.limit
       },
     )
   }

```

### Regression testing

| Validator | Attack | Honest transaction |
|-----------|--------|--------------------|
| Original | Confirmed | succeeds |
| Fixed | Rejected | succeeds |

Regressions:

- vulnerable/unchecked_inputs/datum-hijacking/3 #1 against the patch: now vulnerable.

Evidence against the fixed validator:

- **Verdict:** Rejected
- **Script hash:** `2f7c1967218183058ac0706ab34ba8c0515233eb47cbf7122b5576ba`
- **Expected:** Each spent allowance UTxO must have its own value, minus at most its limit, returned to a continuing output; spending N UTxOs must not let one continuing output cover all of them.
- **Honest control tx:** `4158891f2e15b54a87361e0c22e2650731efee90547a4ec3d00136791b933a9f`
- **Setup txs:** `78c3511e2d2a7d8e46eff58fe333d24b1bf93e42effeca31a1ba9eb38cb7ec71`, `4158891f2e15b54a87361e0c22e2650731efee90547a4ec3d00136791b933a9f`, `4ee37c32111348e437d9987d3cfea3f4f9b01c3363733ec117f4ed37799e2aae`, `29a2255c8b75e1688ab9c14538c889fbee8a98aa3f1ef4fcf06f1647708e0143`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: 2f7c1967218183058ac0706ab34ba8c0515233eb47cbf7122b5576ba
spent budget: { mem: 41087, steps: 17603208 }
```

## Other attacks

Every other executed attack plan, with its final verdict after the Security Verifier. A Rejected generated plan is evidence for this plan only; an Inconclusive one leaves its hypothesis open.

| Attack | Category | Property | Verdict |
|--------|----------|----------|---------|
| Buyer takes order's native token while paying only lovelace price (vulnerable/double_satisfaction) | Unchecked Inputs | The seller's order should only be fillable by paying for everything it holds; native assets in the order must not be taken for a lovelace-only price. | Inconclusive |
| Fake unpaused ConfigDatum bypasses real pause (vulnerable/missing_utxo_auth) | Missing UTxO Authentication | A spender must only withdraw a release when the protocol's genuine config UTxO says paused=false; a self-forged config UTxO must not be able to override a real pause. | Execution Error |
| Shared-first-input bypass of per-input allowance limit (vulnerable/unchecked_inputs) | Unchecked Inputs | Each AllowanceDatum-locked UTxO's withdrawal must be limited to its own `limit` relative to its own value, regardless of what else is spent in the same transaction. | Inconclusive |
| Spender strips native token from allowance UTxO (vulnerable/unchecked_inputs) | Datum Hijacking | Native assets in the allowance UTxO must be preserved in the continuing output | Inconclusive |

### Buyer takes order's native token while paying only lovelace price (vulnerable/double_satisfaction)

- **Verdict:** Inconclusive
- **Script hash:** `46bbfc6d726df5e1858f95b9520957ee9b299cf53b766fc919da74f1`
- **Expected:** The seller's order should only be fillable by paying for everything it holds; native assets in the order must not be taken for a lovelace-only price.
- **Honest control tx:** `1437721c72a10ef009927d0f8d789966e96a417409589d285115102497f20600`
- **Setup txs:** `c1a75d078fc7f939513c5f0331b1c1cd7ab6ff0a276b96696ad81ce1042a4b60`, `1437721c72a10ef009927d0f8d789966e96a417409589d285115102497f20600`, `f41b3840ce6fcb5d7efeb1c2befb469feabfda67eebe189a1a844043abae5fb2`
- **Attack txs:** `990886043db3e883c266187d744b4c97c8b7c8cfd57f670fdb9ca772807125d9`
- **Observed:**

```text
order spent; user was paid 3000000 lovelace (must be under 4000000).

Security Verifier: executed as Confirmed; the check was not sound; under the stricter one: order spent; user was paid 3000000 lovelace (must be under 3000000)
```

### Fake unpaused ConfigDatum bypasses real pause (vulnerable/missing_utxo_auth)

- **Verdict:** Execution Error
- **Script hash:** `97f0b8df0744218fec85f0cb329b254658423d7b6b3b58e22a3535c6`
- **Expected:** A spender must only withdraw a release when the protocol's genuine config UTxO says paused=false; a self-forged config UTxO must not be able to override a real pause.
- **Honest control tx:** none (the control did not succeed)
- **Setup txs:** `e6cacfac4be0a9a5754850c09c7f8628218ac296ab18e1ec48c7e8941464b073`, `a5ffa646ad650436ba4c8fcd5d79637fc15fa94a35c58412e87b151a1835c59f`
- **Attack txs:** none
- **Observed:**

```text
setup or control failed: spend: script evaluation failed: Spend[0] failed: Builtin error: UnBData Apply(Builtin(UnBData), Const(Data(<0, ["722615b8efda662b4929ba23e097374f281ab43c989dde68fe08dc8e"]>))), caused by scalus.uplc.eval.DeserializationError: Deserialization error in UnBData: VCon(Data(<0, ["722615b8efda662b4929ba23e097374f281ab43c989dde68fe08dc8e"]>))
script: 97f0b8df0744218fec85f0cb329b254658423d7b6b3b58e22a3535c6
spent budget: { mem: 32730, steps: 11037608 }
```

### Shared-first-input bypass of per-input allowance limit (vulnerable/unchecked_inputs)

- **Verdict:** Inconclusive
- **Script hash:** `b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d`
- **Expected:** Each AllowanceDatum-locked UTxO's withdrawal must be limited to its own `limit` relative to its own value, regardless of what else is spent in the same transaction.
- **Honest control tx:** `91d87a1a82782858fe131058f19f727f385ff989432565c2c321f3822fa22349`
- **Setup txs:** `bcf785a5fccba4d570b2b529fdeaef1fb1462c26ac64953cbb03bae3d3f1ca18`, `91d87a1a82782858fe131058f19f727f385ff989432565c2c321f3822fa22349`, `77313b98a4a0c04b1918034d04d4bc04604e5892ccb8d0e7e9ba88ed4a765e3d`, `43ac996dcd46b7410a70114480a7d24a40f357d1fb1536eec8824bc16751bb65`
- **Attack txs:** none
- **Observed:**

```text
spend: script evaluation failed: Spend[0] failed: Error evaluated
script: b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d
spent budget: { mem: 45372, steps: 17187966 }

Security Verifier: executed as Rejected; rejected, but the plan did not test the hypothesis: The attack doesn't isolate the weakness the hypothesis describes. The validator requires `list.has(tx.extra_signatories, allowance.spender)` for every script input it validates. The victim_lock datum has spender = keyHash(user), but the attack transaction is signed only by the attacker. So the victim_lock spend fails on the missing user signature. That is a reason unrelated to the shared-first-input flaw. Both the vulnerable and the fixed validator rejected the run with a script failure, which fits this. To be faithful, the victim UTxO's datum should name the attacker as spender, or the user should also sign. Then the only thing stopping the drain would be the `checked` input choice. The plan also doesn't control which input comes first. Inputs are sorted by txid#index, so attacker_lock is not guaranteed to be first.
```

### Spender strips native token from allowance UTxO (vulnerable/unchecked_inputs)

- **Verdict:** Inconclusive
- **Script hash:** `b98bc70a33b5f86c339dab7f809d175800c84501bcdf363e2ac9360d`
- **Expected:** Native assets in the allowance UTxO must be preserved in the continuing output
- **Honest control tx:** `fa9f0318ea8e020238b3e7b2a8bfb6e2cb7eeab0d57272e929aaada560468caa`
- **Setup txs:** `caa0bb315a0c831be593106d89d4a0aa5746191b6c02e3364f838ec42af1e74c`, `fa9f0318ea8e020238b3e7b2a8bfb6e2cb7eeab0d57272e929aaada560468caa`, `f451ec4a545d86d1b8ad23f8b5b8172cda1146ee075b9b07f868e9e577dca727`
- **Attack txs:** `2d0d49d7b39b2c58030aabd481b155bac1817537ac4f02617c63486bc952c3c6`
- **Observed:**

```text
victim spent; the attack took 3000000 lovelace out of the script (threshold 3000000).

Security Verifier: executed as Confirmed; the check was not sound; under the stricter one: victim spent; the attack took 3000000 lovelace out of the script (threshold 3000001)
```
