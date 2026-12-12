# UTXORA Sentinel: vulnerability lab

Four small protocols, each in a vulnerable and a fixed version. They are the
targets Sentinel attacks and the regression suite for its findings.

**The vulnerable versions are deliberately insecure. Run them only on a local
devnet or a testnet, never with real funds.**

Code: `on-chain/validators/vulnerable/` and `on-chain/validators/fixed/`.
Shared types: `on-chain/lib/sentinel/types.ak`.

A finding is **Confirmed** only when an executed transaction breaks the
invariant stated below. Reading the code is not enough.

## 1. Datum hijacking: savings vault

- **Actors:** owner (withdraws), anyone (deposits), attacker.
- **Datum:** `owner` key hash.
- **Redeemers:**
  - `Deposit`: the vault continues at the same address.
  - `Withdraw`: requires the owner's signature.
- **Invariant:** only the original owner can ever withdraw. A deposit never
  changes the datum or reduces the value.
- **Flaw:** `Deposit` does not compare the continuing datum.
- **Fix:** the continuing output keeps the datum, keeps every token, does not
  lose lovelace, and only one vault input is allowed per transaction.

## 2. Missing UTxO authentication: pausable release

- **Parameters:** `config_policy`, `config_name` (the NFT that marks the genuine
  config UTxO).
- **Datum:** `beneficiary` key hash. **Reference input datum:** `paused`.
- **Rule:** the beneficiary signs and the config says `paused = False`.
- **Invariant:** nothing is released while the genuine config is paused.
- **Flaw:** any reference input with a config-shaped datum is trusted.
- **Fix:** the reference input must hold the config NFT.
- **Assumption:** the NFT is minted once and held where only the administrator
  can change the datum. This lab does not implement that policy.

## 3. Double satisfaction: sale order

- **Datum:** `seller` key hash, `price` in lovelace.
- **Rule:** an output pays the seller at least `price`.
- **Invariant:** each spent order is paid for separately.
- **Flaw:** one payment output satisfies several orders.
- **Fix:** the payment carries, as inline datum, the reference of the order it
  pays, so no output can count twice.
- **Limit:** a tagged output can still satisfy a *different* protocol that does
  not check tags. This is the starting case for Attack Composition.

## 4. Unchecked inputs: allowance vault

- **Datum:** `spender` key hash, `limit` in lovelace.
- **Rule:** the spender signs, and the vault continues with the same datum,
  having lost at most `limit`.
- **Invariant:** one transaction removes at most `limit` from the vault address.
- **Flaw:** the rule is checked against the first input found at the script
  address, not the input being spent, and other inputs are not restricted.
- **Fix:** check the input being spent and allow only one vault input.

## Data contract

Sentinel's stages exchange typed structures, never free text. The types live
in `off-chain/src/sentinel/model.ts` (schema `sentinel-report/1`):

| Stage | Produces |
|-------|----------|
| Vulnerability Researcher | `Hypothesis`: category, validator, code location, explanation, conditions |
| Attack Generator | `AttackScenario`: property, inputs, outputs, datum, redeemer, transactions |
| Transaction Builder + Security Verifier | `Execution`: verdict, control/setup/attack txs, observed result |
| Remediation & Regression | `Remediation` (cause, changes, fixed location) and `Regression` (original vs fixed verdict, honest path) |
| Security Report | `SecurityReport`: all of the above per finding, plus the vesting audit |

Today the first two stages and the remediation are written by hand in the
attack library, `off-chain/src/sentinel/catalog.ts`; execution is automatic
(`just sentinel`). Agents that replace the hand-written parts must emit the
same types.

Code locations are stored as anchors (a unique line of text plus a span), not
line numbers, and resolved when the report is built. A missing or ambiguous
anchor fails the build of the report and the tests.

## Security report

`just -f off-chain/Justfile sentinel-report` merges the last run
(`reports/sentinel/lab-results.json`) with the catalog into
`reports/sentinel/security-report.json` and `.md`. It is deterministic and
needs no devnet. Only findings whose attack was **Confirmed** against the
vulnerable validator are reported as vulnerabilities. A regression is
flagged when the fix does not reject the attack or no longer accepts the
honest transaction.

Severity levels:

- **critical:** anyone can take funds they are not owed.
- **high:** a party with some authority can take more than allowed.
- **medium:** a security control is defeated, but funds still go to their
  rightful owner.
- **low:** no direct effect on funds or controls.

## Preprod audit with node evaluation

`just -f off-chain/Justfile sentinel-preprod <payer>` attacks the vesting
validator deployed on Preprod. Each transaction is judged by two evaluators:
Mesh's local one and the Preprod node itself, through Ogmios (a Demeter port,
or `OGMIOS_URL`). Nothing is signed or submitted, and no funds are locked.
The attacked positions are hypothetical UTxOs handed to the evaluation; the
Settings UTxO is the real one on chain. Results go to
`reports/sentinel/preprod-results.json`.

Verdicts:

- **Rejected:** both evaluators report a failed script for the attack.
- **Control OK:** the honest claim passes both.
- **Evaluators disagree:** one accepts and the other rejects. This is a finding
  about the evaluators, to investigate before trusting either.
- **Execution Error:** an evaluation failed for any reason other than a script
  (network, unknown inputs). It is never counted as a rejection.

First run, 2026-12-11, protocol live: the control passed and the four attacks
(over-claim, datum hijacking, double satisfaction, Settings without the NFT)
were rejected by both evaluators.

These results appear in the Security Center (Reports, "Node evaluation on
Preprod") and, when `preprod-results.json` exists, as a section of
`security-report.md` written by `just sentinel-report`. The report's JSON
schema is unchanged.

### Generated plans on Preprod

`just -f off-chain/Justfile attack --preprod <payer> [--saved]` evaluates the
Attack Generator's plans for the deployed vesting, with the same two
evaluators (`preprod-executor.ts`). Nothing is signed or submitted. First run
`research on-chain/validators/vesting.ak`; plans go to
`reports/sentinel/attacks/preprod__*.json` and results to
`reports/sentinel/attacks/preprod-results.json`.

How a plan differs from a lab plan:

- The script is the deployed one: `params` stays empty. The real Settings UTxO
  is the output `settings`, which a plan can only reference.
- Outputs created by the plan are hypothetical UTxOs. The control is evaluated
  (both evaluators must accept it); setup transactions are not, they only
  create outputs.
- "attacker" is the payer's key, who funds fee and collateral. "user" and
  "admin" are fixed keys nobody holds. Minting is not evaluated: a plan that
  mints is an Execution Error.
- Plans can say `validFromNow` (the transaction is valid from the chain's
  current time) and write times as `time(offsetMs)`. Both also work on the lab
  devnet.

Verdicts: **Rejected** when both evaluators refuse the attack; **Confirmed**
when both accept it and the plan's check holds, which is a bug in UTXORA, found
by evaluation and not by a transaction on chain; **Inconclusive** when both
accept it but the check does not hold; **Execution Error** when the control is
refused, an evaluator fails for a reason other than a script, or the evaluators
disagree. Unit tests cover these rules with stub builders, and check that the
plan language writes the vesting datum and redeemers exactly as the off-chain
code does.

The Researcher found no hypothesis in `vesting.ak` (2026-12-12, one run). To
exercise this path anyway, `attack --preprod <payer> --reference` runs four
hand-written plans (`VESTING_PREPROD_PLANS`, no model involved): a cancel
before `recovery_time`, a cancel by someone who is not the locker, a claim by
someone who is not the beneficiary, and a claim before the schedule starts.
Each has an honest control (a mature position claimed or cancelled by its own
party) and is expected to be Rejected. Four more plans hold a token (10 units, half vested; the tokens are
hypothetical, since a plan cannot mint): claim all the tokens and leave the
ADA, swap the token for a fake one in the remainder, one remainder for two
positions, and lower the token total in the datum. The lovelace side of each
is kept valid, so a rejection can only come from the token. An `outputs.tokens`
list now repeats a label to hold several units. A control transaction that runs
no script (a lock) is not evaluated, but the control must spend a script output
at least once. The checks still have no token predicate.

First run, 2026-12-12, protocol live: in each of the eight plans both
evaluators accepted the control and both rejected the attack with a script
failure of the vesting validator (results in
`reports/sentinel/attacks/preprod-results.json`). The generated-plan path with
the Researcher and Generator has not run, because the Researcher proposed no
hypothesis for `vesting.ak`. Evaluation says what the validator accepts, not
why it refuses: the rejections show a script failure, not which rule failed.

## Attack library and regression

`off-chain/attack-library/` keeps every attack Sentinel knows, one file per
case (`<id>.json`, schema `utxora-attack-case/1`, `sentinel/attack-library.ts`).
A case is an attack plan plus what must hold: its category, the invariant it
tries to break, its source (`manual`, `researcher` or `finding`), and the
verdict it must get. A vesting case expects `Rejected`; a lab case expects
`Confirmed` on the vulnerable validator and `Rejected` on its fixed twin. The
library loads strictly: an invalid plan, a wrong expectation or a file whose
name is not its id is an error, never skipped.

`just -f off-chain/Justfile regress [--preprod <payer>] [--lab] [--only id,...]`
runs the library again against the current contract (the blueprint is rebuilt
first, so a modified validator is the one attacked; it needs no deployment,
because the script travels inside the transaction). `--preprod` runs the
vesting cases, judged by Mesh and a Preprod node; `--lab` runs the lab cases on
the local devnet. A target that was not asked for is **Skipped** and says so.

Each case ends as one of:

- **pass:** every verdict is the expected one.
- **regression:** a verdict differs, for example an attack that was rejected
  now works. The command exits with an error.
- **error:** the case did not reach a verdict (a control that no longer works,
  an unreachable node, an invalid plan). It is never counted as a pass.
- **skipped:** not run in this invocation.

Every run is appended to `reports/sentinel/regression.json` (the last 50), with
the commit, whether `on-chain/` had uncommitted changes, the vesting script
hash and the evaluators. Seeded 2026-12-12 with the eight vesting plans and the
seven lab findings that were Confirmed on the vulnerable validator and Rejected
on the fixed one. The five hand-written checks of the Preprod audit
(`just sentinel-preprod`) stay in `preprod-audit.ts`: one of them needs a forged
Settings UTxO, which the plan language cannot write.

First run on Preprod, 2026-12-12: 8 vesting cases passed. The lab cases ran the
same day on the local devnet (`regress --lab`): the first run flagged 2
regressions in the two `unchecked_inputs` cases that depend on input order, and
three more runs of just those cases got 1 pass in 6 (`p1` never, `p2` once).
The validator had not changed. Their attack works only when the decoy input
sorts before the victim's, which the hash of the setup transactions decides, so
about half of the runs. A case can now say `attempts` (here 8): the vulnerable
run tries until it is Confirmed, and the fixed run runs the same number of times
and fails on any run that is not Rejected, so retrying can show that an attack
works but never hides one that does. After that, 7 of 7 lab cases pass. The
ledger keeps the two runs that flagged the flaky cases.

## Agent 1: the Vulnerability Researcher

`off-chain/src/sentinel/researcher.ts`. Reads an Aiken validator and the
project and package modules it imports, and proposes `Hypothesis` records
(`model.ts`) in the four classes. It makes one Claude API call
(`claude-opus-5-5`) with structured output, so the answer is validated against
a schema, not parsed from text. Run it with `just -f off-chain/Justfile research
<validator.ak>`; results go to `reports/sentinel/research/`.

Rules it keeps:

- **A hypothesis is not a finding.** Its output has `origin: "researcher"` and a
  `confidence`; only an executed attack can make something Confirmed.
- **Grounded locations.** The model must quote one line of the span it points at.
  The quote is checked against the file; a hypothesis whose quote is not there,
  or whose lines fall outside the file, is dropped and kept with the reason
  under `dropped`. A location can never be invented.
- **A refusal is an error, never "nothing found".** The request opts into
  server-side fallback; if the answer is still declined, the run fails.

### Blind mode and the evaluation

The lab validators carry their answers: `FLAW:` and `FIX:` comments, file names
like `vulnerable/datum_hijacking.ak`, tests named after the attack, fixtures
with `mallory`. Blind mode (`--blind`) shows the model none of it. It drops
comments, `test` blocks, the functions only tests call, test fixture modules
and their imports, and shows the validator as `validators/target.ak`,
renamed `validator target`. Line numbers stay the real ones.

`just -f off-chain/Justfile research-eval` reviews the 8 lab validators blind
and scores them against the catalog (`research-eval.ts`):

- **vulnerable:** pass when a hypothesis of the case's class overlaps the
  catalog's flaw lines. Right class on other lines counts as wrongly located.
- **fixed:** pass when no hypothesis of that class remains.
- Hypotheses in other classes are listed for review, not scored.

### Engines

The same request (prompt, sources, output schema) reaches Claude one of two ways,
chosen with `--engine`:

- `api`: the Claude API (`@anthropic-ai/sdk`), billed to a Console
  organization, with effort `high` and server-side refusal fallback.
- `claude-code`: `claude -p` on the user's Claude Code sign-in, so it uses the
  plan and has no API bill. It runs with no tools, a replaced system prompt and
  `--json-schema`, from an empty directory so no project instructions or memory
  join the prompt. Effort and refusal fallback can't be set there; a refusal
  still fails the run. It is for a developer's own machine.

`--model` picks the model (default `claude-opus-5-5`).

### First evaluation

2026-12-11, `claude-code` engine, `claude-sonnet-5-5`, blind: 4/4 known flaws
found on their lines, 0/4 fixed validators reported for them, no hypothesis
dropped for a bad quote. Equivalent API cost: USD 0.14 for the 8 reviews.
Results: `reports/sentinel/research/`.

Two vulnerable validators drew extra hypotheses in other classes, and they
hold up. The vault's `Deposit` is also open to double satisfaction (one
output can cover two vaults spent together) and drops native tokens (only
lovelace is compared). These are weaknesses the catalog did not list. They
are candidates for new attacks, not findings until executed.

## Agent 2: the Attack Generator, and Agent 3 for its plans

`generator.ts` turns one `Hypothesis` into one or two **attack plans**
(`attack-plan.ts`). It sees the hypothesis and the same sources the Researcher
saw, blind when the research was blind. `executor.ts` is the Transaction
Builder for plans. It is deterministic: no model runs there. It builds the
transactions on the lab devnet and hands them to the lab's `verify`, so the
verdict rules are the ones every lab attack follows. Run with
`just -f off-chain/Justfile attack [--engine …] [--model …] [--execute]`, or
`attack --saved --execute` to rerun saved plans. Plans go to
`reports/sentinel/attacks/`, and execution results to `attacks/results.json`.

### The plan

A plan is data, never code:

- actors `user`, `attacker`, `admin`, one target `script`, and tokens of a
  one-signature policy that only `admin` mints;
- transactions in three phases, `control` (the honest use, which must be
  accepted), `setup`, and `attack`, with outputs referred to by label;
- Plutus data in a small expression language: `con<N>(…)`, `int`, `bytes`,
  `list`, `true`/`false`, `some`/`none`, `keyHash(actor)`, `outRef(o)`,
  `policyId(t)`, `assetName(t)`;
- a check of fixed predicates: `spent` outputs, `netOutOfScript` (lovelace the
  attack takes out of the script), and `paidTo` (an actor paid less than an
  amount). At least one value predicate is required.

`validatePlan` rejects, before anything is built:

- an attack transaction not paid and signed by the attacker;
- any signer other than the payer;
- spending another wallet's output, or an output not created yet;
- a script spend without a redeemer;
- minting by anyone but admin;
- unknown names and bare or invented values.

A plan that fails goes back to the model once with the problems. One that
still fails is kept, with its problems, and never executed.

### Refusals on the Claude Code engine

A model can decline a security request. The Claude Code engine then retries
on the model the API's server-side fallback would use (`claude-sonnet-5-5` →
`claude-sonnet-5`, `claude-opus-5-5` → `claude-opus-4-8`) and records which
model declined. A second decline fails the run.

### First run

2026-12-11, `claude-code` engine, `claude-sonnet-5-5`, from the 8 blind
hypotheses of the first Researcher evaluation. Every plan ran against the
vulnerable validator and its fixed version. One generation was declined by
Sonnet 5.5 and answered by `claude-sonnet-5`.

| Hypothesis | Vulnerable | Fixed |
|---|---|---|
| Datum hijacking in the vault (catalog) | Confirmed | Rejected |
| Double satisfaction in the sale (catalog) | Confirmed | Execution Error, see below |
| Missing UTxO authentication (catalog) | Confirmed | Rejected |
| Unchecked inputs in the allowance (catalog) | Confirmed | Rejected |
| **Double satisfaction in the vault's Deposit (new)** | **Confirmed** | **Rejected** |
| Double satisfaction in the allowance | Confirmed | Rejected |
| Native tokens dropped on the vault's Deposit | Rejected | Rejected |
| Datum hijacking in the allowance (two plans) | Rejected | Rejected |

Read with care:

- **The new vault finding is real.** Two 10 ADA vaults spent by `Deposit` with
  a single 10 ADA output back: the attacker keeps 10 ADA. The fixed vault
  rejects it. Nobody gave the system this attack.
- **Allowance, double satisfaction:** the theft is real (18 ADA taken where
  two inputs allow 16), but the plan's threshold (15 ADA) is one an honest use
  also reaches. It is the catalog's unchecked-inputs flaw again.
- **Sale, fixed:** the fixed sale requires each payment to name its order in
  the datum. The plan's honest control doesn't, so the control fails and the
  run proves nothing, which is why it is an Execution Error and not a
  rejection.
- **Tokens dropped:** the plan spent with `Withdraw` (`con1()`) instead of
  `Deposit` (`con0()`), so it was rejected for the owner's missing signature.
  A Rejected generated plan does not refute its hypothesis; this one is still
  open.

Known limits:

- The check's thresholds come from the model. Nothing yet proves an honest use
  can't reach them; that is a job for the Security Verifier.
- Only the lab validators are executed: one script, no addresses in data.

## Agent 4: the Security Verifier

`verifier.ts`, run with `just -f off-chain/Justfile verify [--engine …] [--model …]`
after `attack --execute`. Execution gives each attack a verdict. The Verifier
then has a model review the run, and applies its answers by fixed rules
(`finalVerdict`). **The model can only make a verdict more cautious, never
raise one.**

The review answers two questions, from the hypothesis, the source, the plan
and the execution with its measured metrics:

- **faithful:** do the attack transactions exercise the hypothesis? A Rejected
  or Confirmed run of an unfaithful plan becomes Inconclusive, with the
  reason. A wrong redeemer is not a defense, and it is not a finding.
- **checkSound:** could an honest use of the same UTxOs meet the check? If so,
  the model proposes a stricter check. `tighten` keeps only changes that
  make it harder: `netOutOfScript` only goes up, `paidTo.lessThan` only goes
  down, nothing is dropped. The run's recorded metrics are judged again
  against it, deterministically. If they still meet it, the result stays
  Confirmed; if not, it is Inconclusive.

The executor records the metrics with each run (`spent`, `netOutOfScript`,
`paidTo`), so tightening needs no new transactions. Results:
`reports/sentinel/attacks/verified.json`.

### First run

2026-12-11, `claude-code` engine, `claude-sonnet-5-5`, over a fresh execution
of the saved plans:

- The vault's dropped-tokens plan was rejected on both variants. The Verifier
  found the redeemer was `Withdraw` (`con1()`), not `Deposit`. Both verdicts
  became Inconclusive, and the hypothesis is still open.
- The allowance's double satisfaction had a check an honest use reaches
  (15 ADA; honest maximum 16). The Verifier tightened it to 16 ADA plus 1
  lovelace. The attack had taken 18 ADA, so it stays Confirmed, now on a sound
  check.
- Every other verdict was kept.

### Input order

The two datum-hijacking plans on the allowance were Rejected in the first
execution and Confirmed in the second, with the same plans. The ledger sorts a
transaction's inputs by output reference (transaction hash first), and that
validator checks only the first input at its address. Plans that lock their
UTxOs in separate transactions get a random order on each run. One
execution of such a plan is therefore not enough to call the validator safe.
Two possible fixes: lock both UTxOs in one transaction, so that output order
decides, or run the attack several times.

## Agent 5: Remediation & Regression

`remediation.ts`, run with `just -f off-chain/Justfile remediate [--engine …]
[--model …] [--runs N] [validator …]` after `verify`. For each validator with a
Confirmed attack (final verdict), a model proposes a fix for all its confirmed
vulnerabilities, and deterministic steps check it. **The fix is a suggestion:
it is never applied to the repository.** It is written to
`reports/sentinel/remediation/<validator>.patch`, with the whole record in
`<validator>.json`.

1. **Edits.** The proposal edits whole line ranges, each with a verbatim
   quote that is checked against the file, like the Researcher's
   locations. Only the validator's file and the project's own modules can
   change; package modules cannot. Overlapping edits are refused.
2. **Isolated build.** The edits are applied to a temporary copy of
   `on-chain/`, which `aiken build` compiles. If an edit doesn't apply or the
   code doesn't compile, the problems or the compiler output go back to the
   model once.
3. **Aiken tests.** `aiken check` runs on the copy before and after. A test
   that passed and no longer does is a regression, unless the proposal named
   it beforehand as a test that encoded the flaw (an attack test that
   asserts success). A declared change that didn't happen is reported too.
4. **Attacks again.** Every attack plan of the validator, confirmed or not,
   runs against the patched code on the devnet, `--runs` times each
   (default 2, because input order can change an outcome). The outcome is
   one of:
   - **fixed:** was Confirmed, now always Rejected;
   - **still vulnerable:** was Confirmed and is Confirmed again;
   - **now vulnerable:** was not Confirmed, and now is;
   - **honest use broken:** the plan's honest control is rejected;
   - **rejected**, or **unclear**.

The summary holds `fixesConfirmed` (every confirmed attack is fixed) and the
list of regressions: failing tests, broken honest uses, new vulnerabilities.

### First run

2026-12-11, `claude-code` engine, `claude-sonnet-5-5`, on the 8 Confirmed
attacks of the first verification. Each plan ran twice against each patch.

| Validator | Confirmed | Builds | Aiken regressions | Confirmed attacks fixed | Honest use |
|---|---|---|---|---|---|
| datum_hijacking | 2 | yes | 0 | 2/2 | kept |
| double_satisfaction | 1 | yes | 0 | 1/1 | kept |
| missing_utxo_auth | 1 | yes | 0 | 1/1 | kept |
| unchecked_inputs | 4 | yes | 0 | 4/4 | kept |

In every case the only test that changed was the one asserting the attack
succeeds, which the proposal had declared beforehand.

The first `missing_utxo_auth` patch did not compile, because of a blind-mode
bug in the pipeline: the model rewrote the validator's signature with its
blind name, `validator target`, so the file's tests no longer found
`missing_utxo_auth`. Edits now get the real name back. The rerun built and
fixed the attack, by finding the config by its token instead of taking the
first reference input.

For the reviewer: the vault and sale patches fix double satisfaction by
allowing a single input from the script per transaction. That is correct
but rules out batching, and it differs from the lab's reference fix for the
sale, which ties each payment to its order through the payment's datum.
Either way the patches are proposals to review, not changes to apply as-is.

## The Orchestrator

`orchestrator.ts`, run with `just -f off-chain/Justfile sentinel-agents
[--engine …] [--model …] [--runs N] [--no-remediation] [--not-blind]
[validator.ak …]`. With no validators it takes the four lab vulnerable ones,
blind. It needs the devnet, and `aiken` for remediation.

It runs the agents in order and passes their structured outputs, never free
text, from one to the next:

1. Researcher: validator → hypotheses.
2. Attack Generator: hypothesis → plans.
3. Transaction Builder: plan → transactions, against the validator and, for
   a lab validator, its fixed twin.
4. Security Verifier: run → final verdict.
5. Remediation & Regression: the Confirmed ones → patch, build, tests, and
   every attack run again.

Then the Security Report is built deterministically (`agentReport`). The
Orchestrator controls the flow and never judges a contract itself.

- **A failing stage never stops the run.** The failure is recorded in
  `errors` and shown in the report as "Not completed". An attack the
  Verifier could not review is never Confirmed: its verdict becomes
  Inconclusive.
- **Findings.** Only attacks whose final verdict is Confirmed are reported
  as findings, one per hypothesis, in the same `SecurityReport` schema and
  sections 4.1–4.7 as the catalog report. Severity and impact come from the
  Remediation agent. "Fixed" is the proposed patch, not the repository's
  fixed validator.
- **Other attacks.** Every other executed plan is listed under "Other
  attacks", with its final verdict and the Verifier's reason.
- **Catalog.** The hand-written catalog is not used.

Output: `reports/sentinel/agents/{run.json, security-report.json,
security-report.md}`.

Only lab validators (`vulnerable/<name>`, `fixed/<name>`) are executed so far.
Hypotheses about other validators are researched, and recorded as not
executed.

### First full run

2026-12-11, `claude-code` engine, `claude-sonnet-5-5`, blind, from scratch
(nothing reused from the stage-by-stage runs):

- **Researcher:** 8 hypotheses in 4 validators.
- **Attack Generator:** 8 runnable plans.
- **Findings:** 4 Confirmed, all by a sound check:
  - datum hijacking in the vault;
  - double satisfaction in the vault, the sale and the allowance.
- **Remediation:** each finding was rejected by its proposed patch, with no
  test regressions and the honest use kept.
- **Security Verifier:** it lowered three results.
  - Two native-token thefts were lowered to Inconclusive: their checks only
    held at thresholds an honest use also reaches, because the check
    language measures lovelace, not tokens.
  - A plan rejected for the user's missing signature, not for the weakness
    it was meant to test, was lowered to Inconclusive.
- **Missing UTxO authentication:** an Execution Error. The plan encoded the
  config datum wrongly, so its honest control failed and the run judged
  nothing.

What the run shows:

- **Results vary between runs.** One generated plan can be wrong, so one run
  can miss a flaw another run confirms. Retrying an Execution Error, or
  generating several plans per hypothesis, would make a run more reliable.
- **Token predicates are missing.** The check cannot yet say "the attacker
  received token T". Until it can, token thefts stay Inconclusive.

## External repositories (Option A, step 1)

`external.ts`, run with `just -f off-chain/Justfile sentinel-repo
<https://github.com/owner/repo[/tree/ref[/path]]> [--engine …] [--model …]
[--max N] [--allow-unlicensed]`. It researches the Aiken validators of a public
repository. **Nothing is executed on a chain:** every hypothesis is reported as
not executed.

1. **URL.** Only `https://github.com/<owner>/<repo>`, optionally with
   `/tree/<ref>[/<path>]`, parsed strictly: no other host, credentials, port,
   `..`, or a ref starting with `-`. `just` quotes the URL for the shell.
2. **Clone.** A shallow clone into `.sentinel/repos/` (git-ignored), with no
   submodules, hooks disabled, and the `file` protocol refused. The code is
   untrusted, so none of it runs. `aiken build` only compiles and fetches the
   dependencies `aiken.toml` names; tests are not run. Walking the clone
   never follows a symlink.
3. **License.** Read from `LICENSE`/`COPYING`, or from `license` in
   `aiken.toml`, and classified as permissive, copyleft, unknown or none.
   Without a recognised license the repository is not analysed, unless
   `--allow-unlicensed` is given after checking its terms.
4. **Projects.** Every `aiken.toml` and the `.ak` files under its
   `validators/` that hold a `validator` block. If there is no Aiken project,
   the report names what the repository is written in (Plutarch, PlutusTx,
   Helios, plu-ts, OpShin), which Sentinel does not analyse.
5. **Build.** Fetches the dependencies, so the Researcher can follow imports
   into them. A build that fails with the local Aiken is reported. Imports
   still resolve if the dependencies were fetched.
6. **Researcher.** Not blind (there are no answers to hide), up to `--max`
   validators (default 10).
7. **Report.** `reports/sentinel/external/<owner>__<repo>/{summary.json,
   report.md, research/}`. Each hypothesis links to its lines at the
   analysed commit.

### From the app

The Security Center page "Scan a Repository" runs the same thing from a link.
The scan API lives only in the local Vite server (`frontend/vite.config.ts`,
dev and preview), not in the built site, so a public deployment has no scan:
the page then says it needs the local server. The API:

- answers only this machine: the peer must be loopback, the `Host` must be
  `localhost` or `127.0.0.1`, and an `Origin` header, if sent, must be the
  server's own, so another website cannot call it;
- accepts a `POST` only with the header `x-utxora: scan`, and only a
  `https://github.com/<owner>/<repo>[/tree/<ref>[/<path>]]` link, checked
  again by `repo-cli.ts`'s strict parser;
- runs one scan at a time, as `tsx repo-cli.ts <url> --max N` with no shell,
  killed after 20 minutes;
- never takes `--allow-unlicensed`: a repository without a recognised license
  stops, and analysing it stays a deliberate command-line choice;
- returns summaries only for slugs of the form `<owner>__<repo>` that exist
  under `reports/sentinel/external/`.

The page shows the engine that will be used (the Claude API if
`ANTHROPIC_API_KEY` is set, else the user's Claude Code session), the live log,
and the hypotheses with a link to their lines at the analysed commit, each
marked "Not executed". Results are fetched from the API and never bundled, so
they are not in the built site.

### Responsible use

The output is unverified hypotheses about third-party, often live, protocols.
`reports/sentinel/external/` is git-ignored so it is not published by
accident. Before sharing any hypothesis, confirm it: by an executed attack on a
devnet, or by a human review. If it holds, report it privately to the project
(its security policy or bug bounty), not in public.

### First try

2026-12-11, `SundaeSwap-finance/sundae-contracts` at `be33466b`, Apache-2.0,
`--max 3`, `claude-sonnet-5-5`. One Aiken project with 7 validators. The build
failed with Aiken v1.1.24 on a type error in the repository's own tests, but
the dependencies were fetched, so the imports resolved.

The run found 3 hypotheses in 3 validators. Two limits showed:

- **Context.** A validator stub that only documents types (`documentation.ak`,
  which returns `True`) was reported with high confidence. The Researcher
  doesn't know which validators are deployed.
- **Relations.** `order.ak` delegates its checks to a stake script in another
  file. The Researcher only follows `use` imports, not the relations between
  validators, so it couldn't judge that logic, and said so.

## Script provenance (Script Verification)

`just -f off-chain/Justfile provenance` writes `reports/sentinel/provenance.json`,
the chain of evidence from the source to the compiled script:

1. **Source.** The sha-256 of every `.ak` file, `aiken.toml` and `aiken.lock` of
   `on-chain/`, and one combined hash of the tree; the git commit, and whether
   `on-chain/` had uncommitted changes.
2. **Reproducible build.** The project is copied to a scratch directory and
   built again with `aiken build`; the script hashes must equal the blueprint's.
   If the build cannot run, the record says so instead of claiming a result.
3. **Blueprint.** Each validator's hash and the sha-256 of its compiled code.

The frontend's Script Verification page repeats in the browser what it can:
it hashes the compiled code bundled in the app and compares it with the record,
and derives the address of the user's deployed instance (the vesting script with
that instance's Settings reference applied). The vesting script's final hash is
per deployment, so the record holds the base code, not that hash.

**Not proved:** that the source did not change after the record was made, nor
that a given on-chain transaction deployed this script. Regenerate the record
and compare.

## Audit certificate

`just -f off-chain/Justfile audit-certificate` writes
`reports/sentinel/audit-certificate.json` from the provenance record and the
Sentinel reports. It has a `body`, the `hash` of that body and an Ed25519
`signature`.

- **Body.** The code audited (commit, source tree hash, compiler, the vesting
  validator's base hash), the evidence by sha-256 (the agents' security report,
  the attack results and the provenance record), the method (engine, model,
  blind run, environment, evaluator), the results (findings by severity, fixes
  verified, regressions, attacks on the lab validators and on the UTXORA
  vesting) and its limits.
- **Canonical form.** The hash and the signature are over the body as JSON with
  keys sorted at every level and no whitespace. The generator and the frontend
  use the same rule.
- **Key.** Created on first use in `.sentinel/keys/audit-ed25519.pem` (git-ignored,
  mode 600); the public key and its id are in the certificate. Losing the key
  does not invalidate past certificates; leaking it lets anyone issue a
  certificate that verifies.
- **Checks in the browser** (Audit Certificates page): the hash matches the
  body, the signature verifies (WebCrypto Ed25519; an older browser reports
  "could not check", never a pass), and the three evidence files hash to what
  the body names. Changing the body or any of those files breaks one of them.
- **Recording on Cardano.** The page can submit a transaction with a CIP-20
  message (`["UTXORA audit certificate", <hash>]`) from the user's wallet. This
  fixes the date and the content. It was **not** exercised against a wallet when
  written; try it on Preprod and record the transaction here.

**Not claimed:** the certificate is not an audit opinion. The signature proves
the holder of the key issued it, not who the holder is. Regenerate it after any
change to the evidence; an old certificate stays valid for the evidence it
names.

## Monitoring

`off-chain/src/monitor.ts` reads what already happened on the vesting script and
on its Settings (the pause switch) and flags what breaks a rule of
`spec/vesting.md`. The same code runs in the frontend (Sentinel Monitoring page,
every 30 s: a cheap check of both addresses' UTxOs, and a full scan only when
they change) and in the CLI (`just -f off-chain/Justfile monitor [--watch]`,
Preprod through Demeter, read-only).

Each transaction is classified (lock, claim, cancel, spend, pause, unpause,
proposal) and these are raised:

| Alert | Severity | Rule |
|---|---|---|
| Spent while the protocol was paused | critical | invariant 1, from the Settings datum history |
| More than what had vested left the script | critical | the remainder, before the recovery time |
| A continuing output has a different datum | critical | the datum must not change |
| Funds sent to an address that is not a party of the lock | warn | may be a fee payer's change |
| Funds sent to the script without a valid datum | warn | nobody can claim them |

- **Provider shapes.** Blockfrost returns inputs and outputs in its own raw
  shape, with reference inputs and collateral mixed in; the monitor reads both
  that and Mesh's `UTxO`, and only counts as spent what a successful
  transaction really spends.
- **Block time, not the validity start.** The remainder is checked at the
  block's time. The validator uses the transaction's validity start, which is
  earlier, so the monitor can miss a marginal case but cannot raise a false one.
- **Cannot see signatures.** A spend without the right signature is refused by
  the validator and never reaches the chain; the monitor only reads what is
  already there.

Checked 2026-12-12:

- **Unit tests:** 9 tests on hand-made history: honest lock, claim and cancel
  raise nothing; each alert above fires, and only when it should (the paused
  spend, before and after the pause); a failed script is ignored; Blockfrost's
  raw shape is read.
- **Preprod:** on the real instance, 13 events (2 locks, 2 claims, 1 cancel, 4
  proposals, 2 pauses, 2 unpauses) classified, and no alerts. The paused claim
  and cancel tests were rejected by the validator, so they are not on the chain.
- **Not checked:** an alert on the real chain, since no rule has been broken
  there. The detection is only exercised by the unit tests.
