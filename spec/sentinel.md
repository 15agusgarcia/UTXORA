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
