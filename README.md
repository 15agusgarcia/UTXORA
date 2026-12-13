# UTXORA

**A Cardano vesting contract that defends itself, and a security platform that keeps attacking it.**

UTXORA locks funds for someone and releases them little by little, like a salary or a grant paid over time. An administrator can freeze everything in an emergency. Around that contract sits **Sentinel**, a continuous security platform: instead of auditing the contract once, it keeps attacking it, proves what it finds by running it, remembers every attack it has learned, and watches the contract once it is live.

Built for the Cardano hackathon. It runs on **Preprod**.

**Live app: https://15agusgarcia.github.io/UTXORA/**

The hosted app is static: your browser talks to Koios Preprod directly. Two things need the local app instead: the Gate's node evaluation (the other Gate checks still run) and *Scan a Repository*.

> **What this is not.** It is not an audit and it does not prove the contract is secure. It shows that the attacks we know are rejected, and keeps checking that they stay rejected. See [Limits](#limits-read-this).

## Team

- **Agustina García** ([@15agusgarcia](https://github.com/15agusgarcia))

## Deployed on Preprod

Everything below runs on **Cardano Preprod** (a test network, no real value).

| What | Value |
|------|-------|
| Vesting validator (`vesting.pausable_vesting.spend`), script hash | `1368ee61c9446a444b78a282ad1ed8959b99988ff5962f97ac13eb04` |
| Vesting script address | `addr_test1wqfk3mnpe9zx53zt0z3g9tg7mz2ehxvc3l6evtuh4sf7kpquxuy6a` |
| Settings UTxO (the pause switch, from contracts-library) | `a3fb8264b6ae1e6534e2e433a4bd8979d90dc36cd29147c776bda44e50d7dc5e#0` |
| Settings seed UTxO (`frontend/src/deployment.json`) | `7a07d65431003c3460e546f368565517da7d5ba8f7f959bf990441fa052f987f#0` |
| Minting policies | None deployed on Preprod. The vesting holds plain ADA and any token a locker adds; the `gift_card` policy of the scaffold example only runs in tests. |

The script hash comes from `reports/sentinel/preprod-results.json`, and the address is that hash as an enterprise script address on the test network. The script is parameterised by the Settings policy, so its hash differs from the unparameterised one in `reports/sentinel/provenance.json`. Check both on a Preprod explorer.

## Business model (pitch)

**Who pays.** Teams that ship Cardano smart contracts and cannot afford to re-audit on every release.

**What they pay for.** Sentinel as a service: the attack library running against their contract on every change, continuous monitoring once it is live, and a signed audit certificate they can show their users.

**How it earns.**

1. *Subscription per monitored contract.* A free tier for open-source projects on Preprod; paid tiers for mainnet monitoring and alerts.
2. *Audit certificates.* A fee per signed, reproducible certificate (hashes of the source, compiled script and attacks run), cheaper than a manual audit and refreshed on each release.
3. *Vesting as the showcase product.* UTXORA's vesting is a real use case (salaries, grants, team token unlocks) that proves the platform on a contract it protects itself. A small optional fee on vesting positions can fund the monitoring.
4. *Shared attack library.* Every attack learned improves every customer's checks, which is what makes it worth paying for over a one-off audit.

**Why it can work.** One audit is a snapshot, but contracts change and old bugs come back. Selling the *continuous* part gives recurring revenue and a reason to stay.

**What is not proven.** These are our hypotheses: no customers, prices or revenue yet. See [Limits](#limits-read-this).

## Credits and pre-existing parts

The project was scaffolded with [`cardano-init`](https://github.com/input-output-hk/cardano-init) and uses IOG's [contracts-library](https://github.com/input-output-hk/contracts-library) (Settings and pause), [Aiken](https://aiken-lang.org), [MeshJS](https://meshjs.dev) and [Yaci DevKit](https://devkit.yaci.xyz). The gift card in the scaffold is the template's worked example. The vesting validator, Sentinel, the Security Gate, the attack library and the app are new work for this hackathon.

## Hosted app vs local app

The hosted app (GitHub Pages) is static, so two features only exist when you run the app on your own machine. This is by design, not a bug: both need secrets (a Preprod node key, an AI key) that must never be shipped to a public website.

| Feature | Hosted app | Local app |
|---------|------------|-----------|
| Vesting with a CIP-30 wallet, Security Gate checks | Yes | Yes |
| Security Reports, Attack Library, Script Verification, Audit Certificates | Yes | Yes |
| Gate: evaluation by a real Preprod node (Ogmios) | No, the other Gate checks still run | Yes, with Demeter ports in `.env.demeter` |
| Scan a Repository | No | Yes, answers only to this machine |

**Run the local app** (Node 22+, [Aiken](https://aiken-lang.org), [`just`](https://just.systems)):

```bash
just build       # on-chain first, so the blueprint exists
just frontend    # the app on http://localhost:5173
```

It works without keys, reading Preprod through Koios (see `frontend/.env.example`). Add a Demeter `.env.demeter` (see `off-chain/.env.example`) to turn on the node evaluation. Scan a Repository needs `ANTHROPIC_API_KEY` or Claude Code installed.

**Evidence that both work** is saved in the repository, so you can check it without running anything: the attacks judged by a Preprod node are in [`reports/sentinel/preprod-results.json`](reports/sentinel/preprod-results.json), and the Gate's results on Preprod are described in [Results so far](#results-so-far).

## Contents

1. [The problem](#the-problem)
2. [What is inside](#what-is-inside)
3. [How the pieces fit](#how-the-pieces-fit)
4. [Try it](#try-it)
5. [Results so far](#results-so-far)
6. [Limits (read this)](#limits-read-this)
7. [Repository layout](#repository-layout)
8. [Commands](#commands)
9. [Specification](#specification)

## The problem

Smart contracts on Cardano follow the eUTxO model, which removes some classes of bugs (such as reentrancy) but brings its own: **datum hijacking**, **double satisfaction**, **missing UTxO authentication** and **unchecked inputs**. A single audit can miss them, and a fixed flaw can quietly come back in the next version. UTXORA's answer is to make attacking the contract a permanent, automated, reproducible part of the project.

## What is inside

### The protocol: pausable vesting

`on-chain/validators/vesting.ak` (Aiken). Linear vesting, composed from IOG's [contracts-library](https://github.com/input-output-hk/contracts-library): a **beneficiary** claims what has vested, the **locker** recovers what is left after a recovery time, and an **administrator** can pause the whole protocol through a Settings UTxO. The pause freezes claims **and** cancels, so a pause cannot be used to let a locker take funds that already vested.

Five invariants hold, and everything else is reviewed against them: nothing moves while paused, a forged Settings UTxO is never accepted, a claim never removes more than what has vested, a claim never changes the datum of what stays locked, and each spent position keeps its own remainder. Details in [`spec/vesting.md`](spec/vesting.md).

### Sentinel: the security platform

| Module | What it does |
|---|---|
| **AI Security Engine** | Five agents that work as a pipeline. The *Researcher* reads a validator and proposes where it could break. The *Attack Generator* turns each hypothesis into a concrete attack, as data and never as code. The *Transaction Builder* (no AI, so its verdict cannot be argued) builds and runs it next to an honest control. The *Security Verifier* reviews each verdict and can only make it more cautious. *Remediation & Regression* proposes a patch, then runs every attack again to prove the fix works and honest use still does. An orchestrator runs the chain. |
| **Attack Simulator** | The attacks reproduced as real transactions on a local devnet, with whether the validator accepted them. |
| **Security Reports** | Findings with severity, impact, evidence and a verified fix. Split into pages: summary, findings, the **corrected code** (patch with diff and a copy button), other attacks, and your own contract. Every finding is labelled as coming from the lab or from your contract. |
| **Attack Library** | Every attack UTXORA knows, saved as a case with the rule it tries to break and the verdict it must get. `just regress` replays all of them against the current contract and fails if an attack that used to be rejected now works. The page shows them as a wall of tiles, one per attack. |
| **Security Gate** | A second line of defence in the browser. Before your wallet is asked to sign a lock, claim or cancel, it decodes the transaction from its bytes and checks it against the invariants, so a tampered app or wallet is caught too. A Preprod node also evaluates the scripts. A failed check means the transaction never reaches your wallet. |
| **Script Verification** | The chain of evidence from source to compiled script: hashes of every source file, a reproducible rebuild, and the script hashes. The page repeats in the browser what it can. |
| **Audit Certificates** | A signed record (Ed25519) of what was audited and the results, checked in the browser. It can be recorded on Cardano as a CIP-20 message. |
| **Sentinel Monitoring** | Watches the live contract on Preprod and raises an alert when a rule breaks, such as funds leaving while paused, more than what vested leaving, or a changed datum. |
| **Scan a Repository** | Paste a public GitHub link and the Researcher reads its Aiken validators. It returns hypotheses, never findings, marked "not executed". It runs only on your local server and stays on your machine. |

### The lab

Four small contracts built **vulnerable on purpose** (`on-chain/validators/vulnerable/`), one per vulnerability class, each with a fixed twin (`fixed/`). They are how Sentinel proves it finds real flaws and that its fixes work. They are not UTXORA's protocol, and the app labels them as lab contracts.

## How the pieces fit

```
 on-chain/ (Aiken)          off-chain/ (MeshJS, TypeScript)          frontend/ (React + Vite)
 vesting.ak, lab validators ─ blueprint ─▶ transactions, Gate, Sentinel ─▶ the app
        │                                         │   ▲
        └────────── blueprint/plutus.json ────────┘   └── .env (connection seam)
                                                      │
              Demeter (Blockfrost + Ogmios) ◀─────────┤  Preprod
              Yaci DevKit (local devnet)    ◀─────────┘  lab attacks
```

Components talk through a contract, not through each other: the **CIP-57 blueprint** (`blueprint/plutus.json`) carries the validators from on-chain to off-chain, and the root **`.env`** carries connection details. Each component builds, tests and cleans on its own. See [`AGENTS.md`](AGENTS.md).

Attacks are judged **twice**: by Mesh's local evaluator and by a real Preprod node through Ogmios (Demeter). A verdict only counts when they agree. Nothing is signed or submitted in these evaluations, so no funds are ever at risk.

## Try it

**You need:** Node 22+, [Aiken](https://aiken-lang.org), [`just`](https://just.systems), and for the Vesting page a CIP-30 wallet (Lace or Eternl) set to **Preprod** with test ADA from the [faucet](https://docs.cardano.org/cardano-testnets/tools/faucet).

```bash
just build       # on-chain first, so the blueprint exists
just test        # builds the blueprint, then every component's tests
just frontend    # the app on http://localhost:5173
```

The app reads Preprod through Demeter when `.env.demeter` has your ports, and through Koios otherwise (public tier, no key needed).

**A tour of the app**

1. **Overview**: what UTXORA is and where each part lives.
2. **Vesting**: connect a wallet, lock tADA for someone and set a schedule. Every step runs through the Security Gate before you sign.
3. **Security Reports**: what Sentinel found in the lab, the corrected code for each, and, on the *Your contract* page, the attacks judged by a Preprod node against the real vesting.
4. **Attack Library**: the memory wall. Green means the contract still rejects that attack.
5. **Script Verification** and **Audit Certificates**: the evidence, and a signed record you can verify in the browser.
6. **Scan a Repository**: paste a GitHub link, such as a small Aiken project with a permissive license.

**Replay the evidence yourself** (these need Demeter ports in `.env.demeter` and an address with a few test ADA, only to pay for the draft transactions):

```bash
just -f off-chain/Justfile sentinel-preprod <address>      # 4 attacks and a control on the deployed vesting, judged by a node
just -f off-chain/Justfile regress --preprod <address>     # the whole library against the vesting
just -f devnet/Justfile dev                                # then, in another terminal:
just -f off-chain/Justfile regress --lab                   # the lab cases on a local devnet
```

## Results so far

All of this is reproducible with the commands above; the evidence is in [`reports/sentinel/`](reports/sentinel).

- **Lab:** Sentinel confirmed **4 findings** in the vulnerable validators (2 critical, 2 high), and each proposed fix was verified: the attack is rejected afterwards and honest use still works.
- **The real vesting:** **12 attacks rejected** by both evaluators, each next to an honest control that was accepted. 4 are the Preprod audit (over-claim, datum rewrite, double satisfaction, forged Settings) and 8 come from the library: cancel before the recovery time, cancel or claim a position that is not yours, claim before the schedule starts, and four attacks on a position that also holds a token (strip it, swap it for a fake, one remainder for two positions, lower its total in the datum).
- **The pause on Preprod:** a claim and a cancel were both refused by the validator itself while the protocol was paused, and accepted before and after.
- **The Gate:** 13 unit tests on hand-made transactions, and on Preprod an honest lock passed while three tampered ones (another beneficiary, less locked, an extra output to a stranger) were blocked.
- **The attack library:** 15 cases (8 vesting, 7 lab), all passing. An early run flagged two lab cases as regressions; they were not. Their attack only works about half of the time, because the chain decides the order of the inputs. The library now retries that kind of case without ever being lenient with the fixed validator. The history keeps both runs.
- **Tests:** 172 pass.

## Limits (read this)

- **It is not an audit.** The attacks cover the cases we thought of and the Researcher proposed. The Researcher proposed no hypothesis for the vesting, which is consistent with the results but proves nothing about safety. An external audit is needed before real funds.
- **contracts-library is pre-release and not audited.** Its behaviour and script hashes may change between v0.x releases; versions are pinned.
- **The Gate's claim and cancel checks have not been run against Preprod yet**; they need an open position and a signature. Its lock check has.
- **Tokens are hypothetical in the Preprod evaluation.** A plan cannot mint, so the tokens exist only inside the evaluation. Sentinel's checks have no token predicate yet, so a token theft would be judged by its ADA effect.
- **The certificate's on-chain recording was not exercised against a wallet.** The hash and signature checks were.
- **A scan is a list of suspicions.** Nothing is executed on third-party code, nothing is confirmed, and results are kept out of the repository on purpose. If one holds, report it privately to the project.
- **Preprod is a test network.** No real value is involved.

## Repository layout

```
utxora/
├── on-chain/        Aiken: vesting.ak, the vulnerable lab validators and their fixed twins
├── off-chain/       MeshJS: transactions, Security Gate, monitor, and Sentinel
│   ├── src/sentinel/    the agents, executors, regression run and reports
│   └── attack-library/  one JSON file per known attack
├── frontend/        React + Vite app (the pages above) and the local scan API
├── devnet/          Yaci DevKit: a throwaway local chain for the lab attacks
├── blueprint/       CIP-57 blueprint (plutus.json lands here after `just build`)
├── spec/            vesting.md, sentinel.md and the gift-card example
├── reports/sentinel/  the evidence: reports, results, provenance, certificate, regression history
└── Justfile         build, test and clean
```

## Commands

Everything runs through [`just`](https://just.systems). The top level aggregates only `build`, `test` and `clean`; the rest lives in each component (`just -f <dir>/Justfile --list`).

| Task | Command |
|---|---|
| Build everything | `just build` |
| Run every test | `just test` |
| The app | `just frontend` |
| Build the hosted site | `just -f frontend/Justfile pages` |
| Deploy the pause switch (Settings) | `just -f off-chain/Justfile settings-init` |
| Pause / unpause | `just -f off-chain/Justfile pause` / `unpause` |
| Run the whole agent pipeline | `just -f off-chain/Justfile sentinel-agents --engine claude-code` |
| Build the security report | `just -f off-chain/Justfile sentinel-report` |
| Evaluate attacks on Preprod with a node | `just -f off-chain/Justfile sentinel-preprod <address>` |
| Replay the attack library | `just -f off-chain/Justfile regress --preprod <address>` (add `--lab` with a devnet) |
| Check a transaction with the Gate on Preprod | `just -f off-chain/Justfile gate-check <address>` |
| Script provenance / signed certificate | `just -f off-chain/Justfile provenance` / `audit-certificate` |
| Watch the live contract | `just -f off-chain/Justfile monitor --watch` |
| Research a repository from the terminal | `just -f off-chain/Justfile sentinel-repo <github-url>` |

The agents need a model: the Claude API (`ANTHROPIC_API_KEY`) or your Claude Code session. Choose with `--engine api|claude-code`.

### Network

The network is one line in [`.env`](.env): `CARDANO_NETWORK=preprod`. That file is the connection seam: a component that provisions a local endpoint writes it, and the others read it and fall back to Demeter when it is blank. Keep the local devnet URLs out of commits. Demeter ports go in `.env.demeter`, which is git-ignored and never printed.

## Specification

The spec is the statement of intent the code is reviewed against.

- [`spec/vesting.md`](spec/vesting.md): the protocol, its invariants, the Security Gate and what was checked on Preprod.
- [`spec/sentinel.md`](spec/sentinel.md): the vulnerability lab, the five agents, the Preprod evaluation, the attack library, scanning repositories, script provenance, the audit certificate and monitoring.
- [`spec/giftcard.md`](spec/giftcard.md): the example protocol the project was generated with.

Generated with [`cardano-init`](https://github.com/input-output-hk/cardano-init). Guidance for AI coding agents is in [`AGENTS.md`](AGENTS.md).
