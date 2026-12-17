# Maintainer Decision Brief: Ergo Post-Quantum Migration

- **Audience:** Ergo core protocol maintainers (`ergo`, `sigmastate-interpreter`, `sigma-rust`) and reviewers with limited review time
- **Reading Guide:** **Sections 1-2 (~3 minutes)** are the executive summary and the 6-question Decision Card (`P1-P6`). **Sections 3-4** are optional reference tables (real `CandidateGenerator` migration scenarios, `145k` `reg01` saturation, local verification, Pi 4 calibration call, and audit map).
- **Status:** Unaudited pre-production reference architecture; zero consensus change activated on Ergo Mainnet or Testnet; zero upstream node/interpreter PRs opened prior to maintainer alignment
- **Full Dossier:** [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md) | [Ecosystem Fallout Matrix](ECOSYSTEM-DEFI-FALLOUT-MATRIX.md) | [P2S Census v2](MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json) | [Claims Ledger](claims.json) | [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md) | [Interactive Simulator](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html)

---

## 1. Five-Bullet Executive Summary (3-Minute Core)

1. **Zero fork needed to start today:** Layer 0 stateless FIPS 205 `SLH-DSA-SHA2-128s` vaults (`64 B` stub, `0` NFT, `0` registers) run on Sigma v6 today (confirmed Mainnet micro-PoCs `#1,935,300` Pure and `#1,937,559` Hybrid, `93` Lean 4 theorems, `51/51` `ergo-6.0.8.jar` gate, upstream `sigma-rust@e8689340` co-signing). Deployable-without-fork, **offline-tested, unaudited** shortcuts ([`ZeroForkPqShortcuts.scala`](../src/main/scala/ergo/quantum/ZeroForkPqShortcuts.scala), verified offline on `ergo-6.0.8.jar` + `sigma-rust@e8689340` default `var(7) = d10100` `sigmaProp(false)` filler: `14` matching verdicts, `1` matching re-sign, `1` expected `SIGN_FAIL`, no live Mainnet tx yet) cut Layer 0 cost by `20,864` units (Variant B hoisted: `83,536` vs `104,400`), hide EC keys at rest via `W_v2` (`364 B` peacetime; one SLH-DSA signature sweeps `260` HD addresses unlinkable at rest under `1M` cost or `783` under `96 KiB`, linking spent inputs on chain), and add `635 B` `Quantum Airlock` rescue plus `Arm-Then-Finalize` timelocks.
2. **Real `CandidateGenerator` block limits still leave wide proactive headroom:** At `#1,931,740`, `93.02%` of non-protocol ERG (`77.81M ERG` across `145,091` P2PK addresses; top `9,922` whales hold `96.69%`) is exposed at rest. Full `ergo-6.0.8.jar` block assembly (`collectFees = 10,298 + 2,496 * N`, emission `14,059`, `500k` reserve) caps plain 1-in/2-out P2PK at **`470` tx/blk** (not `559` or `596`), while 40-in consolidation packs `59` tx/blk (`2,360` UTXOs/blk). Migrating all `9,922` whales at `10%` block share spans **`5.63-30.07 h`** at consensus ceilings (**`7.07-33.10 h`** at real `CandidateGenerator` rates `47`/`30`/`10` tx/blk for 1/4/20 UTXOs/addr), leaving `>90%` block headroom.
3. **Layer 2 (`0xBA`) vs Layer 1 (Rev 5) and real `reg01` limits:** Layer 2 (`0xBA`, `104 B` payment + `277 B` 40-in batch custody, `11,130` Scala `40212134` / Rust `13233575` differential cases with `0` discrepancies and 2-input `277 B` `6.0.8` soft-fork carriage replay) delivers steady-state capacity (`156` projected tx/blk vs `70` assembled [`68..73` by ordering, `103,482` median; `69` formula-modeled at `104,400`] real L0 Pure; `~5.8x` lower projected node cost; zero AST backup). Layer 1 (Rev 5) protects the **dormant long tail, not unmigrated whales**: one 18-in tx sweeps `14.06M ERG` in 1 block while arming takes `21.4-55.5 h` (`38.4 h` mean) and minimum disarm locks in for **`91.0 days`** (`65,536` blocks; top 2 producers hold `61-65%`). Measured `145,091`-entry `reg01` AVL+ proofs give **`W_max = 46`/blk** on the primary empty-`regMiner` batch (`45..48` across alternative batches; `24..31` with `regMiner` markers; first breach of `24,576 B` at `13,520` entries, with `20` full batches still fitting later). Parameter voting (`1%/epoch`) takes **`70` epochs (`~99.6 days`)** to double `maxBlockCost`.
4. **Full crypto-agility (zero lock-in):** EIP-0055 Rule B (`ergoplatform/eips#112`) + Layer 0 commits Ergo to zero permanent signature choice; future primitives receive a dedicated `schemeId` under the same BIP39 seed, keeping stateless `SLH-DSA` as default and stateful `SHRINCS` strictly experimental.
5. **Decoupled and locally verifiable:** Layer 3 (`EIP-0045`, `0xB9`) never blocks Layers 0-2. Run `node scripts/evaluate-all.mjs --quick` (`~40s`, prints pasteable `REPLICATION_LINE`) or `sbt test` (131 tests, `~3-4 min`).

---

## 2. One-Page Decision Card (6 Questions to Unblock the Roadmap)

A six-line reply on `P1` through `P6` directs all downstream EIP and upstream prototype PRs:

| ID | Open Maintainer Question | Default Recommendation | Alternative & Exact Consequence |
| :---: | :--- | :--- | :--- |
| **P1** | **Native Layer 2 parameter set (`0xBA`)?** | **`SLH-DSA-SHA2-128s`** (FIPS 205 Cat-1, `32 B` PK, `7,856 B` sig, `~156` tx/blk, matches EIP-0055 Scheme `2` & Layer 0). | `192s` (`16,224 B`, `~77` tx/blk) or `256s` (`29,792 B`, `~42` tx/blk): `2.1x-3.8x` wire, `~2x-3x` cost, new `schemeId` & recalibration. |
| **P2** | **Layer 2 opcode surface?** | **Top-level opcode `0xBA`** (`#1002 ChangedRule`, `104 B` payment / `277 B` batch, drop-in soft fork verified on tested `ergo-6.0.8.jar` paths). | `SGlobal.11` (`108 B`): **blocked** as a direct soft fork on `ergo-6.0.8.jar` (missing `#1016` + `(1,1)`/`(4,4)` split); requires pre-v7 node release first. |
| **P3** | **Soft-fork order (`L1` vs `L2`) & `ergo#2251`?** | **Joint `L1 + L2` or `L2` before `L1`** (solves L1's token destination via `104 B` `0xBA` + `277 B` batch). **Mandatory before ANY L1 activation:** fix [`ergo#2251`](https://github.com/ergoplatform/ergo/issues/2251) or tighten Rev 5 §4.2 packing to `<= 858 B`. | `L1` before `L2`: additionally requires auditing a new `TokenVaultDepositBox` or `ergo-slhdsa-pure-v1`, plus the same `ergo#2251` / `<= 858 B` gate. |
| **P4** | **Layer 1 Lane 3 (STARK seed turnstile)?** | **Keep disabled in Rev 5** until `EIP-0045` Part II freezes a Private-Witness ZK + QROM-audited profile; reuse `65,535 B` `proofChunks` + direct miner inclusion. | Enabling early on an unblinded public-integrity STARK risks BIP39 seed (`S`) leakage or soundness failure. |
| **P5** | **Admit 2019 pre-EIP-3 `pathTag = 2` (`m`, `m/k`) in Lane 3 Turnstile?** | **Admit `pathTag = 2` for proposed Lane 3 (Turnstile)** (pinned to `sigmastate@baa61031` / `ergo@c1a69f65`). Rev 5 Lane 2 stays on hardened `m/44'/429'`. | Omitting `pathTag = 2` leaves surviving 2019 `usePreEip3Derivation = true` wallets reliant on peacetime `0x01` enrollment or Lane 4 drip. |
| **P6** | **Layer 1 arm/disarm governance (`513/1024` arm vs `90%` / `91.0 d` disarm)?** | **Explicit maintainer choice (Rev 5 baseline is Option A; modeled alternatives B/C1/C2 verified in `Layer1GovernanceAndHistorySpec`):** choose **Option A** (permanent `513/1024` ratchet + high peacetime `0x01`), **Option B** (higher arm threshold, e.g. `768/1024`), or **Option C2** (bounded renewable lease: `615/1024` = `60%` arm/renew, `10,240`-block = `14.22 d` lease, hard cap of `3` cumulative leases = `42.67 d` max with re-arming refused after exhaustion unless confirmed permanent at `768/1024` = `75%`). | Under observed hashpower (`61-65%` top 2 producers), Option A lets the coalition arm while either producer alone vetoes `>90%` (`91.0 d` min) disarm. Under uncapped Option C1 (`60%` renew), a `65%` coalition clears one renewal at `~99.955%` binomial probability (`~99.55%` across `10` consecutive renewals, external binomial model); Option C2 caps unilateral false alarms at `42.67 d` max (`14.22 d` unrenewed) while allowing real Q-Day arming and `75%` permanent lock. |

**Fast 30-second reply template for ErgoForum / GitHub:**
```text
P1: 128s (or 192s/256s)
P2: 0xBA (or SGlobal.11)
P3: L2-first / Joint L1+L2 (or L1-first) + ergo#2251 fix or <= 858 B L1 packing
P4: Keep Lane 3 disabled until EIP-0045 Part II ZK+QROM
P5: Admit pathTag=2 for proposed Lane 3 Turnstile (or skip)
P6: Option A (513/1024 + 91d disarm) | Option B (higher arm threshold) | Option C2 (615/1024 10,240b lease, 3-lease cap 42.67d, 75% permanent)
```

---

## 3. Reference: Global Mainnet Migration & `CandidateGenerator` Scenarios

Derived from [`MAINNET-PQ-CENSUS-2026-SNAPSHOT.json`](MAINNET-PQ-CENSUS-2026-SNAPSHOT.json) via `node scripts/ergo-pq-migration-simulator.mjs` (interactive calculator: [`migration-simulator.html`](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html)). The closed-form candidate law (`collectFees = 10,298 + 2,496 * N`, emission `14,059`, `500,000` reserve) is directly assembled on unmodified `ergo-6.0.8.jar` for plain P2PK (`470`), 20-in (`107`), 40-in (`59`), Layer 0 Pure (`70` assembled [`68..73` by ordering, `103,482` pool median]; `69` formula-modeled at `104,400`), and P2MR Leaf 0 (`458`); other steady-state rows below are **formula-modeled** from their measured or projected single-tx costs:

| Scenario (`maxBlockSize = 1,271,009 B`, `maxBlockCost = 8,001,091`, `720` blk/day) | Share / Cap | Consensus Rate (Candidate Formula / Assembled) | Consensus Blocks / Time | Real CandGen Time | Basis / Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Proactive (`1` UTXO/addr): Top `9,922` whales (`96.69%`)** | `10%` block | `59` tx/blk (`47` real CandGen; `>90%` free) | `169` blks / **`5.63 h`** | **`7.07 h`** (`212` blks) | `10.91 ERG` (`0.0011/tx`) |
| **Proactive (`4` UTXOs/addr): Top `9,922` whales (`96.69%`)** | `10%` block | `36` tx/blk (`30` real CandGen; `>90%` free) | `276` blks / **`9.20 h`** | **`11.03 h`** (`331` blks) | `10.91 ERG` (`0.0011/tx`) |
| **Proactive (`20` UTXOs/addr): Top `9,922` whales (`96.69%`)** | `10%` block | `11` tx/blk (`10` real CandGen; `>90%` free) | `902` blks / **`30.07 h`** | **`33.10 h`** (`993` blks) | `10.91 ERG` (`0.0011/tx`) |
| **Proactive (`1` -> `4` UTXOs/addr): All `145,091` P2PK (`100%`)** | `10%` block | `59` -> `36` tx/blk (`47` -> `30` real CandGen) | `2,460` -> `4,031` / **`3.42` -> `5.60 d`** | **`4.29` -> `6.72 d`** | `159.60 ERG` (`0.0011/tx`) |
| **Peacetime `0x01` Enrollment (optimistic `W_block=64` upper bound)*: Top `9,922`** | `25%` registry | `16` writes/blk upper (`W_max = 46` selected empty-`regMiner` batch, `45..48`; `24..31` w/ `regMiner`) | `621` blks / **`20.70 h`** *(upper)* | `902` blks *(at `11`/blk)* | `19.84 ERG` (`0.002/tx`) |
| **Peacetime `0x01` Enrollment (optimistic `W_block=64` upper bound)*: All `145,091`** | `25%` registry | `16` writes/blk upper (`64` first breaches `24,576 B` at `13,520` entries) | `9,069` blks / **`12.60 d`** *(upper)* | `13,191` blks *(at `11`/blk)* | `290.18 ERG` (`0.002/tx`) |
| **Baseline: Legacy Plain P2PK (`1in/2out`, `253 B`, `13,406` cost)** | `100%` block | `596` consensus (**`470` assembled**; `40`-in: `59` = `2,360` UTXOs/blk) | N/A | Ongoing | Assembled `ergo-6.0.8.jar` |
| **Steady State: Layer 0 Pure `SLH-DSA` (`64 B` stub, `1,660 B` AST)** | `100%` block | `76` consensus (**`70` assembled** [`68..73` by ordering, `103,482` median]; `69` formula-modeled at `104,400`) | N/A | Ongoing | Assembled `ergo-6.0.8.jar` |
| **Steady State: Layer 0 Variant B Hoisted `SLH-DSA` (`1,696 B` AST)** | `100%` block | `95` consensus (**`86` formula-modeled**, `83,536` cost, `-20,864` vs frozen) | N/A | Ongoing | Offline-tested, unaudited |
| **Zero-Fork `W_v2` Peacetime Leaf 0 (`364 B`, `0 B` EC key at rest)** | `100%` block | `550` consensus (**`439` formula-modeled**, `14,524` cost; `458` assembled on P2MR Leaf 0) | N/A | Ongoing | Offline-tested, unaudited |
| **Zero-Fork `W_v2` Cross-Addr Sweep (`260` addrs, `<= 1M` portable)** | `100%` block | `8` tx (`2,080` UTXOs) (**`7` formula-modeled = `1,820` addrs/blk**; `783`/tx at `96 KiB`) | N/A | Crisis sweep | `var(7) = d10100`, unaudited |
| **Zero-Fork `Quantum Airlock` Solo Evacuation (`635 B`, `0` SLH sig)** | `100%` block | `521` consensus (**`419` formula-modeled**, `15,348` cost; `220`/tx batch) | N/A | Crisis push | Offline-tested, unaudited |
| **Steady State: Layer 2 Native `0xBA` Payment (`104 B`, `1in/2out`)** | `100%` block | `156` tx/blk (**`156` formula-modeled**, size-bound, `112,320` tx/day) | N/A | Ongoing | Proposed `18,036` proj. cost |
| **Consolidation: Layer 2 `0xBA` Batch (`277 B`, `40`-in Mode `0+2`)** | `9.8%` relay cap | `9,643 B` wire (`-96.95%` vs `104 B`), `7,722` script block cost | N/A | Ongoing | Scala 40-in; 2-in `6.0.8` carriage |
| **Emergency Fallback: Unenrolled `Gate.io` `5.27M ERG` box (Lane 4)** | N/A | `100 ERG` max / `725` blks (contested throttle; **tokens frozen**) | `38,349,600` blks | **`~145.8 yrs`** | HSM bricked; pre-migrate |

*\*Measured `ergo-6.0.8.jar` `BatchAVLProver` `reg01` (`48 B`) saturation (`13,872/13,872` `BatchAVLVerifier` proofs): `64` writes first exceed Rev 5's `24,576 B` Layer 1 Extension cap at `13,520` entries (`2,035/2,265` full blocks exceed cap, `20` full batches still fit after the first breach). At `145,091` entries, the selected batch fits **`W_max = 46`** (`45..48` across alternative empty-`regMiner` batches), `31` (`1,000` `0x05` markers), and `24` (`26,560` markers, due to `0x04` absence lookups in `regMiner`). Dynamic parameter voting (`Parameters.updateParams`, `1%/epoch`) needs **`70` consecutive approved epochs (`71,680` blocks, `~99.6 days`)** to double `maxBlockCost` (`10` epochs / `~14.2 days` for `+10%`), so it is a peacetime pre-positioning lever, not a crisis lever.*

---

## 4. Reference: Local Verification, Hardware Calibration & External Audit Map

### A. Verify Locally (Under 1 Minute Node Check; ~3-4 Minutes Full Scala Suite)
```bash
node scripts/evaluate-all.mjs --quick   # Rule B (111 negatives), SLH-DSA SDK (31 guards + mod 15), Scorecard (21/21), Simulator (1,440 HTML) & docs/claims guard (~40s; emits REPLICATION_LINE)
sbt test                                # Runs all 131 Scala tests across 24 suites incl. ZeroForkPqShortcuts, L1 FSM/P6 & Turnstile (~3-4 min)
sbt benchSlhDsa                         # Runs Layer 2 0xBA hardware calibration in a clean forked JVM (~30-60s)
```

### B. Community Hardware Calibration Still Needed (Before Locking Layer 2 `0xBA` Cost Constants)
Physical Raspberry Pi 5 (ARMv8 SHA2, `@odiseusme` on ErgoForum `#5447`) and x86-64 SHA-NI are measured. Running `sbt benchSlhDsa` on any **Raspberry Pi 4 (Cortex-A72 without ARMv8 SHA2)** or **older x86-64 CPU without SHA-NI** supplies the missing slow-tail calibration (alongside ARM64 `sigma-rust`):
```bash
git clone https://github.com/a-shannon/ergo-quantum-vault && cd ergo-quantum-vault
sbt benchSlhDsa
```

### C. External Human Audit Scope Map (Before Production Custody or Consensus Activation)

| Audit Surface | Primary Files to Inspect | Existing Pre-Audit Evidence | Open Gate |
| :--- | :--- | :--- | :--- |
| **1. Layer 0 Stateless `SLH-DSA` & Zero-Fork Shortcuts** | `StatelessSlhDsaVaults.scala`, `ZeroForkPqShortcuts.scala`, `formal/` (`93` Lean theorems) | Mainnet `#1,935,300` & `#1,937,559`, `51/51` + `ZeroForkPqShortcuts` `ergo-6.0.8.jar` wire gates, `sigma-rust@e8689340` default `var(7)` parity (`14` verdicts + `1` re-sign + `1` expected `SIGN_FAIL`), Lean replay | External audit of FIPS 205 -> ErgoScript mapping, `ZeroForkPqShortcuts` custody/veto guards, `M1` malleability, and `ergo#2251` splitting |
| **2. Pure-JS Wallet, Rule B & Scorecard SDKs** | `scripts/ergo-pq-rule-b.mjs`, `scripts/ergo-pq-slhdsa-wallet.mjs`, `scripts/ergo-pq-readiness-scorecard.mjs` | `111` negative Rule B cases (`9/9` dialects + Scheme `101` recovery), `4/4` ACVP, OpenSSL `3.5+` diff, strict Sigma register & `31` SLH-DSA builder guards + `fips205Mod15Oracle=10/10`, `21/21` Scorecard tests, upstream `sigma-rust@e8689340` co-signing bundle + `@fleet-sdk/core@0.6.4` probe | External audit, live Nautilus/Satergo UI test, and physical Ledger Bolos `"ergo-pq/v1"` smoke test ([WALLET-QUICKSTART-CHECKLIST.md](WALLET-QUICKSTART-CHECKLIST.md)) |
| **3. Layer 1 Dormant Break-Glass (Rev 5)** | `DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md`, `Layer1BreakGlassModel.scala`, `Layer1GovernanceAndHistorySpec.scala`, `ECOSYSTEM-DEFI-FALLOUT-MATRIX.md` | Executable 3-registry AVL+ & `v6.0.8` voting model (`24,576 B`/`32,768 B` caps, `1,905` Two-History rollback checks, `P6` A/B/C1/C2), `145k` `reg01` curve (`45..48` empty `regMiner`, `24..31` w/ markers), closed Section 5 Carrier A `6.0.8` replay (`30/30` to `65,535 B` across P2PK, 2-way `COR`, `2-of-3` `CTHRESHOLD`, `TrueProp`), sanitized P2S Census v2 (`75/75` = `99.609%`) | Full Ergo node implementation, P2P `(tx.id, witnessHash)` relay, `P6` governance decision, and consensus audit |
| **4. Layer 2 Native `0xBA` (`ErgoTree v4`)** | `DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md` + local `sigmastate` (`40212134`) / `sigma-rust` (`13233575`) prototypes | **`11,130`-case 7-category Scala/Rust differential (`0` discrepancies, `816` Cat 7 incl. production `compileForDeployment`, `observation_sha256 b5c25eb2...`, `receipt.json 9de70215...`)**, `277 B` batch custody (Scala `40`-in `9,643 B` / `7,722` script cost; 2-in `ergo-6.0.8.jar` `(4,4)`/`(1,1)` soft-fork carriage replay), `75,000`-row `6.0.8` fuzz (`06dfd0b9`), Pi 5 (`55d2be8`) & x86-64 (`a3a74de6`) bench | Run full upstream workspace CI on `40212134`/`13233575`, wire node-level deployment flags & upstream PRs after `P1-P6`, physical Pi 4 / non-SHA-NI / ARM64 `sigma-rust` calibration, multi-node DevNet |
