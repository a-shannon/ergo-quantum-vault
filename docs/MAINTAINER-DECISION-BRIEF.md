# Maintainer Decision Brief: Ergo Post-Quantum Migration

- **Audience:** Ergo core protocol maintainers (`ergo`, `sigmastate-interpreter`, `sigma-rust`) and reviewers with limited review time
- **Reading Guide:** **Sections 1-2 (~3 minutes)** are the executive summary and the 6-question Decision Card (`P1-P6`). **Sections 3-4** are optional reference tables (migration timeline, local verification commands, hardware calibration call, and audit map).
- **Status:** Unaudited pre-production reference architecture; zero consensus change activated on Ergo Mainnet or Testnet; zero upstream node/interpreter PRs opened prior to maintainer alignment
- **Full Dossier:** [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md) | [Ecosystem Fallout Matrix](ECOSYSTEM-DEFI-FALLOUT-MATRIX.md) | [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md) | [Interactive Simulator](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html) ([source](migration-simulator.html))

---

## 1. Five-Bullet Executive Summary (3-Minute Core)

1. **Zero fork needed to start today:** Layer 0 stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` vaults (`64 B` `treeVersion = 3` stub, `0` NFT, `0` registers, `0` leaf counter) already run on Ergo Sigma v6 (confirmed micro-PoCs on Mainnet `#1,935,300` Pure and `#1,937,559` Hybrid, `93` Lean 4 model theorems, `51/51` offline `ergo-6.0.8.jar` wire gate, and Pure-JS + unmodified upstream `sigma-rust` `develop@e8689340` -> Scala `SigmaPropVerifier` Hybrid Mode `0` co-signing verified verbatim via [`upstream-sigma-rust-hybrid-cosign-bundle-v1.json`](upstream-sigma-rust-hybrid-cosign-bundle-v1.json)).
2. **Proactive migration has wide chain capacity headroom:** At Mainnet Block `#1,931,740`, `93.02%` of non-protocol ERG (`77.81M ERG` across `145,091` P2PK addresses; top `9,922` whales hold `96.69%`) is exposed at rest. Because proactive `P2PK -> PQ` migration spends compact **legacy Schnorr inputs** (`56 B` proof), modeled capacity floors for all `9,922` whales at just `10%` block share span **`~5.63 h`** (`169` blocks, hypothetical `1` UTXO/addr baseline) to **`~30.07 h`** (`902` blocks at `20` UTXOs/addr; archived top 20 addresses alone hold `>= 402` boxes), assuming holders act, while leaving `>90%` block cost headroom.
3. **Layer 2 (`0xBA`) and Layer 1 (Rev 5) solve different problems, and the Q-Day clock favors proactive migration:** Layer 2 (`verifySlhDsaSha2_128s`, `104 B` compact payment + proposed companion **`277 B` batch-capable custody**: Scala JVM `1d584fb9` consolidates `40` UTXOs in `9,643 B` = `-96.95%` wire at `7,722` script block cost, and Rust `13233575` independently verifies the `2`-input `8,236 B` real-signed fixture) provides **post-migration steady-state capacity** (`156` tx/blk vs `76` on Layer 0 = `2.05x` throughput, `18,036` vs `104,400` projected `1in/2out` node cost = `~5.8x` lower projected node cost, zero off-chain AST backup). Layer 1 (Rev 5) protects **the dormant long tail, NOT unmigrated whales**: a single 18-input tx sweeps `14.06M ERG` in 1 block while arming under 100% miner voting takes `21.4-55.5 h` (`38.4 h` mean) after the first vote and minimum successful disarm locks in for **`91.0 days`** (`65,536` blocks; failed votes extend enforcement indefinitely; top 2 observed producers hold `61-65%` near `#1,939,760`, enough to arm together [`~48-50 h` mean depending on block production] while either alone can veto disarm). Under armed Layer 1, unenrolled BIP39 holders can still use Lane 2 commit-reveal, whereas unenrolled non-seed/HSM boxes fall to Lane 4's **contested Schnorr throttle** with **all tokens frozen** (`~145.8 years` for Gate.io's `5.27M ERG` box; full protocol/DeFi analysis in [ECOSYSTEM-DEFI-FALLOUT-MATRIX.md](ECOSYSTEM-DEFI-FALLOUT-MATRIX.md)).
4. **Full crypto-agility (zero lock-in to one primitive):** Adopting EIP-0055 Rule B (`ergoplatform/eips#112`, scheme registry `1..255`) + Layer 0 today commits Ergo to **zero permanent signature choice**. If Bitcoin or the wider ecosystem later standardizes `SHRINCS` or another primitive, it receives its own `schemeId` (e.g., reserved slot `4`) under the exact same BIP39 seed. Local agility and stateful counter-anchor tests confirm **stateless `SLH-DSA` should remain the default** and compact stateful `SHRINCS` strictly experimental until a dedicated hardware-enforced monotonic counter is qualified.
5. **Everything is decoupled and independently verifiable:** Layer 3 (`EIP-0045`, `0xB9` privacy/aggregation) never blocks Layers 0, 1, or 2. Run `node scripts/evaluate-all.mjs --quick` (under 1 minute, `~35-45s`) or `sbt test` (110 tests, `~3-4 min`) to verify locally.

---

## 2. One-Page Decision Card (6 Questions to Unblock the Roadmap)

A six-line reply on `P1` through `P6` is sufficient to direct all downstream EIP and upstream prototype work:

| ID | Open Maintainer Question | Default Recommendation | Alternative & Exact Consequence |
| :---: | :--- | :--- | :--- |
| **P1** | **Native Layer 2 parameter set (`0xBA`)?** | **`SLH-DSA-SHA2-128s`** (FIPS 205 Cat-1, `32 B` PK, `7,856 B` sig, `~156` tx/blk, matches EIP-0055 Scheme `2` & Layer 0). | `192s` (`16,224 B`, `~77` tx/blk) or `256s` (`29,792 B`, `~42` tx/blk): `2.1x-3.8x` larger wire, `~2x-3x` cost, new `schemeId` and recalibration. |
| **P2** | **Layer 2 opcode surface?** | **Top-level opcode `0xBA`** (`#1002 ChangedRule`, `104 B` payment / `277 B` batch tree, drop-in soft fork verified on tested `ergo-6.0.8.jar` paths). | `SGlobal.11` (`108 B`): **blocked** as a direct soft fork on `ergo-6.0.8.jar` (missing `#1016` + `(1,1)`/`(4,4)` split); requires a preparatory pre-v7 node release first. |
| **P3** | **Soft-fork sequence (`Layer 1` vs `Layer 2`) & `ergo#2251`?** | **Joint `L1 + L2` or `L2` before `L1`** (solves Layer 1's token-preserving destination via `104 B` `0xBA`, plus proposed `277 B` batch destination pending admission). **Mandatory before ANY L1 activation (all orders):** either fix [`ergo#2251`](https://github.com/ergoplatform/ergo/issues/2251) (`checkExpiredBox` 32-bit overflow) or tighten Rev 5 §4.2 chunk packing to `<= 858 B`. | `L1` before `L2`: additionally requires an independent audit of a new `TokenVaultDepositBox` or `ergo-slhdsa-pure-v1`, alongside the same `ergo#2251` / `<= 858 B` packing prerequisite. |
| **P4** | **Layer 1 Lane 3 (optional STARK seed-recovery turnstile)?** | **Keep disabled in Rev 5** until `EIP-0045` Part II freezes a Private-Witness ZK + QROM-audited profile; reuse `65,535 B` `proofChunks` + direct miner inclusion. | Enabling early on an unblinded public-integrity STARK risks BIP39 seed (`S`) leakage or soundness failure. |
| **P5** | **Admit 2019 pre-EIP-3 `pathTag = 2` (`m`, `m/k`) in proposed Lane 3 Turnstile?** | **Admit `pathTag = 2` for proposed Lane 3 (Turnstile)** (source-pinned to `sigmastate-interpreter@baa61031` / `ergo@c1a69f65`, verified in `TurnstileSeedWitnessSpec`). Note: Rev 5 Lane 2 is built around hardened `m/44'/429'`; extending Lane 2 would require a separate protocol design and disclosure analysis. | Omitting `pathTag = 2` leaves surviving 2019 `usePreEip3Derivation = true` wallets reliant solely on peacetime `0x01` enrollment or Lane 4 drip. |
| **P6** | **Layer 1 arm/disarm governance asymmetry (`513/1024` arm vs `90%` / `91.0 d` disarm)?** | **Explicit maintainer choice (no default assumed):** either raise the arm threshold / add bounded renewable arm state, OR keep the `513/1024` permanent ratchet paired with a high peacetime `0x01` enrollment campaign. | Under 100% voting, arming takes `21.4-55.5 h` (`38.4 h` mean); under observed hashpower near `#1,939,760` (`61-65%` top 2 producers), the coalition can clear `513/1024` (`~48-50 h` mean depending on block production) while either alone can veto `>90%` disarm (`91.0 d` minimum successful schedule; failed votes extend indefinitely), leaving unenrolled BIP39 holders on Lane 2 and non-seed/CEX/oracle holders in contested Lane 4 with frozen tokens. |

**Fast 30-second reply template for ErgoForum / GitHub:**
```text
P1: 128s (or 192s/256s)
P2: 0xBA (or SGlobal.11)
P3: L2-first / Joint L1+L2 (or L1-first) + ergo#2251 fix or <= 858 B L1 packing
P4: Keep Lane 3 disabled until EIP-0045 Part II ZK+QROM
P5: Admit pathTag=2 for proposed Lane 3 Turnstile (or skip)
P6: [Explicit choice] Keep 513/1024 + 91d min disarm OR raise arm threshold / renewable arm
```

---

## 3. Reference: Global Mainnet Migration Scenarios (CLI & Browser)

Derived from [`MAINNET-PQ-CENSUS-2026-SNAPSHOT.json`](MAINNET-PQ-CENSUS-2026-SNAPSHOT.json) via `node scripts/ergo-pq-migration-simulator.mjs` (hosted interactive calculator: [`migration-simulator.html`](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html), [source](migration-simulator.html)). Proactive rows are **hypothetical homogeneous UTXO-per-address capacity scenarios** (the archived top 20 addresses alone hold `>= 402` boxes):

| Scenario (`maxBlockSize = 1,271,009 B`, `maxBlockCost = 8,001,091`, `720` blk/day) | Share / Cap | Rate (Min Free Headroom) | Blocks | Duration | Est. Fees |
| :--- | :---: | :---: | ---: | ---: | ---: |
| **Proactive (hypothetical `1` UTXO/addr): Top `9,922` whales (`96.69%`)** | `10%` block | `59` tx/blk (`90.11%` cost / `98.70%` size free) | `169` | **`5.63 h`** | `10.91 ERG` (`0.0011/tx`) |
| **Proactive (`4` UTXOs/addr): Top `9,922` whales (`96.69%`)** | `10%` block | `36` tx/blk (`90.18%` cost / `98.44%` size free) | `276` | **`9.20 h`** | `10.91 ERG` (`0.0011/tx`) |
| **Proactive (`20` UTXOs/addr): Top `9,922` whales (`96.69%`)** | `10%` block | `11` tx/blk (`90.82%` cost / `98.28%` size free) | `902` | **`30.07 h`** | `10.91 ERG` (`0.0011/tx`) |
| **Proactive (hypothetical `1` UTXO/addr): All `145,091` P2PK (`100%`)** | `10%` block | `59` tx/blk (`90.11%` cost / `98.70%` size free) | `2,460` | **`3.42 days`** | `159.60 ERG` (`0.0011/tx`) |
| **Proactive (`4` UTXOs/addr): All `145,091` P2PK (`100%`)** | `10%` block | `36` tx/blk (`90.18%` cost / `98.44%` size free) | `4,031` | **`5.60 days`** | `159.60 ERG` (`0.0011/tx`) |
| **Peacetime Layer 1 `0x01` Enrollment (optimistic pre-AVL-proof upper bound, `8.5 KB / 25k`)*: Top `9,922`** | `25%` registry | `16` writes/blk (`95.00%` cost / `89.30%` size free) | `621` | **`20.70 h`** | `19.84 ERG` (`0.002/tx`) |
| **Peacetime Layer 1 `0x01` Enrollment (optimistic pre-AVL-proof upper bound, `8.5 KB / 25k`)*: All `145,091`** | `25%` registry | `16` writes/blk (`95.00%` cost / `89.30%` size free) | `9,069` | **`12.60 days`** | `290.18 ERG` (`0.002/tx`) |
| **Post-Migration Steady State: Layer 0 Pure `SLH-DSA` (`1in/2out`)** | `100%` block | `76` tx/blk (cost-bound, `54,720` tx/day) | N/A | Ongoing | Wallet policy (Mainnet PoC `0.0011`+; [guide](WALLET-INTEGRATION-SLHDSA.md)) |
| **Post-Migration Steady State: Layer 2 Native `0xBA` Payment (`104 B`, `1in/2out`)** | `100%` block | `156` tx/blk (size-bound, `112,320` tx/day) | N/A | Ongoing | Wallet policy (size-scaled) |
| **Post-Migration Consolidation: Layer 2 `0xBA` Batch (`277 B`, `40`-in Mode `0+2`)** | `9.8%` relay cap | `9,643 B` wire (`-96.95%` vs `104 B`), `7,722` script block cost | N/A | Ongoing | Same Scheme `2` key ([Layer 2 §2.4](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md#24-companion-batch-capable-custody-profile-ergo-l2-slh-batchv1-277-b-ergotree-v4-modes-0--2)) |
| **Emergency Fallback: Unenrolled `Gate.io` `5.27M ERG` box (Lane 4 `D(v)`)** | N/A | `100 ERG` max / `725` blks (contested throttle; **tokens frozen**) | `38,349,600` | **`~145.8 yrs`** | HSM bricked; CEX MUST pre-migrate |

*\*`W_block = 64` is an upper bound, not a guaranteed floor: in the reproducible `regMiner` `0x05` marker experiment (`Layer1BreakGlassModelSpec` Test 5; `0x01` enrollment proof sizes remain unmeasured), Rev 5's `24,576 B` Layer 1 Extension cap binds below `64` writes at `26,560` markers (`64` writes hit `24,809 B` framed and roll back; `60` writes fit at `23,394 B` Layer 1 / `23,428 B` complete Extension).*

---

## 4. Reference: Local Verification, Hardware Calibration & External Audit Map

### A. Verify Locally (Under 1 Minute Node Check; ~3-4 Minutes Full Scala Suite)
```bash
node scripts/evaluate-all.mjs --quick   # Runs Rule B (111 negatives, 9/9 classical dialects, Scheme 101 recovery), SLH-DSA SDK (27 guards), 1,440-case HTML parity & docs guard (~35-45s)
sbt test                                # Runs all 110 Scala tests across 22 suites incl. Layer 1 saturation & Turnstile (~3-4 min)
sbt benchSlhDsa                         # Runs Layer 2 0xBA hardware calibration in a clean forked JVM (~30-60s)
```

### B. Community Hardware Calibration Still Needed (Before Locking Layer 2 `0xBA` Cost Constants)
Physical Raspberry Pi 5 (ARMv8 SHA2, `@odiseusme` on ErgoForum `#5447`) and x86-64 SHA-NI are measured. Running `sbt benchSlhDsa` on any **Raspberry Pi 4 (Cortex-A72 without ARMv8 SHA2)** or **older x86-64 CPU without SHA-NI** supplies one of the missing slow-tail measurements (alongside the other unmeasured CPU architecture and ARM64 `sigma-rust` calibration):
```bash
git clone https://github.com/a-shannon/ergo-quantum-vault && cd ergo-quantum-vault
sbt benchSlhDsa
```

### C. External Human Audit Scope Map (Before Production Custody or Consensus Activation)

| Audit Surface | Primary Files to Inspect | Existing Pre-Audit Evidence | Open Gate |
| :--- | :--- | :--- | :--- |
| **1. Layer 0 Stateless `SLH-DSA` Contracts & Stub** | `StatelessSlhDsaVaults.scala`, `formal/` (`93` Lean theorems) | Mainnet `#1,935,300` & `#1,937,559`, `51/51` `ergo-6.0.8.jar` wire gate, Lean replay | External audit of FIPS 205 -> ErgoScript mapping, `M1` (non-Schnorr `tx.id` malleability), and `ergo#2251` splitting |
| **2. Pure-JS Wallet & Rule B SDKs** | `scripts/ergo-pq-rule-b.mjs`, `scripts/ergo-pq-slhdsa-wallet.mjs`, `docs/ergo-pq-rule-b-hd.js` | `111` negative Rule B cases (`9/9` Ergo classical BIP32 dialect vectors + Scheme `101` cold-seed recovery & non-secret recovery cards), `4/4` ACVP, OpenSSL `3.5+` diff, `27` SLH-DSA builder guards (incl. consensus `boxId` recomputation against untrusted indexer token omission + default `verifySelf=true`), unmodified upstream `sigma-rust@e8689340` (`upstream-sigma-rust-hybrid-cosign-bundle-v1.json`) + `@fleet-sdk/core@0.6.4` probe | External audit, live Nautilus/Satergo UI test, and physical Ledger Bolos `"ergo-pq/v1"` smoke test ([WALLET-QUICKSTART-CHECKLIST.md](WALLET-QUICKSTART-CHECKLIST.md)) |
| **3. Layer 1 Dormant Break-Glass (Rev 5)** | `DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md`, `Layer1BreakGlassModel.scala`, `ECOSYSTEM-DEFI-FALLOUT-MATRIX.md` | Executable 3-registry (6 live prover views) AVL+ & `ergo` v6.0.8 voting reference model with atomic `24,576 B` / `32,768 B` Extension-cap saturation rollback (`26,560` markers) & full arm/disarm cadence, plus ecosystem DeFi/bridge/oracle fallout matrix | Full Ergo node implementation, P2P `(tx.id, witnessHash)` relay, `P6` arm/disarm governance decision, and consensus audit |
| **4. Layer 2 Native `0xBA` (`ErgoTree v4`)** | `DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md` + local `sigmastate` (`1d584fb9`) / `sigma-rust` (`13233575`) prototypes | **`10,794`-case 7-category Scala/Rust differential (`0` discrepancies, `receipt.json` `257b2434...`)** covering `480` Category 7 parse/carrier/subst/adapter-compile cases (`substitute_deserialize` & `eval` covered in native gate tests), proposed **`277 B` batch-capable custody template** (Scala JVM `1..40`-in `9,643 B` / `7,722` block cost; Rust `2`-in `8,236 B` real-signed parity), golden `SigmaValidationSettingsSerializer` pins, `75,000`-row `6.0.8` fuzz (`06dfd0b9`), Pi 5 (`55d2be8`) & x86-64 (`a3a74de6`) bench | Run full upstream workspace CI on `1d584fb9`/`13233575`, add production Scala compiler deployment entrypoint, wire node-level deployment flags & upstream PRs after `P1-P6`, non-SHA2 ARM64 / non-SHA-NI x86-64 / ARM64 `sigma-rust` calibration, multi-node DevNet |
