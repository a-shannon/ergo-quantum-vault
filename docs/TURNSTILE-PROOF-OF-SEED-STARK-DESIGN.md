# Ergo Proof-of-Seed-Knowledge Turnstile: Quantitative Engineering Analysis (`EIP-0045` STARK Lane 3 vs. ZK-Free Fallback)

- **Status:** Technical Feasibility & Engineering Design Dossier (companion to [Layer 1 Dormant Break-Glass Rev 5](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md), [EIP-0045 (`ergoplatform/eips#103`)](https://github.com/ergoplatform/eips/pull/103), open Draft [EIP-0055 (`ergoplatform/eips#112`)](https://github.com/ergoplatform/eips/pull/112), and [2026 Mainnet Exposure Census](MAINNET-PQ-EXPOSURE-CENSUS-2026.md))
- **Author:** A. Shannon
- **Executable Reference & Tests:** [`src/main/scala/ergo/quantum/TurnstileSeedWitness.scala`](../src/main/scala/ergo/quantum/TurnstileSeedWitness.scala) and [`src/test/scala/ergo/quantum/TurnstileSeedWitnessSpec.scala`](../src/test/scala/ergo/quantum/TurnstileSeedWitnessSpec.scala)
- **Scope Boundary:** This document specifies and quantifies the cryptographic statement, EIP-3 wallet coverage, SHA-512 / `secp256k1` circuit workload, proposed deviations from Layer 1 Rev 5, `EIP-0045` transport/relay fit, and mainnet block-capacity sensitivity of a post-quantum proof-of-seed-knowledge turnstile on Ergo. It is **not** a deployed STARK prover/verifier or an active consensus proposal.

---

## 1. Executive Summary

Ergo's UTXO set is uniquely suited to a **proof-of-seed-knowledge turnstile** if a cryptographically relevant quantum computer (CRQC) ever threatens `secp256k1`:

1. **93.02% At-Rest P2PK Exposure:** At mainnet height `#1,931,740`, plain P2PK boxes (`0008cd<33B>`) hold **`77,810,269.12 ERG`** (`93.02%` of non-protocol circulating supply) across `145,091` addresses, with **`9,922` addresses (`>= 363.7 ERG`) holding `96.69%`** (`75.24M ERG`; separately, `29` tracked CEX addresses including Gate.io `5.32M ERG` and KuCoin `3.96M ERG` hold `9.50M ERG` combined). Unlike Bitcoin P2PKH, every Ergo P2PK UTXO exposes its raw 33-byte `secp256k1` public key at rest even before its first spend ([Exposure Census](MAINNET-PQ-EXPOSURE-CENSUS-2026.md)).
2. **Post-PBKDF2 Seed `S` Cuts Symmetric Hash Work by `147.4x` (Midstate-Cached) to `257x` (Uncached):** Proving knowledge of the **64-byte post-PBKDF2 BIP39 seed `S`** rather than the raw mnemonic + 2,048-round `PBKDF2-HMAC-SHA512` reduces single-key SHA-512 work from **`4,126`** to **`28`** compressions under consistent HMAC midstate caching (`147.4x` reduction; or **`8,224` -> `32`** = `257x` under naive uncached HMAC) plus **`3` `secp256k1` fixed-base scalar multiplications**. Security against on-chain `pk` and depth-3/4 `xpub` leaks under a quantum discrete-log oracle reduces to HMAC-SHA512 preimage resistance and the mnemonic's own entropy (`~2^64` Grover for 12 words, `~2^128` Grover for 24 words), contingent on the STARK profile's audited soundness and zero-knowledge.
3. **Reuse of `EIP-0045` Part II Without Duplicating Consensus Verifiers:** Because legacy P2PK scripts (`0008cd<33B>`) are immutable on chain, they cannot call opcode `0xB9` (`verifyStark`) directly. A consensus-level Layer 1 Lane 3 turnstile should therefore invoke the **same authenticated `EIP-0045` Part II `StarkProfileRuntime`** (minimum `>= 128`-bit classical soundness under `ethereum/soundcalc` UDR/JBR, the proposed `starkGeneration` / `transitionId` lifecycle still open in `EIP-0045` governance, and canonical `65,535 B` `proofChunks` transport).
4. **Single-Key Baseline vs. Conditional Multi-UTXO Single-Seed Batching Under Unchanged `96 KiB` P2P Relay:** Per `EIP-0045` (`efa121b`, `2026-12-09`) guidance, the default `96 KiB` P2P relay limit remains unchanged and `~244-292.69 KiB` STARK proofs use **direct miner inclusion** (`POST /mining/candidateWithTxs` within `maxBlockSize = 1,271,009 B`). Excluding at least the largest of the `29` tracked CEX addresses (Gate.io `5.32M ERG`, part of `9.50M ERG` combined across Gate.io, KuCoin, Huobi, NonKYC, and ProBit) leaves an upper bound of `9,921` whale addresses: at the unclustered **`M = 1`** baseline (`244.00 KiB` expected proof), migration requires `1,985` full blocks (`~66.2 h` at 100% block share). Conditionally batching **`M = 16`** addresses belonging to the same seed `S` into one proof cuts that to **`125` full blocks (`~4.2 h`)** (`15,616 B` = **`15.25 KiB`** amortized proof per address).
5. **Honest Non-Seed Gaps Remain:** Exchange omnibus HSMs (`>= 12.21%` of P2PK = `9.50M ERG`), unidentified custodial/raw imported keys, and P2S contracts (`6.98%` = `5.84M ERG`, of which `49.7%` is Rosen Bridge) are **not** rescued by a BIP39 seed turnstile. Peacetime enrollment (Layer 1 Lane 1 `0x01`) and proactive contract/custody migration (`SHRINCS` / `SLH-DSA` / Layer 0 PQ guards) remain essential complements.

---

## 2. Cryptographic Statement: Post-PBKDF2 Seed `S` vs. Full Mnemonic PBKDF2

### 2.1 Why Starting at the 64-Byte Seed `S` Is Quantum-Resistant

Given an on-chain P2PK public key `pk = sk * G`, a quantum attacker running Shor's algorithm recovers `sk`. Even if the user also previously exported an EIP-3 depth-4 `xpub` (`m/44'/429'/0'/0`, [EIP-0003](https://github.com/ergoplatform/eips/blob/master/eip-0003.md)) or a depth-3 account `xpub` (`m/44'/429'/account'`), a quantum discrete-log oracle gives the attacker only `(sk_acc, cc_acc)` and its non-hardened descendants.

Because levels `44'`, `429'`, and `account'` are **hardened** (`HMAC-SHA512(chainCode, 0x00 || parentScalar || (idx | 0x80000000))`), walking upward from `(sk_acc, cc_acc)` to the master seed `S` requires inverting `HMAC-SHA512` (bounded by HMAC-SHA512 preimage resistance `2^512` classical / `2^256` Grover, and capped by the mnemonic's own entropy: `128` bits / `~2^64` Grover for 12 words, `256` bits / `~2^128` Grover for 24 words).

SHA-512 uses a **128-byte block** and `>= 17` bytes of padding, so messages `<= 111 B` fit in one inner block after the 128 B `K' xor ipad` block: an uncached variable-key `HMAC-SHA512` costs **`4` SHA-512 compressions** (`2` inner + `2` outer). Consistent midstate caching reduces constant-key HMACs (`"Bitcoin seed"`, `"ERGO_L1_L3_AUTH_V1"`) to **`2`** compressions and amortizes a secret key `K` used `u` times in-circuit to **`2 + 2*u`** compressions (e.g., `c_ch` reused across `32` sibling indices pays `2 + 64 = 66` instead of `128`). For `PBKDF2-HMAC-SHA512` (2,048 rounds, single 64 B DK block), a `<= 128 B` mnemonic pays **`4,098`** compressions with midstate caching (`4,100` for a `129..215 B` 24-word mnemonic that pre-hashes the password key) or **`8,192`** uncached (`8,194` if `> 128 B`). Adding PBKDF2 in-circuit adds `4,098-8,194` compressions **without** strengthening resistance against any on-chain `pk` or exported `xpub` leak:

| Private Witness Root | SHA-512 Comps (`M = 1`, Midstate / Naive) | SHA-512 Comps (`M = 32`, 1 acct, Midstate / Naive) | `secp256k1` Scalar Muls (`M = 1` / `M = 32`) | Security Posture Against `pk` + Depth-3/4 `xpub` + Shor |
| :--- | :---: | :---: | :---: | :--- |
| **Statement B (Recommended): 64-byte post-PBKDF2 seed `S`** | **`28`** / `32` | **`90`** / `156` | `3` / `34` | Bounded by HMAC-SHA512 preimage + mnemonic entropy (`~2^64` 12w / `~2^128` 24w) + audited STARK soundness/ZK (`TurnstileSeedWitnessSpec` test #3 exercises a negative leaked-`xpub` seed-substitution check) |
| **Statement A: Raw mnemonic (`<= 128 B`) + `PBKDF2-HMAC-SHA512` (2,048 rounds)** | `4,126` (`147.4x`) / `8,224` (`257.0x`) | `4,188` (`46.5x`) / `8,348` (`53.5x`) | `3` / `34` | Same against `pk`/`xpub`; only adds protection if post-PBKDF2 `S` itself leaked (`+2` comps if 24-word mnemonic `> 128 B`) |

### 2.2 Exact Lane 3 Batched Statement & Non-Circular Anti-Front-Running Binding

Building on [Layer 1 Rev 5 Section 4.4](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md#44-bip32-derivation-and-optional-lane-3) for single-seed multi-UTXO batches (`1 <= M <= 64` distinct compressed public keys `pk_0 .. pk_{M-1}`):

- **Private witness (`Lane3PrivateWitness`):**
  - `S`: 64-byte post-PBKDF2 BIP39 seed.
  - For each `j in 0..M-1`: path tuple `(pathTag_j, account_j, change_j, index_j)` and independent 32-byte blinding salt `salt_j`.
- **Non-circular preimage stripping (mandatory):** Because Ergo's `bytesToSign` serializes input `ContextExtension` variables, placing STARK `proofChunks` inside `ContextExtension` slots without stripping would make `recoveryDigest` hash the proof that must commit to `recoveryDigest`. Implementations MUST compute `strippedBytesToSign` (implemented by `TurnstileSeedWitness.encodeStrippedTxPreimage`) by excluding the designated proof-chunk `ContextExtension` variable IDs and any Lane 3 credential slots, while retaining all other extension variables, ordered inputs, data inputs, outputs, recipient PQ scripts, token multisets, fees, and EIP-27 accounting. `canonicalAuthRecord` MUST likewise exclude proof and `authTag` bytes.
- **Public inputs (`Lane3PublicStatement`, exact `applicationPayload` = `99 + 65 * M` bytes):**
  1. `version = 0x01` (`1 B`)
  2. `recoveryDigest` (`32 B`): `Blake2b256("ERGO_L1_RECOVER03_V1" || u8(networkPrefix) || strippedBytesToSign || u32be(|canonicalAuthRecord|) || canonicalAuthRecord)`
     - **Prevents mempool front-running and cross-network replay:** an observer who intercepts the STARK proof cannot substitute their own destination output or non-excluded context variable without invalidating `recoveryDigest` and `authTag`.
  3. `authTag` (`64 B`): `HMAC-SHA512(HMAC-SHA512("ERGO_L1_L3_AUTH_V1", S), recoveryDigest)`
  4. `M` (`u16be`, `1..64`) followed by `M` pairs `(pk_j[33], pathCommit_j[32])`, where:
     - `pathCommit_j = Blake2b256("ERGO_L1_PATH_V1" || salt_j || u8(pathTag_j) || u32be(account_j) || u8(change_j) || u32be(index_j))` (57 B input = 1 Blake2b-256 block; keeps wallet account/index metadata private via `salt_j`, improving on `Roasbeef/bip32-pq-zkp`'s unsalted `path_commitment`).
- **Consensus authority-leaf binding:** Consensus verification MUST enforce 1-to-1 equality (`TurnstileSeedWitness.verifyAuthorityBindings`) between each `(pk_j, pathCommit_j)` in `applicationPayload`, the covered legacy P2PK input proposition `0008cd || pk_j`, and the Rev 5 Lane 3 authority leaf `pk_j || destSpecHash_j || pathCommit_j` (`97 B`).
- **Strict consensus CKD rules:** Validate master and derived scalars in `[1, n-1]`; reject `IL >= n` or zero child scalar; reject duplicate `pk_j` in one batch; never silently advance an index.

### 2.3 Explicit Proposed Deviations from Layer 1 Rev 5 Section 4.4

| Area | Layer 1 Rev 5 Baseline | Proposed Deviation in This Dossier | Status & Rationale |
| :--- | :--- | :--- | :--- |
| **2019 pre-EIP-3 `m` / `m/k` (`pathTag = 2`)** | Section 4.4 admits only `pathTag in {0, 1}`; other profiles require pinned vectors before admission | Source-pinned `pathTag = 2` (`account = change = 0`, `index = 0` for master root `m`, `index = k >= 1` for non-hardened child `m/k`) modeled in `TurnstileSeedWitness` | **Proposed (source-pinned, not yet admitted in Rev 5).** Exact `preEip3DerivationPath = m/1` and `DerivationPath.nextPath` definitions are pinned from `sigmastate-interpreter@baa61031` (`sdk/shared/.../wallet/Constants.scala:31`, `DerivationPath.scala:91`), consumed by `ergoplatform/ergo@c1a69f65` (`ErgoWalletSupport.scala`), with upstream `m` (`L104`) and `m/1` (`L67`) vectors from `ergoplatform/ergo@c1a69f65` `DerivationPathSpec.scala` (alongside `ExtendedSecretKeySpec.scala` L58-L77 for real-mnemonic `#1627` addresses) and locally derived `m/2`, `m/3` continuations cross-verified in `TurnstileSeedWitnessSpec` test #2; admission into Rev 5 awaits a formal Rev 5 spec update. |
| **Multi-chunk STARK carrier** | Section 4.1 hard-caps per-input proof field at `65,535 B` (*"No overflow continuation"*); Section 4.4 requires a separately specified compatible carrier | Reuse `EIP-0045` canonical `ContextExtension` `proofChunks` (`4-5` chunks of `<= 65,535 B`) with explicit preimage stripping | **Proposed.** Satisfies Section 4.4's separate-carrier prerequisite without inventing a second STARK wire format alongside `EIP-0045`. |
| **Propagation / Relay Gate** | Section 4.4 requires end-to-end proving and relay within `W` | Direct miner inclusion (`POST /mining/candidateWithTxs`) while keeping the `96 KiB` P2P relay cap unchanged | **Proposed.** Aligns Lane 3 transport directly with `EIP-0045` (`efa121b`, `2026-12-09`) relay policy. |
| **Batched authority-leaf check** | Single-leaf description in Rev 5 Section 4.4 | Explicit 1-to-1 binding across `1..64` `(pk_j, pathCommit_j)` pairs, `0008cd || pk_j` inputs, and `pk_j || destSpecHash_j || pathCommit_j` leaves | **Proposed extension.** Required so a batched STARK proof cannot authorize an unbound input or mismatched destination. |

---

## 3. Ergo 2019-2026 Wallet Derivation Coverage Matrix

A consensus turnstile must account for historical Ergo wallet derivation quirks and explicitly state what falls **outside** seed recovery:

| Wallet / UTXO Class | Derivation Path / Origin | `pathTag` in `TurnstileSeedWitness` | Status & Exact Caveat |
| :--- | :--- | :---: | :--- |
| **Modern EIP-3 Wallets (Nautilus, Yoroi, Satergo, Ergo Mobile, SAFEW, Ledger, Node `usePreEip3Derivation = false`)** | `m/44'/429'/account'/0/index` (and generic BIP-44 `change = 1` supported) | `0` (canonical `00 \|\| ser256(k)`) | **Admitted in Rev 5.** Prefix-shared across `44'`, `(0, 429')`, `(0, account)`, and `(0, account, change)`. |
| **Historical Pre-`#1627` Sigma `ExtendedSecretKey` (`~0.78%` for `account = 0`)** | `m/44'/429'/account'/change/index` preserving 32 B master at depth 0, shortest unsigned width on derived hardened edges (`k44`, `k429` -> `1 - (255/256)^2 ~= 0.78%`) | `1` (pre-`#1627` compact) | **Admitted in Rev 5.** All 4 `#1627` vectors plus the depth-0 leading-zero master rule verified in `TurnstileSeedWitnessSpec` test #1. |
| **Early 2019 Ergo Node (`usePreEip3Derivation = true`, `sigmastate-interpreter@baa61031` SDK + `ergoplatform/ergo@c1a69f65`)** | Master root `m` (unlock address `#0` / default `changeAddress`, encoded as `index = 0`) and non-hardened sequential children `m/1, m/2, m/3, ...` (`sigmastate-interpreter@baa61031` `wallet.Constants.preEip3DerivationPath = m/1`, `DerivationPath.nextPath`, encoded as `index = k >= 1`; `m/0` is never emitted) | `2` (pre-EIP-3, `account = 0, change = 0`) | **Source-pinned proposed deviation (not yet admitted in Rev 5).** Non-hardened `m/k` hashes the 33-byte compressed master public key and is **100% immune to `#1627`** (verified on 31-byte `m/696`). Even if a 2019 user leaked master `M/` and a quantum oracle gave `(k_master, c_master)`, Statement B still requires inverting `HMAC-SHA512("Bitcoin seed", S)` (negative test #3). Upstream `ergoplatform/ergo@c1a69f65` `DerivationPathSpec` (`m`: `9hXkYAHd...`, `m/1`: `9h7f11AC...`) and `ExtendedSecretKeySpec` (`#1627` addresses) plus locally derived `m/2`, `m/3` continuations are verified in `TurnstileSeedWitnessSpec` test #2. |
| **CEX Omnibus / Raw Imported Keys (`>= 9.50M ERG` / `>= 12.21%` of P2PK)** | HSM or single-key imports (not guaranteed BIP39/EIP-3) | **Not covered by Lane 3** | **Must enroll in peacetime via Layer 1 Lane 1 (`0x01`)** or migrate proactively to `SHRINCS` / `SLH-DSA` / Layer 0 PQ custody. |
| **Non-Protocol P2S Contracts (`5.84M ERG` / `6.98%`)** | Rosen Bridge (`49.7%` = `2.90M ERG`), SigmaUSD Bank V2 (`27.1%`), Spectrum AMM (`11.3%`), 720-block Miner Rewards (`1.08%`), ErgoMixer (`0.55%`) | **Not covered by P2PK-only Lane 3** | Algorithmic pools without `proveDlog` are unaffected by Shor directly; miner reward locks (`proveDlog(pk)`) can use Layer 1 `0x04` or Lane 3 on the reward `pk`; Rosen/multisig guards need PQ guard migration; ErgoMixer (Sigma CDS/DHTuple) must exit before Q-Day. |

---

## 4. Literature Benchmark (`Roasbeef/bip32-pq-zkp`) vs. `EIP-0045` Part II Reality

### 4.1 Upstream Reference Baseline: `Roasbeef/bip32-pq-zkp` (`5d42f5bb`)

Olaoluwa Osuntokun's [`Roasbeef/bip32-pq-zkp`](https://github.com/Roasbeef/bip32-pq-zkp) (`5d42f5bb`, `2026-04-28`) proved BIP-32 seed -> BIP-86 Taproot key derivation (starting from raw `16-64 B` post-PBKDF2 seed, zero PBKDF2 in guest) using TinyGo compiled to a custom RISC Zero zkVM stack on Apple Silicon Metal GPU:

| Upstream `bip32-pq-zkp` Lane | Statement Proved | Trace | Receipt Kind | Seal Size | Prove Time (Apple Silicon GPU) | Verify Time | Peak RSS |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| Full Taproot (`m/86'/0'/0'/0/0`) | Full 5-edge seed-to-key + Taproot tweak | 7 seg (`~7.08M` rows) | `composite` | `1,797,880 B` | `49.32 s` | `0.10 s` | `11.91 GB` |
| Full Taproot (`m/86'/0'/0'/0/0`) | Full 5-edge seed-to-key + Taproot tweak | 7 seg (`~7.08M` rows) | `succinct` | `222,668 B` | `64.30 s` | `0.03 s` | `11.93 GB` |
| Nested Recursive Batch (`N = 16`) | Single hardened `CKDpriv` step per leaf (weaker than full seed-to-key) | Nested tree | `succinct` | `222,668 B` | `51.82 s` | N/R (`0.04 s` in flat-batch run) | `5.75 GiB` |

### 4.2 Why RISC Zero Is Ineligible for Ergo Mainnet & How `EIP-0045` Solves It

1. **Retired `soundcalc` Soundness Bar:** Following the 2025-2026 FRI proximity-gaps disproofs (ePrint `2025/2046`, `2025/2055`, `2026/782`), RISC Zero v3.0.5/v3.1.0 (on `BabyBear^4`, `p^4 ~= 2^123.6 < 2^128`) is rated at only **33 bits (UDR) / 48 bits (JBR)** under `ethereum/soundcalc` and is **explicitly retired from mainnet candidacy** in [`ergoplatform/eips#103`](https://github.com/ergoplatform/eips/pull/103) (`efa121b`).
2. **Spend Binding & Salted Path Privacy vs. `bip32-pq-zkp` v1:** `bip32-pq-zkp` `claim_version = 1` omits transaction/sighash binding (making proofs replayable/front-runnable until a future v2) and exposes an unsalted `path_commitment`; our Ergo Lane 3 statement binds stripped `recoveryDigest` + `authTag` and uses salted `pathCommit` from day one.
3. **`EIP-0045` Part II Profile v1 Target (`>= 128`-bit Classical `soundcalc`):**
   - Lead candidate: **ZisK BLAKE3-STIR** (`~244.00 KiB` expected / `299,712 B` = `292.69 KiB` bare wire `AtMost`, `2-3 ms` CPU verification, `5` canonical `65,535 B` `ContextExtension` chunks, direct miner inclusion via `POST /mining/candidateWithTxs` per `ergoplatform/eips#103` `efa121b`).
   - Backups: **Pico WHIR** (`233-292 KiB`), **Venus** (`268-274 KiB`).
   - **Security Model Honesty (`Private-Witness` + Dual Classical/QROM Reporting):** A `>= 128`-bit classical `soundcalc` (UDR/JBR) hash-based STARK eliminates elliptic-curve Shor attacks, **but** is not automatically `128`-bit QROM security and requires explicit zero-knowledge / simulation-extractability review (`Private-Witness` tier in `EIP-0045` `efa121b`). Both classical UDR/JBR and QROM bounds MUST be audited and reported separately before activating Lane 3.
4. **Why Precompile-Accelerated Proving Matters:** In `bip32-pq-zkp`, general TinyGo-on-RISC0 took `~7.08M` rows and `11.93 GB` RAM for `1` key because `SHA-512` and `secp256k1` ran in unaccelerated software. On a modern precompile-equipped zkVM (ZisK / Pico with SHA-512 + `secp256k1` / 256-bit arithmetic precompiles), our `Statement B` workload for `M = 1` is only **`28` midstate-cached (`32` uncached) SHA-512 compressions + `3` `secp256k1` scalar muls** (`M = 32` is `90` midstate / `156` uncached SHA-512 + `34` scalar muls), making consumer-laptop proving (`<= 8 GB` RAM) realistic once a frozen Profile v1 prover ships.

---

## 5. Ergo Mainnet Block Capacity & Migration Sensitivity (`POST /mining/candidateWithTxs`)

Per `EIP-0045` (`efa121b`, `2026-12-09`) guidance, Ergo keeps its default **`96 KiB` (`98,304 B`) P2P relay cap unchanged** and accepts `~244-292.69 KiB` STARK transactions via **direct miner inclusion (`POST /mining/candidateWithTxs`)** within `maxBlockSize = 1,271,009 B`.

**Explicit modeling assumptions (`TurnstileSeedWitness.projectMainnetMigration`):**
- `baseTxOverhead = 400 B`, `perKeyWire = 120 B`, `~2 min/block`.
- **Block cost assumption:** Because `EIP-0045` Part II has not yet frozen `verifyStark`'s consensus JIT cost, the table below reports **wire-size-bounded** `txs/block` assuming `txs/block * verifyStarkCost <= maxBlockCost (8,001,091)` (e.g., `<= 1,600,000` block cost units per tx for `5` txs/block). `projectMainnetMigration(..., maxVerifyCostPerTx = Some(...))` enforces both bounds once frozen.
- **Cohort & clustering honesty:** The 2026 census contains **no wallet seed-clustering data**. **`M = 1`** is the unclustered worst-case baseline; **`M = 16, 32, 64`** are **conditional multi-address-per-seed sensitivity cases** applicable only to wallets consolidating multiple addresses derived from one seed `S`. Known non-seed-coverable CEX holdings (`>= 12.21%` = `9.50M ERG` combined across `29` tracked exchange addresses including Gate.io `5.32M ERG`, KuCoin `3.96M ERG`, Huobi, NonKYC, and ProBit, plus any unidentified CEX/HSM/raw-key addresses) are excluded:
  - **Non-omnibus whale upper bound (`9,921` addresses):** top `9,922` P2PK addresses minus at least the Gate.io address (the largest of the `29` tracked CEX addresses; true seed-eligible count is lower by KuCoin and all other tracked or unidentified CEX/raw-key whales).
  - **Illustrative `87.79%` seed-eligible subset (`127,375` addresses):** `145,091 * (1 - 0.1221)` illustrating network-wide capacity excluding the `>= 12.21%` non-seed value share.

| Cohort (`h = 1,931,740`, Non-Seed Excluded) | Proof Profile | Batch `M` (Scenario) | Chunks (`65,535 B`) | Tx Wire Size | Txs / `1.27 MB` Block (Size-Bound) | Addrs / Block | Full Blocks | Wall Time (`100%` / `25%` share) | Amortized Proof / Addr |
| :--- | :--- | :--- | :---: | ---: | :---: | :---: | ---: | :---: | ---: |
| **Non-omnibus whales (`<= 9,921`)** | ZisK STIR expected (`244.00 KiB`) | `1` (baseline) | `4` | `250,400 B` (`244.53 KiB`) | `5` | `5` | `1,985` | `66.2 h` / `11.0 d` | `249,856 B` (`244.00 KiB`) |
| **Non-omnibus whales (`<= 9,921`)** | ZisK STIR `AtMost` (`292.69 KiB`) | `1` (baseline) | `5` | `300,262 B` (`293.22 KiB`) | `4` | `4` | `2,481` | `82.7 h` / `13.8 d` | `299,712 B` (`292.69 KiB`) |
| **Non-omnibus whales (`<= 9,921`)** | ZisK STIR expected (`244.00 KiB`) | **`16`** (conditional) | `4` | `252,200 B` (`246.29 KiB`) | `5` | **`80`** | **`125`** | **`4.2 h` / `16.7 h`** | `15,616 B` (**`15.25 KiB`**) |
| **Non-omnibus whales (`<= 9,921`)** | ZisK STIR `AtMost` (`292.69 KiB`) | **`16`** (conditional) | `5` | `302,062 B` (`294.98 KiB`) | `4` | `64` | `156` | `5.2 h` / `20.8 h` | `18,732 B` (**`18.29 KiB`**) |
| **Illustrative `87.79%` seed-eligible (`127,375`)** | ZisK STIR expected (`244.00 KiB`) | `1` (baseline) | `4` | `250,400 B` (`244.53 KiB`) | `5` | `5` | `25,475` | `35.4 d` / `141.5 d` | `249,856 B` (`244.00 KiB`) |
| **Illustrative `87.79%` seed-eligible (`127,375`)** | ZisK STIR expected (`244.00 KiB`) | **`32`** (conditional) | `4` | `254,120 B` (`248.16 KiB`) | `5` | **`160`** | **`797`** | **`26.6 h` / `4.4 d`** | `7,808 B` (**`7.63 KiB`**) |
| **Illustrative `87.79%` seed-eligible (`127,375`)** | ZisK STIR `AtMost` (`292.69 KiB`) | **`32`** (conditional) | `5` | `303,982 B` (`296.86 KiB`) | `4` | **`128`** | **`996`** | **`33.2 h` / `5.5 d`** | `9,366 B` (**`9.15 KiB`**) |
| **Illustrative `87.79%` seed-eligible (`127,375`)** | ZisK STIR `AtMost` (`292.69 KiB`) | **`64`** (conditional) | `5` | `307,822 B` (`300.61 KiB`) | `4` | **`256`** | **`498`** | **`16.6 h` / `2.8 d`** | `4,683 B` (**`4.57 KiB`**) |

**Key operational takeaway:** Unclustered single-key proving (`M = 1`) rescues top whale holdings in `~2.8-3.4` full-block days (`1,985-2,481` blocks), but takes `35.4` full-block days for `127,375` retail addresses. For users holding multiple addresses under one EIP-3 seed, **single-seed multi-UTXO batching (`M = 16..64`)** reduces amortized proof overhead to `4.57-18.29 KiB` per address while respecting `96 KiB` P2P relay hygiene via direct miner submission pools.

---

## 6. Turnstile Comparison: Lane 3 STARK vs. Lane 2 ZK-Free Commit-Reveal

| Dimension | Layer 1 Lane 2 (ZK-Free Commit-Reveal, Rev 5) | Layer 1 Lane 3 (`EIP-0045` STARK Proof-of-Seed) |
| :--- | :--- | :--- |
| **Ready Before STARK Profile v1 Audit?** | **Yes** (pure Blake2b-256 + BIP32 CKD in node) | **No** (depends on frozen `>= 128`-bit `soundcalc` Profile v1 + Private-Witness ZK audit) |
| **On-Chain Seed / Branch Disclosure** | Reveals hardened `m/44'/429'` (`k_429, c_429`) after 720-block commit maturity (links accounts, requires retiring branch) | **Zero secret disclosure** (`S`, paths, and salts remain private; only salted `pathCommit` and `authTag` are public) |
| **Latency to First Sweep** | `>= 720` blocks (`~24 h`) commit-to-pin maturity window | **Immediate (1 transaction)** once proof is generated |
| **Wire Size & Relay** | Small (`< 96 KiB` P2P relayable) | `~244.5-300.6 KiB` (`4-5` chunks, direct miner inclusion via `POST /mining/candidateWithTxs`) |
| **Recommended Role in Ergo Plan B** | **Worst-case emergency fallback** if Q-Day arrives before STARK Profile v1 activates | **Primary post-quantum turnstile** once `EIP-0045` Part I + audited Profile v1 land |

---

## Appendix A. Release Gates Required Before Enabling Lane 3

1. Merge and activate **`EIP-0045` Part I** (`ergoplatform/eips#103`, `sigmastate-interpreter#1116`) plus an independently audited **Part II Profile v1** (`>= 128`-bit classical `ethereum/soundcalc` UDR/JBR, explicit QROM + zero-knowledge simulation-extractability review under the `Private-Witness` tier, and frozen consensus `verifyStark` JIT cost).
2. Freeze and verify the guest program (`programId`) implementing `TurnstileSeedWitness`'s exact `Statement B` predicate (`Profile 0`, `Profile 1` `#1627`, and `Profile 2` once Rev 5 formally admits the pinned `ergoplatform/ergo@c1a69f65` `usePreEip3Derivation = true` `m` / `m/k` profile) with consumer-laptop (`<= 8 GB` RAM) proving benchmarks.
3. Verify direct miner-inclusion pools (`POST /mining/candidateWithTxs`), stripped `recoveryDigest` preimage framing, and 1-to-1 authority-leaf verification alongside Layer 1 Rev 5's `PQ_REGISTRY` and EIP-27 accounting.

---

## Appendix B. Separate Classical Plan B Note: `decaf448` Impact on SigmaState

Community Plan B discussions explicitly separate **classical ECDLP speedup scenarios** (for example, a hypothetical generic `2^{n/3}` classical attack on 256-bit curves) from the **quantum (Shor) scenario**. `decaf448` addresses **only** the classical scenario (Shor breaks `decaf448` in polynomial time just like `secp256k1`). Key source-verified SigmaState (`v6.0.7`) touchpoints if core ever evaluates `decaf448`:

- **Group element width (`sigma/crypto/CryptoConstants.scala`):** `EncodedGroupElementLength` is currently hardcoded to `33` bytes (compressed SEC1 `secp256k1`, `groupSizeBits = 256`, `dlogGroup = SecP256K1Group`). `decaf448` (cofactor-1 Ed448 abstraction, prime order `~2^446`, `~148.7`-bit security even under a `2^{n/3}` attack) requires **`56`-byte** encodings (`+23 B` per `GroupElement` constant and per P2PK address) and `56`-byte scalars.
- **Threshold polynomial compatibility:** `CryptoConstants.soundnessBits = 192` uses hardcoded `GF(2^192)` polynomials (`GF2_192`, `GF2_192_Poly`) requiring `2^soundnessBits < q`. Because `2^192 < 2^446`, existing `GF(2^192)` `CTHRESHOLD` / `COR` challenge arithmetic stays mathematically valid without rewriting polynomial fields, **provided** `decaf448` is introduced as a distinct `ErgoTree v4+` curve/proposition family (e.g., `GroupElement448` / `ProveDlog448`) rather than mutating legacy `33 B` `secp256k1` `GroupElement` serialization.
- **Hardware & Costing Surface:** Ed448 / `decaf448` requires 448-bit field arithmetic (slower than `secp256k1` scalar multiplication on JVM/Rust; exact ratios remain unmeasured here) and dedicated Ledger Bolos app integration, making it an independent classical-hardening track that must not be conflated with post-quantum `SHRINCS` / `SLH-DSA` / STARK Turnstile work.
