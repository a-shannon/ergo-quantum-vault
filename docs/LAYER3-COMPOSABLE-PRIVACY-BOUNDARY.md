# Layer 3 Boundary: Composable Post-Quantum Privacy and Signature Aggregation (`EIP-0045`, Opcode `0xB9`)

- **Status:** Architecture Boundary Note (companion to [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md), [EIP-0045 (`ergoplatform/eips#103`)](https://github.com/ergoplatform/eips/pull/103), and [Turnstile STARK Design](TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md))
- **Opcode Allocation:** `0xB9` (`OpCodes.newOpCode(73)`), explicitly distinct from Layer 2's `0xBA` (`OpCodes.newOpCode(74)`).

---

## 1. Strict Independence from Layers 0, 1, and 2

Layer 3 provides **post-quantum zero-knowledge privacy and cross-input signature aggregation** via native hash-based STARK verification (`EIP-0045`, `0xB9`). It is intentionally **decoupled** from Layers 0, 1, and 2:

1. **Zero blocking dependency:** Users can migrate custody today on **Layer 0** (zero-fork `SLH-DSA-SHA2-128s`), Ergo can deploy **Layer 1** dormant break-glass (Lanes 1, 2, and 4) for legacy `secp256k1` protection, and Ergo can activate **Layer 2** (`0xBA`) for native stateless everyday custody without waiting for `EIP-0045` Part II STARK profiles to freeze.
2. **Non-overlapping opcodes, cumulative `#1002` updates, and empty Gen-1 profile registry:** `0xB9` (`verifyStark`) and `0xBA` (`verifySlhDsaSha2_128s`) occupy distinct opcodes and MUST each be controlled by their own deployment-identified feature gate ([PQ-MIGRATION-ARCHITECTURE.md Section 6](PQ-MIGRATION-ARCHITECTURE.md#6-combined-independent-activation-matrix-and-prototype-gate-status)). Because `EIP-0045` admits `0xB9` via a rule `#1002` (`CheckValidOpCode`) update, any subsequent `#1002` soft-fork update MUST be **cumulative** (retaining all previously approved opcodes so activating `0xBA` after `0xB9`, or `0xB9` after `0xBA`, never revokes the earlier opcode). Furthermore, `EIP-0045` Generation 1 activates `0xB9` with an **empty profile registry**: opcode activation alone does not enable any STARK verifier until a separately audited Part II profile is registered.
3. **Optional bridge into Layer 1 Lane 3:** Once `EIP-0045` Part I and an audited Part II Private-Witness profile activate, Layer 1 Lane 3 (zero-disclosure proof-of-seed turnstile) can reuse the exact same `StarkProfileRuntime` and `65,535 B` `proofChunks` carrier without introducing a second consensus STARK verifier.

---

## 2. Why Classical `soundcalc` Alone Does Not Close Layer 3 or Lane 3

Recent FRI proximity-gaps results (ePrint `2025/2046`, `2025/2055`, `2026/782`) retired legacy small-field STARK stacks (such as RISC Zero on `BabyBear^4`, rated at only `33`-bit UDR / `48`-bit JBR) from mainnet candidacy. Before any `EIP-0045` Part II profile can serve either **Layer 3 privacy** or **Layer 1 Lane 3 seed recovery**, four separate cryptographic and systems gates MUST close independently:

| Gate | Requirement | Why Public-Integrity Proofs Alone Are Insufficient |
| :--- | :--- | :--- |
| **1. Classical Soundness (`soundcalc`)** | Pinned `EIP-0045` (`efa121b`) requires `>= 128`-bit classical UDR **or** JBR under `ethereum/soundcalc` with composition coverage (e.g., ZisK BLAKE3-STIR / Pico WHIR / Venus candidates). **Additional recommendation of this dossier:** require **both** UDR and JBR `>= 128` bits for high-value custody recovery and privacy pools. | Establishes classical soundness for public-integrity statements only. |
| **2. Quantum Random Oracle Model (QROM)** | Explicit QROM soundness bound audited and reported separately from classical UDR/JBR. | `128`-bit classical hash-based STARK parameters are not automatically `128`-bit QROM secure. |
| **3. Private-Witness Zero Knowledge & Simulation-Extractability** | Explicit trace/FRI blinding and simulation-extractability audit (`Private-Witness` tier in `EIP-0045` `efa121b`). | Public-integrity STARK proofs (such as unblinded ZisK execution proofs) do **not** guarantee witness hiding; leaking a BIP39 seed `S` or shielded note secret breaks privacy or custody outright. Proof sizes for ZK-blinded profiles MUST be measured separately from public-integrity benchmarks. |
| **4. Transport, Cost & Prover Ergonomics** | Frozen consensus `verifyStark` JIT cost, canonical `65,535 B` `proofChunks` framing, direct miner inclusion (`POST /mining/candidateWithTxs`) preserving Ergo's `96 KiB` P2P relay cap, and consumer-hardware proving latency (`<= 8 GB` RAM within freshness windows such as `W = 5`). | Prevents block validation DoS and ensures real users can generate and land proofs under congestion. |

---

## 3. Existing Privacy Protocol Exposure: Mandatory ErgoMixer Pre-Q-Day Warning

At Mainnet height `#1,931,740`, **ErgoMixer** held `31,880 ERG` across `>= 100` active boxes (Contract Rank `#10` in the [2026 Mainnet Exposure Census](MAINNET-PQ-EXPOSURE-CENSUS-2026.md)).

- **Both privacy and custody rely on `secp256k1` Sigma protocols (`CDS` / `ProveDHTuple`):** A CRQC breaks discrete logarithms on `secp256k1`, retroactively exposing Diffie-Hellman / stealth recipient linkage (`ProveDHTuple` and stealth boxes publish curve points) and forging spend authority across all live `ProveDlog` and `ProveDHTuple` boxes. (A well-formed Sigma `OR` transcript remains witness-indistinguishable under discrete log alone because simulated and real Schnorr branches satisfy the same verification equation, but live spend authority still falls.)
- **No Layer 1 break-glass rescue:** Under Layer 1 Rev 5 Section 4.1, `ProveDHTuple` evaluates to **`false`** under armed shadowing ([PQ-MIGRATION-ARCHITECTURE.md Section 4](PQ-MIGRATION-ARCHITECTURE.md#4-layer-1-reduced-sigmaboolean-shadowing-matrix-executable-reference)).
- **Operational requirement (cf. Zcash NU8 Sapling deposit freeze):** Just as Zcash Network Upgrade 8 (`block 3,685,000`) halted new deposits into the classical Sapling shielded pool while keeping withdrawals open ahead of post-quantum shielded pools, users holding funds inside ErgoMixer (or any `ProveDHTuple`-based stealth/privacy contract) **MUST exit to a post-quantum vault (Layer 0 / Layer 2 `SLH-DSA-SHA2-128s`) before Q-Day**. Long-term non-interactive post-quantum privacy on Ergo requires migrating to a hash-based shielded note pool built on an audited **Layer 3 (`EIP-0045` `0xB9`) Private-Witness** profile.

### 3.1 Zero-Fork PQ Privacy Today (`PQ-ZeroJoin`) & Anti-Cluster Migration Policy

Without waiting for `EIP-0045`, two privacy defenses are available as offline-tested, unaudited zero-fork references on unmodified `ergo-6.0.8.jar` (no live Mainnet transaction yet):

1. **Collaborative `PQ-ZeroJoin` (`ZeroForkBurnAndZeroJoin.scala`, offline-tested on unmodified `ergo-6.0.8.jar` `136/136` [`be27b3b6...`] and `sigma-rust@e8689340` `102/102`, unaudited):** Uses inline P2S `W_16shot` (`Blake2b-256 WOTS+C S=320`, `h = 4`, `596 B` witness, zero elliptic-curve points; inline P2S, so no Leaf 1 fallback). Only Modes J1 and J3 provide equal-denomination atomic CoinJoin rounds that are retroactively unlinkable against a CRQC (`h >= 4` leaves ensure aborted rounds do not force OTS reuse). Measured on `ergo-6.0.8.jar` with real `ErgoMemPool.process` admission checks:
   - **Mode J1 (full `OUTPUTS` hash bound per input; private equal-denomination CoinJoin):** each input publishes only `var(0)` (the `596 B` `W_16shot` witness) and binds the entire ordered `OUTPUTS` vector, providing equal-denomination on-chain input-output unlinkability. `k_max = 58` under `application.conf` (`1,000,000` cost; `999,372` accepted, `k = 59` rejected with `TooHighCostError`) and `k_max = 125` under `mainnet.conf` (`4,900,000` cost) + `98,304 B` P2P size cap (`97,868 B`; `k = 64` fits at `50,166 B` / `1,166,288` cost).
   - **Mode J2 (`O(k)` equal-denomination count predicate; non-anonymous batching benchmark, NOT an anonymous CoinJoin):** each input publishes its `(outputIndex, propHash)` in `var(1)`/`var(2)`, exposing the complete input-to-output permutation (`[2,7,1,6,5,0,3,4]` in the 8-party positive fixture), so J2 **DOES NOT provide input-output unlinkability** and serves only as an `O(k)` collaborative batching / payout-index throughput benchmark. J2 does not bind change/fee outputs or input tokens (up to `SELF.value - denom` per input is at the coordinator or builder's discretion), so J2 signers **MUST supply exact-denomination, token-free inputs**. J2 cuts `k = 64` cost by **`53.7%`** (`53,558 B` / `540,154` vs `1,166,288`), reaching `k_max = 110` under `1,000,000` cost (`994,374`) and `k_max = 117` under `98,304 B` (`97,866 B`; cost limit `4,900,000` reaches `k = 380`).
   - **Mode J3 (Wave 5, `ZeroForkWave5Breakthroughs.scala`, offline-tested, unaudited on unmodified `ergo-6.0.8.jar` `103/103` [`ecb1c303...`] and `sigma-rust@e8689340` `57/57`; true `O(k)` unlinkable CoinJoin):** every input publishes only its `596 B` `W_16shot` `var(0)` witness (zero output-index, `propHash` or permutation metadata). The Leader input `INPUTS(0)` computes `H_outputs` once in `O(k)` and locks it on a canonical `feeProposition(720)` carrier box in `R4[Coll[Byte]]` (`36 B` zero-malleability tail `00 01 0e 20 || H_outputs`, `+34 B` net wire, zero extra dust output). Each Follower `INPUTS(1..k-1)` runs in `O(1)` (`4,435` median cost): it compares its `1,137 B` tree byte for byte with the Leader template outside the `32 B` key slot at `pkOffset = 40`, re-reads the same `H_outputs`, and enforces a defensive Leader-age guard `(HEIGHT - c0) < 1051200`, which blocks the proved storage-rent bypass of the Leader at age `1,051,201`. J3 therefore keeps J1's equal-denomination unlinkability and full output binding while costing `467,957` at `k = 64` (`50,200 B`; `-60%` vs J1, `-13.4%` vs J2). Relayable `k_max = 125` under `98,304 B` (`138/125` on the J1/J2 cost/size convention: `138` at `1,000,000` cost, `683` at `4,900,000`), and real `CandidateGenerator` assembly fits `960-1,056` anonymous participants per block across separate joins (`k <= 125` per anonymity set; `1,056` is `k = 32` at `0` reserve). The Mode J3 script locks all carrier bytes via `H_outputs`, while the canonical `feeProposition(720)` carrier and the single-variable `var(0)` context extension are transaction-builder conventions verified on the generated fixtures (the script does not independently require `feeProposition` or reject unread extension keys).

   | Mode | Unlinkable | Output binding | Complexity | Tree | `k = 64` wire / cost | `k_max` (`1M` / `4.9M` + `98,304 B`) |
   | :--- | :---: | :--- | :---: | ---: | :--- | :---: |
   | **J1** | **YES** | Full ordered `OUTPUTS` hash per input | `O(k^2)` | `841 B` | `50,166 B` / `1,166,288` | `58` / `125` |
   | **J2** | **NO** (publishes the permutation) | Own output and denomination only | `O(k^2)` count | `998 B` | `53,558 B` / `540,154` | `110` / `117` |
   | **J3** | **YES** | Full, via the `36 B` `R4` tail | **true `O(k)`** | `1,137 B` | `50,200 B` / **`467,957`** | **`138` / `125`** (size-bound at `125`) |

   - **Honest boundary:** Only J1 and J3 offer unlinkability. `PQ-ZeroJoin` requires interactive peer liveness and uniform denominations; non-interactive anonymity sets and hidden amounts still strictly require **Layer 3 (`EIP-0045` `0xB9`)**.
2. **Six-Rule Anti-Cluster PQ Migration Policy (shippable in wallets immediately):**
   1. Spend **one input per migration transaction** unless inputs already share a prior on-chain cluster.
   2. Pay **standard denomination buckets** (e.g. `1`, `10`, `100`, `1,000 ERG`) so unique change outputs do not re-link buckets by amount.
   3. Insert **randomized multi-block to multi-day delays** between bucket migrations (avoid same-block fan-out).
   4. Assign a **fresh one-time PQ stub per output** (never reuse one `W_v2` or `SLH-DSA` public key across unlinkable buckets).
   5. Use a **uniform standard miner fee** and avoid mixing migration ERG with NFTs or `reemissionTokenId` boxes.
   6. Never batch unrelated addresses inside a single `0x01` enrollment transaction (the sentinel and shared `pqPk` create a public join).


### 3.2 Post-Quantum Non-Interactive Stealth Address Trichotomy (`ML-KEM-768` vs Hash-Based vs Lattice)

A post-quantum replacement for `ProveDHTuple` stealth addresses must split along three lines, because no single zero-fork primitive gives a non-interactive, spendable, unlinkable one-time address today:

- **`ML-KEM-768` scanner hint (FIPS 203):** `ek 1,184 B`, `ct 1,088 B`, `dk 2,400 B`, `ss 32 B`. A `138 B` P2MR stub plus the `1,088 B` `ct` and a 1-byte `KDF(ss)` view tag gives a planning band of `1,300-1,400 B` per box (not yet serialized on `ergo-6.0.8.jar`): under the `1,717 B` `ergo#2251` cliff at `storageFeeFactor = 1.25M` but over the `858 B` cliff at `2.5M`; the `ek` stays in the wallet. Its confidentiality is computational IND-CCA2, NOT unconditional, and it only tells the recipient which box is theirs.
- **Security impossibilities and pitfalls:** any pure hash-lock of `ss` (including a `Burn-On-Expire` lock on `ss`) is spendable by the sender, who also knows `ss`, so it suffers sender-spend and sender front-running; hash-based public keys are non-homomorphic, so a recipient key cannot be blinded into a fresh one-time key; naive lattice additive blinding `t' = t + A*r` breaks the ML-DSA/Falcon trapdoor and norm bounds, and Sigma v6 has no ML-DSA or Falcon verifier anyway.
- **Surviving 3-way split on Ergo:**
  1. **Pre-published one-time keys:** the recipient pre-publishes fresh `W_1shot-C` / `W_Kshot-C` keys; the sender may attach an optional opaque `ct` hint that the spend script ignores.
  2. **Spend-time mixing:** equal-denomination `PQ-ZeroJoin` Mode J3 (`k_max = 125`) breaks the on-chain link at spend time.
  3. **Spend-time unlinkability of a reusable static key:** `EIP-0045` Part II ZK-STARK membership proofs (Layer 3, `0xB9`) once an audited Private-Witness profile activates.

---

## 4. Future Layer 3 Signature Aggregation Role

Once a verified `0xB9` profile activates, Layer 3 can also amortize large `7,856 B` `SLH-DSA-SHA2-128s` signatures across many inputs or users inside a single batch proof. Carrying the public-integrity ZisK STIR size figures (`~244 KiB` expected / `~293 KiB` bare-wire `AtMost`) over to SLH-DSA aggregation is an **unmeasured extrapolation** (no SLH-DSA aggregation proof or witness-blinded size has been benchmarked yet): at `244-293 KiB`, a single proof exceeds Ergo's `98,304 B` P2P relay limit (requiring direct-miner submission via `POST /mining/candidateWithTxs`) and crosses raw `7,856 B` `0xBA` bytes only at **`N*_wire = 32..39`** (`244 KiB / 7,856 B = 31.8`; `474..569` vs `528 B` `W_1shot-C`, since `244 KiB / 528 B = 473.2`), whereas a future `< 64 KiB` profile fitting inside P2P relay would cross `0xBA` at `N*_bytes <= 9` (`8 x 7,856 B = 62,848 B < 65,536 B < 70,704 B = 9 x 7,856 B`). Thus Layer 3 complements Layer 2's `~156` tx/block native ceiling (`0xBA`/`0xBB`), offline-tested, unaudited zero-fork `W_1shot-C`/`W_Kshot-C` (`321-361` tx/block), and optional future compact `SHRINCS` (`0xBC+`) without altering any user's EIP-0055 Scheme `2` keys.
