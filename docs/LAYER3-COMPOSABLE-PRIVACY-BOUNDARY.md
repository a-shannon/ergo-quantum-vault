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

- **Both privacy and custody rely on `secp256k1` Sigma protocols (`CDS` / `ProveDHTuple`):** A CRQC breaks discrete logarithms on `secp256k1`, deanonymizing historical/live Diffie-Hellman rings and forging spends.
- **No Layer 1 break-glass rescue:** Under Layer 1 Rev 5 Section 4.1, `ProveDHTuple` evaluates to **`false`** under armed shadowing ([PQ-MIGRATION-ARCHITECTURE.md Section 4](PQ-MIGRATION-ARCHITECTURE.md#4-layer-1-reduced-sigmaboolean-shadowing-matrix-executable-reference)).
- **Operational requirement:** Users holding funds inside ErgoMixer (or any `ProveDHTuple`-based stealth/privacy contract) **MUST exit to a post-quantum vault (Layer 0 / Layer 2 `SLH-DSA-SHA2-128s`) before Q-Day**. Long-term post-quantum privacy on Ergo requires migrating to a hash-based shielded note pool built on an audited **Layer 3 (`EIP-0045` `0xB9`) Private-Witness** profile.

---

## 4. Future Layer 3 Signature Aggregation Role

Once a verified `0xB9` profile activates, Layer 3 can also amortize large `7,856 B` `SLH-DSA-SHA2-128s` signatures across many inputs or users inside a single batch proof. Carrying the public-integrity ZisK STIR size figures (`~244 KiB` expected / `~293 KiB` bare-wire `AtMost`) over to SLH-DSA aggregation is an **unmeasured extrapolation** (no SLH-DSA aggregation proof or witness-blinded size has been benchmarked yet), complementing Layer 2's `~156` tx/block native ceiling (`0xBA`/`0xBB`) and optional future compact `SHRINCS` (`0xBC+`) without altering any user's EIP-0055 Scheme `2` keys.
