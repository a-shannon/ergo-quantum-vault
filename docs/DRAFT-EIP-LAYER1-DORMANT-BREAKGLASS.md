# Draft Specification: Layer 1 Dormant Soft-Fork Break-Glass for Legacy P2PK Custody

- **Status:** Strawman Technical Specification (companion to ErgoForum RFC `#5447`)
- **Category:** Consensus Soft Fork (Node-Level Validation Restriction, Shipped Dormant)
- **Activation Lead Time:** ~66,560 blocks (~92 days under standard Ergo soft-fork voting parameters)

---

## 1. Design Goal & Non-Negotiable Constraints

Ergo's CRQC exposure is **at rest**: `95.9%` of non-protocol ERG sat in plain P2PK boxes (`0008cd<33B>`) in 2022 (`height 753,934`, `#5369`), and our reproducible 2026 Mainnet census (`height 1,931,740`, [`MAINNET-PQ-EXPOSURE-CENSUS-2026.md`](MAINNET-PQ-EXPOSURE-CENSUS-2026.md)) confirms **`93.02%` (`77,810,269 ERG` across `145,091` addresses)** still sits in plain P2PK today, with the Top 20 P2PK addresses holding **`19,942,971 ERG` (`25.63%` of P2PK)** and Top 9,922 addresses (`>= 363.7 ERG`) holding **`96.69%`**.

Because an Ergo soft fork takes ~92 days to activate, any emergency protection rule for legacy P2PK boxes MUST be specified, audited, and shipped **dormant** ahead of a curve break.

Five strict invariants govern this specification:
1. **Strict Soft Fork Only:** Every activated rule is added as a conjunct:
   `Valid(B) = ValidOld(B) AND ValidRecoveryRules(B) AND CoveredResourceLimits(B)`.
   Legacy P2PK spends continue to carry their ordinary Schnorr proof so un-upgraded nodes remain in consensus. (Dropping Schnorr would be a hard fork and is explicitly excluded.)
2. **Never Guard ~96% of Supply With an Unaudited zkVM:** No early or unaudited general-purpose zkVM profile may be admitted as the primary recovery gate.
3. **Never Reveal BIP39 Seed `S` in Plaintext:** Because `S` also roots Rule B (`ergo-pq/v1`) post-quantum keys, any recovery lane rooted at `S` MUST be strictly zero-knowledge.
4. **Never Trust Depth-3 Account `xpub` Witnesses:** Ledger host wallets (Nautilus, Satergo, SAFEW) receive `m/44'/429'/account'` (`#5385` Post #3). One Shor inversion on that single public key yields the entire account private key. Any seed-ownership witness must root above the hardened `account'` edge (`m/44'/429'` or `S`).
5. **No Global Block Fee Auction:** On a ~`96%`-P2PK chain, a Bitcoin-style global per-block Hourglass quota creates a fee auction won by a quantum thief spending stolen ERG.

---

## 2. Activation Triggers (Objective & Governance-Backed)

The dormant rule remains inactive (`ValidRecoveryRules(B) = true`) until activated via either:
- **Explicit Miner/Community Soft-Fork Voting:** Standard Ergo voting epoch activation (after pre-announced trigger height `H_act`), OR
- **Optional Pre-Committed Objective Canary Evidence:** Spending a pre-registered, zero-fork full-strength NUMS canary box (`ERGO_PQ_NUMS_CANARY_V1`, whose secp256k1 public key has a verifiable hash-to-curve transcript with unknown discrete logarithm) provides an indisputable, oracle-free cryptanalytic trigger for emergency voting.

Before any activation vote, node operators and researchers MUST publish a **full UTXO script-class census** quantifying how much ERG sits in plain P2PK, multi-sig/Sigma CDS, DeFi contracts, exchange omnibus boxes, and mixers.

---

## 3. Four Decoupled Spending Lanes Once Activated (`HEIGHT >= H_act`)

A transaction spending a legacy P2PK input `inBox` whose `propositionBytes` match `0008cd<33B>` and whose canonical inclusion height is `< H_act` MUST satisfy at least one of the following four lanes (all outputs in Lanes 1-3 MUST pay only to an admitted post-quantum script class + canonical miner fee `feeProposition(720)`):

### Lane 1: Pre-Crisis Enrolled Lifeboat (Essential for Hardware, MPC, Exchanges & Raw Keys)
- **Who it covers:** Ledger users (cannot export `S` to a host prover), HSM/MPC exchanges, imported raw keys, bots, and mixer users who did not migrate funds before `H_act`.
- **Peacetime Enrollment (before `H_act - M_enroll`):** While `secp256k1` is still intact, the owner publishes a minimal on-chain enrollment commitment binding `(legacyPkHash, admittedPqDestScriptHash)` signed by `legacyPk` and anchored by **canonical block inclusion height** (never self-declared `creationHeight`).
- **Maturity Guard:** Only enrollments included at height `<= H_act - M_enroll` (e.g. `M_enroll = 7,200` blocks, ~10 days) qualify, preventing an attacker who breaks `secp256k1` right before `H_act` from enrolling a thief destination.
- **Rescue Spend (`HEIGHT >= H_act`):** Spending `inBox` references the matured enrollment (as a data input or authenticated AVL proof) and directs `100%` of value (minus bounded canonical miner fee) to `admittedPqDestScriptHash`.

### Lane 2: ZK-Free Commit-Reveal Fallback on Hardened `m/44'/429'` (Zero-Prover Baseline)
- **Who it covers:** Standard EIP-3 software wallets (and Ledger devices if a peacetime firmware update adds a one-shot emergency export of `m/44'/429'`) without requiring any ZK prover or external proving service.
- **Why naive P2PK commit-reveal fails, and why `m/44'/429'` works:** On Ergo, a P2PK box already exposes its public key, so committing to the public key proves nothing. By contrast, `m -> m/44' -> m/44'/429'` and `m/44'/429' -> m/44'/429'/account'` are **hardened HMAC-SHA512 edges**. Inverting exposed address keys or even a leaked depth-3 `m/44'/429'/a'` `xpub` via Shor cannot invert HMAC-SHA512 to recover `(k_429, c_429)`. Furthermore, revealing `(k_429, c_429)` **cannot** invert back to the 64-byte BIP39 seed `S`, so Rule B (`HMAC-SHA512("ergo-pq/v1", S)`) keys remain completely uncompromised.
- **Protocol (2 Steps):**
  1. **Commit Tx (`h_c`):** Owner commits on chain to:
     `C = blake2b256("ERGO_L1_CR429_V1" || k_429 || c_429 || MerkleRoot({(boxId_j, pqDestHash_j)}))`
     Wait `N_reveal` blocks (e.g., `N_reveal = 20` blocks) so no mempool observer can front-run the reveal.
  2. **Reveal & Sweep Tx (`h_r >= h_c + N_reveal`):** Owner reveals `(k_429, c_429)` and derivation indices `(account_j, index_j)` for all swept boxes. Nodes verify `C` against the matured commit and execute standard BIP32 hardened `account_j'` + non-hardened `/0/index_j` using **existing HMAC-SHA512 and `secp256k1` primitives** already in the Ergo node.
- **Honest Trade-Offs (Explicitly Disclosed):**
  - **One-shot:** Once `(k_429, c_429)` is revealed on chain, every legacy `429'` address of that wallet is permanently exposed; owners MUST commit ALL remaining `429'` boxes in one atomic batch before revealing.
  - **Address linkability:** Links all `429'` accounts/addresses belonging to the same seed.
  - **Scope gap:** Does not cover pre-EIP-3 non-`429'` derivation paths (`usePreEip3Derivation`, `usePre1627KeyDerivation`), which require Lane 1 or Lane 3.

### Lane 3: Private, Reusable Zero-Knowledge Proof of 64-Byte Seed `S` (Upgraded Lane)
- **Statement Proved in ZK:**
  - Private witness: 64-byte post-PBKDF2 BIP39 seed `S` (and derivation indices `(pathTag, account, index)` per spent legacy box `j`, supporting canonical EIP-3 `m/44'/429'/a'/0/i` plus an enumerated set of historical pre-EIP-3 paths).
  - Public inputs: sorted list of spent `boxId_j` / `legacyPk_j`, exact `outputsDigest` (covering all transaction `bytesWithoutRef`, restricting outputs to admitted PQ scripts + bounded canonical fee), and a secret-dependent authorization tag `T = HMAC-SHA512(deriveAuthKey(S), outputsDigest)` binding the witness to the exact transaction so proofs cannot be replayed or stripped as bearer credentials.
- **Admission Gate (Mandatory Before Enabling Lane 3):**
  - Must be specified independently of any single zkVM vendor (`EIP-0045`'s initial classical profile is excluded).
  - Requires either **dual independent verifiers combined with `AND`** or a **narrow, formally verified audited hash-only circuit** (e.g., dedicated SHA-512 + secp256k1 scalar-mul AIR, not a full BIP39 2,048-round PBKDF2 zkVM) benchmarked to prove cleanly on an ordinary 8 GB consumer laptop so users are never forced to send their mnemonic to a remote prover during a crisis.

### Lane 4: Stateless Per-Box / Per-Period Drip Cap (Non-Confiscatory Fallback)
- **Why not a global per-block cap (Hourglass V2)?** Because `93.02%` of Ergo's non-protocol supply (`77.81M ERG` at Block `#1,931,740`) is in P2PK, a global per-block ERG limit forces all honest users and quantum thieves to compete for one tiny global slot per block; a thief holding stolen ERG will bid near-100% fees and monopolize every block while freezing legitimate commerce.
- **Why the `1%` Percentage Bound Inside `D_max` Is Empirically Mandatory (2026 Census Finding):** Live UTXO inspection at Block `#1,931,740` shows that while `Gate.io` (Rank `#1`, `5.32M ERG`) consolidates `5.27M ERG` into one single box, `KuCoin` (Ranks `#2` + `#3`, `3.96M ERG`) fragments across `1,835` + `227` = `2,062` boxes (averaging `1,348 ERG/box` on Rank `#2`). A naive fixed `1,000 ERG/box/day` cap would allow `74%` (`1.835M ERG`) of Rank `#2` to drain on Day 1, whereas the percentage-bounded rule `min(max(10 ERG, 1% of inBox.value), 100 ERG)` slows Rank `#2` by `~74x` (`~24.7K ERG/day`) while staying 100% stateless per box and letting small retail boxes (`<= 10 ERG`) exit immediately.
- **Stateless Per-Box Drip Rule:** Any legacy P2PK input `inBox` NOT using Lanes 1-3 may spend at most `D_max(inBox, age)` per period `P_drip` (for example, `min(max(10 ERG, 1% of inBox.value), 100 ERG)` once `HEIGHT - inBox.inclusionHeight >= P_drip`, e.g., `720` blocks ~24h), subject to strict **same-script change preservation**:
  - `OUTPUTS(0).propositionBytes == inBox.propositionBytes`
  - `OUTPUTS(0).value >= inBox.value - D_max - feeCap`
  - All tokens on `inBox` (unless explicitly covered by Lanes 1-3) are preserved on `OUTPUTS(0)`.
- **Properties:** Zero global fee auction, zero confiscation (even a lost-seed cold box remains gradually spendable), fully stateless per input (verifiable from UTXO inclusion height alone), while slowing catastrophic wholesale drainage of exposed whale boxes by orders of magnitude.

---

## 4. Open Engineering Items Before Any Consensus PR

1. Specify the exact node-level inclusion-height field needed so Lane 1 enrollment maturity and Lane 4 drip periods never trust self-declared `ErgoBox.creationHeight`.
2. Benchmark a dedicated minimal `S -> m/44'/429'/a'/0/i` ZK circuit (proving time and RAM on an 8 GB CPU-only laptop and in browser WASM) to determine when Lane 3 can graduate alongside Lanes 1, 2, and 4.
3. Audit interaction with Ergo storage rent (`1,051,200` blocks) so an expired P2PK box cannot bypass Lane 4 drip caps via permissionless rent collection.
