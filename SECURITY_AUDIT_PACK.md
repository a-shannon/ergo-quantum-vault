# Ergo Zero-Fork Quantum Vaults — Security Audit Pack

> **Scope & Status:** Reproducible pre-audit evidence dossier for independent cryptographic, ErgoScript, and operational reviewers. Automated bytecode scanning, JVM verifier parity, and live Ergo Testnet proofs **do not** substitute for an independent external human audit prior to live Mainnet custody.

---

## 1. Verified Build, Compiler & Node Baseline

| Dimension | Exact Measured Value |
| :--- | :--- |
| **Sigma Runtime** | `org.scorexfoundation:sigma-state:6.0.3` (`treeVersion = 3`, `HeaderVersion = 3`) |
| **Reference Node Parity** | **16 / 16** contracts verified `exactByteMatch = true` against official `ergo-6.0.3.jar` (`/script/p2sAddress` + `/script/addressToTree`) |
| **Executable Test Suite** | **21 / 21** ScalaTest specs across 7 suites (all 10 architectures, FROST BIP-340 vectors #0/#1, encrypted keystore, EscapeWatchtower, and `AuditReadinessParitySpec` JS↔Scala `SigmaPropVerifier` end-to-end parity) |
| **Pure-JS Browser SDK** | `docs/ergo-pq-blake2b.js` + `docs/ergo-pq-tx-sdk.js` (zero dependencies; RFC 7693 Blake2b-256, Sigma VLQ/ZigZag `ValueSerializer`, `ErgoBoxCandidate.bytesWithoutRef`, EIP-39 Refresh/Top-Up, 64-leaf Depth-6, Hybrid Escape PQ Veto, WebCrypto `AES-256-GCM`) |
| **Live On-Chain Testnet Proofs** | **4 / 4** mined & confirmed on public Ergo Testnet (`Blocks #670,037` & `#670,787`, `ergo-6.1.3`), including 2 consecutive `0 B` Schnorr WOTS+ spends AND 1 permissionless `0 B` proof / `0 B` ext EIP-39 Top-Up (`R4` unchanged) |

---

## 2. Automated Compiled Bytecode AST Audit (`ergo-redteam-lab v0.5.0`)

All four browser-deployable compiled Sigma v6 (`treeVersion = 3`) ErgoTree templates embedded in `docs/ergo-pq-tx-sdk.js` (each compiled with unique 32-byte sentinel `0xaa * 32`, occurrence count `= 1`) were scanned directly with `java -jar ergo-redteam-lab-0.5.0.jar audit-tree <ergoTreeHex>`:

| Template ID | Contract Profile | ErgoTree Size | Segregated Constants | `ergo-redteam-lab v0.5.0` Findings | AST Capabilities Detected |
| :--- | :--- | ---: | ---: | :--- | :--- |
| **`HASH_L1_D4`** | Single-Device Hash Vault `L1-128` (16 leaves) | `1,380 B` | `118` (`v3`) | **`0 ERROR`, `1 WARNING` (`ERGO-AST-004`)** | `Blake2b256, GetVar, CreationInfo(EIP-39), PropositionBytes, Tokens` |
| **`HASH_L1_D6`** | Single-Device Hash Vault `L1-128` (64 leaves) | `1,384 B` | `118` (`v3`) | **`0 ERROR`, `1 WARNING` (`ERGO-AST-004`)** | `Blake2b256, GetVar, CreationInfo(EIP-39), PropositionBytes, Tokens` |
| **`HYBRID_L1_D4`** | Hybrid Escape Vault `L1-128` (16 leaves, `720`-block timelock) | `1,820 B` | `138` (`v3`) | **`0 ERROR`, `1 WARNING` (`ERGO-AST-004`)** | `Blake2b256, GetVar, CreationInfo(EIP-39), PropositionBytes, Tokens, ProveDlog` |
| **`HASH_L5_D4`** | Single-Device Hash Vault `L5-256` (16 leaves) | `1,364 B` | `116` (`v3`) | **`0 ERROR`, `1 WARNING` (`ERGO-AST-004`)** | `Blake2b256, GetVar, CreationInfo(EIP-39), PropositionBytes, Tokens` |

### Disposition of Advisory Warning `ERGO-AST-004` (`OptionGet(GetVar)`)

- **Finding:** `ergo-redteam-lab v0.5.0` flags `OptionGet(GetVar(...))` because naive ErgoScript can accidentally hoist `getVar(k).get` above a conditional branch via Sigma IR common-subexpression elimination (CSE), causing 0-extension fallback paths (like storage-rent refresh or `proveDlog` spend) to abort with `NoSuchElementException`.
- **Contract Mitigation:** Both `statefulWotsVaultScript` and `hybridTimelockVetoVaultScript` strictly isolate all `getVar(...).get` accesses inside `if (!isRefreshOrTopUp && hasSelfNft && hasVars)` / `if (hasSelfNft && hasPqVars)` where `hasVars` checks `getVar(0).isDefined && getVar(1).isDefined && getVar(2).isDefined`.
- **Empirical Falsification (Offline + Live On-Chain):**
  1. **JVM Verifier (`AuditReadinessParitySpec` test #2):** Both `+0.10 ERG` Top-Up and 3-year (`+788,400` blocks) storage-rent refresh pass `SigmaPropVerifier 6.0.3` with **`extension = {}` (`0 B`)** and **`proofBytes = ""` (`0 B`)** at **`cost = 169`**.
  2. **Live Ergo Testnet (`ergo-6.1.3`, Block `#670,787`):** Real on-chain transaction [`c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04`](https://testnet.ergoplatform.com/en/transactions/c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04) spent the live `HASH_L1_D4` vault with **`extension = {}` (`0 B`)** and **`proofBytes = ""` (`0 B`)** and was mined at **`cost = 169`** without any CSE hoisting failure.
  3. **Audit Recommendation for Production Hardening:** Even though `6.0.3`/`6.1.3` evaluates the guarded branch lazily without hoisting failure, a future mainnet release candidate may still rewrite `getVar[T](id).get` to `.getOrElse(default)` if auditors prefer belt-and-suspenders elimination of the warning across future compiler versions.

---

## 3. Live On-Chain Ergo Testnet Proof Ledger (`Blocks #670,037` & `#670,787`)

Singleton NFT: `7cff9d475366163021e9995512c834e69a96f5fa33f48107906d8ed842e2e82f` · XMSS Root (`R5`): `eadd930618a1e74c384927895eefe544` · Contract: `HASH_L1_D4` (`1,380 B` Sigma v6 `treeVersion = 3`).

| Step | Verified On-Chain Action | Mined Block | Vault `proofBytes` | Vault `extension` | Vault Cost | Leaf `R4` Transition | Testnet Explorer |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **PQ-1** | Mint Singleton NFT & Lock `0.20 tERG` | `#670,037` | `56 B` (funding) | `0 B` | `403` | `→ 0` | [`ab2dba21…`](https://testnet.ergoplatform.com/en/transactions/ab2dba212b174aefcc46fc51fdfe2bf2b844fad8fd8c8504af374b2d30943351) |
| **PQ-2** | Pure Blake2b-256 WOTS+ Spend (Leaf `#0`) | `#670,037` | **`0 B`** | `748 B` | `11,537` (`1.15%`) | `0 → 1` | [`bb4162a3…`](https://testnet.ergoplatform.com/en/transactions/bb4162a3dee977eb3f9f9b6f4d5a9e11e8d8d342cc8b9e5fd878c2f98cf55675) |
| **PQ-3** | Consecutive WOTS+ Spend (Leaf `#1`) | `#670,037` | **`0 B`** | `748 B` | `11,742` (`1.17%`) | `1 → 2` | [`ef77a683…`](https://testnet.ergoplatform.com/en/transactions/ef77a6837eb867e6a2692314fcdd728799137c14b4b6dd6681aae3fe566c241b) |
| **PQ-4** | **Permissionless EIP-39 Rent Refresh & `+0.10 tERG` Top-Up** (`0.096 → 0.196 tERG`, `creationHeight: 670,034 → 670,786`) | **`#670,787`** | **`0 B`** | **`0 B`** | **`169` (`0.02%`)** | **`2 → 2` (0 burned!)** | [`c1d1c327…`](https://testnet.ergoplatform.com/en/transactions/c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04) |

---

## 4. Core Security Invariants & Threat Model

1. **Exact Output-Set Binding (`WotsPlus.outputsDigest`):**
   Every WOTS+ signature signs `OUTPUTS.fold(blake2b256("ERGO_PQ_VAULT_OUTS_V2"), (acc, b) => blake2b256(acc ++ b.bytesWithoutRef))` combined with a fresh randomizer `R` (`blake2b256(WotsDomainTag || R || vaultNftId || signerSlot || leafIndex || outputsDigest)`). Neither miners nor third-party relayers can alter recipient, value, tokens, creationHeight, or registers of *any* output without invalidating the WOTS+ signature.
2. **Domain Separation & Tweakable Hashing:**
   Every WOTS+ chain step and XMSS Merkle node hashes explicit domain-separated tweaks (`vaultNftId || signerSlot || leafIndex || chainIndex || step`), neutralizing multi-target birthday attacks across independent vaults and leaves.
3. **Stateful One-Time Signature (OTS) Monotonicity — Consensus vs. Pre-Confirmation Boundary:**
   - **Confirmed spends:** Consensus permanently enforces `succ.R4 == leafIndex + 1` (Single-Device / Hybrid Escape), `AvlTree.insert` nullifier (Multi-Device), or `AvlTree.update` per-guardian counter (Dynamic DAO). A confirmed leaf can never be replayed on-chain.
   - **Pre-confirmation / stale backup risk (CRITICAL):** Signing **two different transactions** with the **same `leafIndex`** (for example, restoring an outdated backup JSON or signing simultaneously from two uncoordinated devices on a Single-Device vault) leaks overlapping WOTS+ hash chain preimages and can allow signature forgery against that leaf!
   - **SDK Controls:**
     - Scala CLI: `EncryptedXmssKeystore.signWithReuseGuard` persists signed `(leafIndex -> outputsDigest)` records atomically and refuses conflicting digests.
     - Browser SDK: `encryptKeystoreV1` (`WebCrypto AES-256-GCM` + `PBKDF2-SHA256 200,000 iterations` + AAD binding `vaultNftHex`, `merkleRootHex`, `tierName`, `treeDepth`) embeds cleartext `nextLeafIndex` and an explicit OTS monotonicity warning, and `decryptKeystoreV1` recomputes the XMSS Merkle root fail-closed.
     - **Operational Rule:** Always query on-chain `R4` (or `R6` on Hybrid Escape) and confirm `localNextLeafIndex >= onChainLeafIndex` before signing after any backup restore. For multi-device custody without off-chain sync, use **Architecture #4 (`Multi-Device Hash Vault` with `InsertOnly` AVL+ nullifiers)** and partition leaf ranges across devices.
4. **Last-Leaf Anti-Bricking Guard:**
   On leaf `maxLeaves - 1` (leaf `#15` for Depth 4, `#63` for Depth 6, `#1023` for Depth 10), continuation mode (`isTerminal = 0`) is rejected by both consensus (`leafIndex + 1 < maxLeaves`) and `buildAndSignHashVaultTx` / `buildAndSignHybridEscapeTx`. The final leaf must sweep funds terminally (`isTerminal = 1`, e.g., migrating into a newly minted vault).
5. **EIP-39 4-Year Storage-Rent Protection & Anti-Backdating:**
   - Permissionless refresh (`isRefreshOrTopUp`) accepts either a `+0.10 ERG` top-up at any height OR a `0 ERG` refresh once `HEIGHT >= SELF.creationInfo._1 + 788,400` (~3 years, well ahead of Ergo's 4-year `1,051,200`-block rent threshold).
   - `succ.creationInfo._1 >= HEIGHT - 5` prevents an attacker from top-up-backdating `creationHeight` to accelerate storage-rent extraction (verified rejected in `AuditReadinessParitySpec` test `#2c`).
   - `succ.tokens == SELF.tokens`, `succ.R4 == leafIndex`, and `succ.R5 == merkleRoot` guarantee zero token theft, zero dust-token injection, and zero WOTS+ leaf consumption.
6. **Hybrid Escape Vault (`HYBRID_L1_D4`) Non-Infinity & Instant Veto:**
   - `hotOwnerPk != groupGenerator.exp(0)` blocks point-at-infinity trivial `proveDlog` traps on both arming/execution and PQ rotating veto.
   - Branch 3 (`isPqVeto`) works immediately from **either `state = 0` or `state = 1`** with **`0 B` Schnorr**, guaranteeing a stolen `secp256k1` key (trapped in the `720`-block ~24h timelock) can always be overridden in 1 block.

---

## 5. Pre-Mainnet Human Audit Checklist (Remaining Work Before Mainnet Funds)

- [ ] Independent external review of `QuantumVaultContracts.scala` & `WotsPlus.scala` parameter security margins (`L1-128` vs `L3-192` vs `L5-256` against multi-target Grover/classical queries).
- [ ] Independent review of `docs/ergo-pq-blake2b.js` and `docs/ergo-pq-tx-sdk.js` constant-time / side-channel posture in browser runtimes and strict register-validation on multi-input transactions (e.g., fee-paying inputs in EIP-12 wallets).
- [ ] Decision on whether to eliminate advisory warning `ERGO-AST-004` via `.getOrElse(...)` for future Sigma compiler releases beyond `6.0.3`/`6.1.3`.
- [ ] Hardware-wallet / air-gapped signing UX audit for stateful `nextLeafIndex` persistence (preventing browser storage eviction or stale backup restore).
- [ ] Economic dust-limit & storage-rent fee calibration for long-horizon Mainnet vaults (`> 4 years`).
