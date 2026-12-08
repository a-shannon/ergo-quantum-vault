# Ergo Zero-Fork Quantum Vaults

**Zero-fork post-quantum custody, DAO, L2 payment channel, bridge-guard, and browser-SDK reference prototype for Ergo Sigma v6 (`treeVersion = 3`, `v2-hardened`): ten hash-only and hybrid vault architectures, a merge-only `VaultDepositBox` for Single-Device Hash Vaults (removing any-height singleton top-up racing), a `64 B` zero-fork `executeFromVar` stub-tree wrapper (`-88.78%` resting-box rent exposure), `#5385` Rule B seed-derivation vector parity, a Factoring-Free Bitcoin Taproot FROST (BIP-340) companion, and a zero-dependency Pure-JS Browser Tx SDK verified against Scala `SigmaPropVerifier` (`sigma-state 6.0.3`). Unaudited pre-mainnet reference code.**

[![CI](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml)
[![Interactive Playground](https://img.shields.io/badge/Interactive%20Playground-GitHub%20Pages-ff6b35)](https://a-shannon.github.io/ergo-quantum-vault/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Interactive Browser Lab (Real RFC 7693 Blake2b-256 + Live Ergo Testnet / Nautilus Bridge + Node v6 Tx Builder):** Sync live Ergo Testnet block height and connect **Nautilus (Testnet Only)** to target a Testnet address inside the Scala-verified WOTS+ Tx Builder, generate bit-exact Ergo XMSS keys, simulate *"The Day `secp256k1` Broke"* on the **Hybrid Escape Vault**, test the **Inheritance Vault**, manage a **Dynamic Unlimited DAO**, and exercise an **Eltoo Payment Channel** at **[a-shannon.github.io/ergo-quantum-vault](https://a-shannon.github.io/ergo-quantum-vault/)**.

---

## Security Hardening Update (`v2-hardened`: V1 Top-Up Race Fix, `n = 32` Default, Rule B Vectors & Stub-Tree)

- **V1 Defect Caught & Fixed (Any-Height Singleton Top-Up Race):** Earlier revisions (including the historical Testnet Block `#670,787` tx `c1d1c327...` below) allowed any third party to spend a vault singleton at any height with a `+0.10 ERG` top-up (`isRefreshOrTopUp`). Racing an owner's mempool WOTS+ spend with `+0.10 ERG` mutated the singleton's input box ID and value while leaving `R4` unchanged, invalidating the owner's broadcast transaction after its one-time signature was already exposed.
  - **Contract Fix:** Removed any-height top-up from all 9 stateful contracts. Eight stateful families now enforce uniform `isSoloRentRefresh` (`INPUTS.size == 1`, `OUTPUTS.size <= 2`, optional `OUTPUTS(1)` restricted strictly to Ergo's canonical miner fee proposition `ErgoTreePredef.feeProposition(720)` via `minerFeePropHash`, age `>= 788,400` blocks, self-funded fee `<= 0.002 ERG`, `succ.value >= 2,000,000` nanoERG floor, and `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1` bounding net serialized growth to at most `+1 B` per cycle to block multi-byte register-padding rent bloat). `pqEltooChannelScript` enforces a **value-neutral** 3-year refresh (`succ.value == SELF.value`, external fee input) so off-chain co-signed 100%-allocated channel balances remain solvent.
  - **Mature-Box Race Boundary (Honest Scope):** Removing any-height top-up eliminates arbitrary-height racing; a refresh race still exists once a singleton reaches its 3-year refresh maturity (`788,400` blocks), and native storage rent applies at year 4 (`1,051,200` blocks). The JS SDK (`buildAndSignHashVaultTx`, `buildAndSignHybridEscapeTx`, `buildDepositMergeTx`) therefore **mandates `inputCreationHeight`** (failing closed if omitted unless an explicit `allowMatureBoxSign: true` override is passed) and refuses to sign once `height - inputCreationHeight >= 787,400` (`788,400 - 1,000` safety margin), instructing the wallet to refresh first, wait for confirmation, and sign against the refreshed box. Note also that if mainnet relay fees ever exceed the hard-coded `0.002 ERG` cap, permissionless self-funded refresh loses liveness and owners refresh via their own signed spend (and `EscapeWatchtower` requires `vaultBox.value >= 3,000,000` nanoERG to self-fund a relayable `1,000,000` nanoERG canonical fee; boxes holding `2,000,000..2,999,999` nanoERG emit a 0-fee refresh).
  - **Hardened Merge-Only `VaultDepositBoxScript` (`473 B`):** Scoped strictly to **Single-Device Hash Vault** (inline or stub-wrapped, ERG-only deposits; `buildDepositMergeTx` rejects any **reported** non-empty `assets`/`tokens` array, and callers sweeping live boxes must supply the resolved box asset inventory). Pins ALL THREE: `vaultNftId` (amount `1L`, assuming a supply-1 singleton NFT verified by the depositor), `blake2b256(INPUTS(0).propositionBytes) == vaultScriptHash` (excluding P2PK, Hybrid, CommitReveal, Eltoo, and Inheritance carriers), and `INPUTS(0).R5 == expectedRoot` (blocking two-step rent-recreated vault hijacks under an attacker's root). Enforces merge-only ERG conservation across all matching deposit inputs (`totalDepErg`) with optional `OUTPUTS(1)` restricted to canonical miner fee (`<= 0.002 ERG` deducted from the vault + deposits), plus `HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200`. Operational rules: sweep pending deposits before terminal NFT burn/migration (burning the NFT strands un-swept deposits until 4-year rent expiry), sweep deposits before each deposit box's own 4-year rent expiry (`516 B` deposit box => `0.645 ERG` 4-year rent at `1,250,000` nanoERG/B; keep practical deposits well above `0.645 ERG` if left un-swept near 4 years), and maintain the vault singleton comfortably above its 4-year rent fee. **Leaf-index rollback rule:** because `VaultDepositBox` pins `R5` (root) but not `R4`, a neglected singleton collected by 4-year rent could be recreated under the same NFT, script, and root with a rolled-back `R4` (or `R4 >= maxLeaves` stranding deposits). Direct theft is still impossible without the owner's keys, and Single-Device verifies exact `R4`, so wallets MUST maintain a durable local next-safe-leaf high-water mark, **STOP and refuse to sign** if on-chain `R4` (or Hybrid `R6`) is below the local mark or if an unresolved pending signature exists, and sign only a reconciled, unreserved chain index.
- **Default Tier Promoted to `L5-256` (`n = 32`):** `L5_256` (`256`-bit hash width, targeting a Category-5 single-target preimage work factor of `2^256` classical / `2^128` Grover) is now the default across Scala CLI, browser SDK, keystore creation, and UI selectors. `WotsPlus.scala` is a bespoke tweakable Blake2b-256 WOTS+ construction (without bitmasks), not a NIST FIPS scheme, and has no published formal security reduction or external audit. `L1_128` (`n = 16`, `128`-bit classical / `~64`-bit Grover single-target preimage) is retained strictly as a cost-curve benchmark tier, not a long-term PQ custody default.
- **`#5385` Rule B Key Derivation Parity (`RuleBKeyDerivation.scala`):** Reproduces all four published `#5385` Rule B (`HMAC-SHA512("ergo-pq/v1", bip39Seed)` + SLIP-0010 ed25519 hardened `pq/429'/account'/scheme'/use'/index'`) vectors byte-for-byte (`root` key half, `leaf(0,1,0,0)`, Slot 1 `vault0` commitment, Slot 3 schedule root), plus the root `chainCode` half and `expand(leaf(0,2,0,0), "slh-dsa-sha2-128s", 48)`. The local `QuantumVault` adapter derives deterministic `L5-256` XMSS seeds under **provisional, unassigned local scheme `100`** (not yet allocated in `#5385`). Operational warning: because XMSS roots incorporate `vaultNftId`, seed-only recovery cannot rediscover vaults without external knowledge of each `vaultNftId`, and restoring from seed does not restore local leaf-index reservation state.
- **Zero-Fork `executeFromVar` Stub-Tree (`StubHashPinnedVaultScript`):** Wrapping `Single-Device Hash Vault (L5-256, 1,024 leaves)` in a `64 B` hash-pinned stub cuts the resting `ErgoBox` from `1,577 B` to **`177 B`**, cuts the mainnet P2S address from `2,006` characters to **`94` characters**, cuts 4-year storage-rent exposure (if left unrefreshed at `storageFeeFactor = 1,250,000` nanoERG/B, miner-votable up to `2,500,000`) from `1.97125 ERG` to **`0.22125 ERG` (`-88.78%`)**, and reduces 1-in/2-out wire transaction size from `4,137 B` to **`3,955 B`** (`23,392` script cost / `36,795` projected mainnet node total, `0.460%` of an 8M block).
  - **Mandatory Stub-Tree Operational Caveats:** The `1,206-1,214 B` standalone verifier AST bytes are NOT on chain prior to the first spend; owners and watchtowers MUST back up and hash-verify the exact AST bytes alongside the vault descriptor before funding (losing them freezes the box). Before the first spend, explorers/wallets cannot inspect the inner script and permissionless refresh requires the refresher to hold the AST. The stub wrapper is verified across `sigma-state 6.0.3`, `ergo-6.0.8.jar` (`sigma-state 6.0.7`), Pure-JS `docs/ergo-pq-tx-sdk.js` (`STUB_HASH_L5_D4/D6` with mandatory descriptor export/verify in the Browser Playground), live public Ergo Testnet (Block `#684,203`), and a live `0.01 ERG` Ergo Mainnet PoC (Block `#1,931,687`).

## Historical Pre-Hardening Testnet Proofs (`v1` `HASH_L1_D4`, Ergo Testnet Blocks `#670,037` & `#670,787`, `0 B` Schnorr)

A **v1 pre-hardening** `Single-Device Hash Vault` (`L1-128`, `1,380 B` Sigma v6 `treeVersion = 3` ErgoTree) was deployed with singleton NFT `7cff9d475366163021e9995512c834e69a96f5fa33f48107906d8ed842e2e82f` (XMSS root `eadd930618a1e74c384927895eefe544`) and spent twice consecutively with `0 B` Schnorr proof (`proofBytes = ""`) on public Ergo Testnet. Step PQ-4 below exercised the legacy v1 any-height `+0.10 tERG` top-up path that was **removed in `v2-hardened`** and replaced by `VaultDepositBoxScript` + `isSoloRentRefresh`. Live `v2-hardened` `L5-256` Stub-Tree + `VaultDepositBox` proofs are now confirmed on both Ergo Testnet (Block `#684,203`) and Ergo Mainnet (Block `#1,931,687`, `0.01 ERG` PoC) below.

| Step | Historical On-Chain Action (`v1` Pre-Hardening) | Mined Block | Schnorr Proof | Measured Cost | Ergo Testnet Explorer |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **PQ-1** | Mint Singleton NFT & Lock `0.20 tERG` (`R4 = 0`) | **`#670,037`** | `56 B` (funding) | `403` | [`ab2dba21...`](https://testnet.ergoplatform.com/en/transactions/ab2dba212b174aefcc46fc51fdfe2bf2b844fad8fd8c8504af374b2d30943351) |
| **PQ-2** | Pure Blake2b-256 WOTS+ Partial Spend (Leaf `#0`, `R4: 0 -> 1`) | **`#670,037`** | **`0 B` (`""`)** | `11,537` (`0.144%` of 8M) | [`bb4162a3...`](https://testnet.ergoplatform.com/en/transactions/bb4162a3dee977eb3f9f9b6f4d5a9e11e8d8d342cc8b9e5fd878c2f98cf55675) |
| **PQ-3** | 2nd Consecutive WOTS+ Spend (Leaf `#1`, `R4: 1 -> 2`) | **`#670,037`** | **`0 B` (`""`)** | `11,742` (`0.147%` of 8M) | [`ef77a683...`](https://testnet.ergoplatform.com/en/transactions/ef77a6837eb867e6a2692314fcdd728799137c14b4b6dd6681aae3fe566c241b) |
| **PQ-4 (Legacy v1)** | Legacy any-height `+0.10 tERG` top-up (branch removed in `v2-hardened`) | **`#670,787`** | **`0 B` + `0 B` ext** | `169` | [`c1d1c327...`](https://testnet.ergoplatform.com/en/transactions/c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04) |

> **Audit-Readiness Dossier:** See **[`SECURITY_AUDIT_PACK.md`](SECURITY_AUDIT_PACK.md)** for the `v2-hardened` security invariants, 6-gate adversarial hardening findings (`AdversarialSixGateAuditSpec`), `TopUpRaceAndRuleBSpec` regression probes, **`18/18` `ergo-6.0.8.jar` reference-node compilation/P2S parity**, **`7/7` `ergo-redteam-lab v0.6.0` bytecode scan (`0 ERROR`)**, WebCrypto `AES-256-GCM` keystore spec, and pre-mainnet human audit checklist.

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, payment channels, atomic swaps, or cross-chain bridges post-quantum spend authorization without a soft or hard fork. Stateful hash-based signature schemes (WOTS+ / XMSS) also introduce operational hazards: **accidental one-time leaf reuse**, **strictly sequential single-device signing**, and **fixed committees that cannot add/revoke/rotate guardians without redeployment**.

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, native consensus `AvlTree`, typed registers, `Box.bytesWithoutRef` output introspection, and singleton NFTs)** allows prototyping all three mitigations today with **zero protocol changes**:

1. **Personal Custody (zero-fork prototypes):**
   - **Single-Device Hash Vault** enforces strictly monotonic `R4 = leafIndex + 1` and a last-leaf anti-bricking guard (`0.428%` projected 8M-block cost for `L5-256` 1-in/2-out; `0.433%` for realistic fee-bearing 1-in/3-out).
   - **Multi-Device Hash Vault** stores an `InsertOnly` (`0x01`) **native `AvlTree` nullifier set** in `R5` (33-byte digest), allowing multiple devices assigned **disjoint leaf ranges** to spend leaves out of order (`#777 -> #3 -> #512`) without coordinating leaf order (`19,785-20,537` `L5-256` script units).
   - **Hybrid Escape Vault** keeps everyday spends at `875 / 925` script units (`proveDlog` into a 720-block timelock, zero WOTS+ overhead) while `EscapeWatchtower` builds a `0 B` Schnorr WOTS+ rescue transaction into a pure hash vault if `secp256k1` is compromised (subject to block inclusion before the 720-block deadline).
   - **Inheritance Vault** models dead-man's-switch estate transfer: owner heartbeat and on-chain will rotation (`20,906` `L5-256` script units), non-resetting 3-year rent refresh (`329`), owner veto (`20,513`), and 0-signature heir finalization (`205` script units).
2. **Dynamic Post-Quantum DAOs & Factoring-Free Bridge Prototypes:**
   - **Dynamic Unlimited DAO** stores an arbitrary committee of PQ guardians in one 33-byte `AvlTree` (`AllOperationsAllowed 0x07`, `guardianKey -> root || leafIndex`), supporting consensus-verified Treasury Spend, Add Guardian, Revoke Guardian, and Root Rotation (`41,692-43,189` `L5-256` script units; tested up to 10,000 guardians at `L1-128`).
   - **3-of-5 Bridge Guard + Factoring-Free FROST Companion:** Classical integer factoring does not break Ergo or Bitcoin L1, but threatens **GG18/GG20 ECDSA TSS** protocols relying on Paillier and safe-prime RSA moduli. `FactoringFreeFrost.scala` implements a local zero-Paillier / zero-RSA 3-of-5 Pedersen DKG + 2-round BIP-340 Schnorr signer (passing official Bitcoin BIP-340 Test Vectors #0 & #1) paired in simulation with Ergo's **3-of-5 Bridge Guard** over a local `NftGatedTreasuryLockScript` model (`36,284` L1 / `51,216` L3 script units; verifying live bridge lock-box bytecode is required before assuming zero lock redeployment).
3. **Pure-Hash Payments & Swaps:**
   - **Atomic Swap Escrow** runs single-use 1-time WOTS+ HTLC swaps (`SELF.id`-bound, zero Merkle tree: `19,039` claim / `18,685` refund `L5-256` script units).
   - **Eltoo Payment Channel** models up to 1,023 off-chain WOTS+ state updates (`0 L1 fee`, zero `secp256k1`, value-neutral 3-year rent refresh), Cooperative Close (`40,286` `L5-256`), Watchtower Supersede (`40,755` `L5-256`), and permissionless 0-signature Timeout Finalize (`251` script units).
4. **Zero-Dependency Pure-JS Browser Transaction SDK Verified Against Scala `SigmaPropVerifier`:**
   - `docs/ergo-pq-blake2b.js` + `docs/ergo-pq-tx-sdk.js` implement RFC 7693 `Blake2b-256`, Sigma VLQ/ZigZag `ValueSerializer`, canonical `ErgoBoxCandidate.bytesWithNoRef` (`Box.bytesWithoutRef`), solo 3-year rent refresh (canonical miner fee), `DEPOSIT_BOX_L5` merge sweeps, Hybrid Escape PQ veto, and mature-box signing guards in pure JavaScript, verified in `AuditReadinessParitySpec` against Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, `ok = true`, `0 B` Schnorr proof).

---

## Deterministic Measured Sigma v6 Benchmarks (`sigma-state 6.0.3`, `treeVersion = 3`, `v2-hardened`)

### Matched `n = 32` (`L5-256`, `depth = 10`) Mainnet Node-Cost Projections & Stub-Tree Table

All values below are **100% deterministic and exact-asserted** in `TopUpRaceAndRuleBSpec` (test #4) on `org.scorexfoundation:sigma-state:6.0.3` (`treeVersion = 3`, `initCost = 0`). Mainnet node totals are **arithmetic projections** adding the verified mainnet consensus parameters (confirmed identical at mainnet block `1,885,184` [#5369] and live `ergo v6.0.8` node height `1,931,595-1,931,597`): `txInitCost = 10,000`, `inputCost = 2,407`, `outputCost = 298`, `tokenAccessCost = 100`, `maxBlockCost = 8,001,091`, `maxBlockSize = 1,271,009 B`, `storageFeeFactor = 1,250,000` nanoERG/B per 4 years.

- **1-in / 2-out continuing 1-NFT spend overhead:** `10,000 + 2,407 + 2 * 298 + 4 * 100 = 13,403` (`13,003` fixed + `400` deterministic `ErgoBoxAssetExtractor` token-access cost).
- **Realistic fee-bearing 1-in / 3-out continuing 1-NFT spend overhead (vault + recipient + canonical `0.001 ERG` miner fee):** `10,000 + 2,407 + 3 * 298 + 4 * 100 = 13,701`.
- **1-in / 2-out token-free HTLC spend overhead:** `10,000 + 2,407 + 2 * 298 + 0 = 13,003`.
- **Important scope note:** All 7 matched spend/refresh/HTLC totals above (`34,207`, `34,635`, `13,630`, `36,795`, `37,228`, `16,212`, `32,194`) were independently confirmed with **`Delta = +0`** by deserializing the binary wire `ErgoBox` + `ErgoLikeTransaction` bytes directly in official **`ergo-6.0.8.jar` (`sigma-state 6.0.7`)** `ErgoTransaction.statelessValidity()` + `statefulValidity()` at these exact mainnet `Parameters` (`16/16` cases matching, including `VaultDepositBox` 2-deposit merges at `39,153` inline / `41,727` stub and exact `1,051,199` vs `1,051,200` age boundary). Live `v2-hardened` `64 B` Stub-Tree + `VaultDepositBox` transactions are also confirmed on Ergo Testnet (Block `#684,203`) and in a `0.01 ERG` Ergo Mainnet PoC (Block `#1,931,687`).

| Variant (`n = 32`, `L5-256`) | Operation (Deterministic Fixture) | ErgoTree | Full Box | 4-Yr Rent Exp. | Tx Bytes | Script Cost | Projected Node Total | % of 8M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Inline XMSS-1024** | Accepted Spend (`1in/2out`, leaf `0 -> 1`) | 1,464 B | 1,577 B | 1.97125 ERG | 4,137 B | **20,804** | **34,207** (+13,403) | **0.428%** |
| **Inline XMSS-1024** | Realistic Fee-Bearing Spend (`1in/3out`, canonical fee) | 1,464 B | 1,577 B | 1.97125 ERG | 4,250 B | **20,934** | **34,635** (+13,701) | **0.433%** |
| **Inline XMSS-1024** | Rejected Forgery (`1in/2out`, 1-bit flip chain 66) | 1,464 B | 1,577 B | 1.97125 ERG | 4,137 B | **20,804** | **34,207** (+13,403) | **0.428%** (rejected) |
| **Inline XMSS-1024** | 10 Sequential Spends (leaves `0..9`, `1in/2out`) | 1,464 B | 1,577 B | 1.97125 ERG | 4,137 B | **19,484..21,169** | **32,887..34,572** | **0.411..0.432%** |
| **Inline XMSS-1024** | Solo 3-Yr Rent Refresh (`1in/2out`, canonical fee) | 1,464 B | 1,577 B | 1.97125 ERG | 1,698 B | **227** | **13,630** (+13,403) | **0.170%** |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Accepted Spend (`1in/2out`, leaf `0 -> 1`, `1,214 B` AST) | **64 B** | **177 B** | **0.22125 ERG (-88.78%)** | **3,955 B** | **23,392** | **36,795** (+13,403) | **0.460%** |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Realistic Fee-Bearing Spend (`1in/3out`, canonical fee) | 64 B | 177 B | 0.22125 ERG | **4,068 B** | **23,527** | **37,228** (+13,701) | **0.465%** |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Rejected Forgery (`1in/2out`, 1-bit flip chain 66) | 64 B | 177 B | 0.22125 ERG | 3,955 B | **23,392** | **36,795** (+13,403) | **0.460%** (rejected) |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Solo 3-Yr Rent Refresh (`1in/2out`, canonical fee) | 64 B | 177 B | 0.22125 ERG | **1,516 B** | **2,809** | **16,212** (+13,403) | **0.203%** |
| **1-Time Plain WOTS+ HTLC (`depth = 0`)** | Claim Accepted / Forgery Rejected (`1in/2out`, 0 tokens) | 892 B | 1,043 B | 1.30375 ERG | 2,416 B | **19,191 / 19,191** | **32,194** (+13,003) | **0.402%** |

### Full Architecture Deterministic JIT Script Cost Summary (`sigma-state 6.0.3`, `initCost = 0`)

Values below are raw `SigmaPropVerifier` script costs (`initCost = 0`, excluding fixed per-tx and token-access node overhead) across the full **`36/36`** Scala test suite (`10` suites green; all rows are 100% deterministic except the two `AdversarialSixGateAuditSpec` Test 6 AVL-scaling `L1-128` ranges, which use `DLogProverInput.random()` and show representative WOTS+ nibble-dependent ranges). Mainnet `% of 8M` divides raw script cost by `8,001,091` for quick architectural comparison (add `13,403+` fixed/token overhead for full node-cost projections).

| Architecture (`v2-hardened`, `depth = 10`) | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Script Cost | Script % of 8M |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Commit-Reveal Vault** | Tx1 Arm / Tx2 Reveal / Tx3 Slash | 998 B | 0 / 39 / 0 B | 0 B | **273 / 368 / 298** | 0.003-0.005% |
| **Single-Device Hash (`L1-128`)** | 1-Tx Partial Spend (10-spend range) | 1,480 B | 748 B | 0 B | **11,907** (`11,283..12,535`) | 0.149% |
| **Single-Device Hash (`L3-192`)** | 1-Tx Partial Spend (10-spend range) | 1,518 B | 1,500 B | 0 B | **16,701** (`15,649..17,325`) | 0.209% |
| **Single-Device Hash (`L5-256`)** | Solo 3-Yr Rent Refresh / 1-Tx Partial Spend (10-spend range) | 1,464 B | 0 B / 2,508 B | 0 B | **217 / 20,426** (`19,856..21,552`) | 0.003% / 0.255% |
| **Hybrid Escape Vault (`L5-256`)** | Normal Day: `proveDlog` Arm / Execute | 1,939 B | 0 B | 56 B | **875 / 925** | 0.011-0.012% |
| **Hybrid Escape Vault (`L5-256`)** | Instant PQ Emergency Escape | 1,939 B | 2,508 B | **0 B** | **21,186** | 0.265% |
| **Multi-Device Hash (`L1-128`)** | Out-of-Order Spend (`1..1,000` AVL leaves) | 1,612 B | 818-1,162 B | 0 B | **11,587-12,445** | 0.145-0.156% |
| **Multi-Device Hash (`L5-256`)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,594 B | 2,579-2,614 B | 0 B | **19,785-20,537** | 0.247-0.257% |
| **Inheritance Vault (`L1-128`)** | Heartbeat / Claim / Veto / Finalize / Rent | 2,235 B | 750 B (**0 B** fin) | 0 B | **11,855 / 12,711 / 12,058 / 205 / 329** | 0.148-0.159% (**0.003%** fin) |
| **Inheritance Vault (`L5-256`)** | Heartbeat / Claim / Veto / Finalize / Rent | 2,217 B | 2,510 B (**0 B** fin) | 0 B | **20,906 / 20,926 / 20,513 / 205 / 329** | 0.256-0.262% (**0.003%** fin) |
| **Fixed 2-of-3 DAO (`L1-128` / `L3-192`)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,828 / 1,868 B | 1,487 / 2,991 B | 0 B | **23,241 / 32,453** | 0.290% / 0.406% |
| **Dynamic Unlimited DAO (`L1-128`)** | Spend (`3..10,000` members) / Add / Revoke / Rotate / Rent | 2,773 B | 1,692-3,190 B | 0 B | **23,097-25,192 / 223** | 0.289-0.315% (0.003% rent) |
| **Dynamic Unlimited DAO (`L5-256`)** | Spend / Add / Revoke / Rotate / Rent | 2,755 B | 5,468 B | 0 B | **43,189 / 41,692 / 41,728 / 42,312 / 223** | 0.521-0.540% (0.003% rent) |
| **3-of-5 Bridge Guard (`L1-128` / `L3-192`)** | 2-In Bridge Release (`Lock = 26`, `BenchmarkSpec`) / Solo Rent | 1,901 / 1,941 B | 2,228 / 4,484 B | 0 B | **36,284 / 51,216** (`248` rent) | 0.453% / 0.640% |
| **Atomic Swap Escrow (`L1-128` / `L5-256`)** | Claim / Refund (`0 B` Schnorr) | 890 / 892 B | 616/584 & 2,216/2,184 B | 0 B | **11,582 / 10,755** & **19,039 / 18,685** | 0.134-0.238% |
| **Eltoo Payment Channel (`L1-128`)** | CoopClose / Unilat / Supersede / Finalize / Value-Neutral Rent | 2,326 B | 1,499 B (**0 B** fin) | 0 B | **22,555 / 22,918 / 22,929 / 251 / 360** | 0.282-0.287% (**0.003%** fin) |
| **Eltoo Payment Channel (`L5-256`)** | CoopClose / Unilat / Supersede / Finalize / Value-Neutral Rent | 2,308 B | 5,019 B (**0 B** fin) | 0 B | **40,286 / 41,876 / 40,755 / 251 / 360** | 0.504-0.523% (**0.003%** fin) |
| **VaultDepositBox (`L5-256` Merge-Only)** | 2-Deposit Merge Sweep (`depCost` per deposit box) | 473 B | 0 B | 0 B | **252** | 0.003% |

### Node Compilation Parity & Bytecode Scanning Status

- **Current `v2-hardened` verification (`sigma-state 6.0.3` JVM + `ergo-6.0.8.jar` `sigma-state 6.0.7` + `ergo-redteam-lab v0.6.0`):**
  - All **`36/36`** Scala tests pass across 10 suites (including `NativePqAndCanarySpec` and `AuditReadinessParitySpec` Test #7 verifying `9/9` browser templates including `STUB_HASH_L5_D4/D6`, `64 B` Stub-Tree spend/merge/refresh/keystore, and `4/4` Pure-JS vs Scala NUMS Canaries `#0..3` bit-for-bit; `AdversarialSixGateAuditSpec` Test #6 uses `DLogProverInput.random()` for AVL-scaling keys).
  - **`18/18` official `ergo-6.0.8.jar` compilation & P2S parity + `16/16` binary-wire `statefulValidity` (`Delta = +0`):** Verified `18/18` `exactByteMatch = true` via `/script/p2sAddress` + `/script/addressToTree` (`treeVersion = 3`), and verified `16/16` serialized wire transactions directly through `ergo-6.0.8.jar` (`sigma-state 6.0.7`) `ErgoTransaction.statelessValidity` + `statefulValidity` at exact mainnet `Parameters`.
  - **`7/7` `ergo-redteam-lab v0.6.0` static AST scan:** **`0 ERROR`** across all 7 `v2-hardened` templates (`0 ERROR, 0 WARNING` on `DEPOSIT_BOX_L5` `473 B`; `0 ERROR, 1 WARNING ERGO-AST-004` on the 6 vault templates, with 0-var solo refresh verified at `cost = 227`).
  - **Live Public Ergo Testnet (`v2-hardened`, Block `#684,203`, `blockVersion = 4`):** **3 / 3** chained `L5-256` transactions mined in Testnet Block `#684,203` (`blockId = 824eee47102a...`, Singleton NFT `deec2d76...`, `64 B` Stub-Tree `94`-char P2S `C2uzqTNxbU3MAyvKVmABjzREYL7ZBGSPMFfrDrE2CKB8aXiTEyY9SQMqGCBvM2QekUZxBHosMX3KfM7csbDvoMdNHZaqwM`):
    - `PQ-V2-1` (Mint NFT + lock `0.20 tERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox`): [`35abb042...`](https://testnet.ergoplatform.com/en/transactions/35abb042eadc52fb2b02c7e2689a40a9ddb8ccc96535478b135865dba9b8b468)
    - `PQ-V2-2` (`0 B` Schnorr atomic 2-deposit merge `+0.12 tERG` into `64 B` Stub-Tree, leaf `0 -> 1`): [`1b0ec488...`](https://testnet.ergoplatform.com/en/transactions/1b0ec4880ff57102cfcb1945e5872f1752610ce56f71c9cb00f735ad79664bd1)
    - `PQ-V2-3` (`0 B` Schnorr `L5-256` `1in/3out` `0.10 tERG` payment from `64 B` Stub-Tree, leaf `1 -> 2`): [`3de356b8...`](https://testnet.ergoplatform.com/en/transactions/3de356b8f08b137347b278c9eab0cb00b83cf2d43feb976aed4718591947947d)
  - **Live Ergo Mainnet `v2-hardened` Proof-of-Concept (`0.01 ERG`, Block `#1,931,687`):** **3 / 3** chained `L5-256` transactions mined atomically in **Ergo Mainnet Block `#1,931,687`** (`blockId = 4a76a2c4780b4291655cd241b24ddd4d312947ae3f52245ccb2044ed9f4ebd46`, Singleton NFT `1dcdc703ccb12560a64f8301e766416c08fdf13788377d7556480fc605782730`, `64 B` Stub-Tree `94`-char Mainnet P2S `2o3LeikPcNj9M4TzJWX8eRH69u2eiyMNWYWD6wQSWGbU2B9UsLXQqFqyz9T6UDk6w9MsJdkxNjucDbgNCFvwyF2miUt9aa`; small-value technical demonstration only, NOT a substitute for external audit before serious custody):
    - `PQ-M1` (`1,312 B`, Mint NFT + lock `0.0055 ERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox` `0.0015 ERG` each): [`244ec213...`](https://ergexplorer.com/transactions/244ec2130ba70208fd24fd009720b7cffe377bcfc92b42e3111f7df6de03e18c)
    - `PQ-M2` (`3,887 B`, **`0 B` Schnorr** `proofBytes = ""` on all 3 inputs, atomic 2-deposit merge `+0.0030 ERG` into `64 B` Stub-Tree, leaf `0 -> 1`): [`6d15f47c...`](https://ergexplorer.com/transactions/6d15f47c38120523538fa904e8a60457f380cbaa786c3c801ab94b1a5d1b9aa1)
    - `PQ-M3` (`3,863 B`, **`0 B` Schnorr** `proofBytes = ""`, `L5-256` `1in/3out` `0.0020 ERG` payment from `64 B` Stub-Tree directly into **Mainnet NUMS Canary `#0`**, raising Canary `#0` to `0.012 ERG`, leaf `1 -> 2`): [`faab3ad1...`](https://ergexplorer.com/transactions/faab3ad1644aa75cc7566b94ff833c81304a53237d8b777a83d41fa1d977d448)
  - **Live Mainnet NUMS Canary `#0` (Layer 0, Block `#1,931,675` + Block `#1,931,687` top-up -> `0.012 ERG`):** Confirmed on Ergo Mainnet (`txId = 4787c2a04c1bb202942752ce3172956b1b1f30f2fafdf10d68a8583c1779f99c`, `boxId = 66fb3c228758b24e8259141d3373b68fe7ac1fe10e29276f20a386c6ace8e50c`, initial `0.01 ERG` + `0.002 ERG` PQ spend `faab3ad1...`, P2PK `9fveNG1rtU9VXuo2oVQn1Pu2TNWYNViHJvgGoHDAdtKePwaK1rM`, verifiable unknown-dlog `ERGO_PQ_NUMS_CANARY_V1` `index=0, counter=0`; any spend before storage-rent height `#2,982,873` proves `secp256k1` ECDLP break).

---

## Quick Start & CLI Commands

Requires **JDK 17+**, **sbt**, and (optionally) **Node.js 18+** for browser SDK parity and cross-verification.

```bash
# Run all 36 Scala tests across 10 suites
sbt test

# Run live interactive Sigma v6 demo
sbt "run demo"

# Generate an AES-256-GCM encrypted offline XMSS keystore + public watch-only Vault Descriptor JSON
sbt "run keygen ./my-vault L5-256 your-strong-passphrase"

# Verify your encrypted keystore backup against its derived XMSS Merkle root
sbt "run verify-backup ./my-vault your-strong-passphrase"

# Verify all 18 v2-hardened contracts byte-for-byte against a running Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"

# Prove 100% Pure-JS Browser Tx SDK builds & signs real Ergo Node v6 txs verified by Scala SigmaPropVerifier
sbt --error "run export-js-tx-fixture L5-256" > fix.json
node scripts/verify-js-tx-sdk.mjs fix.json js-tx.json
sbt --error "run verify-js-tx fix.json js-tx.json"
```

---

## Security & Scope Boundaries

This repository is a reproducible **reference implementation and specification**, not an externally audited production wallet or bridge:

1. **Verification scope:** All 36 Scala tests across 10 suites pass on `sigma-state 6.0.3` (`treeVersion = 3`). All 11 benchmark box fixtures across the 10 architectures serialize to `<= 2,874 B / 4,096 B` (`>= 1,222 B` margin for those fixture states). `FactoringFreeFrost` passes official Bitcoin BIP-340 Test Vectors #0 & #1 locally (external chain legs such as Bitcoin Taproot FROST remain `secp256k1` against Shor and require an independent audit of DKG robustness and nonce handling). Live mainnet custody requires an independent external security audit and live node verification first (see [`SECURITY_AUDIT_PACK.md`](SECURITY_AUDIT_PACK.md)).
2. **Stateful signing discipline:** Ordinary vault transitions track leaf use on the current lineage (sequentially in Single-Device, Hybrid Escape, Fixed DAO, Bridge Guard, and Inheritance vaults; via `AvlTree.insert` in Multi-Device Hash Vault; via `AvlTree.update` in Dynamic Unlimited DAO; or per monotonic `seq` in Eltoo Payment Channel). Before releasing a one-time signature, a production wallet MUST durably reserve the leaf under a single writer, authenticate the signing journal, and refuse to sign on rollback, uncertain freshness, or an unresolved reservation: `EncryptedXmssKeystore.signWithReuseGuard` records signed `(leafIndex -> outputsDigest)` mappings in memory and returns an updated envelope (durable authenticated reservation remains the caller's responsibility), while the browser UI is a stateless demo that requires explicit operator tracking of `nextLeafIndex` and live box resolution.
3. **Commit-Reveal censorship trade-off:** The **Commit-Reveal Vault** is ultra-cheap (`368` script units), but relies on absence of sustained `minDelay`-block 51% miner censorship and keeps permissionless `isArm` (10 ERG anti-grief bond) and `isTimeoutSlash` transitions; the WOTS+-based architectures avoid the 2-tx censorship window via 1-tx atomic signatures.

---

## Documentation & Specifications

- **[SECURITY_AUDIT_PACK.md](SECURITY_AUDIT_PACK.md)** - Pre-audit evidence pack (`v2-hardened` invariants, 6-gate hardening findings, `VaultDepositBox` F1/F2 probes, mature-box race scope, `18/18` `ergo-6.0.8.jar` parity & `7/7` `ergo-redteam-lab v0.6.0` records, historical Block `#670,037`/`#670,787` ledger, and pre-mainnet audit checklist).
- **[Interactive Visual Playground](https://a-shannon.github.io/ergo-quantum-vault/)** (`docs/index.html`, `docs/ergo-pq-blake2b.js`, `docs/ergo-pq-tx-sdk.js`) - Benchmarks, browser Blake2b-256 XMSS keygen (`L5-256` default), Watchtower & Inheritance simulators, Dynamic Unlimited DAO, Eltoo Payment Channel, `v2-hardened` Nautilus Vault, balanced Solo 3-Year Storage-Rent Refresh, and WebCrypto AES-256-GCM Keystore.
- **[DESIGN.md](DESIGN.md)** - Exact cryptographic formulas, register ABIs across all 10 architectures, context-extension layouts, hardened solo rent refresh, `VaultDepositBox`, and stub-tree wrapper.
- **[docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md](docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md)** - Formal Draft EIP for Rule B (`ergo-pq/v1`) key derivation, scheme ID registry, canonical wallet descriptor envelope, and STOP-on-rollback rules.
- **[docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md](docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md)** - Revision 4 specification for Layer 1 dormant ratchet-armed break-glass (peacetime soft fork + latched asymmetric arming ratchet with `K_settle >= 128` settlement buffer and legacy-safe `> 120` vote byte or unused extension prefix `>= 0x03`, protocol-native public first-wins AVL+ registry with `0x01` rotation, PQ PoP, and post-arming `rewardOutputScript`-only `0x04` miner bindings, formal Sigma-leaf PQ shadowing, Lane 2 conditional cooldown + separate `0x03`/`0x02` pin with EIP-27 nanoERG exemption and fee sponsorship, optional Lane 3 seed ZKP, and stateless per-box Lane 4 drip with Invariant-7-compatible age options).
- **[docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md](docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md)** - Technical specification & local `ErgoTree v4` opcode `0xBA` (`verifySlhDsaSha2_128s`) cross-implementation prototype benchmarks (`104 B` output-binding custody script costing `5,033` on valid/1-nanoERG/R4-tamper fixtures at `JitCost(50000)`, `18,036` projected `1in/2out` Mainnet cost / `0.225%` of 8M block, `lazyCost = 2`; Scala `88/88` on each of `2.12.21` and `2.13.18` across `7` targeted JVM suites + `6/6` across `2` targeted in-tree Scala.js suites = `182/182`; `sigma-rust` `#![no_std]`/`#![forbid(unsafe_code)]` runtime/IR/verifier port (native tests across `sigma-util`, `ergotree-ir`, `ergotree-interpreter`, and `ergo-lib`; `cargo check` build coverage for `no_std`, `thumbv7m-none-eabi`, `wasm32-unknown-unknown`/`ergo-lib-wasm`, and `ergoscript-compiler`; targeted `clippy -D warnings` on `ergotree-ir --tests` and `ergo-lib --features arbitrary --test slh_dsa_v4_parity` plus `cargo fmt --check`; Rust ErgoScript compiler binding not yet implemented) with `56/56` official NIST FIPS 205 ACVP parity, synthetic `3,823`-tweakable-hash maximum-workload fingerprint `-82597732`, Scala-exported canonical `104 B`/`144 B`/`158 B`/`7,917 B` and non-minimal `105 B`/`159 B`/`7,917 B` fixture parity, and structural `ExactEqState(256)` + single-byte budget parity; same-host reference opcode calibration for JVM SHA-NI ON/OFF and `sigma-rust` `--release` (synthetic `3,823`-tw workload: `3.36 ns/JitCost` `sha2` / `12.91 ns/JitCost` `PureRust` at `opt-level=3`, `26.75`/`27.03 ns/JitCost` at default `opt-level="z"`, alongside end-to-end typical-fixture timings) vs `ProveDlog`/`CalcBlake2b256`/`CalcSha256`/`Global.powHit`; in-process fixture replay against unmodified `ergo-6.0.8.jar` plus `160/160` byte-identical fixed-corpus and `75,000`-row fuzz parse/reader/`Arrays.hashCode` parity proving Option 1 `0xBA` (`#1002`) drop-in compatibility on tested replay paths vs Option 2 `SGlobal.11` `#1016`/`#1011` activation conflict; and `SHRINCS` companion).
- **[docs/MAINNET-PQ-EXPOSURE-CENSUS-2026.md](docs/MAINNET-PQ-EXPOSURE-CENSUS-2026.md)** - Reproducible 2026 Ergo Mainnet quantum exposure census (`Block #1,931,740`, `node scripts/ergo-mainnet-pq-census.mjs`, `93.02%` P2PK = `77.81M ERG`, `KuCoin` `1,835`-box fragmentation stress test, Top 10 contracts with Rosen Bridge at `49.7%`).
- **[docs/RELEASE-NOTES-v2.0.0-hardened.md](docs/RELEASE-NOTES-v2.0.0-hardened.md)** - Complete `v2.0.0-hardened` verification and release dossier.
- **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** - Interoperable wallet/explorer ABI specification and Ergo PQ roadmap.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** - Removing Paillier/RSA moduli from cross-chain bridge custody (`FactoringFreeFrost.scala`, `DKLs23`, and Ergo's 3-of-5 Bridge Guard).

## License

MIT - Copyright (c) 2026 A. Shannon.
