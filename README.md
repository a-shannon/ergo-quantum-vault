# Ergo Zero-Fork Quantum Vaults

**Zero-fork post-quantum custody, DAO, L2 payment channel, bridge-guard, and browser-SDK reference prototype for Ergo Sigma v6 (`treeVersion = 3`): ten hash-only and hybrid vault architectures, a merge-only `VaultDepositBox` for Single-Device Hash Vaults (removing any-height singleton top-up racing), a `64 B` zero-fork `executeFromVar` stub-tree wrapper (`-88.78%` resting-box rent exposure), `#5385` Rule B seed-derivation vector parity, a Factoring-Free Bitcoin Taproot FROST (BIP-340) companion, and a zero-dependency Pure-JS Browser Tx SDK verified against Scala `SigmaPropVerifier` (`sigma-state 6.0.3`). Unaudited pre-mainnet reference code.**

[CI workflow](.github/workflows/ci.yml) | [Browser playground source](docs/index.html) | [MIT license](LICENSE)

> **Interactive Browser Lab (Real RFC 7693 Blake2b-256 + Live Ergo Testnet / Nautilus Bridge + Node v6 Tx Builder):** Sync live Ergo Testnet block height and connect **Nautilus (Testnet Only)** to target a Testnet address inside the Scala-verified WOTS+ Tx Builder, generate bit-exact Ergo XMSS keys, simulate *"The Day `secp256k1` Broke"* on the **Hybrid Escape Vault**, test the **Inheritance Vault**, manage a **Dynamic Unlimited DAO**, and exercise an **Eltoo Payment Channel** in the **[browser playground](docs/index.html)**.

---

## Security Hardening Update (`v2-hardened`: V1 Top-Up Race Fix, `n = 32` Default, Rule B Vectors & Stub-Tree)

- **V1 Defect Caught & Fixed (Any-Height Singleton Top-Up Race):** Earlier revisions (including the historical Testnet Block `#670,787` tx `c1d1c327...` below) allowed any third party to spend a vault singleton at any height with a `+0.10 ERG` top-up (`isRefreshOrTopUp`). Racing an owner's mempool WOTS+ spend with `+0.10 ERG` mutated the singleton's input box ID and value while leaving `R4` unchanged, invalidating the owner's broadcast transaction after its one-time signature was already exposed.
  - **Contract Fix:** Removed any-height top-up from all 9 stateful contracts. Eight stateful families now enforce uniform `isSoloRentRefresh` (`INPUTS.size == 1`, `OUTPUTS.size <= 2`, optional `OUTPUTS(1)` restricted strictly to Ergo's canonical miner fee proposition `ErgoTreePredef.feeProposition(720)` via `minerFeePropHash`, age `>= 788,400` blocks, self-funded fee `<= 0.002 ERG`, `succ.value >= 2,000,000` nanoERG floor, and `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1` bounding net serialized growth to at most `+1 B` per cycle to block multi-byte register-padding rent bloat). `pqEltooChannelScript` enforces a **value-neutral** 3-year refresh (`succ.value == SELF.value`, optional bare P2PK fee sponsor with change to its own proposition) so off-chain co-signed 100%-allocated channel balances remain solvent.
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

> **Audit-Readiness Dossier:** See **[`SECURITY_AUDIT_PACK.md`](SECURITY_AUDIT_PACK.md)** for the `v2-hardened` and Track B security invariants, 6-gate adversarial hardening findings (`AdversarialSixGateAuditSpec`), `TopUpRaceAndRuleBSpec` and `TrackBHardeningSpec` regression probes, **`33/33` `ergo-6.0.8.jar` reference-node compilation/P2S parity**, **`39/39` complete offline wire replays (`22` accepted / `17` rejected) on the 5 revised Track B contracts**, **`15/15` confirmed live Ergo Mainnet PoC transactions (`0.02 ERG`, Blocks `#1,935,168..#1,935,179`)**, **`14/14` `ergo-redteam-lab v0.6.0` bytecode scan (`0 ERROR`)**, WebCrypto `AES-256-GCM` keystore spec, and pre-mainnet human audit checklist.

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, payment channels, atomic swaps, or cross-chain bridges post-quantum spend authorization without a soft or hard fork. Stateful hash-based signature schemes (WOTS+ / XMSS) also introduce operational hazards: **accidental one-time leaf reuse**, **strictly sequential single-device signing**, and **fixed committees that cannot add/revoke/rotate guardians without redeployment**.

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, native consensus `AvlTree`, typed registers, `Box.bytesWithoutRef` output introspection, and singleton NFTs)** allows prototyping all three mitigations today with **zero protocol changes**:

1. **Personal Custody (zero-fork prototypes):**
   - **Single-Device Hash Vault** enforces strictly monotonic `R4 = leafIndex + 1` and a last-leaf anti-bricking guard (`0.428%` projected 8M-block cost for `L5-256` 1-in/2-out; `0.433%` for realistic fee-bearing 1-in/3-out).
   - **Multi-Device Hash Vault** stores an `InsertOnly` (`0x01`) **native `AvlTree` nullifier set** in `R5` (33-byte digest), allowing multiple devices assigned **disjoint leaf ranges** to spend leaves out of order (`#777 -> #3 -> #512`) without coordinating leaf order (`19,785-20,537` `L5-256` script units).
   - **Hybrid Escape Vault** costs 890 script units to arm and 937 to execute under `proveDlog`. During the 720-block delay the watchtower can use WOTS+ to move the balance, less the canonical fee, to its verified shelter. Confirmation still depends on timely inclusion.
   - **Inheritance Vault** permits an owner heartbeat, will rotation or veto and gives heirs a claim after inactivity. The depth-10 L5 fixture measured 19,859 for heartbeat, 20,699 for claim, 20,225 for veto, 205 for finalization and 329 for a rent refresh that preserves the last check-in.
2. **Dynamic Post-Quantum DAOs & Factoring-Free Bridge Prototypes:**
   - **Dynamic Unlimited DAO** stores an arbitrary committee of PQ guardians in one 33-byte `AvlTree` (`AllOperationsAllowed 0x07`, `guardianKey -> root || leafIndex`), supporting consensus-verified Treasury Spend, Add Guardian, Revoke Guardian, and Root Rotation (`41,692-43,189` `L5-256` script units; tested up to 10,000 guardians at `L1-128`).
   - **3-of-5 Bridge Guard + Factoring-Free FROST Companion:** Classical integer factoring does not break Ergo or Bitcoin L1, but threatens **GG18/GG20 ECDSA TSS** protocols relying on Paillier and safe-prime RSA moduli. `FactoringFreeFrost.scala` implements a local zero-Paillier / zero-RSA 3-of-5 Pedersen DKG + 2-round BIP-340 Schnorr signer (passing official Bitcoin BIP-340 Test Vectors #0 & #1) paired in simulation with Ergo's **3-of-5 Bridge Guard** over a local `NftGatedTreasuryLockScript` model (`36,298` L1 / `50,598` L3 script units; verifying live bridge lock-box bytecode is required before assuming zero lock redeployment).
3. **Pure-Hash Payments & Swaps:**
   - **Atomic Swap Escrow** runs single-use 1-time WOTS+ HTLC swaps (`SELF.id`-bound, zero Merkle tree: `19,039` claim / `18,685` refund `L5-256` script units).
   - **Eltoo Payment Channel** models up to 1,023 off-chain WOTS+ state updates (`0 L1 fee`, zero `secp256k1`, value-neutral 3-year rent refresh), Cooperative Close (`40,315` `L5-256`), Watchtower Supersede (`40,775` `L5-256`), and permissionless 0-signature Timeout Finalize (`330` script units).
4. **Zero-Dependency Pure-JS Browser Transaction SDK Verified Against Scala `SigmaPropVerifier`:**
   - `docs/ergo-pq-blake2b.js` + `docs/ergo-pq-tx-sdk.js` implement RFC 7693 `Blake2b-256`, Sigma VLQ/ZigZag `ValueSerializer`, canonical `ErgoBoxCandidate.bytesWithNoRef` (`Box.bytesWithoutRef`), solo 3-year rent refresh (canonical miner fee), `DEPOSIT_BOX_L5` merge sweeps, Hybrid Escape PQ veto, and mature-box signing guards in pure JavaScript, verified in `AuditReadinessParitySpec` against Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, `ok = true`, `0 B` Schnorr proof).

---

## Measured Sigma v6 benchmarks (`sigma-state 6.0.3`, `treeVersion = 3`)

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

`SigmaPropVerifier` reports the script costs below with `initCost = 0`. The percentages divide these costs by the 8,001,091 block ceiling and exclude transaction initialization and token access. The AVL scaling rows report representative ranges because their fixtures generate fresh recipient keys.

| Architecture (`depth = 10`) | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Script Cost | Script % of 8M |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Commit-Reveal Vault** | Arm / partial reveal / timeout slash | 1,097 B | 0 / 39 / 0 B | 0 B | **313 / 409 / 352** | 0.004-0.005% |
| **Single-Device Hash (`L1-128`)** | 1-Tx Partial Spend (10-spend range) | 1,480 B | 748 B | 0 B | **11,907** (`11,283..12,535`) | 0.149% |
| **Single-Device Hash (`L3-192`)** | 1-Tx Partial Spend (10-spend range) | 1,518 B | 1,500 B | 0 B | **16,701** (`15,649..17,325`) | 0.209% |
| **Single-Device Hash (`L5-256`)** | Solo 3-Yr Rent Refresh / 1-Tx Partial Spend (10-spend range) | 1,464 B | 0 B / 2,508 B | 0 B | **217 / 20,426** (`19,856..21,552`) | 0.003% / 0.255% |
| **Hybrid Escape Vault (`L5-256`)** | Hot arm / execute | 1,980 B | 0 B | 56 B | **890 / 937** | 0.011-0.012% |
| **Hybrid Escape Vault (`L5-256`)** | Terminal PQ escape | 1,980 B | 2,508 B | 0 B | **21,197** | 0.265% |
| **Multi-Device Hash (`L1-128`)** | Out-of-Order Spend (`1..1,000` AVL leaves) | 1,612 B | 818-1,162 B | 0 B | **11,587-12,445** | 0.145-0.156% |
| **Multi-Device Hash (`L5-256`)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,594 B | 2,579-2,614 B | 0 B | **19,785-20,537** | 0.247-0.257% |
| **Inheritance Vault (`L1-128`)** | Heartbeat / claim / veto / finalize / rent | 2,309 B | 750 B (0 B finalize/rent) | 0 B | **12,740 / 11,568 / 11,682 / 205 / 329** | 0.145-0.159% signed |
| **Inheritance Vault (`L5-256`)** | Heartbeat / claim / veto / finalize / rent | 2,291 B | 2,510 B (0 B finalize/rent) | 0 B | **19,859 / 20,699 / 20,225 / 205 / 329** | 0.248-0.259% signed |
| **Fixed 2-of-3 DAO (`L1-128` / `L3-192`)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,828 / 1,868 B | 1,487 / 2,991 B | 0 B | **23,241 / 32,453** | 0.290% / 0.406% |
| **Dynamic Unlimited DAO (`L1-128`)** | Spend (`3..10,000` members) / Add / Revoke / Rotate / Rent | 2,773 B | 1,692-3,190 B | 0 B | **23,097-25,192 / 223** | 0.289-0.315% (0.003% rent) |
| **Dynamic Unlimited DAO (`L5-256`)** | Spend / Add / Revoke / Rotate / Rent | 2,755 B | 5,468 B | 0 B | **43,189 / 41,692 / 41,728 / 42,312 / 223** | 0.521-0.540% (0.003% rent) |
| **3-of-5 Bridge Guard (`L1-128` / `L3-192`)** | Two-input release, including treasury lock / guard solo refresh | 1,901 / 1,941 B | 2,228 / 4,484 B | 0 B | **36,298 / 50,598** (248 refresh) | 0.454% / 0.632% release |
| **NFT-gated treasury lock** | Lock input alone, NFT and age check | 107 B | 0 B | 0 B | **37** | 0.00046% |
| **Atomic Swap Escrow (`L1-128` / `L5-256`)** | Claim / Refund (`0 B` Schnorr) | 890 / 892 B | 616/584 & 2,216/2,184 B | 0 B | **11,582 / 10,755** & **19,039 / 18,685** | 0.134-0.238% |
| **Eltoo Payment Channel (`L1-128`)** | Cooperative close / unilateral / supersede / timeout / rent | 2,669 B | 1,499 B (0 B timeout/rent) | 0 B | **22,584 / 22,958 / 22,949 / 330 / 394** | 0.282-0.287% signed |
| **Eltoo Payment Channel (`L5-256`)** | Cooperative close / unilateral / supersede / timeout / rent | 2,651 B | 5,019 B (0 B timeout/rent) | 0 B | **40,315 / 41,916 / 40,775 / 330 / 394** | 0.504-0.524% signed |
| **VaultDepositBox (`L5-256` Merge-Only)** | 2-Deposit Merge Sweep (`depCost` per deposit box) | 473 B | 0 B | 0 B | **252** | 0.003% |

The full serialized size depends on the state and token inventory. The benchmark's armed Commit-Reveal box was 1,260 B and its treasury lock was 152 B. At depth 10 the contested Eltoo boxes were 2,873 B (L1) and 2,887 B (L5). Pending inheritance boxes were 2,471 B (L1) and 2,485 B (L5), using tier-width owner and heir roots.

The Hybrid fixtures below use the benchmark's leaf zero, 720-block delay and terminal PQ escape into a single shelter output. The larger 2,169 B Hybrid L5 box in the 11-fixture size test stores leaf 1,023.

| Hybrid tier and depth | ErgoTree | Resting box | Armed box | Hot arm / execute | PQ escape cost | PQ extension |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| L1, depth 4 | 1,990 B | 2,127 B | 2,161 B | 890 / 937 | 11,370 | 651 B |
| L1, depth 10 | 1,998 B | 2,135 B | 2,169 B | 890 / 937 | 11,891 | 748 B |
| L5, depth 4 | 1,972 B | 2,125 B | 2,159 B | 890 / 937 | 20,147 | 2,316 B |
| L5, depth 10 | 1,980 B | 2,133 B | 2,167 B | 890 / 937 | 21,197 | 2,508 B |

### Node Compilation Parity & Bytecode Scanning Status

- **Current local verification (this release) and official `ergo-6.0.8.jar` complete replay evidence (`802cef1`)**
  - **68/68 ScalaTest cases passed across 14 suites** on `sigma-state 6.0.3` (including `ShrincsSha256Spec` `4` tests and `TurnstileSeedWitnessSpec` `4` tests alongside the `12` core Layer 0 / benchmark suites). `AuditReadinessParitySpec` verified all 9 browser templates byte-for-byte, including both revised Hybrid trees, both 64 B wrappers and the canonical fee script as a separate check. `TrackBHardeningSpec` contributes 20 cases (including `OUTPUTS(1)` Hybrid NFT displacement and 2-channel Eltoo double-satisfaction probes).
  - **Official `ergo-6.0.8.jar` (`sigma-state 6.0.7`) compilation/P2S parity and complete binary-wire replay:** Baseline `v2-hardened` verified `18/18` `/script/p2sAddress` + `/script/addressToTree` parity and `16/16` wire replays (`Delta = +0`, including `39,153` inline / `41,727` stub 2-deposit merges). At commit `802cef1`, official `ergo-6.0.8.jar` verified **`33/33`** named variants (`32` distinct `ErgoTree` binaries, all `9/9` browser templates and `2/2` standalone stub ASTs) byte-for-byte and by mainnet Base58 P2S address (`treeVersion = 3`), plus **`39/39`** offline binary-wire `statelessValidity` transactions (**`22/22`** accepted, **`17/17`** rejected, `status = complete`, on the exact intended input and predicate at mainnet epoch `1,934,336`, `blockVersion = 4`, `maxBlockCost = 8,001,091`) across all 5 revised Track B contracts (`Hybrid Escape`, `Eltoo`, `Inheritance`, `Commit-Reveal`, and `3-of-5 Bridge Guard` + `NftGatedTreasuryLock`, closing Hybrid burn/displacement, 2-channel Eltoo double-satisfaction + both single-channel controls, and statutory storage-rent `var 127` recreation vs unpinned/pinned locks; see [Security audit pack](SECURITY_AUDIT_PACK.md#25-official-ergo-608jar-replay-on-revised-track-b-contracts-802cef1-complete)). All 5 revised Track B contracts were subsequently confirmed live on Ergo Mainnet (`15/15` transactions, `0.02 ERG` technical PoC, Blocks `#1,935,168..#1,935,179`, [Section 2.6](SECURITY_AUDIT_PACK.md#26-live-on-chain-verification-of-revised-track-b-contracts-1515-confirmed-ergo-mainnet-poc)).
  - **`14/14` `ergo-redteam-lab v0.6.0` static AST scan (`802cef1`):** **`0 ERROR`** across all 9 browser templates plus 5 additional Track B contracts (`0 ERROR, 0 WARNING` on `DEPOSIT_BOX_L5`, `LOCK`, `LOCK_PINNED`, and both `64 B` stub wrappers; `0 ERROR, 1 WARNING ERGO-AST-004` on the 9 stateful `getVar` vault/channel contracts, with 0-var paths verified clean on `ergo-6.0.8.jar` and solo refresh at `cost = 227`).
  - **Live Public Ergo Testnet (`v2-hardened`, Block `#684,203`, `blockVersion = 4`):** **3 / 3** chained `L5-256` transactions mined in Testnet Block `#684,203` (`blockId = 824eee47102a...`, Singleton NFT `deec2d76...`, `64 B` Stub-Tree `94`-char P2S `C2uzqTNxbU3MAyvKVmABjzREYL7ZBGSPMFfrDrE2CKB8aXiTEyY9SQMqGCBvM2QekUZxBHosMX3KfM7csbDvoMdNHZaqwM`):
    - `PQ-V2-1` (Mint NFT + lock `0.20 tERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox`): [`35abb042...`](https://testnet.ergoplatform.com/en/transactions/35abb042eadc52fb2b02c7e2689a40a9ddb8ccc96535478b135865dba9b8b468)
    - `PQ-V2-2` (`0 B` Schnorr atomic 2-deposit merge `+0.12 tERG` into `64 B` Stub-Tree, leaf `0 -> 1`): [`1b0ec488...`](https://testnet.ergoplatform.com/en/transactions/1b0ec4880ff57102cfcb1945e5872f1752610ce56f71c9cb00f735ad79664bd1)
    - `PQ-V2-3` (`0 B` Schnorr `L5-256` `1in/3out` `0.10 tERG` payment from `64 B` Stub-Tree, leaf `1 -> 2`): [`3de356b8...`](https://testnet.ergoplatform.com/en/transactions/3de356b8f08b137347b278c9eab0cb00b83cf2d43feb976aed4718591947947d)
  - **Live Ergo Mainnet `v2-hardened` Proof-of-Concept (`0.01 ERG`, Block `#1,931,687`):** **3 / 3** chained `L5-256` transactions mined atomically in **Ergo Mainnet Block `#1,931,687`** (`blockId = 4a76a2c4780b4291655cd241b24ddd4d312947ae3f52245ccb2044ed9f4ebd46`, Singleton NFT `1dcdc703ccb12560a64f8301e766416c08fdf13788377d7556480fc605782730`, `64 B` Stub-Tree `94`-char Mainnet P2S `2o3LeikPcNj9M4TzJWX8eRH69u2eiyMNWYWD6wQSWGbU2B9UsLXQqFqyz9T6UDk6w9MsJdkxNjucDbgNCFvwyF2miUt9aa`; small-value technical demonstration only, NOT a substitute for external audit before serious custody):
    - `PQ-M1` (`1,312 B`, Mint NFT + lock `0.0055 ERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox` `0.0015 ERG` each): [`244ec213...`](https://ergexplorer.com/transactions/244ec2130ba70208fd24fd009720b7cffe377bcfc92b42e3111f7df6de03e18c)
    - `PQ-M2` (`3,887 B`, **`0 B` Schnorr** `proofBytes = ""` on all 3 inputs, atomic 2-deposit merge `+0.0030 ERG` into `64 B` Stub-Tree, leaf `0 -> 1`): [`6d15f47c...`](https://ergexplorer.com/transactions/6d15f47c38120523538fa904e8a60457f380cbaa786c3c801ab94b1a5d1b9aa1)
    - `PQ-M3` (`3,863 B`, **`0 B` Schnorr** `proofBytes = ""`, `L5-256` `1in/3out` `0.0020 ERG` payment from `64 B` Stub-Tree directly into **Mainnet NUMS Canary `#0`**, raising Canary `#0` to `0.012 ERG`, leaf `1 -> 2`): [`faab3ad1...`](https://ergexplorer.com/transactions/faab3ad1644aa75cc7566b94ff833c81304a53237d8b777a83d41fa1d977d448)
  - **Live Ergo Mainnet Revised Track B Proof-of-Concept (`0.02 ERG`, Blocks `#1,935,168..#1,935,179`):** **15 / 15** transactions across all **5 revised Track B contracts** confirmed on Ergo Mainnet (`blockVersion = 4`, `treeVersion = 3`, receipt SHA-256 `d0c0b5ce...`, micro-value technical PoC only, NOT an audit substitute; full 15-tx table in [Section 2.6](SECURITY_AUDIT_PACK.md#26-live-on-chain-verification-of-revised-track-b-contracts-1515-confirmed-ergo-mainnet-poc)):
    - `HYB-3` (`HYBRID_L5_D4` `1,972 B`, **`0 B` Schnorr** terminal PQ veto, `#1,935,171`): [`2733bc34...`](https://ergexplorer.com/transactions/2733bc34a9a54c8783fe1e52ad5260298e49ad9862e99cc282ff39dbf21a6ab6)
    - `BRG-2` (`3-of-5 Bridge Guard + 150 B Script-Hash-Pinned Lock`, **`0 B` Schnorr on BOTH inputs**, `#1,935,171`): [`79b324cc...`](https://ergexplorer.com/transactions/79b324ccb7b5df1db526e4bd3d1fefdf0208e6560527a1f4f41d0bb4926cd44f)
    - `CR-3` (`Commit-Reveal`, **`0 B` Schnorr** reveal sweep, `#1,935,177`): [`62e25c33...`](https://ergexplorer.com/transactions/62e25c33621e4116967e27822059ed958bf3375c1d8e10668c607ae73e65205e)
    - `ELT-2` / `ELT-3` (`Eltoo L5-256`, **`0 B` Schnorr** unilateral close `#1,935,171` + **`0 B` Schnorr / `0 B` ext** timeout NFT burn `#1,935,178`): [`4ab78465...`](https://ergexplorer.com/transactions/4ab784658028cbaf20b4d7c132432ba5fd8e28483691ebedd681389cadd8ef31) / [`adf419ec...`](https://ergexplorer.com/transactions/adf419ec757d9ebd34a5e6260af1e8a7d54fd9815994e945c8d7c1c207a5376a)
    - `INH-2` / `INH-3` / `INH-4` (`Inheritance L5-256`, **`0 B` Schnorr** heartbeat `#1,935,171` + heir claim `#1,935,173` + **`0 B` Schnorr / `0 B` ext** finalize `#1,935,179`): [`668d27b1...`](https://ergexplorer.com/transactions/668d27b17ee6fa3aceb7c60a3518283f011c4f0d344caede8585ea01d15c6199) / [`3e707c0b...`](https://ergexplorer.com/transactions/3e707c0b0bbf8676f67e034a2bc38fa31fce23d19c1486702fc631be3c342bff) / [`b75e9e4d...`](https://ergexplorer.com/transactions/b75e9e4dbc3d897b202c162494771f2f6d54d0442eed3feab39aec55ca155fdb)
  - **Live Mainnet NUMS Canary `#0` (Layer 0, Block `#1,931,675` + Block `#1,931,687` top-up -> `0.012 ERG`):** Confirmed on Ergo Mainnet (`txId = 4787c2a04c1bb202942752ce3172956b1b1f30f2fafdf10d68a8583c1779f99c`, `boxId = 66fb3c228758b24e8259141d3373b68fe7ac1fe10e29276f20a386c6ace8e50c`, initial `0.01 ERG` + `0.002 ERG` PQ spend `faab3ad1...`, P2PK `9fveNG1rtU9VXuo2oVQn1Pu2TNWYNViHJvgGoHDAdtKePwaK1rM`, verifiable unknown-dlog `ERGO_PQ_NUMS_CANARY_V1` `index=0, counter=0`; any spend before storage-rent height `#2,982,873` proves `secp256k1` ECDLP break).

---

## Quick Start & CLI Commands

Requires **JDK 17+**, **sbt**, and (optionally) **Node.js 18+** for browser SDK parity and cross-verification.

```bash
# Run all 68 Scala tests across 14 suites
sbt test

# Run live interactive Sigma v6 demo
sbt "run demo"

# Generate the encrypted keystore and public descriptor for the vault's 32-byte NFT ID (64 hex digits)
sbt "run keygen <output-dir> L5-256 <passphrase> <vaultNftHex>"

# Use the same directory and passphrase to verify the reconstructed descriptor
sbt "run verify-backup <output-dir> <passphrase>"

# Compare the current contracts with a configured Ergo v6 node
sbt "run node-parity <node-url>"

# Verify bit-exact JS <-> Scala Rule B (#5385) wallet derivation vectors & JS schema-only descriptor cases
sbt --error "run export-rule-b-vectors" > rule-b-live.json
node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json rule-b-live.json
node scripts/test-rule-b-sdk.mjs

# Run anonymous ARM64 / non-SHA-NI SLH-DSA-SHA2-128s node hardware calibration (prints Discourse report for ErgoForum #5447)
sbt --error "run bench-slhdsa-node"

# Prove 100% Pure-JS Browser Tx SDK builds & signs real Ergo Node v6 txs verified by Scala SigmaPropVerifier
sbt --error "run export-js-tx-fixture L5-256" > fix.json
node scripts/verify-js-tx-sdk.mjs fix.json js-tx.json
sbt --error "run verify-js-tx fix.json js-tx.json"
```

---

## Security & Scope Boundaries

The code is a reference implementation. The following limits apply to custody and bridge operation.

1. **Verification scope.** The 14 Scala suites passed all 68 cases (`60` core Layer 0 / benchmark tests plus `4` SHRINCS conformance/cost tests and `4` Turnstile seed-witness tests). The largest of the 11 benchmark boxes was 2,887 B (Eltoo L5). The separate depth-16 fixtures reached 2,937 B (Eltoo L3), leaving 1,159 B under the 4,096 B limit. Offline `ergo-6.0.8.jar` compiler/P2S parity (`33/33`), complete wire replay (`39/39`, `22` accepted / `17` rejected, `status = complete`, closing all three prior offline edge-case bounds) and `ergo-redteam-lab v0.6.0` bytecode scanning (`14/14`, `0 ERROR`) passed at commit `802cef1`; all 5 revised Track B contracts were subsequently confirmed live on Ergo Mainnet (`15/15` transactions, `0.02 ERG` micro-value technical PoC, Blocks `#1,935,168..#1,935,179`). Independent external human cryptographic, ErgoScript, and operational review remains open before serious Mainnet custody. [Security audit pack](SECURITY_AUDIT_PACK.md)
2. **Stateful signing.** `EncryptedXmssKeystore` v2 encrypts the seed and `signedLeaves` with AES-256-GCM. `signAndPersistWithReuseGuard` locks the ledger and persists a reservation by fsynced atomic replacement before releasing the witness. The browser signers share `withReservedLeaf` and commit to IndexedDB before signing. An old backup or another device can hold a valid but stale ledger. Reconcile pending signatures and the confirmed leaf before signing from it.
3. **Commit-Reveal.** The partial reveal cost 409 script units. Its availability depends on inclusion during the reveal window. Arm requires a bond (10 ERG by default), and timeout slash starts ten blocks after the exclusive reveal endpoint.
4. **Watchtower and browser.** `EscapeWatchtower` verifies the watched vault and shelter identities, preserves the token inventory and balances the rescue with an explicit canonical fee before releasing the witness. The browser SDK preserves `extraTokens`, checks dense registers and `SInt` extrema, reconstructs the canonical stub, and uses DOM text operations and a dedicated `#qvHotOwnerPk` input.
5. **Threshold signing.** `FactoringFreeFrost` includes the group public key in RFC 9591-style binding factors, validates the roster and partial signatures, and consumes each signing nonce once. BIP-340 vectors 0 and 1 passed locally. Bitcoin settlement, production DKG and cross-device nonce recovery remain outside that result.

---

## Documentation & Specifications

- Current contract regressions, browser parity, historical node and chain receipts, and outstanding external checks. [Security audit pack](SECURITY_AUDIT_PACK.md#24-track-b-hardening-pass)
- Browser transaction builder, XMSS key generation and vault simulations. [Interactive playground source](docs/index.html)
- **[DESIGN.md](DESIGN.md)** - Exact cryptographic formulas, register ABIs across all 10 architectures, context-extension layouts, hardened solo rent refresh, `VaultDepositBox`, and stub-tree wrapper.
- Rule B defines the `ergo-pq/v1` derivation and wallet descriptor, submitted upstream as **[EIP-0055 (`ergoplatform/eips#112`)](https://github.com/ergoplatform/eips/pull/112)**. The zero-dependency SDK implements Section 5/7 authenticated import checks across schemes 1, 2, 3 and provisional vault scheme 100, canonical stub reconstruction and 25 negative cases. [EIP-0055 PR #112](https://github.com/ergoplatform/eips/pull/112) | [Derivation specification](docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md) | [Submission draft](docs/EIP-DRAFT-ERGO-PQ-RULE-B-SUBMISSION.md) | [Wallet SDK](scripts/ergo-pq-rule-b.mjs) | [TypeScript declarations](scripts/ergo-pq-rule-b.d.ts) | [SDK tests](scripts/test-rule-b-sdk.mjs) | [Wallet vectors](docs/rule-b-test-vectors.json) | [Vector verifier](scripts/verify-rule-b-vectors.mjs)
- Layer 1 Revision 5 specifies a three-tree `PQ_REGISTRY` and parent-state manifest, three arming states with no `hasAnyLane2Pin` veto, a `tx.bytesToSign`-bound `0x01` enrollment sentinel and independent Layer 1/Layer 2 activation. It defines a non-circular `0x03` revocation tombstone, ranked Pin-Replace, a 24,576 B multi-prefix Layer 1 Extension budget, five-block freshness, EIP-27 accounting and four verified `#1627` derivation vectors. [Dormant break-glass draft](docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) | [Turnstile proof-of-seed STARK analysis](docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md)
- Layer 2 proposes `0xBA` for SLH-DSA verification. Scala `a3a74de6` and `sigma-rust` `8f38782e` compile byte-identical 104 B custody trees, 144 B boxes and 158 B creation transactions. The 10,314-case Scala JVM and Rust conformance suite recorded zero unexplained discrepancies after four Rust fixes, with 1,100 additional compiler readbacks. Release timings were measured at `a3ec4cad`. Physical ARM64 calibration, full upstream CI, live multi-node activation testing and an independent audit remain open. [Native hash opcode draft](docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md#43-rust-option-1-0xba-compiler-and-runtime-conformance)
- **SHRINCS on Ergo (`SHRINCS/shrincs-bip@1daa02ef`):** Self-contained Scala/JVM dual-backend reference (`ShrincsSha256.scala`, matching upstream `keygen.csv` `bb95274a...` and `signatures_valid.csv` `d63891b6...`), independently cross-verified with zero discrepancies against an audited `#![no_std]` Rust prototype (`1,354` distinct cases) and upstream Python (`229 + 39` cross-language vectors, `39/39` exact compression counts, `160` mutations), plus `ErgoTree v4` sizing (`120 B`) and Option A (`36k` JIT -> `480` tx/blk) vs. Option B (`7.5k/36k` JIT -> `580` tx/blk) cost projections. [SHRINCS feasibility & benchmark dossier](docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) | [Scala reference](src/main/scala/ergo/quantum/ShrincsSha256.scala) | [Scala tests](src/test/scala/ergo/quantum/ShrincsSha256Spec.scala)
- **Proof-of-Seed Turnstile (`EIP-0045` Lane 3 vs. ZK-Free Fallback):** Executable Scala witness oracle (`TurnstileSeedWitness.scala`) covering `#1627` dual profiles, source-pinned proposed 2019 `usePreEip3Derivation` (`m` and `m/k`), non-circular stripped `recoveryDigest`, batched authority-leaf binding, consistent midstate vs. naive SHA-512 circuit counts (`28`/`32` vs. `4,126`/`8,224`), Mainnet `POST /mining/candidateWithTxs` capacity sensitivity, and a separate classical `decaf448` SigmaState impact note. [Turnstile design dossier](docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md) | [Scala witness oracle](src/main/scala/ergo/quantum/TurnstileSeedWitness.scala) | [Scala tests](src/test/scala/ergo/quantum/TurnstileSeedWitnessSpec.scala)
- At block `#1,931,740`, plain P2PK held 77.81 million ERG, or 93.02% of the non-protocol circulating balance. The census examines a reported 1,835-box exchange address and attributes 49.7% of non-protocol contract ERG to Rosen contracts. [Mainnet exposure census](docs/MAINNET-PQ-EXPOSURE-CENSUS-2026.md)
- **[docs/RELEASE-NOTES-v2.0.0-hardened.md](docs/RELEASE-NOTES-v2.0.0-hardened.md)** - Complete `v2.0.0-hardened` verification and release dossier.
- **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** - Interoperable wallet/explorer ABI specification and Ergo PQ roadmap.
- Factoring risks by bridge signing scheme, migration options and the local BIP-340 companion to the Ergo guard. The simulation covers local signing and verification. [Bridge hardening](docs/BRIDGE-FACTORING-HARDENING.md)

## License

MIT - Copyright (c) 2026 A. Shannon.
