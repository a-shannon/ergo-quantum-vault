# Draft EIP: Rule B (`ergo-pq/v1`) Unified Post-Quantum Key Derivation & Wallet Descriptor Envelope

- **Status:** Draft (companion specification to ErgoForum `#5385` and `#5447`, prepared for community review and co-standardization)
- **Category:** Standards Track (Wallet / Application Layer - Zero Consensus Fork)
- **Reference Implementation:** `src/main/scala/ergo/quantum/RuleBKeyDerivation.scala` (`TopUpRaceAndRuleBSpec` test #3)

---

## 1. Motivation

Post-quantum custody on Ergo introduces multiple hash-based schemes (one-time/stateful WOTS+ and XMSS vaults, stateless FIPS 205 `SLH-DSA`, rotating key schedules, and compact hybrid schemes such as `SHRINCS`). Asking users to manage a separate backup mnemonic per scheme fragments custody and causes permanent loss.

Rule B (`#5385`) solves this with one minimal, scheme-agnostic HMAC/SLIP-0010 hierarchy rooted directly in the existing 64-byte BIP39 seed `S`, completely decoupled from BIP32 `secp256k1` keys and immune to depth-3/depth-4 `xpub` leakage.

This draft fixes three areas needed before multiple wallets implement Rule B:
1. Exact byte-level derivation and `expand` rules with pinned cross-language test vectors.
2. Non-colliding scheme ID ranges (`1..15` core/standardized vs `100..255` experimental/application).
3. A canonical JSON **Wallet Descriptor Envelope** solving stub-tree AST backup, NFT-domain-separated vault discovery, and stateful leaf high-water-mark recovery.

---

## 2. Specification: Rule B Derivation (`ergo-pq/v1`)

### 2.1 Master Root Node
Given the standard 64-byte post-PBKDF2 BIP39 seed `S`:

```text
I_root      = HMAC-SHA512(key = ASCII("ergo-pq/v1"), msg = S)
root.key    = I_root[0..31]    (32 bytes)
root.chain  = I_root[32..63]   (32 bytes)
```

Notice that this is bit-for-bit identical to SLIP-0010 ed25519 master key generation with custom domain key `"ergo-pq/v1"` instead of `"ed25519 seed"`.

### 2.2 Hardened Child Derivation (SLIP-0010 ed25519 Rule)
Every level is strictly hardened (require `0 <= i < 2^31` before setting the hardened bit, serialized as big-endian `uint32` `0x80000000 | i`):

```text
CKD_hard(parent, i):
  data        = 0x00 || parent.key[0..31] || uint32_be(0x80000000 | i)   (37 bytes)
  I           = HMAC-SHA512(key = parent.chain[0..31], msg = data)
  child.key   = I[0..31]
  child.chain = I[32..63]
```

### 2.3 Canonical Five-Level Path
All Ergo post-quantum leaves derive along five hardened levels below `root`:

```text
pq / 429' / account' / scheme' / use' / index'
```

- `429'` (SLIP-0044 Ergo coin type): fixed domain anchor.
- `account'`: non-negative account index (`0, 1, ...`), mirroring EIP-3 account separation.
- `scheme'`: scheme registry identifier (Section 3).
- `use'`: scheme-defined purpose (`0` = secret key material, `1` = public seed/tweak material where required by the scheme).
- `index'`: key/vault/leaf counter within `(account, scheme, use)`.

The 32-byte leaf output `leaf(account, scheme, use, index)` is `node.key` at path `429'/account'/scheme'/use'/index'`.

### 2.4 Length Expansion (`expand`)
When a scheme needs `1 <= lengthBytes <= 64` bytes of deterministic seed material (for example, 48 bytes for FIPS 205 `SLH-DSA-SHA2-128s`: `SK.seed || SK.prf || PK.seed`), v1 uses a single domain-labeled HMAC-SHA512 call matching `RuleBKeyDerivation.scala`, `scripts/ergo-pq-rule-b.mjs`, `docs/ergo-pq-rule-b-hd.js`, and the pinned `#5385` vectors:

```text
expand(leaf32, labelAscii, lengthBytes):
  require(labelAscii is non-empty printable ASCII, bytes 0x20..0x7E)
  require(1 <= lengthBytes <= 64)
  out = HMAC-SHA512(key = leaf32, msg = ASCII(labelAscii))
  return out[0 .. lengthBytes - 1]
```

Any future scheme requiring `lengthBytes > 64` MUST define a separately versioned expansion label and KDF specification so v1 outputs remain immutable.

---

## 3. Scheme Registry Allocation Policy

To prevent silent collisions across independent wallets and prototypes prior to final EIP assignment:

- **`0`**: Reserved (invalid / unassigned).
- **`1`**: `#5385` reference sign-once WOTS+ flag-vault (`use=0` secret, `use=1` public seed).
- **`2`**: FIPS 205 `SLH-DSA-SHA2-128s` (`expand(leaf(a, 2, 0, i), "slh-dsa-sha2-128s", 48)` -> `SK.seed[0..15] || SK.prf[16..31] || PK.seed[32..47]`).
- **`3`**: `#5372` / `#5385` rotating key schedule (`pkseed = leaf(a, 3, 1, 0)`, 8 leaves `leaf(a, 3, 0, i)`).
- **`4`**: Reserved candidate slot for `SHRINCS` (SHA-256 reference composite `48 B` PK once upstream BIP freezes).
- **`5..15`**: Reserved for future standardized core Ergo PQ schemes (require EIP assignment).
- **`16..99`**: Reserved for future standardized protocol/application schemes.
- **`100..255`**: Experimental / pre-standard application range (no cross-wallet compatibility implied without explicit descriptor metadata; `a-shannon/ergo-quantum-vault` uses provisional stateful XMSS scheme `100` at `pq/429'/account'/100'/0'/vaultIndex'` and experimental stateless Separate-Cold-Escape Hybrid `SLH-DSA-SHA2-128s` scheme `101`, which explicitly overrides `use = 0` for the hot primary PQ key on `S_hot` and `use = 1` for the independent cold-escape secret PQ key on a separate offline seed `S_cold != S_hot`; see [Wallet Integration Spec](WALLET-INTEGRATION-SLHDSA.md#3-eip-0055-rule-b-key-derivation-and-scheme-101-cold-seed-isolation)).

Every standardized `schemeId` MUST freeze: hash function, `n` (byte width), Winternitz parameter `w`, tree height/depth, tweak encoding, and signed message digest format. Changing any parameter requires a new `schemeId`. A signer in which any tree node or seed-derived secret has a different value than under the computation specified for the `schemeId` (for example a pruned signer that fills subtrees with dummy nodes) also requires a new `schemeId`, even with an unchanged verifier, key format, and signature format: two such builds on one seed path can sign two different lower-layer roots with one top-layer one-time key. Caching, or another order of computation, that gives the same values is not such a change.

---

## 4. Pinned Cross-Language Test Vectors

Mnemonic: `"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"`, empty passphrase `""`.

- `bip39Seed` (prefix/suffix): `5eb00bbd...38e4`
- `root.key`: `6fb665e5d01fa298da3586ac1d91c97396920acc43b1661f82d3dd64af8d6a3a`
- `root.chainCode`: `0a352cd486403761c37992c7131ec9cc20618a1352c63431ff13de3bc3f3121c`
- `leaf(0, 1, 0, 0)`: `814126ba88dbcd6ffc6ba0e71bb0d816b977bd0c055fac1b945267d5b80bd8e5`
- Scheme 1 `vault0` commitment: `e0c3312f15ca107b405ebfc24c1f569aab90f6b21eab7f95f96c84e94feaa66e`
- Scheme 2 `leaf(0, 2, 0, 0)`: `4c3ed6f350b8d9d6f772f15ca6239096daed02cdb51e94315d443f58be66e87f`
- Scheme 2 `expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)`:
  `9b1a103a2e727a557cb3d321f9c36b88dad9242c9c88ab350739cfb78d7ca9f8f8739c94ad3953a3f21d4760a2a7d3e1`
  (final 16 bytes `f8739c94ad3953a3f21d4760a2a7d3e1` = `PK.seed` prefix of `#5385` Post #1 `slh pk`)
- Scheme 3 schedule root: `eae2740a929f626e61901dae348d8e2f2d26bd0199436f6eca84c303a99bfb88`

### 4.1 Machine-Readable Wallet Test Pack & Zero-Dependency JS Verifier

To let Ergo wallet teams (Nautilus, Satergo, Minotaur, Fleet SDK, hardware signers) integrate Rule B directly into CI without manual hex scraping, the complete pure-ASCII JSON vector pack is maintained at `docs/rule-b-test-vectors.json` alongside a zero-dependency Node.js (`node:crypto` + `docs/ergo-pq-blake2b.js`) reference verifier at `scripts/verify-rule-b-vectors.mjs` (which independently computes every Rule B derivation vector and the full 32-byte FIPS 205 `SLH-DSA-SHA2-128s` public key `f8739c94...c69` via `node:crypto` SHA-256):

- **Vector sets covered (`3` sets):**
  1. `bip39-abandon-empty` (`passphrase = ""`): full 64-byte `bip39SeedHex`, `root.key`, `root.chainCode`, intermediate hardened nodes (`pq/429'`, `pq/429'/0'`), Scheme `1` (`leaf(0,1,0,0)`, `leaf(0,1,1,0)`, `vault0CommitmentHex`), Scheme `2` (`leaf(0,2,0,0)`, `expand48Hex`, full `32 B` FIPS 205 `SLH-DSA-SHA2-128s` public key `f8739c94...c69`, plus `account = 1` separation), Scheme `3` (`pkSeed`, all `8` leaves, `scheduleRootHex`), and provisional Scheme `100` (`vault0`, `vault1`).
  2. `bip39-abandon-trezor` (`passphrase = "TREZOR"`): standard BIP39 passphrase seed + Rule B root + Scheme `2` derivation.
  3. `bip39-abandon-nfkd-passphrase` (`passphraseNfc` `U+00E9` vs `passphraseNfd` `e + U+0301`): verifies identical BIP39 NFKD normalization across Scala/JVM and JavaScript/Node.js.
- **`ergo-pq-descriptor/v1` schema-only validation cases (`13` cases, `validateDescriptorSchemaV1`):** `3` schema-valid cases (Scheme `2` stateless SLH-DSA, Scheme `1` WOTS+ flag-vault, and stub-wrapped Scheme `100`) and `10` negative rejections (`stateful = true` on Scheme `2`, mutually exclusive key-material conflict, experimental `schemeId = 100` missing `schemeParams`, reserved `schemeId = 50`, `account` exceeding hardened range `0..2^31 - 1`, Scheme `100` tier/Merkle-root width mismatch, malformed stub AST hex, odd-length stub AST hex, non-boolean `isStubWrapped`, and non-string `schemeParams.tier`). `validateDescriptorSchemaV1` returns `{ ok, scope: "schema-only" }` and checks strict JSON types, syntax, scheme allocation, hardened bounds, key-material mutual exclusion, and stub hash formatting only; full Section 5 wallet import MUST still independently derive and authenticate `expectedErgoTreeHashHex` and reconstruct any stub ErgoTree from the authenticated template.
- **Reproducible parity command (run in CI):**
  ```bash
  sbt --error "run export-rule-b-vectors" > rule-b-live.json
  node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json rule-b-live.json
  ```

---

## 5. Canonical Wallet Descriptor Envelope (`ergo-pq-descriptor/v1`)

Seed-only recovery may require additional non-secret vault information:
1. Stateful vaults whose Merkle root binds `vaultNftId` cannot be discovered on chain from `S` alone without knowing `vaultNftId`.
2. Zero-fork `64 B` stub-tree vaults (`executeFromVar[SigmaProp](7)`) do not publish the standalone verifier AST on chain prior to first spend (`1,214 B` for the depth-10 `L5-256` fixture; `1,206-1,214 B` across depths 4-10); recovery requires the exact verifier AST or sufficient authenticated information to reconstruct it (Scheme `101` cold-only recovery requires authenticated public material beyond the cold mnemonic, such as a retained descriptor, a verified Public Recovery Card, or a previously disclosed, authenticated on-chain AST).

Wallets supporting Rule B vaults SHOULD export and import the following non-secret JSON descriptor (safe to store alongside watch-only backups, optionally authenticated by an HMAC or keystore AAD):

```json
{
  "format": "ergo-pq-descriptor/v1",
  "ruleVersion": "ergo-pq/v1",
  "network": "mainnet",
  "schemeId": 100,
  "schemeParams": {
    "vaultType": "single-device-hash",
    "tier": "L5-256",
    "treeDepth": 10,
    "contractParams": { "storageRentRefreshAge": 788400 }
  },
  "account": 0,
  "index": 0,
  "stateful": true,
  "vaultNftId": "<64-hex-or-null>",
  "expectedMerkleRootHex": "<32-48-or-64-hex-matching-tier-n-or-null-if-non-merkle>",
  "expectedCommitmentHex": null,
  "expectedPublicKeyHex": null,
  "expectedErgoTreeHashHex": "<64-hex-blake2b256-of-resting-ergoTree>",
  "isStubWrapped": true,
  "verifierVarId": 7,
  "verifierAstBytesHex": "<hex-or-null-if-inline>",
  "verifierAstHashHex": "<64-hex-or-null>",
  "highWaterLeafIndex": 0
}
```

### Mandatory Verification Rules on Import & Funding
1. **Before funding an inline or stub-wrapped vault:** The wallet MUST dispatch descriptor import checks by authenticated `schemeId` and template, binding independently expected vault and scheme parameters (`schemeId`, tier width `n` = 16/24/32 bytes where applicable, `vaultNftId`, and `"schemeParams"` whenever using an experimental `schemeId` `100..255` that does not freeze `vaultType`, `tier`, `treeDepth`, and contract constants; standardized `schemeId`s may omit `"schemeParams"` only when every contract parameter is fixed by the scheme specification or carried by the other authenticated descriptor fields, and MUST supply any remaining per-vault contract parameters in authenticated `"schemeParams"`). Key-material field requirements are mutually exclusive by scheme (for backward compatibility with earlier `ergo-pq-descriptor/v1` exports, an authenticated `v1` importer MUST treat an omitted unused key-material field as `null`, while strictly requiring the active scheme's field to be present and non-null):
   - **Merkle-tree schemes (such as Scheme `3` and Scheme `100` XMSS vaults):** require `expectedMerkleRootHex` matching tier width `n` (`32`/`48`/`64` hex chars), with `expectedCommitmentHex` and `expectedPublicKeyHex` set to `null` or omitted.
   - **Scheme `1` (sign-once WOTS+ flag-vault, `RuleBKeyDerivation.scala:137`):** require `expectedCommitmentHex` to be the exact 64-hex WOTS+ public-key commitment (not `null`), with `expectedMerkleRootHex` and `expectedPublicKeyHex` set to `null` or omitted, and verify the fully parameterized flag-vault contract using authenticated per-vault parameters (such as flag NFT ID, backstop height, and successor script hash) supplied in `"schemeParams"` whenever not carried by the other authenticated descriptor fields.
   - **Scheme `2` (stateless FIPS 205 `SLH-DSA-SHA2-128s`, Layer 0 v3 stub & Layer 2 v4 `0xBA`):** require `expectedPublicKeyHex` to be the exact 64-hex raw 32-byte SLH-DSA public key (`PK.seed (16 B) || PK.root (16 B)`, not `null`), with `expectedMerkleRootHex` and `expectedCommitmentHex` set to `null` or omitted, `stateful = false`, and `vaultNftId = null`. Because one Scheme `2` public key produces TWO distinct P2S addresses across Layer 0 (`ergo-slhdsa-pure-v1`, `ErgoTree v3` `64 B` stub, `isStubWrapped = true`, `verifierVarId = 7`, `vaultType = "stateless-slhdsa-pure"`) and future Layer 2 (`ergo-slhdsa-native-v1`, `ErgoTree v4` `104 B` inline `0xBA`, `isStubWrapped = false`), descriptors SHOULD explicitly disambiguate the active profile via `schemeParams.templateId` (and `schemeParams.vaultType = "stateless-slhdsa-pure"` for Layer 0 stubs; the reference importer infers these canonical values when omitted on stub Scheme `2` and rejects contradictory values), `isStubWrapped`, and `expectedErgoTreeHashHex` (and wallets recovering from mnemonic SHOULD scan both templates once Layer 2 activates; see [Wallet Integration Spec Section 2](WALLET-INTEGRATION-SLHDSA.md#2-template-registry-and-scheme-2-dual-address-disambiguation)). Reject bare `47 B` `SELF.id` micro-benchmark scripts without output binding.
   The wallet MUST independently derive or authenticate the expected hash of the fully parameterized verifier or final stub for the intended vault and network and reject any mismatch. For stub-wrapped vaults, wallets MUST restrict new funding to `verifierVarId` in `4..124` (default `7`; reserving `0..3` for vault witnesses, `125..126` for `Pay2SHAddress.scriptId` (`126`) and any future `v4` 64-bit storage-rent slot (`125` or `126`), and `127` for legacy statutory storage rent) while preserving `4..126` reconstruction for legacy recovery (`displayAddressAllowed = false` on `125..126`), MUST NOT wrap PQ vaults in Ergo's 24-byte `Pay2SHAddress` (the 192-bit truncation caps collision resistance at the `2^96` classical birthday bound; always use full `P2S` addresses), hash `verifierAstBytesHex` with `Blake2b256`, verify equality with `verifierAstHashHex`, reconstruct the `64 B` stub ErgoTree, and verify `blake2b256(stubErgoTree) == expectedErgoTreeHashHex`. Before authorizing creation of an inline or stub vault, the wallet MUST apply funding checks matching the authenticated scheme and template (for example, a Scheme `1` flag-vault keeps its flag singleton in a separate `dataInput` rather than the vault output, a Scheme `2` stateless custody output carries either the verified Layer 0 `ErgoTree v3` `64 B` stub (`ergo-slhdsa-pure-v1`) or, only after Layer 2 activates, the verified `ErgoTree v4` `104 B` inline `0xBA` proposition (`ergo-slhdsa-native-v1`) embedding `expectedPublicKeyHex` with no singleton NFT required, whereas a new Scheme `100` Single-Device Hash Vault requires the funding output to carry the expected `propositionBytes`, singleton token ID with amount `1L`, `R4 = 0`, and `R5 = expectedMerkleRootHex`). For any singleton-anchored vault, deposit, or guard template, the wallet MUST additionally verify total token issuance supply of exactly `1` for that token ID from the mint transaction or authenticated issuance evidence, and require durable backup confirmation before displaying the receive address.
2. **STOP-on-Rollback & Authenticated Journal Rule for Sequential Stateful Schemes:** Sequential vaults verify the exact on-chain counter (`R4` for Single-Device, `R6` for Hybrid). Because a restored backup descriptor plus the current on-chain counter CANNOT detect an unconfirmed signature previously released off-chain from a stale state, a production wallet MUST durably reserve the leaf and persist an **authenticated signing journal** under a single writer BEFORE releasing any one-time signature (never treating a missing journal as empty and never separating signature release from durable persistence). If on-chain `counter < highWaterLeafIndex` (due to a chain reorg, stale node view, or storage-rent-recreated singleton), if recovery cannot establish journal freshness, or if an unresolved pending signature exists for `counter`, the wallet MUST **fail closed and refuse to sign**. Never sign with `max(local, on-chain)` and never sign a second transaction under an already-signed one-time leaf.

---

## 6. Security Considerations & Hardware Wallet Boundary

1. **Depth-3 `xpub` Isolation (`#5385` Post #3):** Ledger exports depth-3 `m/44'/429'/account'` to host wallets (Nautilus, Satergo, SAFEW). Because Rule B forks directly from `S` via `HMAC-SHA512("ergo-pq/v1", S)`, compromising a depth-3 `secp256k1` `xpub` (even with Shor's algorithm) provides no direct derivation path to Rule B keys (though an exposed `xpub` still acts as a dictionary-testing oracle against low-entropy mnemonics).
2. **Coupling Under Emergency Break-Glass:** Because `S` roots BOTH EIP-3 `secp256k1` keys and Rule B PQ keys, **no emergency legacy-P2PK recovery protocol may ever reveal `S` in plaintext on chain**. Any seed-based break-glass proof rooted at `S` must be strictly zero-knowledge (while a ZK-free commit-reveal fallback must reveal only the hardened coin-level node `m/44'/429'`, which cannot be inverted back to `S`).
3. **Ledger `os_seed.h` Verification Boundary:** `ledger-secure-sdk` (`include/os_seed.h`) declares `os_perso_derive_node_with_seed_key` / `os_derive_bip32_with_seed_no_throw` accepting `HDW_ED25519_SLIP10` (`1`) with a custom seed key (`"ergo-pq/v1"`). An on-device smoke test on physical Ledger hardware remains required to confirm Bolos app-manifest path-whitelisting policy for `429'` under custom seed keys.
4. **Source Mnemonic Entropy Boundary:** Rule B inherits the entropy of its underlying BIP39 mnemonic. A uniformly generated 12-word mnemonic without an additional secret passphrase has 128 bits of input entropy (idealized single-target Grover search complexity on the order of `2^64` candidate evaluations; PBKDF2 and the 64-byte seed do not manufacture entropy, and an exposed legacy address already acts as a target oracle). With an empty passphrase the BIP39 salt is the constant `"mnemonic"`, so one search tests all such wallets at once: with `2^27` such wallets, finding one takes about `2^101` classical guesses or `2^50` idealized Grover iterations. For 15-word mnemonics (the Ergo node default, `seedStrengthBits = 160`) the figures are about `2^133` and `2^66`. For high-value migrations seeking to escape a weak or potentially exposed mnemonic, users SHOULD generate a fresh, independent 24-word (256-bit) seed rather than deriving the new PQ custody solely from the legacy mnemonic.
5. **Cross-Network One-Time Key Reuse Hazard (Testnet vs Mainnet):** Rule B's derivation path `pq/429'/account'/scheme'/use'/index'` is network-agnostic, and `"network"` in `ergo-pq-descriptor/v1` is metadata only, not a derivation input. While `vaultNftId`-bound vaults (such as provisional Scheme `100`) domain-separate by on-chain NFT ID, deterministic stateful/one-time schemes without per-network or NFT binding (such as Schemes `1` and `3`) derive identical WOTS+ keys on Testnet and Mainnet. Signing on Testnet with a Mainnet mnemonic exposes WOTS+ chain values; signing a different message with the same leaf across networks breaks the one-time security guarantee and can enable classical forgery. Users and wallets **MUST NOT** reuse a Mainnet mnemonic on Testnet for any stateful/one-time Rule B scheme, and future standardized stateful `schemeId`s SHOULD bind either an on-chain singleton NFT ID or `networkPrefix` into key and tweak generation.

## 7. Reference implementations

- The zero-dependency ESM library exposes `verifyDescriptorImportV1` (returning explicit `authenticated`, `displayAddressAllowed`, and `coldSeedVerified` fields) plus zero-dependency Scheme `101` classical-dialect and dual-seed recovery helpers (`deriveClassicalErgoPublicKeyHex`, `recoverScheme101Candidates`, `recoverAstFromChain`, `buildScheme101RecoveryCard`, `verifyScheme101RecoveryCard`). Its TypeScript declarations describe the full import and recovery API, and the Node test suite exercises it across `691` negative cases and `9/9` classical dialect vectors (including Ergo's `#1627` and 2019 pre-EIP-3 profiles). [ESM library](../scripts/ergo-pq-rule-b.mjs), [TypeScript declarations](../scripts/ergo-pq-rule-b.d.ts), [wallet import tests](../scripts/test-rule-b-sdk.mjs).
- The zero-dependency stateless `SLH-DSA-SHA2-128s` signer and wallet builder SDK implements Modes `0/1/2/3`, Hybrid co-signing envelopes, and cross-language verification against `docs/slhdsa-spend-vectors-v1.json` and Scala `SigmaPropVerifier`. [Wallet Integration Spec](WALLET-INTEGRATION-SLHDSA.md), [SLH-DSA Wallet SDK](../scripts/ergo-pq-slhdsa-wallet.mjs), [TypeScript declarations](../scripts/ergo-pq-slhdsa-wallet.d.ts), [Spend vectors](slhdsa-spend-vectors-v1.json).
- The standalone draft uses the `ergoplatform/eips` submission format. [Rule B submission draft](EIP-DRAFT-ERGO-PQ-RULE-B-SUBMISSION.md).
