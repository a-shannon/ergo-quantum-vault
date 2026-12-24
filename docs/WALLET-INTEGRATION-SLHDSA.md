# Wallet & SDK Integration Specification: EIP-0055 Rule B and Stateless `SLH-DSA-SHA2-128s` Vaults

- **Status:** Draft Implementation & Conformance Specification (for Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, and hardware-wallet maintainers; unaudited pre-production reference)
- **Master Architecture:** [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md) | **1-Page Quickstart:** [WALLET-QUICKSTART-CHECKLIST.md](WALLET-QUICKSTART-CHECKLIST.md)
- **Reference Implementations (Zero External Dependencies):**
  - Derivation & Authenticated Descriptor SDK: [`scripts/ergo-pq-rule-b.mjs`](../scripts/ergo-pq-rule-b.mjs) ([TypeScript declarations](../scripts/ergo-pq-rule-b.d.ts)) | Browser pure-JS engine: [`docs/ergo-pq-rule-b-hd.js`](ergo-pq-rule-b-hd.js)
  - Stateless `SLH-DSA-SHA2-128s` Signer & Wallet Tx Builder SDK: [`scripts/ergo-pq-slhdsa-wallet.mjs`](../scripts/ergo-pq-slhdsa-wallet.mjs) ([TypeScript declarations](../scripts/ergo-pq-slhdsa-wallet.d.ts))
  - Machine-Readable Test Packs: [`docs/rule-b-test-vectors.json`](rule-b-test-vectors.json) | [`docs/slhdsa-spend-vectors-v1.json`](slhdsa-spend-vectors-v1.json)
  - Automated Verifiers: [`scripts/verify-rule-b-vectors.mjs`](../scripts/verify-rule-b-vectors.mjs) | [`scripts/test-rule-b-sdk.mjs`](../scripts/test-rule-b-sdk.mjs) | [`scripts/verify-slhdsa-wallet-sdk.mjs`](../scripts/verify-slhdsa-wallet-sdk.mjs)

---

## 1. Scope and Design Model

This specification defines everything an Ergo wallet or SDK needs to derive, display, fund, verify, import, and spend **stateless NIST FIPS 205 `SLH-DSA-SHA2-128s`** addresses using **EIP-0055 Rule B** (`ergo-pq/v1`) with **zero protocol changes today (Layer 0)** and seamless continuity into **future native opcode `0xBA` (Layer 2)**:

- **Zero leaf state:** Unlike stateful WOTS+/XMSS vaults, `SLH-DSA-SHA2-128s` is 100% stateless. Multiple devices can restore from the same mnemonic and spend without a synchronized leaf counter or one-time signature reuse hazard.
- **Zero singleton NFT and zero mandatory registers:** Pure and Hybrid stateless vaults accept concurrent third-party ERG and token deposits directly to their `94`-character Mainnet P2S address (`107 B` base resting box behind the `64 B` stub), and consolidate up to `40` UTXOs with a single `7,856 B` signature (`Mode 2`).
- **Deterministic zero-compiler reconstruction:** Wallets do not need an ErgoScript compiler. Both standalone verifier ASTs (`1,660 B` Pure, `1,799 B` Hybrid) and the `64 B` `executeFromVar[SigmaProp](7)` stub wrapper are reconstructed by fixed byte-offset splicing pinned against `ergo-6.0.8.jar`.
- **NIST Category 1 scope:** `SLH-DSA-SHA2-128s` (`n = 16`, Pure Mode, empty context `0x00 || 0x00 || msg`) is finalized NIST Category 1: breaking it must be at least as hard as AES-128 key search for classical and quantum adversaries, under NIST's cost model that caps quantum circuit depth (`MAXDEPTH`). Grover search parallelizes poorly under that cap, so Category 1 does not mean "64-bit security".
- **Mnemonic strength and the BIP39 constant salt:** the vault key is only as strong as the seed behind it. A 12-word mnemonic carries `128` bits of entropy, but BIP39 PBKDF2 uses the constant salt `"mnemonic" || passphrase`. With an empty passphrase every wallet shares the same salt, so one search over the mnemonic space tests all targets at once and the cost of hitting some target drops by the number of targets. For high-value vaults, wallets SHOULD guide users to an independent 24-word (`256`-bit) mnemonic, and SHOULD offer a unique BIP39 passphrase, which also breaks the shared salt.

---

## 2. Template Registry and Scheme 2 Dual-Address Disambiguation

Because EIP-0055 Scheme `2` (`pq/429'/account'/2'/0'/index'`) derives a raw 32-byte `SLH-DSA-SHA2-128s` public key (`PK.seed[16] || PK.root[16]`) independent of ErgoTree version, **the same Scheme `2` public key produces TWO distinct P2S addresses across Layer 0 (`ErgoTree v3` `64 B` stub) and future Layer 2 (`ErgoTree v4` `104 B` `0xBA`)**. Wallets MUST disambiguate them explicitly using `templateId` and `isStubWrapped`:

| `templateId` | Rule B `schemeId` | `ErgoTree` Version & Size | Base Resting Box | Off-Chain AST Required? | Activation Status | Wire Spend Cost (`1in/2out`, `ergo-6.0.8` / Proj.) |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| **`ergo-slhdsa-pure-v1`** | `2` (core range, draft EIP-0055; FIPS 205 primitive) | `v3` (`treeVersion = 3`), **`64 B` stub** (`94`-char Mainnet P2S) | `107 B` (fixture) | Yes (`1,660 B` deterministic from `pk` + `network`) | **Live today (zero fork)**; Mainnet PoC `#1,935,300` | `104,400` (`1.30%` of 8M, `9,724 B` wire) |
| **`ergo-slhdsa-hybrid-v1`** | `101` (Experimental) | `v3` (`treeVersion = 3`), **`64 B` stub** (`94`-char Mainnet P2S) | `107 B` (fixture) | Yes (`1,799 B` deterministic from `classicalPk`, `primaryPqPk`, `escapePqPkHash`, `network`) | **Live today (zero fork)**; Mainnet PoC `#1,937,559` | Mode `0`: `106,569` (`1.33%`, `9,919 B`); Mode `1`: `104,226` (`1.30%`, `9,898 B`) |
| **`ergo-slhdsa-native-v1`** | `2` (core range, draft EIP-0055; FIPS 205 primitive) | `v4` (`treeVersion = 4`), **`104 B` inline `0xBA`** (`SELF.id ++ outputsDigest`) | `144 B` (fixture) | **No** (inline `0xBA` opcode) | **Proposed Layer 2 soft fork (NOT active)** | `18,036` projected (`0.225%` of 8M, `~8,106 B` wire est.) |

### Mandatory Scheme 2 Disambiguation Rules
1. **Explicit `templateId` in descriptors:** Every Scheme `2` `ergo-pq-descriptor/v1` record targeting Layer 0 MUST set `isStubWrapped: true`, `verifierVarId: 7`, and `expectedErgoTreeHashHex = blake2b256(stub64Bytes)`, and SHOULD set `schemeParams.vaultType: "stateless-slhdsa-pure"` and `schemeParams.templateId: "ergo-slhdsa-pure-v1"` (importers MUST infer either field when it is omitted or `null`). A future Layer 2 Scheme `2` descriptor MUST set `isStubWrapped: false`, `verifierVarId: null`, `verifierAstBytesHex: null`, `verifierAstHashHex: null`, and `expectedErgoTreeHashHex = blake2b256(native104Bytes)`, and SHOULD set `schemeParams.templateId: "ergo-slhdsa-native-v1"`.
2. **Pre-activation Layer 2 gate:** Because inline Scheme `2` descriptors authenticate from caller-supplied `ErgoTree` bytes, wallets MUST refuse to display or fund `ergo-slhdsa-native-v1` (`ErgoTree v4` `0xBA`) addresses until Layer 2 (`0xBA`) has actually activated on the selected network. Set `nativeSlhDsaActivated` from verified activation evidence for the selected network and canonical block. Recheck that evidence after a network change or a reorganization before displaying or funding a native address.
3. **Wallet recovery scanning from mnemonic:** When recovering a Scheme `2` account from a BIP39 mnemonic, a wallet SHOULD derive `pk_i` for `index = 0..gapLimit` and scan the UTXO set for **both** `ergo-slhdsa-pure-v1` (v3 `64 B` stub) **and** (once Layer 2 activates) `ergo-slhdsa-native-v1` (v4 `104 B` inline `0xBA`). Never silently map Scheme `2` to only one template across a Layer 0 -> Layer 2 upgrade.
4. **Never allow bare `47 B` `SELF.id`-only scripts:** Wallets MUST reject any `0xBA` template that signs only `SELF.id` without binding `OUTPUTS`.

---

## 3. EIP-0055 Rule B Key Derivation and Scheme 101 Cold-Seed Isolation

### 3.1 Master Root and Hardened SLIP-0010 Hierarchy
Given the 64-byte post-PBKDF2 BIP39 seed `S` (NFKD-normalized non-empty mnemonic and passphrase; note the reference `bip39Seed` helpers reject blank mnemonics but do not validate BIP39 wordlists or checksum bits, so production wallets MUST validate both before calling `bip39Seed`):

```text
I_root      = HMAC-SHA512(key = ASCII("ergo-pq/v1"), msg = S)
root.key    = I_root[0..31]
root.chain  = I_root[32..63]

CKD_hard(parent, i):   # strictly 0 <= i <= 0x7fffffff
  I           = HMAC-SHA512(key = parent.chain, msg = 0x00 || parent.key || u32be(0x80000000 | i))
  child.key   = I[0..31]
  child.chain = I[32..63]

expand(leaf32, labelAscii, lengthBytes):
  # labelAscii MUST be non-empty printable ASCII (bytes 0x20..0x7E)
  # 1 <= lengthBytes <= 64
  return HMAC-SHA512(key = leaf32, msg = ASCII(labelAscii))[0 .. lengthBytes - 1]
```

### 3.2 Derivation Paths for Stateless SLH-DSA

| Vault Role | Seed Source | Exact Rule B Path | Expansion Call | Output Key Material |
| :--- | :--- | :--- | :--- | :--- |
| **Pure Scheme `2` (`ergo-slhdsa-pure-v1` & future `ergo-slhdsa-native-v1`)** | User mnemonic `S` | `pq/429'/account'/2'/0'/index'` | `expand(leaf, "slh-dsa-sha2-128s", 48)` | `SK.seed[0..15] \|\| SK.prf[16..31] \|\| PK.seed[32..47]` -> FIPS 205 keygen -> `pk[32]` |
| **Hybrid Scheme `101` Hot Primary PQ Key** | Hot wallet seed `S_hot` | `pq/429'/account'/101'/0'/index'` | `expand(leaf, "slh-dsa-sha2-128s", 48)` | `primaryPqPk[32]` (isolated from Scheme `2`!) |
| **Hybrid Scheme `101` Classical Key** | Hot wallet / Ledger EIP-3 key | `m/44'/429'/account'/0/index` *(hint only; see dialect note)* | Standard BIP32 `secp256k1` | `classicalPk[33]` (compressed SEC1, non-infinity) |
| **Hybrid Scheme `101` Cold Escape PQ Key** | **Separate offline cold seed `S_cold != S_hot`** | `pq/429'/account'/101'/1'/index'` | `expand(leaf, "slh-dsa-sha2-128s", 48)` | `escapeColdPk[32]` -> `escapePqPkHash = blake2b256(escapeColdPk)` committed in AST |

### 3.3 Mandatory Derivation & Custody Guards
1. **Experimental Scheme `101` `use = 1` role override:** In generic Rule B Section 2.3, `use = 1` is described as public seed/tweak material for stateful schemes (such as Schemes `1` and `3`). Experimental Scheme `101` explicitly overrides `use = 1` to derive the **secret cold-escape `SLH-DSA-SHA2-128s` key material** on an independent offline cold seed `S_cold`, keeping `use = 0` (hot primary) and `use = 1` (cold escape) domain-separated even at the path level.
2. **Independent cold seed is mandatory for Hybrid Scheme `101`:** Because Hybrid Mode `1` has no timelock delay, deriving `escapeColdPk` from the same hot seed `S_hot` reduces custody to single-seed security. In `scripts/ergo-pq-rule-b.mjs`, `verifyDescriptorImportV1` requires `escapeKeyCustody: "separate-cold-seed"`, rejects `coldSeed64 === seed64`, and runs a same-`(account, index)` negative-derivation heuristic rejecting any descriptor whose `escapePqPkHashHex` collides with the hot `seed64`'s own `use = 1` path at the same `(account, index)` (note: this heuristic catches the common same-seed error but cannot detect an escape key derived from the hot seed at a different account or index; genuine cold-seed separation remains an operational requirement). In `scripts/ergo-pq-slhdsa-wallet.mjs`, `buildStatelessSlhDsaHybridEscapeTx` requires explicit `escapeKeyCustody: "separate-cold-seed"` and rejects `escapeColdPk === primaryPqPkHex`.
3. **Hybrid custody is "either seed", not two-device:** the Mode `0` dual signature (`proveDlog(classicalPk)` and SLH-DSA) is a cryptographic defense: a break of ECDLP alone, or of SLH-DSA alone, does not authorize a spend. It is not a physical two-device defense. In the default layout, with the required public recovery material (the counterparty's public commitment / AST), either seed can authorize its respective mode: `S_hot` derives both `classicalPk` and `primaryPqPk`, so a thief holding `S_hot` (plus the escape commitment / AST) can spend through Mode `0` (unless `classicalPk` is kept on separate hardware), and a thief holding `S_cold` (plus the hot public keys / AST) can spend at once through Mode `1`, because the v1 template has no timelock. Wallets MUST NOT describe Scheme `101` as 2-of-2 custody. To raise the physical bar:
   - keep `classicalPk` on separate hardware (for example a Ledger EIP-3 key that never shares a device with the `primaryPqPk` signer);
   - protect `S_cold` with a BIP39 passphrase or SLIP-39 shares, stored apart from `S_hot`;
   - a future v2 template may add a timelocked or announce-then-cancel escape (Mode `1` usable only after a public delay during which a Mode `0` spend cancels it). The v1 templates pinned here have none.
4. **Recovery rule: the cold mnemonic alone is not a backup:** the `1,799 B` Hybrid AST commits `classicalPk` and `primaryPqPk`, which come from `S_hot`, and only the hash of `escapeColdPk`. If `S_hot` is lost, `S_cold` alone cannot rebuild the AST, so Mode `1` cannot be reached. Wallets MUST retain at least one of:
   - a **Public Recovery Card** (`ergo-pq-recovery-card/v1`): `buildScheme101RecoveryCard(descriptor)` emits only public fields (`format`, `network`, `account`, `index`, `templateId`, `p2sAddress`, `stubErgoTreeHex`, `verifierAstHashHex`, `classicalPkHex`, `primaryPqPkHex`, `escapePqPkHashHex`, `classicalDerivationPath` or `null`, and `classicalDerivationDialect` when set), and `verifyScheme101RecoveryCard(card)` rebuilds the AST and checks it against the stored AST hash and stub. The card holds no secret, so it can be printed and stored next to the cold mnemonic;
   - an AST already revealed on chain: any spend of the address carries the AST in var `7`. `recoverAstFromChain(expectedStubHex, spentInputs, { vaultKind, network })` finds the input whose var `7` hashes to the stub and returns `found: true` with the committed public keys when the AST matches the canonical template byte for byte (or `null` keys if a non-canonical AST matches the hash).
   While `S_hot` is still available, `recoverScheme101Candidates({ hotSeed64, coldSeed64 | escapePqPkHashHexByPath, network, accounts, gapLimit, dialects, changes })` rebuilds the candidate stubs for every listed account, index and classical dialect so a wallet can scan the UTXO set (note: it derives `classicalPk` from `hotSeed64`; if `classicalPk` lives on a separate hardware device with its own seed, use the Public Recovery Card above). Records carry public fields only; stubs that coincide across dialects are merged into one candidate with an `equivalentDialects` list.
5. **Classical EIP-3 dialect awareness (`#1627`):** `classicalDerivationPath` in `ergo-pq-descriptor/v1` is syntax/bounds-checked only as an **unverified recovery hint** (it is not committed inside the `1,799 B` AST; only the 33-byte `classicalPk` is). Wallets reconstructing legacy classical keys should account for Ergo's historical pre-`#1627` derivation dialect (`~0.78%` at `account = 0`, verified in `utxo-recovery-compat` and `TurnstileSeedWitnessSpec`). `deriveClassicalErgoPublicKeyHex(seed64, { dialect, account, change, index })` covers the three dialects with a zero-dependency BIP32 `secp256k1` implementation: `canonical-eip3` (current, padded hardened keys), `pre-1627-eip3` (hardened edges below the master serialize the parent key at its shortest unsigned width) and `pre-eip3-legacy` (`m` for index `0`, `m/index` otherwise; account `0`, change `0` only). All four `#1627` reference vectors and the legacy vectors are pinned in `scripts/test-rule-b-sdk.mjs`.
6. **Zero secret exposure in exports and return values:** Wallets MUST NEVER include `bip39SeedHex`, `leafHex`, `leafHexes`, `leaf`, `secretHex`, `vaultSeedHex`, `seed48`, `seed48Hex`, `skSeed`, or `skPrf` in JSON descriptors, address-batch outputs, process logs, or transaction builder return objects. Note that Node's low-level `deriveScheme*` helpers in `scripts/ergo-pq-rule-b.mjs` are explicitly documented as secret-returning key-derivation APIs for signer memory only; browser HD outputs (`docs/ergo-pq-rule-b-hd.js`), the CLI demo (`scripts/demo-rule-b-hd-slhdsa.mjs`), spend vectors (`docs/slhdsa-spend-vectors-v1.json`), and all transaction builders (`scripts/ergo-pq-slhdsa-wallet.mjs`) omit every secret key (`secretLeakCheck = CLEAN`).

---

## 4. Authenticated Descriptor Import and Zero-Compiler AST Reconstruction

### 4.1 `ergo-pq-descriptor/v1` Authentication Contract (`verifyDescriptorImportV1`)
Schema validation (`validateDescriptorSchemaV1`) checks JSON types and syntax only and **MUST NOT** be treated as authorization to display a receiving address. Before displaying any receiving address or funding any vault, a wallet MUST call `verifyDescriptorImportV1` and require **both** `authenticated === true` and `displayAddressAllowed === true`.

For each non-null `vaultNftId` and each Scheme `1` `schemeParams.flagNftId`, verify the mint on the selected network. Match the first input ID to the token ID and sum issuance across all mint outputs. Require exactly one unit. A current balance of one cannot establish this. Confirm durable recovery of the exact descriptor and keys.

Supply `options.singletonEvidence` from those wallet checks. Always include `network`, `ergoTreeHashHex` for the resting script and `backupConfirmed: true`.

| Descriptor | Additional evidence fields |
| :--- | :--- |
| Vault only | `vaultNftId`, `mintedSupply: 1` |
| Scheme `1` flag with `vaultNftId: null` | `flagNftId`, `flagMintedSupply: 1` |
| Both | Both pairs, with each ID matched to its role |

Missing or inconsistent evidence keeps the address available for recovery and sets `displayAddressAllowed` to `false`. Update receive screens to pass the evidence before enabling new deposits. Older SDKs reject this option. Never infer observations from the descriptor.

The SDK cannot check chain history or backups. Verify the selected template independently, including any required role omitted from metadata, any shared token ID and all additional singletons. Other schemes can use `flagNftId` as an extension without defining a flag role. Enforce their profile rules in the wallet.

**Hot-wallet import (never load `coldSeed64` onto the hot device!):**

```js
// Run on the hot wallet: pin the escape key hash exported from the cold device
const res = verifyDescriptorImportV1(descriptor, {
  expectedNetwork: walletSelectedNetwork, // "mainnet" | "testnet"
  seed64: hotSeed64Bytes,                 // verifies primary PQ key + blocks single-seed escape collision
  expectedClassicalPkHex,                 // required for Scheme 101 full authentication
  expectedEscapePqPkHashHex,              // out-of-band hash received from the independent cold device
});
if (!res.authenticated || !res.displayAddressAllowed) {
  throw new Error("Refuse to display address: descriptor is not wallet-authenticated");
}
```

**Independent cold-device verification (run offline on the cold / air-gapped device only):**

```js
// Run strictly offline on the cold escape device to confirm descriptor.schemeParams.escapePqPkHashHex
const coldCheck = verifyDescriptorImportV1(descriptor, {
  expectedNetwork: walletSelectedNetwork,
  coldSeed64: coldSeed64Bytes,            // independent cold seed; never co-located with hotSeed64
  expectedClassicalPkHex,
  expectedVerifierAstHashHex,
});
```

- On the hot wallet, `verifyDescriptorImportV1` rejects if `descriptor.schemeParams.escapePqPkHashHex` matches `deriveScheme101SlhDsaColdEscape(seed64, account, index)` (catching single-seed Hybrid custody even without `coldSeed64`).
- On the cold device, `verifyDescriptorImportV1` derives `escapeColdPk` at `pq/429'/account'/101'/1'/index'`, verifies `blake2b256(escapeColdPk) === descriptor.schemeParams.escapePqPkHashHex` and `escapeColdPk !== descriptor.expectedPublicKeyHex`, and reports `coldSeedVerified: true`.
- When rebuilding a Hybrid descriptor, pass the matching candidate's `classicalDerivationPath` to `buildStatelessSlhDsaHybridStubDescriptor`. For the first pre-EIP-3 key this is `"m"`. Omitting the path records the EIP-3 default. Compare the independently derived compressed public key with `classicalPkHex` before using the hint.
- When authenticating without `seed64`, the wallet MUST supply an independently trusted `expectedErgoTreeHashHex` (or `expectedVerifierAstHashHex` / `expectedVerifierAstBytesHex`) obtained from the originating signer/device.

### 4.2 Zero-Compiler Byte-Splice Offsets and `64 B` Stub Reconstruction
The frozen standalone verifier AST templates in `StatelessSlhDsaVaults.scala` and `scripts/ergo-pq-rule-b.mjs` are byte-identical to `ergo-6.0.8.jar` (`10/10` random-key parity + `6/6` pinned Mainnet/Testnet vectors):

| Template | Standalone AST Size | Byte-Splice Offsets | `64 B` Stub Formula (`executeFromVar[SigmaProp](7)`) |
| :--- | ---: | :--- | :--- |
| **`ergo-slhdsa-pure-v1`** (Scheme `2`) | **`1,660 B`** | `primaryPqPk[32]` at offset **`61`**; full `33 B` domain `"ergo-slhdsa-pure-vault/v1/mainnet"` at **`554`** (`7 B` `"mainnet"`/`"testnet"` suffix at **`580`**) | `1b 3e 02 0e 20 <blake2b256(ast)[32]> 01 00 d8 01 d6 01 e3 07 0e 95 ed e6 72 01 93 cb e4 72 01 73 00 d4 08 07 d1 73 01` (`64 B`, `treeVersion = 3`, size flag + constant segregation) |
| **`ergo-slhdsa-hybrid-v1`** (Scheme `101`) | **`1,799 B`** | `classicalPk[33]` at **`21`**; `escapePqPkHash[32]` at **`454`**; `primaryPqPk[32]` at **`506`**; full `35 B` domain `"ergo-slhdsa-hybrid-vault/v1/mainnet"` at **`679`** (`7 B` `"mainnet"`/`"testnet"` suffix at **`707`**) | Identical `64 B` wrapper with `blake2b256(hybridAst1799)` at bytes `5..36`. |

---

## 5. Wire ABI: `txDigest`, Modes 0/1/2/3, and Consensus Box Serialization

### 5.1 Canonical `txDigest` Signed by `SLH-DSA-SHA2-128s`
Both `StatelessSlhDsaPureVault` and `StatelessSlhDsaHybridVault` sign the exact 32-byte `txDigest` (`StatelessSlhDsaVaults.computeTxDigest` / `computeStatelessSlhDsaTxDigest` in `scripts/ergo-pq-slhdsa-wallet.mjs`):

```text
acc0 = Blake2b256(
         ASCII(vaultDomainTag)     # "ergo-slhdsa-pure-vault/v1/{mainnet|testnet}"
                                   # or "ergo-slhdsa-hybrid-vault/v1/{mainnet|testnet}"
      || u8(mode)                  # 0 = primary spend, 1 = hybrid cold escape
      || SELF.id[32]               # 32-byte input box ID of the signing input
      || SELF.propositionBytes     # 64-byte stub ErgoTree (or inline ErgoTree)
      || u32be(INPUTS.size)
      || u32be(CONTEXT.dataInputs.size)
      || u32be(OUTPUTS.size)
       )
for b in INPUTS:             acc = Blake2b256(acc || b.id[32])
for b in CONTEXT.dataInputs: acc = Blake2b256(acc || b.id[32])
for b in OUTPUTS:            acc = Blake2b256(acc || b.bytesWithoutRef)
txDigest = acc               # 32 bytes, signed with FIPS 205 Pure Mode (0x00 || 0x00 || txDigest)
```

Pass the 32-byte `txDigest` and an empty context to the external pure `SLH-DSA-SHA2-128s` API. It adds the two zero bytes internally. Do not prepend them or select `HashSLH-DSA`. [FIPS 205 Section 10.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf) requires an approved application hash to retain the stated security strength. `Blake2b256` does not appear on [NIST's approved hash list](https://csrc.nist.gov/projects/hash-functions). A valid signature alone does not establish FIPS approval of the transaction digest or the wallet.

### 5.2 Consensus Box Serialization Rules (`bytesWithoutRef`, `box.id`, and `> 2^53` Precision)
Wallet builders MUST NOT use wallet-level dust validators (such as a `>= 1,000,000` nanoERG check) inside `bytesWithoutRef` serialization, because a transaction may include valid sub-0.001 ERG outputs:
- **`bytesWithoutRef` (`serializeBoxCandidateBytesWithoutRefForDigest`):** `vlq(u64(value)) || ergoTreeBytes || vlq(u32(creationHeight)) || u8(tokens.length) || concat(tokenId[32] || vlq(u64(amount))) || u8(regs.length) || concat(serializedReg_R4 .. serializedReg_Rk)` (dense registers starting at `R4`; empty or non-even register hex such as `R4: ""` MUST be rejected).
- **`ErgoBox.id` (`computeErgoBoxIdHex`):** `Blake2b256(bytesWithoutRef || transactionId[32] || vlq(u16(index)))`. **Critical encoding note:** `index` is VLQ-encoded (`putUShort` in SigmaState), NOT 2-byte big-endian `u16be` (`index = 0` is 1 byte `0x00`, `index = 128` is 2 bytes `0x80 0x01`; cross-verified against Scala `ErgoBox.id` in `docs/slhdsa-spend-vectors-v1.json` and `verify-slhdsa-wallet-sdk.mjs`).
- **`64`-bit amount precision (`> 2^53 - 1`):** JavaScript `Number` silently loses precision above `Number.MAX_SAFE_INTEGER` (`9,007,199,254,740,991` ~= `9.0M ERG` or large-supply tokens). `scripts/ergo-pq-slhdsa-wallet.mjs` accepts `bigint | safe integer | decimal string` inputs (a string without leading zeros, which a node refuses), always computes digests and box sizes in exact `BigInt`, emits EIP-12 decimal strings in `buildStatelessSlhDsaHybridMode0Tx`, and in Node-tx builders supports `amountFormat: "string"` while throwing `RangeError` if `amountFormat: "number"` receives any value `> 2^53 - 1`.
- **Fail-closed builder safety defaults (`ergo-pq-slhdsa-wallet.mjs`):** All spend builders:
  - recompute the consensus `ErgoBox.id` of every vault input (and perform a byte-level `ErgoBox.id` check on every full dataInput box) from its fields, `transactionId` and `index`, and refuse any box whose supplied `boxId` does not match. An indexer that drops a token or alters a value or register on a pinned vault input while keeping the real `boxId` is rejected before signing, because the signed `txDigest` and the conservation checks would otherwise use the wrong box. `transactionId` and `index` are therefore required on every input box;
  - enforce exact ERG and token conservation across `vaultInputs -> outputs` (requiring explicit `allowTokenBurn: [tokenId]` opt-in to burn any token);
  - refuse what makes a node refuse the whole transaction: an output script without a valid header and size, a register which is not one canonical Sigma constant, more than `32,767` inputs, data inputs or outputs, the same data input twice, a height above `2^31 - 1`, and a total of nanoERG or of one token above `2^63 - 1`. They also refuse a transaction above the `98,304 B` which a node takes by default, and count `56 B` for each Schnorr proof which another signer still adds. A register of a **spent** box is only hashed into its `boxId`, so a deposit with a register of an unknown type can still be spent;
  - require a canonical token-free miner fee output (`>= 1,000,000` nanoERG) and cap the total miner fee at `maxFeeNano` (default `DEFAULT_MAX_FEE_NANO = 100,000,000`, `0.1 ERG`); a higher fee needs an explicit `maxFeeNano` or `allowHighFee: true`, so a change-output bug cannot silently pay the vault to a miner;
  - enforce monotonic output `creationHeight` (`maxInputCreationHeight <= out.creationHeight <= height`);
  - enforce the `ergo#2251` `<= 858 B` own-stub box cap (`maxOwnStubOutputBytes: 858` default; the option must be a safe integer `>= 1`, overriding above `858` requires explicit `allowOversizedStub: true` opt-in while still remaining capped at Ergo's consensus `4,096 B` `MaxBoxSize`, and strict Sigma register parsing including consensus `CAND`/`COR`/`CTHRESHOLD` bounds is verified in `verify-slhdsa-wallet-sdk.mjs`);
  - accept `minAnchorRemainingBlocks` for Mode `2` batches and refuse an anchor with fewer blocks left before the `1,051,200` expiry (`RECOMMENDED_ANCHOR_AGE_MARGIN_BLOCKS = 720`, about one day); results report `anchorRemainingBlocks`;
  - verify every SLH-DSA signature against the public key before releasing it (`signSlhDsaSha2_128s` defaults to `verifySelf: true`; see Section 7, item 7).

### 5.3 Exact `ContextExtension` Layout by Mode

All extension values are canonical Sigma `ValueSerializer`-encoded constants (`SByte`: `0x02 || byte`; `Coll[Byte]`: `0x0e || vlq(len) || bytes`, e.g., `0e b0 3d` for a `7,856 B` signature):

| Mode | Applies To | Input Position | `ContextExtension` Vars Required | `proofBytes` (Schnorr) | Key On-Chain Invariants |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **`0`** | Pure (`2`) & Hybrid (`101`) Primary Spend | Anchor input (`INPUTS(0)` in batches, or solo) | `0 -> SByte(0)`<br>`1 -> Coll[Byte](sig[7856])`<br>`7 -> Coll[Byte](ast)` *(stub only)* | Pure: **`0 B` (`""`)**<br>Hybrid: **`56 B` Schnorr** (`classicalPk`) | Verifies `SLH-DSA-SHA2-128s(primaryPqPk, txDigest, sig)` (`digestMode = 0`). Hybrid also requires `proveDlog(classicalPk)`. |
| **`1`** | Hybrid (`101`) Cold Escape | Anchor input (`INPUTS(0)` in batches, or solo) | `0 -> SByte(1)`<br>`1 -> Coll[Byte](coldSig[7856])`<br>`2 -> Coll[Byte](escapeColdPk[32])`<br>`7 -> Coll[Byte](ast)` *(stub only)* | **`0 B` (`""`)** | Verifies `blake2b256(escapeColdPk) == escapePqPkHash && SLH-DSA-SHA2-128s(escapeColdPk, txDigest, coldSig)` (`digestMode = 1`). No timelock; sweep all remaining UTXOs at this address. |
| **`2`** | Pure (`2`) & Hybrid (`101`) Multi-UTXO Batch | Secondary inputs `i >= 1` sharing `propositionBytes` | `0 -> SByte(2)`<br>`7 -> Coll[Byte](ast)` *(stub only)* | **`0 B` (`""`)** | Mode 2 checks `INPUTS(0).id != SELF.id`, `INPUTS(0).propositionBytes == SELF.propositionBytes`, and `INPUTS(0)` NOT expired (`HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200`); because `INPUTS(0)` runs the identical script, `INPUTS(0)` must itself pass Mode `0` or Mode `1` (`digestMode` `0` or `1`, covering all `INPUTS`). Up to **`40` UTXOs** fit in one `< 98,304 B` relayable tx (`76,065 B`, cost `335,146`). |
| **`3`** | Pure (`2`) & Hybrid (`101`) Solo 3-Year Rent Refresh | Solo input only (`INPUTS.size == 1`) | `0 -> SByte(3)`<br>`7 -> Coll[Byte](ast)` *(stub only)* | **`0 B` (`""`)** | `INPUTS.size == 1`, `OUTPUTS.size <= 2`, age `>= 788,400`, `succ.propositionBytes == SELF.propositionBytes`, `succ.tokens == SELF.tokens`, `succ.creationInfo._1 >= HEIGHT - 5`, `succ.value in [max(2,000,000, SELF.value - 2,000,000), SELF.value]`, `succ.R4[Int].isEmpty` (blocks `R4..R9` stuffing), `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1`, optional `OUTPUTS(1)` canonical miner fee (`tokens.size == 0`). On chain the fee is bounded only by `succ.value >= SELF.value - 2,000,000` (`<= 0.002 ERG`); the reference builder further restricts it to `0` or `1,000,000..2,000,000` nanoERG as policy. An input box carrying third-party `R4..R9` is accepted and its successor is emitted with empty registers. Permissionless once the refresher holds the AST bytes. |

---

## 6. Hybrid Mode 0 Co-Signing Boundary (EIP-12 / Fleet SDK / Ergo Node)

Hybrid Mode `0` requires **two distinct proofs** on `INPUTS(0)`:
1. The `7,856 B` FIPS 205 `SLH-DSA-SHA2-128s` signature inside `inputs[0].extension["1"]` on an unsigned EIP-12 transaction (which becomes `inputs[0].spendingProof.extension["1"]` in the signed Ergo Node transaction JSON), alongside `extension["0"] = "0200"` and `extension["7"] = ast`.
2. The `56 B` classical `secp256k1` Schnorr proof inside `inputs[0].spendingProof.proofBytes` over Ergo's `ErgoLikeTransaction.bytesToSign`.

**CRITICAL ORDERING RULE:** Ergo's `bytesToSign` **serializes every input's `ContextExtension` map**. Therefore, wallets MUST execute Hybrid Mode `0` signing in this exact order:
1. Build the complete unsigned EIP-12 transaction (full input boxes with `transactionId`, `index`, decimal-string `value` and `assets`, `ergoTree`, `creationHeight`, `additionalRegisters`, plus populated `inputs[0].extension` (`0`, `1`, `7`) and any Mode `2` secondary `inputs[i].extension` (`0`, `7`)) **FIRST** using `buildStatelessSlhDsaHybridMode0Tx` in `scripts/ergo-pq-slhdsa-wallet.mjs`.
2. Hand that complete `unsignedTx` (with populated `inputs[i].extension` maps intact!) to the classical signer:
   - **Browser dApp (EIP-12 / Nautilus):** Call `ergo.sign_tx(unsignedTx)` and assert the wallet preserves `inputs[i].extension` verbatim into `signedTx.inputs[i].spendingProof.extension` before signing `bytesToSign` (if a connector strips `extension`, fail closed and refuse to broadcast).
   - **Fleet SDK / `sigma-rust` / Ergo Node (`/wallet/transaction/sign`):** Supply the full unsigned inputs and their `ContextExtension` maps before invoking the prover.
   - **Third-Party Prover Verification Status (Empirically Verified vs. Open):**
     - **`@fleet-sdk/core@0.6.4` (`TransactionBuilder`, local probe):** Verified (`PASS`): passing EIP-12 inputs with `extension` (`0`, `1`, `7`) preserves `extension` verbatim into `.build().toEIP12Object()`.
     - **Unmodified upstream `sigma-rust` (`develop@e8689340`, `ergo-lib` Cargo `0.29.0` pre-release above `0.28.0` tag):** Verified (`PASS`) on both 1-input Hybrid Mode `0` and 2-input Hybrid Mode `0` + Mode `2` batches produced by `buildStatelessSlhDsaHybridMode0Tx`: `Wallet::sign_transaction` reduces the `64 B` `treeVersion = 3` (`0x1b`) stub + `1,799 B` Hybrid AST inside `executeFromVar(7)` to `ProveDlog(classicalPk)`, emits a `56 B` Schnorr `proofBytes`, rejects 1-bit tampered SLH-DSA signatures (`ProverError::ReducedToFalseWithDiag`), and the resulting signed transactions verify **100% verbatim in Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, zero Scala re-signing, identical `tx.id`)** via the committed bundle [`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json`](upstream-sigma-rust-hybrid-cosign-bundle-v1.json) (replayed in `StatelessSlhDsaVaultSpec` Test 6 and CI). (On Windows native Rust, use `--release` to avoid the 1 MiB `dev` stack overflow `-1073741571 / 0xc00000fd`.)
     - **Legacy `ergo-lib-wasm-nodejs@0.28.0` (Pre-v6 Version-Floor Trap, local probe):** Verified **INCOMPATIBLE**: fails immediately with `ErgoTree root expr parsing (deserialization) error: NonConsumedBytes` on `treeVersion = 3` (`0x1b`) stubs. Browser wallets MUST upgrade to a Sigma v6 (`develop@e8689340` / future `0.29+`) build before enabling Hybrid Mode `0` co-signing. Live Nautilus / Satergo browser-UI end-to-end signing remains open for wallet maintainers (reproducible via `sbt --error "run verify-js-slhdsa-tx <bundle.json>"` with `coSignClassicalInput0: false`).
3. **Check the co-signed envelope before broadcast:** `assertEip12CosignExtensionParity(unsignedTx, signedTx)` throws unless the signer kept the same input order and box IDs, the exact same set of `ContextExtension` keys and byte-identical values on every input (no key stripped, altered or added; JavaScript plain objects compare integer keys `0..127` in canonical numeric order, while raw wire key order is checked at the serializer boundary), the same dataInputs and byte-identical outputs. Where a single signing device produces multiple signature methods for one transaction, it SHOULD deliver all requested signatures atomically or fail with none (while preserving Mode `0`'s mandatory order: populate the PQ `ContextExtension` before computing the classical `bytesToSign` signature), and wallet software SHOULD reject partial signer responses. `verifyStatelessSlhDsaTx({ signedTx, inputBoxes, dataInputBoxes, height, vaultKind, network })` takes the JSON form of an Ergo node (every input with `spendingProof.proofBytes` and `spendingProof.extension`, `dataInputs` as `{ boxId }` objects, every output with `ergoTree`, `assets` and `additionalRegisters`) and the input order of the builders (the vault inputs first, then external inputs). It replays the vault rules offline and returns `{ ok, mode, txDigestHex, anchorRemainingBlocks, sizeBytes, requiresSchnorrCoSign, warnings, reason, ... }` without throwing: consensus box IDs, canonical AST and stub, mode layout, no claim of storage rent (variable `127` without a proof) on any input, this variable on at most one input, Mode `2` anchor expiry, ERG conservation, `txDigest`, the SLH-DSA signature, the Mode `1` escape hash, the Mode `3` successor rules and the default `98,304 B` limit of a node. A `warnings` entry names each output whose script it can not read (neither a public key, nor the miner fee, nor this vault): ask a node about it. Other entries name a token burn, a miner fee above `0.1 ERG`, or one below the `0.001 ERG` which nodes ask for by default. A register of an output or a context variable of a type which the library does not read (such as `Option`, `String`, `Box` or `UnsignedBigInt`) is refused. It does not verify the scripts and proofs of external inputs, the cost of the scripts, the rules for the re-emission tokens of mainnet (EIP-27), nor the classical Schnorr proof (`classicalSchnorrVerified: false`); for Hybrid Mode `0` it only checks that a `56 B` `proofBytes` is present, so a node or `SigmaPropVerifier` remains the final check.
4. **Layer 1 Armed Interaction Rule:** If Layer 1 ever enters `ARMED_ENFORCING`, Hybrid Mode `0` reduces to `ProveDlog(classicalPk)` and triggers Layer 1 shadowing ([PQ-MIGRATION-ARCHITECTURE.md Section 4](PQ-MIGRATION-ARCHITECTURE.md#4-layer-1-reduced-sigmaboolean-shadowing-matrix-executable-reference)). Wallets MUST automatically guide Hybrid holders to spend via **Mode `1` Cold Escape** (`TrueProp`, `0 B` Schnorr, zero DLog shadowing) unless `classicalPk` was timely enrolled in `0x01` prior to `H_cutoff`.

---

## 7. Mandatory Operational Safety Rules

1. **`M1` Transaction ID & Witness ID Malleability on Non-Schnorr Spends (3 Verified Vectors + `proofBytes`):**
   - Whenever no input carries a classical Schnorr proof covering `bytesToSign` (Pure Mode `0`, Hybrid Mode `1`, Mode `3`, and Mode `2` batches anchored by Pure Mode `0` or Hybrid Mode `1`), unmodified `ergo-6.0.8.jar` (`m1-three-vectors-608.log`, `28/28` checks, SHA-256 `1541ed53...`) proves **three distinct `tx.id`-mutating vectors** that keep the transaction valid without altering inputs or outputs: (a) appending an unused `ContextExtension` key (such as `var(99)`), (b) reordering the existing keys (`0, 1, 7` has `6` valid permutations yielding `6` distinct `tx.id`s because `ContextExtension.scala` preserves wire order on maps with `<= 4` entries), and (c) re-encoding the `7,856 B` signature byte array as a `15,716 B` `ConcreteCollection`. Additionally, appending arbitrary junk bytes to `spendingProof.proofBytes` on a `TrueProp` spend keeps `tx.id` unchanged while mutating `witnessSerializedId` and the block transactions root.
   - **Wallet requirement:** NEVER pre-sign or broadcast an unconfirmed child transaction referencing a pending non-Schnorr `tx.id`. Wait for confirmation (`>= 1` block; higher for large value) and match mined outputs by `(propositionBytes, value, assets, registers)` if `tx.id` mutates in the mempool. Note also a conditional threat-model boundary on Hybrid Mode `0`: while `proveDlog(classicalPk)` binds `ContextExtension` through `bytesToSign` today, if `classicalPk` were compromised an adversary still could not redirect outputs (bound by `txDigest` under `SLH-DSA`), but could mutate an unread `ContextExtension` key and re-sign `proveDlog` to re-enable `M1` `tx.id` malleability. (Note: the proposed Layer 2 Option C `ProveSlhDsa(pk)` expression opcode `0xBB` in `spendingProof.proof`, with its proposed `blake2b256(messageToSign)` digest, non-empty FIPS 205 context and canonical-proof rules (exact proof-byte lengths with zero trailing bytes on `0xBB`, empty proof on `v4+` `TrueProp` inputs), is designed to close the three demonstrated `tx.id` vectors and the `proofBytes` vector for spends that adopt those rules. Existing non-Schnorr outputs do not automatically inherit this protection, and the `118/118` `ergo-6.0.8.jar` replay establishes only legacy soft-fork carriage and the `SigmaProp`-constant `MatchError` constraint, not native enforcement.)
2. **`ergo#2251` Multi-Token Box-Size Splitting on `64 B` Stubs:**
   - On `ergo-6.0.8.jar`, `ErgoInterpreter.checkExpiredBox` overflows signed 32-bit `Int` above `floor(2,147,483,647 / storageFeeFactor)` bytes (`1,717 B` exact at default `1,250,000`; `858 B` exact at governance ceiling `2,500,000`).
   - **Fixture-specific examples on `64 B` Pure stubs (`StatelessSlhDsaVaultSpec` Test 5, `10 ERG`, `h = 2,000,000`, `index = 0`, `107 B` 0-token base):**
     - At `1,250,000` (`1,717 B` cap): `<= 48` 1-byte-VLQ NFTs (`1,691 B`) or `<= 47` 2-byte-VLQ tokens (`1,705 B`).
     - At governance ceiling `2,500,000` (`858 B` cap): `<= 22` 2-byte-VLQ tokens (`855 B`).
   - **Wallet requirement:** Because larger VLQ values, heights, or output indices increase box size, wallets MUST measure the actual full serialized output box bytes and split multi-token deposits/change to `64 B` stub addresses so every single output stays at or below **`858 B`** (enforced by the SDK's single-output default `maxOwnStubOutputBytes: 858` in `scripts/ergo-pq-slhdsa-wallet.mjs`) until `ergo#2251` is patched in Ergo node; for durable boxes created below height `2^21 = 2,097,152` that expect `+1 B` VLQ height growth on recreation across `2^21` under a doubled `2,500,000` ceiling factor, keep the initial box at or below **`857 B`** (see the Maintainer Decision Guide Appendix).
3. **Mode 2 Batch Input Ordering:** Always place the **youngest** vault UTXO at `INPUTS(0)` (strictly `HEIGHT - creationHeight < 1,051,200`) and keep total serialized transaction size comfortably below Ergo's `98,304 B` P2P relay limit (`<= 40` UTXOs for Pure `64 B` stubs). The delegation age guard only makes Follower inputs reject an expired `INPUTS(0)` Leader; it does not stop a direct `var(127)` storage-rent claim on any box aged `>= 1,051,200` blocks, which takes an underfunded box (`value <= storageFeeFactor * serializedBoxBytes`) in full. Durable stateful or PQ boxes MUST hold `value >= F*s0 + F*s1 + m*s2` nanoERG (two ceiling rent cycles at `F = 2,500,000` on actual successor sizes `s0`, `s1` plus the final dust floor `m*s2` with `m = minValuePerByte`, and each intermediate output meeting `m*s1`; at `m = 360`, this requires e.g. `>= 537,538,880` nanoERG for a `107 B` stub created below height `2^21` (where `s1 = s2 = s0 + 1`), or `>= 540,038,880` for the same template created at or above `2^21` (`108 B`, `s0 = s1 = s2`); see the Maintainer Decision Guide Appendix) or be refreshed well before `1,051,200` blocks (rule 5).
4. **Fee scaling:** a vault spend is about `9.7-9.9 KB` (Mode `0`/`1`) and `13-76 KB` for Mode `2` batches, far above an ordinary transfer, so a flat `0.001 ERG` fee is often too low for node and miner fee-per-byte policies. `estimateStatelessSlhDsaFee({ vaultKind, mode, inputCount, outputCount, dataInputCount, extraBytes, feePerByteNano, minFeeNano })` returns `estimatedTxBytes`, a `recommendedFeeNano` (bigint; default `150` nanoERG per byte, never below `minFeeNano`) and `exceedsRelayCap` against the `98,304 B` relay limit. It is anchored on the measured `9,724 B` Pure Mode `0` spend (`1,458,600` nanoERG at the default rate) and covers every Scala wire vector when dataInputs and token or register bytes are passed. Express a Mode `2` batch as `inputCount > 1` on a Mode `0`/`1` anchor. For Mode `3` the estimate is clamped to the on-chain `0.002 ERG` bound. Builders cap the paid fee at `maxFeeNano` (default `0.1 ERG`).
5. **Mode 3 dust and rent economics:** Mode `3` requires `succ.value >= max(2,000,000, SELF.value - 2,000,000)`, so the refresh fee is at most `0.002 ERG` and never takes the successor below `0.002 ERG`. A box that reaches the `1,051,200`-block storage period without a spend or refresh can be claimed by a miner for storage rent: about `0.134 ERG` for the `107 B` base box (`107 B x 1,250,000` nanoERG per byte at the default factor; more with tokens or higher governance factors). Mode `3` refresh requires a box age of at least `788,400` blocks. The input must also cover the `2,000,000` nanoERG successor floor and the selected fee. The reference builder accepts a zero fee or a fee from `1,000,000` to `2,000,000` nanoERG. Statutory rent starts at age `1,051,200` blocks. Let `R = storageFeeFactor * serializedBoxBytes` in nanoERG. For `value <= R`, the statutory rent rule requires no replacement box. For `value > R`, it requires a valid successor at the current height with at least `value - R` nanoERG and all registers except `R0` and `R3` preserved.

   | Box value | Mode `3` refresh | Wallet action |
   | :--- | :--- | :--- |
   | `< 0.002 ERG` | Impossible (below the successor floor) | Consolidate through Mode `0`/`2`; refuse such deposits to vault addresses |
   | `0.002` to `< 0.003 ERG` | Only a zero fee meets the reference builder's fee and successor conditions. Check relay policy separately | Consolidate through Mode `0`/`2` |
   | `3,000,000 nanoERG <= value <= R` | Refreshable with a `1,000,000` nanoERG fee when eligible. At expiry, rent may consume the entire value | Roll over or refresh well before expiry |
   | `value >= 3,000,000 nanoERG` and `value > R` | Refreshable when eligible. A statutory rent spend must recreate the box under the same script | Roll over or refresh before expiry anyway |

   Notes:
   - **Miner incentive asymmetry:** a miner earns at most `0.002 ERG` for including a Mode `3` refresh but about `0.134 ERG` (or the whole small box) by waiting and claiming rent. A miner may therefore leave refreshes of near-expiry boxes unmined. Do not rely on a last-minute Mode `3` refresh.
   - **5-block window:** the successor must satisfy `succ.creationHeight >= HEIGHT - 5`. Build the refresh at the current height; if it is not mined within about 5 blocks, rebuild it at the new height (no signature is involved, so rebuilding is free).
   - **Proactive rollover:** owners SHOULD move long-lived boxes with a Mode `0` spend (or a Mode `2` batch) before age `788,400`, when Mode `3` becomes available to anyone. This avoids the front-run race below, the rent asymmetry above and the fee cap of Mode `3`. Wallets SHOULD enforce a practical minimum deposit of **`>= 0.01 ERG`** for long-lived vault UTXOs.
   - **Mature-box front-run:** once a box reaches age `>= 788,400` blocks, any third party holding the AST bytes can broadcast a permissionless Mode `3` refresh that races an owner's Mode `0`/`1` spend (one-shot griefing; funds remain under the same vault script and can be spent from the refreshed box).
6. **Mode 2 batches cover one address only on the `64 B` stub (cross-address HD batching via `W_v2`):** a Mode `2` input on `ergo-slhdsa-pure-v1` delegates to `INPUTS(0)` and requires `INPUTS(0).propositionBytes == SELF.propositionBytes`. Consequences:
   - `INPUTS(0)` MUST be a box of the same vault address, signed in Mode `0` (or Mode `1`). A wallet MUST NOT place a fee-paying or foreign input at index `0` of a batch.
   - On the `64 B` stub alone, one `7,856 B` signature consolidates UTXOs of a single address; distinct HD addresses need separate Mode `0` signatures (`~10` addresses per `96 KiB` tx). For multi-address HD wallets needing single-signature cross-address sweeping, [`ZeroForkPqShortcuts.scala`](../src/main/scala/ergo/quantum/ZeroForkPqShortcuts.scala) (`W_v2` / `W_pure`, offline-tested on `ergo-6.0.8.jar` and unmodified `sigma-rust@e8689340`: `21/21` matching verdicts including native Arm re-sign, extending the earlier `14`+`1`+`1` default-filler probe, unaudited) verifies one hoisted Variant B/C `SLH-DSA` signature across up to **`260` HD addresses** under the `1,000,000` portable cost limit (`39,202 B`, cost `998,409`) or **`783` addresses** under `96 KiB` / `4,900,000` Mainnet `maxTransactionCost` (`98,301 B`, cost `2,843,389`). **Privacy note:** `W_v2` addresses are unlinkable at rest; a joint cross-address sweep links all spent inputs on chain in that transaction.
   - **Cross-runtime `DeserializeContext` rule (`sigma-rust@e8689340` vs `sigma-state`):** Upstream `sigma-rust@e8689340` (`ergotree-ir/src/mir/expr.rs:408-425`) eagerly substitutes every `DeserializeContext` node before branch evaluation (`ExtensionKeyNotFound(7)` when `var(7)` is omitted), whereas `sigma-state` (`6.0.3`/`6.0.7`) evaluates lazily. Any zero-fork P2MR or delegation contract using `executeFromVar[SigmaProp](7)` on a secondary branch MUST include the 3-byte `sigmaProp(false)` filler expression `var(7) = d10100` (which evaluates to `FalseProp`) by default to guarantee portability across `sigma-state` and `sigma-rust`.
   - **`W_v2` Mode 10 (classical leaf) pre-disclosure salt custody & fresh-root rollover rule (`ZeroForkPqShortcuts.scala`):** Mode `10` is the **classical** (peacetime Schnorr) spending leaf, which reveals `(C_i, s_C)` and `L_Q` on chain. Before spending, wallets MUST derive the `32 B` salt `s_C` strictly inside the signing boundary and MUST NOT export `s_C` to watch-only hosts, payment gateways, or untrusted backups (export precomputed `merkleRoot` P2S addresses only). After any Mode `10` spend, wallets MUST unconditionally send every kept change output and future deposit to a **fresh root** with fresh, independent `s_C` and `s_Q` (never return funds to the spent root or reuse `(C_i, s_C)`), preventing a quantum adversary who recovers the exposed EC key from spending future boxes under that leaf and avoiding `L_Q` address linkability.
7. **Fault attacks and self-verification:** SLH-DSA reuses hypertree subtrees across signatures. A single induced fault while a signer computes a subtree can release a signature that exposes one-time key material and lets an attacker graft forged signatures onto that subtree. `signSlhDsaSha2_128s` verifies every signature against the public key before returning it (`verifySelf: true` by default) and throws on mismatch; never disable it in production. Hardware signers SHOULD verify before release as well, and SHOULD either recompute each subtree root (or the whole signature) and compare, or protect any cached subtree data with a MAC, so a faulted or tampered intermediate is detected before a signature leaves the device.
8. **Post-Escape Full Sweep (Hybrid Mode `1`):** Once a Hybrid Mode `1` spend reveals `escapeColdPk` on chain, wallets SHOULD sweep all remaining UTXOs at that Hybrid address in the same Mode `2` batch (or immediately afterward) and retire that address. Stop issuing the retired address but keep watching its script for late deposits. If a reorganization removes the sweep or a new box arrives, reopen reconciliation for the affected boxes and assets. Count each box once on the selected chain.
9. **Never wrap PQ vaults in 192-bit `Pay2SHAddress`:** Ergo's `Pay2SHAddress` truncates the script hash to 24 bytes (192 bits), giving only `~2^64` BHT quantum collision security. Wallets MUST always encode PQ vaults as full `P2S` addresses (`64 B` stub, `W_v2`, or future `104 B` `0xBA`), never `P2SH` (also flagged by `scripts/ergo-pq-readiness-scorecard.mjs`).
10. **Signer Compute & Air-Gapped EIP-19 QR Budgets:** The reference single-pass FIPS 205 `SLH-DSA-SHA2-128s` workload in `verify-slhdsa-wallet-sdk.mjs` performs **`292,352` SHA-256 compressions** for keygen and **`2,218,488` SHA-256 compressions** for core signing (matching the SDK output bytes identically and also enforcing the FIPS 205 `W(C) = 45 + 15 * (floor(C/16) + floor(C/256))` `mod 15` verification invariant across `10/10` oracle checks). Under Ergo's EIP-19 animated QR cold-wallet framing (`ergo-wallet-app@730ee70`), a single `9,724 B` Pure spend spans **`7` normal-density or `36` low-resolution QR frames**; cold signers moving multi-UTXO batches SHOULD support file, USB, or NFC transport alongside QR.

---

## 8. Hardware Wallet (Ledger) Integration Boundary

- **Rule B Derivation API (`ledger-secure-sdk`):** `include/os_seed.h` declares `os_perso_derive_node_with_seed_key` / `os_derive_bip32_with_seed_no_throw` supporting `HDW_ED25519_SLIP10` (`1`) with custom seed key `"ergo-pq/v1"`.
- **Open Physical Verification Gate:** Before shipping Ledger support, maintainers MUST run an on-device Bolos smoke test confirming app-manifest path whitelisting for `429'` under custom seed key `"ergo-pq/v1"` and verify that on-device signing or APDU streaming handles `7,856 B` `SLH-DSA-SHA2-128s` signatures within Ledger RAM/stack limits (streaming `FORS` + `7` `XMSS` hypertree layers sequentially).
- **Layer 1 `0x01` Enrollment Display Gate:** Layer 1 Rev 5 Section 3.3 requires physical Ledger verification of the displayed canonical `ERGO_L1_ENROLL01_V1` P2S sentinel address and box value before enabling hardware-wallet peacetime enrollment.

### 8.1 Hardware-Wallet (`<= 4 KB` RAM) `Split-R*` Host/Device Protocol

`Split-R*` moves the `WOTS+C` rejection-sampling grind of the zero-fork `W_1shot-C` / `W_Kshot-C` leaves (`ZeroForkWave5Breakthroughs.scala`, **offline-tested, unaudited**) from a constrained signer to the untrusted host. On-chain bytes are unchanged: the device still emits the exact `528 B` signature, so no contract or consensus change is needed.

- **Nonce split:** the device draws a `12 B` `R_dev` from its CSPRNG (or a device-side `PRF(sk_prf, spendDig || leafIdx || deviceRetryCtr)`) and sends it to the host. The host searches `ctr` with `0 <= ctr < C_max = 2^17` until the `32` digits of the digest under `R* = R_dev || u32be(ctr)` sum to `320`, then returns `ctr`. The device allows at most `R_max <= 4` fresh `R_dev` attempts per signature.
- **Device work:** `321` Blake2b-256 calls (`1` digit-sum check + `320` WOTS chain steps) instead of `7,666.86` expected grind trials, a `23.9x` cut in hash calls, with a working set under `4 KB` RAM (`528 B` output buffer, one Blake2b state, one `80 B` input buffer). Including the `32` secret-element PRF derivations, full finalization takes `353` Blake2b calls (`21.7x` cut), or `354` including `1` deterministic `R_dev` PRF derivation. This is a hash-count result; there is no physical Bolos wall-time measurement yet.
- **Trial count source:** exactly `N_320 = 44,383,521,204,130,784,290,044,027,201,113,527` of the `16^32 = 2^128` digests have digit sum `320` (`log2 N_320 = 115.0956`), so the expected grind is `2^128 / N_320 = 7,666.86` trials, and `N_320` is the accepted-digest space behind the `2^70.45` collision leading term below.
- **Device state and persistence:** `SplitRStar.DeviceState` in `ZeroForkWave5Breakthroughs.scala` is an in-memory reference device model with a pluggable durability hook (`onPersistConsumed`) and an `initialConsumedLeaves` restart-restore parameter. Production hardware custody requires atomic, rollback-resistant non-volatile persistence of each consumed leaf before signature release, and must restore all persisted consumed leaves on every restart before accepting a signing request.
- **Crash window, recovery ambiguity, and retry cap:** because the leaf is persisted as consumed (`onPersistConsumed(leafIdx)`) before any chain walk, a power loss between that write and delivery of the signature to the host burns the leaf with no signature released. On the two-leaf P2MR wrappers the Leaf 1 `SLH-DSA` fallback still recovers the funds; wallets using those stateful wrappers MUST likewise fail over to stateless Leaf 1 whenever a seed restore, VM snapshot rollback, or coordinator loss leaves it ambiguous whether a prior stateful signature was already released off-chain. Inline `W_1shot-C` has no Leaf 1, so its firmware MUST atomically persist `(leafIdx, spendDigest, R_dev, ctr)` in non-volatile memory and re-derive the identical signature idempotently after a restart (for that `spendDigest` only), or restrict inline `W_1shot-C` to ephemeral or P2MR-backed custody. `rMax` is an in-memory DoS cap that resets on reboot; only the durable consumed-leaf record enforces one-time use.
- **Threat-model scope (`honest device / untrusted host`):** `Split-R*` defends an honest constrained signer against an untrusted host; covert-channel anti-exfiltration against trojanized device firmware choosing `R_dev` is outside its current scope (and fixing `R_dev` publicly would remove the `2^224` offline barrier below).
- **Exact bounds (`n = 16`, honest device entropy):**
  - Failure per `R_dev` attempt `< 2^-24` at `C_max = 2^17` (`3.757e-8`); `< 2^-49` at `2^18`.
  - Targeted online host advantage `<= 2^-111` per try at `2^17` (`<= 4 * 2^-111` across `R_max = 4`).
  - Offline barrier with an unknown 96-bit `R_dev`: `2^224` classical hashes to force a chosen digest.
  - Naive host-chosen collision among accepted digests (only if `R_dev` is predictable): leading term `2^70.45`, `50%` success at `2^70.69`.
  - Honest-signer second preimage: `2^128` classical, `2^64` Grover. This is **NIST Category 1**, not 128-bit quantum security.
  - Multi-target loss over `T` published signatures: `2^128/T` classical, `2^64/sqrt(T)` quantum (`h=10`: `2^118` / `2^59`; `h=16`: `2^112` / `2^56`).
- **Seven fail-closed device rules:**
  1. Reject `ctr >= C_max` before hashing.
  2. Check the digit sum (`320`) before walking any chain.
  3. Persist the leaf as consumed before releasing the signature.
  4. Sign at most one `ctr` per leaf.
  5. On retry, change only `R_dev`; never advance or reuse `leafIdx` for a second `ctr`.
  6. Cap retries at `R_max <= 4`, then refuse.
  7. Use a device-side nonce only; never accept a host-chosen `R_dev`.

---

## 9. Wallet Conformance Checklist

Every wallet or SDK claiming EIP-0055 + Stateless `SLH-DSA-SHA2-128s` support SHOULD pass all 11 conformance checks against [`docs/rule-b-test-vectors.json`](rule-b-test-vectors.json) and [`docs/slhdsa-spend-vectors-v1.json`](slhdsa-spend-vectors-v1.json):

| Check ID | Requirement | Reproducible Reference Command |
| :--- | :--- | :--- |
| **`C-DER`** | Exact Rule B (`ergo-pq/v1`) root, hardened CKD, printable-ASCII `expand()`, NFKD passphrases, non-empty mnemonic check, and Scheme `2` / `101` derivation matching `docs/rule-b-test-vectors.json` and `docs/slhdsa-spend-vectors-v1.json`. | `mkdir -p target; sbt --error "run export-rule-b-vectors" > target/rule-b-live.json` then `node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json target/rule-b-live.json` *(use POSIX shell, Git Bash, or PowerShell 7+; Windows PowerShell 5.1 `>` writes UTF-16)* |
| **`C-TPL`** | Exact zero-compiler AST (`1,660 B` Pure, `1,799 B` Hybrid) and `64 B` stub reconstruction (`6/6` pinned Mainnet/Testnet vectors), Scheme `2` `templateId` disambiguation (`v3` stub vs future `v4` `0xBA`), and fail-closed pre-activation refusal of `ErgoTree` header version `>= 4` (`0xBA`), native labels (case-insensitive across all schemes), and hash-only inline Scheme `2` imports unless explicit `nativeSlhDsaActivated: true` opt-in is passed. | `node scripts/test-rule-b-sdk.mjs` |
| **`C-IMP`** | Authenticated descriptor import refuses to display any address unless `authenticated === true && displayAddressAllowed === true` (withholding `displayAddressAllowed` on legacy `125..126` stub slots and on Scheme `1`, `3` and `100` descriptors whose `highWaterLeafIndex` has reached key capacity, while keeping them authenticated for recovery), rejects secret fields and unknown top-level keys, blocks `coldSeed64 === seed64` and same-`(account, index)` hot-seed escape collisions (heuristic), and passes all `691` negative checks. | `node scripts/test-rule-b-sdk.mjs` |
| **`C-REC`** | Rebuilds Hybrid Scheme `101` stubs from the hot and cold seeds across all three classical dialects (`#1627` vectors pinned), recovers the AST from a spent input's var `7`, and emits and verifies a secret-free `ergo-pq-recovery-card/v1` (Section 3.3, item 4). | `node scripts/test-rule-b-sdk.mjs` (`classicalDialectVectors=9/9 scheme101Recovery=PASS`) |
| **`C-SIG`** | Pure-mode empty-context FIPS 205 `SLH-DSA-SHA2-128s` passes `4/4` NIST ACVP `sigVer` vectors (plus optional OpenSSL 3.5+ keygen/sign/verify differential, executed automatically on Node 26+ / OpenSSL 3.5+ and skipped on Node 22 CI / OpenSSL 3.0), matches deterministic `sigSha256Hex`, `sigB64`, and full `extensionsHex` on `6/6` signature-bearing positive cases (`8/8` positive cases total; the `2` Mode 3 cases carry no signature and are checked for structure and Scala acceptance), and runs verify-after-sign self-checks. | `node scripts/verify-slhdsa-wallet-sdk.mjs` |
| **`C-TX`** | Exact `txDigest` (`digestMode` in `{0, 1}`), sub-0.001 ERG `bytesWithoutRef`, `> 2^53` lossless string serialization, VLQ `u16` `box.id` (incl. `index = 128`), `dataInputs` + `R4`, consensus `box.id` recomputation, conservation/fee cap/`<= 858 B` builder guards, and Modes `0/1/2/3` envelopes verified directly by Scala `SigmaPropVerifier` (`6/6` expected verdicts: `5` accept, `1` reject). | `node scripts/verify-slhdsa-wallet-sdk.mjs --emit-bundle target/js-slhdsa.json` then `sbt --error "run verify-js-slhdsa-tx target/js-slhdsa.json"` |
| **`C-HYB`** | Hybrid Mode `0` emits a full EIP-12 `unsignedTx` (`inputs[i].extension` populated BEFORE classical Schnorr co-signing), rejects `escapeKeyCustody !== "separate-cold-seed"`, and supports Mode `1` `0 B` Schnorr escape. *(Empirically verified on unmodified upstream `sigma-rust` `develop@e8689340` -> Scala `SigmaPropVerifier` verbatim via `docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json`, plus local `@fleet-sdk/core@0.6.4` probe; `ergo-lib-wasm-nodejs@0.28.0` is incompatible (`NonConsumedBytes`); live Nautilus/Satergo UI check remains open.)* | Verified against Scala `SigmaPropVerifier` (`verify-slhdsa-wallet-sdk.mjs` + `verify-js-slhdsa-tx`, incl. committed upstream `sigma-rust@e8689340` replay in `StatelessSlhDsaVaultSpec` Test 6) |
| **`C-MAL`** | Does NOT chain unconfirmed child transactions off non-Schnorr `tx.id`s (`M1`), and reconciles pending non-Schnorr outputs by content. | Replayable behavioral control `m1-unused-var99-malleates-txid` in `docs/slhdsa-spend-vectors-v1.json` |
| **`C-TOK`** | Preserves multi-token inventories across Mode `2` batches and Mode `3` refreshes (blocking silent burns without explicit opt-in), and splits `64 B` stub outputs at or below the SDK's `858 B` single-output ceiling (`<= 22` 2-byte-VLQ tokens on the `10 ERG` fixture; `<= 857 B` for durable pre-`2^21` boxes expecting `+1 B` recreation growth) until `ergo#2251` is patched. | `sbt "testOnly ergo.quantum.StatelessSlhDsaVaultSpec"` (Test 5) + `verify-slhdsa-wallet-sdk.mjs` |
| **`C-SEC`** | Emits zero secret fields (`seed48`, `seed48Hex`, `skSeed`, `skPrf`, `bip39SeedHex`, `leafHex`, `leaf`, `secretHex`) in descriptors, browser HD outputs, builder outputs, or stdout; uses independent 24-word seed guidance for high-value custody. | `secretLeakCheck=CLEAN` in `verify-slhdsa-wallet-sdk.mjs` + `test-rule-b-sdk.mjs` + `demo-rule-b-hd-slhdsa.mjs` |
| **`C-HW`** | *(Hardware signers only)* Record the device, firmware, app version and key origin. For Ledger, complete the physical Rule B derivation test in Section 8. For each signer, verify a full `7,856`-byte signature over the Section 5.1 message and check the transaction details displayed on the device before enabling custody. Before enabling Layer 1 `0x01` enrollment, separately verify the displayed sentinel P2S address and value. | Open physical hardware gate (Section 8) |
