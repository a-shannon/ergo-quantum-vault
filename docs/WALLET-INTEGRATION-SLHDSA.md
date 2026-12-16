# Wallet & SDK Integration Specification: EIP-0055 Rule B and Stateless `SLH-DSA-SHA2-128s` Vaults

- **Status:** Draft Implementation & Conformance Specification (for Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, and hardware-wallet maintainers; unaudited pre-production reference)
- **Master Architecture:** [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md)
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
- **NIST Category 1 scope:** `SLH-DSA-SHA2-128s` (`n = 16`, Pure Mode, empty context `0x00 || 0x00 || msg`) is finalized NIST Category 1. For high-value migrations escaping a 12-word legacy mnemonic (`~2^64` idealized Grover search), wallets SHOULD guide users to generate an independent 24-word (`256`-bit) mnemonic.

---

## 2. Template Registry and Scheme 2 Dual-Address Disambiguation

Because EIP-0055 Scheme `2` (`pq/429'/account'/2'/0'/index'`) derives a raw 32-byte `SLH-DSA-SHA2-128s` public key (`PK.seed[16] || PK.root[16]`) independent of ErgoTree version, **the same Scheme `2` public key produces TWO distinct P2S addresses across Layer 0 (`ErgoTree v3` `64 B` stub) and future Layer 2 (`ErgoTree v4` `104 B` `0xBA`)**. Wallets MUST disambiguate them explicitly using `templateId` and `isStubWrapped`:

| `templateId` | Rule B `schemeId` | `ErgoTree` Version & Size | Base Resting Box | Off-Chain AST Required? | Activation Status | Wire Spend Cost (`1in/2out`, `ergo-6.0.8` / Proj.) |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| **`ergo-slhdsa-pure-v1`** | `2` (core range, draft EIP-0055; FIPS 205 primitive) | `v3` (`treeVersion = 3`), **`64 B` stub** (`94`-char Mainnet P2S) | `107 B` (fixture) | Yes (`1,660 B` deterministic from `pk` + `network`) | **Live today (zero fork)**; Mainnet PoC `#1,935,300` | `104,400` (`1.30%` of 8M, `9,724 B` wire) |
| **`ergo-slhdsa-hybrid-v1`** | `101` (Experimental) | `v3` (`treeVersion = 3`), **`64 B` stub** (`94`-char Mainnet P2S) | `107 B` (fixture) | Yes (`1,799 B` deterministic from `classicalPk`, `primaryPqPk`, `escapePqPkHash`, `network`) | **Live today (zero fork)**; Mainnet PoC `#1,937,559` | Mode `0`: `106,569` (`1.33%`, `9,919 B`); Mode `1`: `104,226` (`1.30%`, `9,898 B`) |
| **`ergo-slhdsa-native-v1`** | `2` (core range, draft EIP-0055; FIPS 205 primitive) | `v4` (`treeVersion = 4`), **`104 B` inline `0xBA`** (`SELF.id ++ outputsDigest`) | `144 B` (fixture) | **No** (inline `0xBA` opcode) | **Proposed Layer 2 soft fork (NOT active)** | `18,036` projected (`0.225%` of 8M, `~8,106 B` wire est.) |

### Mandatory Scheme 2 Disambiguation Rules
1. **Explicit `templateId` in descriptors:** Every Scheme `2` `ergo-pq-descriptor/v1` record targeting Layer 0 MUST set `isStubWrapped: true`, `verifierVarId: 7`, `schemeParams.templateId: "ergo-slhdsa-pure-v1"`, and `expectedErgoTreeHashHex = blake2b256(stub64Bytes)`. A future Layer 2 Scheme `2` descriptor MUST set `isStubWrapped: false`, `verifierVarId: null`, `verifierAstBytesHex: null`, `verifierAstHashHex: null`, `schemeParams.templateId: "ergo-slhdsa-native-v1"`, and `expectedErgoTreeHashHex = blake2b256(native104Bytes)`.
2. **Pre-activation Layer 2 gate:** Because inline Scheme `2` descriptors authenticate from caller-supplied `ErgoTree` bytes, wallets MUST refuse to display or fund `ergo-slhdsa-native-v1` (`ErgoTree v4` `0xBA`) addresses until Layer 2 (`0xBA`) has actually activated on the selected network.
3. **Wallet recovery scanning from mnemonic:** When recovering a Scheme `2` account from a BIP39 mnemonic, a wallet MUST derive `pk_i` for `index = 0..gapLimit` and scan the UTXO set for **both** `ergo-slhdsa-pure-v1` (v3 `64 B` stub) **and** (once Layer 2 activates) `ergo-slhdsa-native-v1` (v4 `104 B` inline `0xBA`). Never silently map Scheme `2` to only one template across a Layer 0 -> Layer 2 upgrade.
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
3. **Classical EIP-3 dialect awareness (`#1627`):** `classicalDerivationPath` in `ergo-pq-descriptor/v1` is syntax/bounds-checked only as an **unverified recovery hint** (it is not committed inside the `1,799 B` AST; only the 33-byte `classicalPk` is). Wallets reconstructing legacy classical keys should account for Ergo's historical pre-`#1627` derivation dialect (`~0.78%` at `account = 0`, verified in `utxo-recovery-compat` and `TurnstileSeedWitnessSpec`).
4. **Zero secret exposure in exports and return values:** Wallets MUST NEVER include `bip39SeedHex`, `leafHex`, `leafHexes`, `leaf`, `secretHex`, `vaultSeedHex`, `seed48`, `seed48Hex`, `skSeed`, or `skPrf` in JSON descriptors, address-batch outputs, process logs, or transaction builder return objects. Note that Node's low-level `deriveScheme*` helpers in `scripts/ergo-pq-rule-b.mjs` are explicitly documented as secret-returning key-derivation APIs for signer memory only; browser HD outputs (`docs/ergo-pq-rule-b-hd.js`), the CLI demo (`scripts/demo-rule-b-hd-slhdsa.mjs`), spend vectors (`docs/slhdsa-spend-vectors-v1.json`), and all transaction builders (`scripts/ergo-pq-slhdsa-wallet.mjs`) omit every secret key (`secretLeakCheck = CLEAN`).

---

## 4. Authenticated Descriptor Import and Zero-Compiler AST Reconstruction

### 4.1 `ergo-pq-descriptor/v1` Authentication Contract (`verifyDescriptorImportV1`)
Schema validation (`validateDescriptorSchemaV1`) checks JSON types and syntax only and **MUST NOT** be treated as authorization to display a receiving address. Before displaying any receiving address or funding any vault, a wallet MUST call `verifyDescriptorImportV1` and require **both** `authenticated === true` and `displayAddressAllowed === true`.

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

### 5.2 Consensus Box Serialization Rules (`bytesWithoutRef`, `box.id`, and `> 2^53` Precision)
Wallet builders MUST NOT use wallet-level dust validators (such as a `>= 1,000,000` nanoERG check) inside `bytesWithoutRef` serialization, because a transaction may include valid sub-0.001 ERG outputs:
- **`bytesWithoutRef` (`serializeBoxCandidateBytesWithoutRefForDigest`):** `vlq(u64(value)) || ergoTreeBytes || vlq(u32(creationHeight)) || u8(tokens.length) || concat(tokenId[32] || vlq(u64(amount))) || u8(regs.length) || concat(serializedReg_R4 .. serializedReg_Rk)` (dense registers starting at `R4`; empty or non-even register hex such as `R4: ""` MUST be rejected).
- **`ErgoBox.id` (`computeErgoBoxIdHex`):** `Blake2b256(bytesWithoutRef || transactionId[32] || vlq(u16(index)))`. **Critical encoding note:** `index` is VLQ-encoded (`putUShort` in SigmaState), NOT 2-byte big-endian `u16be` (`index = 0` is 1 byte `0x00`, `index = 128` is 2 bytes `0x80 0x01`; cross-verified against Scala `ErgoBox.id` in `docs/slhdsa-spend-vectors-v1.json` and `verify-slhdsa-wallet-sdk.mjs`).
- **`64`-bit amount precision (`> 2^53 - 1`):** JavaScript `Number` silently loses precision above `Number.MAX_SAFE_INTEGER` (`9,007,199,254,740,991` ~= `9.0M ERG` or large-supply tokens). `scripts/ergo-pq-slhdsa-wallet.mjs` accepts `bigint | safe integer | decimal string` inputs, always computes digests and box sizes in exact `BigInt`, emits EIP-12 decimal strings in `buildStatelessSlhDsaHybridMode0Tx`, and in Node-tx builders supports `amountFormat: "string"` while throwing `RangeError` if `amountFormat: "number"` receives any value `> 2^53 - 1`.
- **Fail-closed builder safety defaults (`ergo-pq-slhdsa-wallet.mjs`):** All spend builders enforce exact ERG and token conservation across `vaultInputs -> outputs` (requiring explicit `allowTokenBurn: [tokenId]` opt-in to burn any token), require a canonical token-free miner fee output (`>= 1,000,000` nanoERG), enforce monotonic output `creationHeight` (`maxInputCreationHeight <= out.creationHeight <= height`), enforce the `ergo#2251` `<= 858 B` own-stub box cap (`maxOwnStubOutputBytes: 858` default), and perform post-sign SLH-DSA self-verification before releasing any signature.

### 5.3 Exact `ContextExtension` Layout by Mode

All extension values are canonical Sigma `ValueSerializer`-encoded constants (`SByte`: `0x02 || byte`; `Coll[Byte]`: `0x0e || vlq(len) || bytes`, e.g., `0e b0 3d` for a `7,856 B` signature):

| Mode | Applies To | Input Position | `ContextExtension` Vars Required | `proofBytes` (Schnorr) | Key On-Chain Invariants |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **`0`** | Pure (`2`) & Hybrid (`101`) Primary Spend | Anchor input (`INPUTS(0)` in batches, or solo) | `0 -> SByte(0)`<br>`1 -> Coll[Byte](sig[7856])`<br>`7 -> Coll[Byte](ast)` *(stub only)* | Pure: **`0 B` (`""`)**<br>Hybrid: **`56 B` Schnorr** (`classicalPk`) | Verifies `SLH-DSA-SHA2-128s(primaryPqPk, txDigest, sig)` (`digestMode = 0`). Hybrid also requires `proveDlog(classicalPk)`. |
| **`1`** | Hybrid (`101`) Cold Escape | Anchor input (`INPUTS(0)` in batches, or solo) | `0 -> SByte(1)`<br>`1 -> Coll[Byte](coldSig[7856])`<br>`2 -> Coll[Byte](escapeColdPk[32])`<br>`7 -> Coll[Byte](ast)` *(stub only)* | **`0 B` (`""`)** | Verifies `blake2b256(escapeColdPk) == escapePqPkHash && SLH-DSA-SHA2-128s(escapeColdPk, txDigest, coldSig)` (`digestMode = 1`). No timelock; sweep all remaining UTXOs at this address. |
| **`2`** | Pure (`2`) & Hybrid (`101`) Multi-UTXO Batch | Secondary inputs `i >= 1` sharing `propositionBytes` | `0 -> SByte(2)`<br>`7 -> Coll[Byte](ast)` *(stub only)* | **`0 B` (`""`)** | Mode 2 checks `INPUTS(0).id != SELF.id`, `INPUTS(0).propositionBytes == SELF.propositionBytes`, and `INPUTS(0)` NOT expired (`HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200`); because `INPUTS(0)` runs the identical script, `INPUTS(0)` must itself pass Mode `0` or Mode `1` (`digestMode` `0` or `1`, covering all `INPUTS`). Up to **`40` UTXOs** fit in one `< 98,304 B` relayable tx (`76,065 B`, cost `335,146`). |
| **`3`** | Pure (`2`) & Hybrid (`101`) Solo 3-Year Rent Refresh | Solo input only (`INPUTS.size == 1`) | `0 -> SByte(3)`<br>`7 -> Coll[Byte](ast)` *(stub only)* | **`0 B` (`""`)** | `INPUTS.size == 1`, `OUTPUTS.size <= 2`, age `>= 788,400`, `succ.propositionBytes == SELF.propositionBytes`, `succ.tokens == SELF.tokens`, `succ.creationInfo._1 >= HEIGHT - 5`, `succ.value in [max(2,000,000, SELF.value - 2,000,000), SELF.value]`, `succ.R4[Int].isEmpty` (blocks `R4..R9` stuffing), `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1`, optional `OUTPUTS(1)` canonical miner fee (`tokens.size == 0`, `fee == 0` or `1,000,000..2,000,000` nanoERG). Permissionless once the refresher holds the AST bytes. |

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
   - **Third-Party Prover Verification Status (Important):** In this repository, Hybrid Mode `0` co-signing (`C-HYB`) is currently verified directly against **Scala `SigmaPropVerifier` only** (`SlhDsaSpendVectors.scala`). Third-party `sigma-rust` / `ergo-lib-wasm` / Fleet / Nautilus reduction of a `treeVersion = 3` `DeserializeContext` (`executeFromVar(7)`) stub carrying the `1,799 B` Hybrid AST has **not** yet been tested here and MUST be verified before shipping production Hybrid wallets.
3. **Layer 1 Armed Interaction Rule:** If Layer 1 ever enters `ARMED_ENFORCING`, Hybrid Mode `0` reduces to `ProveDlog(classicalPk)` and triggers Layer 1 shadowing ([PQ-MIGRATION-ARCHITECTURE.md Section 4](PQ-MIGRATION-ARCHITECTURE.md#4-layer-1-reduced-sigmaboolean-shadowing-matrix-executable-reference)). Wallets MUST automatically guide Hybrid holders to spend via **Mode `1` Cold Escape** (`TrueProp`, `0 B` Schnorr, zero DLog shadowing) unless `classicalPk` was timely enrolled in `0x01` prior to `H_cutoff`.

---

## 7. Mandatory Operational Safety Rules

1. **`M1` Transaction ID Malleability on Non-Schnorr Spends:**
   - Whenever no input carries a classical Schnorr proof covering `bytesToSign` (Pure Mode `0`, Hybrid Mode `1`, Mode `3`, and Mode `2` batches anchored by Pure Mode `0` or Hybrid Mode `1`), a relayer or miner can insert an unused `ContextExtension` key (for example `var(99)`) without breaking SLH-DSA verification or altering outputs, changing `tx.id`.
   - **Wallet requirement:** NEVER pre-sign or broadcast an unconfirmed child transaction referencing a pending non-Schnorr `tx.id`. Wait for confirmation (`>= 1` block; higher for large value) and match mined outputs by `(propositionBytes, value, assets, registers)` if `tx.id` mutates in the mempool.
2. **`ergo#2251` Multi-Token Box-Size Splitting on `64 B` Stubs:**
   - On `ergo-6.0.8.jar`, `ErgoInterpreter.checkExpiredBox` overflows signed 32-bit `Int` above `floor(2,147,483,647 / storageFeeFactor)` bytes (`1,717 B` exact at default `1,250,000`; `858 B` exact at governance ceiling `2,500,000`).
   - **Fixture-specific examples on `64 B` Pure stubs (`StatelessSlhDsaVaultSpec` Test 5, `10 ERG`, `h = 2,000,000`, `index = 0`, `107 B` 0-token base):**
     - At `1,250,000` (`1,717 B` cap): `<= 48` 1-byte-VLQ NFTs (`1,691 B`) or `<= 47` 2-byte-VLQ tokens (`1,705 B`).
     - At governance ceiling `2,500,000` (`858 B` cap): `<= 22` 2-byte-VLQ tokens (`855 B`).
   - **Wallet requirement:** Because larger VLQ values, heights, or output indices increase box size, wallets MUST measure the actual full serialized output box bytes and split multi-token deposits/change to `64 B` stub addresses so every output box stays at or below **`858 B`** (enforced by default `maxOwnStubOutputBytes: 858` in `scripts/ergo-pq-slhdsa-wallet.mjs`) until `ergo#2251` is patched in Ergo node.
3. **Mode 2 Batch Input Ordering:** Always place the **youngest** vault UTXO at `INPUTS(0)` (strictly `HEIGHT - creationHeight < 1,051,200`) and keep total serialized transaction size comfortably below Ergo's `98,304 B` P2P relay limit (`<= 40` UTXOs for Pure `64 B` stubs).
4. **Mode 3 Rent Refresh Deposit Floor, Fee Scaling & Mature-Box Front-Run Note:** Boxes below `0.003 ERG` cannot fund a relayed `0.001 ERG` canonical fee while staying above the `0.002 ERG` Mode 3 floor; wallets SHOULD enforce a practical minimum deposit of **`>= 0.01 ERG`** for long-lived vault UTXOs. For `~9.9 KB` Mode `0`/`1` spends (and `13-76 KB` Mode `2` batches), scale miner fees proportionally above `0.001 ERG` to satisfy node/miner fee-per-byte policies (typically `0.0015-0.005+ ERG`). Note also that once a box reaches age `>= 788,400` blocks, any third party holding the AST bytes can broadcast a permissionless Mode `3` refresh that races an owner's Mode `0`/`1` spend (one-shot griefing; funds remain safely under the same vault script and can be spent from the refreshed box).
5. **Post-Escape Full Sweep (Hybrid Mode `1`):** Once a Hybrid Mode `1` spend reveals `escapeColdPk` on chain, wallets SHOULD sweep all remaining UTXOs at that Hybrid address in the same Mode `2` batch (or immediately afterward) and retire that address.

---

## 8. Hardware Wallet (Ledger) Integration Boundary

- **Rule B Derivation API (`ledger-secure-sdk`):** `include/os_seed.h` declares `os_perso_derive_node_with_seed_key` / `os_derive_bip32_with_seed_no_throw` supporting `HDW_ED25519_SLIP10` (`1`) with custom seed key `"ergo-pq/v1"`.
- **Open Physical Verification Gate:** Before shipping Ledger support, maintainers MUST run an on-device Bolos smoke test confirming app-manifest path whitelisting for `429'` under custom seed key `"ergo-pq/v1"` and verify that on-device signing or APDU streaming handles `7,856 B` `SLH-DSA-SHA2-128s` signatures within Ledger RAM/stack limits (streaming `FORS` + `7` `XMSS` hypertree layers sequentially).
- **Layer 1 `0x01` Enrollment Display Gate:** Layer 1 Rev 5 Section 3.3 requires physical Ledger verification of the displayed canonical `ERGO_L1_ENROLL01_V1` P2S sentinel address and box value before enabling hardware-wallet peacetime enrollment.

---

## 9. Wallet Conformance Checklist

Every wallet or SDK claiming EIP-0055 + Stateless `SLH-DSA-SHA2-128s` support SHOULD pass all 10 conformance checks against [`docs/rule-b-test-vectors.json`](rule-b-test-vectors.json) and [`docs/slhdsa-spend-vectors-v1.json`](slhdsa-spend-vectors-v1.json):

| Check ID | Requirement | Reproducible Reference Command |
| :--- | :--- | :--- |
| **`C-DER`** | Exact Rule B (`ergo-pq/v1`) root, hardened CKD, printable-ASCII `expand()`, NFKD passphrases, non-empty mnemonic check, and Scheme `2` / `101` derivation matching `docs/rule-b-test-vectors.json` and `docs/slhdsa-spend-vectors-v1.json`. | `mkdir -p target; sbt --error "run export-rule-b-vectors" > target/rule-b-live.json` then `node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json target/rule-b-live.json` *(use POSIX shell, Git Bash, or PowerShell 7+; Windows PowerShell 5.1 `>` writes UTF-16)* |
| **`C-TPL`** | Exact zero-compiler AST (`1,660 B` Pure, `1,799 B` Hybrid) and `64 B` stub reconstruction (`6/6` pinned Mainnet/Testnet vectors), Scheme `2` `templateId` disambiguation (`v3` stub vs future `v4` `0xBA`), and fail-closed pre-activation refusal of `ErgoTree` header version `>= 4` (`0xBA`), native labels (case-insensitive across all schemes), and hash-only inline Scheme `2` imports unless explicit `nativeSlhDsaActivated: true` opt-in is passed. | `node scripts/test-rule-b-sdk.mjs` |
| **`C-IMP`** | Authenticated descriptor import refuses to display any address unless `authenticated === true && displayAddressAllowed === true`, blocks `coldSeed64 === seed64` and same-`(account, index)` hot-seed escape collisions (heuristic), and passes all `76` negative checks. | `node scripts/test-rule-b-sdk.mjs` |
| **`C-SIG`** | Pure-mode empty-context FIPS 205 `SLH-DSA-SHA2-128s` passes `4/4` NIST ACVP `sigVer` vectors (plus optional OpenSSL 3.5+ keygen/sign/verify differential, executed automatically on Node 26+ / OpenSSL 3.5+ and skipped on Node 22 CI / OpenSSL 3.0), matches deterministic `sigSha256Hex`, `sigB64`, and full `extensionsHex` on `6/6` signature-bearing positive cases (`8/8` positive cases total; the `2` Mode 3 cases carry no signature and are checked for structure and Scala acceptance), and runs verify-after-sign self-checks. | `node scripts/verify-slhdsa-wallet-sdk.mjs` |
| **`C-TX`** | Exact `txDigest` (`digestMode` in `{0, 1}`), sub-0.001 ERG `bytesWithoutRef`, `> 2^53` lossless string serialization, VLQ `u16` `box.id` (incl. `index = 128`), `dataInputs` + `R4`, conservation/fee/`<= 858 B` builder guards, and Modes `0/1/2/3` envelopes verified directly by Scala `SigmaPropVerifier` (`6/6` expected verdicts: `5` accept, `1` reject). | `node scripts/verify-slhdsa-wallet-sdk.mjs --emit-bundle target/js-slhdsa.json` then `sbt --error "run verify-js-slhdsa-tx target/js-slhdsa.json"` |
| **`C-HYB`** | Hybrid Mode `0` emits a full EIP-12 `unsignedTx` (`inputs[i].extension` populated BEFORE classical Schnorr co-signing), rejects `escapeKeyCustody !== "separate-cold-seed"`, and supports Mode `1` `0 B` Schnorr escape. *(Scala-only verified today; third-party `sigma-rust`/Fleet/Nautilus co-sign support remains unverified.)* | Verified against Scala `SigmaPropVerifier` in `verify-slhdsa-wallet-sdk.mjs` + `verify-js-slhdsa-tx` (`js-hybrid-mode0-dual`, `js-hybrid-mode1-cold-escape-batch`) |
| **`C-MAL`** | Does NOT chain unconfirmed child transactions off non-Schnorr `tx.id`s (`M1`), and reconciles pending non-Schnorr outputs by content. | Replayable behavioral control `m1-unused-var99-malleates-txid` in `docs/slhdsa-spend-vectors-v1.json` |
| **`C-TOK`** | Preserves multi-token inventories across Mode `2` batches and Mode `3` refreshes (blocking silent burns without explicit opt-in), and splits `64 B` stub outputs at or below `858 B` actual serialized box size (`<= 22` 2-byte-VLQ tokens on the `10 ERG` fixture) until `ergo#2251` is patched. | `sbt "testOnly ergo.quantum.StatelessSlhDsaVaultSpec"` (Test 5) + `verify-slhdsa-wallet-sdk.mjs` |
| **`C-SEC`** | Emits zero secret fields (`seed48`, `seed48Hex`, `skSeed`, `skPrf`, `bip39SeedHex`, `leafHex`, `leaf`, `secretHex`) in descriptors, browser HD outputs, builder outputs, or stdout; uses independent 24-word seed guidance for high-value custody. | `secretLeakCheck=CLEAN` in `verify-slhdsa-wallet-sdk.mjs` + `test-rule-b-sdk.mjs` + `demo-rule-b-hd-slhdsa.mjs` |
| **`C-HW`** | *(Hardware signers only)* Completes physical Ledger `os_derive_bip32_with_seed_no_throw` `"ergo-pq/v1"` smoke test and P2S display audit before enabling hardware custody or Layer 1 `0x01` enrollment. | Open physical hardware gate (Section 8) |
