# Wallet & Hardware-Signer Quickstart Checklist (EIP-0055 + Stateless `SLH-DSA-SHA2-128s`)

- **Target Maintainers:** Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, `sigma-rust` / `ergo-lib-wasm`, and Ledger App Ergo
- **Full Normative Spec:** [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md) | **EIP-0055 PR:** [`ergoplatform/eips#112`](https://github.com/ergoplatform/eips/pull/112)
- **Status:** Unaudited pre-production reference SDK and conformance pack

---

## 1. Five-Minute Compatibility Summary (Verified Empirically)

| Component | Verified Status | Critical Finding for Integrators |
| :--- | :---: | :--- |
| **`@fleet-sdk/core@0.6.4`** (`TransactionBuilder`) | **PASS** *(local probe)* | Passing `extension: { "0": ..., "1": ..., "7": ... }` on EIP-12 inputs into `TransactionBuilder.from([...]).build().toEIP12Object()` preserves `extension` keys `0`, `1`, `7` **verbatim**. `ErgoUnsignedInput.prototype.setContextExtension` is also available. A probe with the `14` entries of [`slhdsa-spend-vectors-v1.json`](slhdsa-spend-vectors-v1.json) also keeps every `extension` value unchanged on `0.12.0` and `0.13.0-beta.3`. |
| **Unmodified upstream `sigma-rust` (`develop@e8689340`, `ergo-lib` Cargo `0.29.0` pre-release above `0.28.0` tag)** | **PASS** *(committed bundle + CI)* | `Wallet::sign_transaction` (at `block_version = 4`, `max_block_cost = 8,001,091`) parses the `64 B` `treeVersion = 3` (`0x1b`) stub, reduces the `1,799 B` Hybrid `SLH-DSA-SHA2-128s` AST inside `executeFromVar(7)` to `ProveDlog(classicalPk)`, preserves `extension` verbatim, emits a `56 B` Schnorr `proofBytes` on `input[0]` (`0 B` on `input[1]` Mode `2`), rejects 1-bit tampered SLH-DSA signatures (`ProverError::ReducedToFalseWithDiag`), and verifies **100% verbatim in Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, zero re-signing, identical `tx.id`)** via committed bundle [`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json`](upstream-sigma-rust-hybrid-cosign-bundle-v1.json). |
| **`ergo-lib-wasm-nodejs@0.28.0` (Legacy Pre-v6)** | **INCOMPATIBLE** *(local probe)* | **Version-floor trap:** `0.28.0` fails immediately with `ErgoTree root expr parsing (deserialization) error: NonConsumedBytes` on `treeVersion = 3` (`0x1b`) stubs. Wallets using `ergo-lib-wasm` MUST upgrade to a Sigma v6 (`treeVersion = 3`, e.g., `sigma-rust` `develop@e8689340` or later released `0.29+`) build before enabling Hybrid Mode `0` co-signing. |
| **Rust Native `dev` Profile Stack Depth (Windows)** | **QUIRK NOTED** *(reproduced)* | Unoptimized Rust `dev` builds overflow the default 1 MiB Windows thread stack (`exit -1073741571 / 0xc00000fd`) during deep `SLH-DSA` ErgoTree evaluation; `--release` builds (and larger thread stacks) succeed cleanly. |
| **Pure Mode `0`, Hybrid Mode `1`, Mode `2`, Mode `3`** | **0 B Schnorr** | Require **zero** classical prover (`proofBytes = ""`); submit the signed Node transaction JSON directly from `scripts/ergo-pq-slhdsa-wallet.mjs` (watch `M1` non-Schnorr `tx.id` malleability!). Mode `3` fee: on chain only `<= 0.002 ERG` is enforced; `0` or `0.001..0.002 ERG` is the reference builder's policy. |
| **Cross-Runtime `DeserializeContext` (`sigma-rust@e8689340` vs `sigma-state`)** | **MANDATORY FILLER** *(offline probe)* | Upstream `sigma-rust@e8689340` eagerly substitutes every `DeserializeContext` node before branch evaluation (`ExtensionKeyNotFound(7)` if `var(7)` is absent on an untaken branch), whereas `sigma-state` evaluates lazily. Zero-fork P2MR / delegation contracts (`ZeroForkPqShortcuts.scala`) MUST populate the 3-byte `sigmaProp(false)` filler expression `var(7) = d10100` (which evaluates to `FalseProp`) by default for `sigma-state` + `sigma-rust` portability (`14` matching verdicts, `1` matching re-sign, `1` expected `SIGN_FAIL`). |
| **192-bit `Pay2SHAddress` & EIP-19 QR Budgets** | **GUARDRAILS** | Never wrap PQ vaults in Ergo's 24-byte `Pay2SHAddress` (the 192-bit truncation caps collision resistance at the `2^96` classical birthday bound); always use full `P2S` addresses (`64 B` stub or `W_v2`). Air-gapped EIP-19 QR signing (`ergo-wallet-app@730ee70`): a `9,724 B` Pure spend spans **`7` normal / `36` low-res QR pages**; prefer direct file/NFC/USB transport for multi-UTXO batches. |

### Custody and Recovery Rules Wallets Must Show Users
- **Hybrid Scheme `101` is "either seed" custody, not 2-of-2.** With the required public recovery material (the counterparty's public commitment / AST), either seed can authorize its respective mode in the default layout: `S_hot` spends through Mode `0` (it derives both `classicalPk` and `primaryPqPk` by default, unless `classicalPk` is kept on separate hardware that must also sign Mode `0`), and `S_cold` spends at once through Mode `1` (no timelock in v1). Keep `classicalPk` on separate hardware and protect `S_cold` with a BIP39 passphrase or SLIP-39 shares.
- **The cold mnemonic alone is not a backup.** The AST commits public keys from `S_hot`. Store the secret-free Public Recovery Card (`buildScheme101RecoveryCard`, checked by `verifyScheme101RecoveryCard`) with the cold mnemonic, or rely on an AST already revealed on chain (`recoverAstFromChain`). While `S_hot` exists, `recoverScheme101Candidates` rebuilds candidate stubs across the three classical Ergo derivation dialects (`deriveClassicalErgoPublicKeyHex`).
- **Seed strength:** prefer a 24-word mnemonic for high-value vaults. A 12-word mnemonic with an empty passphrase shares the constant BIP39 salt with every other wallet, which allows multi-target search.
- **Plan box lifetimes:** roll long-lived boxes over with a Mode `0`/`2` spend before age `788,400` blocks; do not rely on a last-minute Mode `3` refresh (see the spec, Section 7).

---

## 2. Copy-Paste Integration Flow (Pure Scheme `2` & Hybrid Scheme `101`)

The snippet below is automatically extracted and executed against the live SDKs by `node scripts/verify-slhdsa-wallet-sdk.mjs`:

```js
import {
  bip39Seed,
  deriveScheme2SlhDsaSha2_128s,
  deriveScheme101SlhDsaPrimary,
  buildStatelessSlhDsaPureStubDescriptor,
  verifyDescriptorImportV1,
} from "./scripts/ergo-pq-rule-b.mjs";
import {
  buildStatelessSlhDsaPureSpendTx,
  buildStatelessSlhDsaHybridMode0Tx,
  estimateStatelessSlhDsaFee,
  verifyStatelessSlhDsaTx,
} from "./scripts/ergo-pq-slhdsa-wallet.mjs";

// Step 1: Derive domain-separated keys from standard 64-byte BIP39 seed (isolated from EIP-3 xpub!)
const seed64 = bip39Seed(mnemonic, passphrase);
const pureKp = deriveScheme2SlhDsaSha2_128s(seed64, 0, 0);   // pq/429'/0'/2'/0'/0'
const hotKp = deriveScheme101SlhDsaPrimary(seed64, 0, 0);    // pq/429'/0'/101'/0'/0'

// Step 2: Reconstruct deterministic 1,660 B verifier AST & 64 B stub descriptor (zero compiler!)
const descriptor = buildStatelessSlhDsaPureStubDescriptor(pureKp.publicKeyHex, {
  network: "mainnet",
  account: 0,
  index: 0,
});

// Step 3: Always gate descriptor display on verifyDescriptorImportV1
// (refuses unactivated ErgoTree v4+ / 0xBA and single-seed Scheme 101 escape collisions)
const check = verifyDescriptorImportV1(descriptor, {
  expectedNetwork: "mainnet",
  seed64,
});
if (!check.authenticated || !check.displayAddressAllowed) {
  throw new Error(`Descriptor rejected: ${check.reason}`);
}
const stub64Hex = check.stubErgoTreeHex;

// Step 4A: Size the miner fee output from the real transaction size (~9.7 KB, not a flat 0.001 ERG)
const feeEst = estimateStatelessSlhDsaFee({ vaultKind: "pure", mode: 0, inputCount: pureVaultInputs.length, outputCount: pureOutputs.length });
if (feeEst.exceedsRelayCap) throw new Error("Split the batch: transaction exceeds the 98,304 B relay cap");
// feeEst.recommendedFeeNano is a bigint; put at least this much in the miner fee output of pureOutputs.

// Step 4B: Pure Scheme 2 spend (0 B Schnorr, ready to broadcast; do NOT chain unconfirmed tx.id!)
const pureRes = buildStatelessSlhDsaPureSpendTx({
  seed48: pureKp.seed48Hex,
  network: "mainnet",
  height: currentHeight,
  vaultInputs: pureVaultInputs, // full boxes incl. transactionId + index: each boxId is recomputed and must match
  outputs: pureOutputs, // enforce <= 858 B per own-stub output box until ergo#2251 is patched
  amountFormat: "string", // lossless > 2^53 nanoERG / token amounts; hedged FIPS 205 signing is the default
});
// Replay the vault rules offline before broadcast (never throws; check .ok)
const pureCheck = verifyStatelessSlhDsaTx({ signedTx: pureRes.tx, inputBoxes: pureVaultInputs, height: currentHeight, vaultKind: "pure", network: "mainnet" });
if (!pureCheck.ok) throw new Error(`Pure spend failed offline verification: ${pureCheck.reason}`);

// Step 4C: Hybrid Mode 0 spend (populates inputs[i].extension BEFORE classical Schnorr signing!)
const hybRes = buildStatelessSlhDsaHybridMode0Tx({
  primarySeed48: hotKp.seed48Hex,
  classicalPkHex,
  escapePqPkHashHex, // imported out-of-band from independent offline cold seed!
  network: "mainnet",
  height: currentHeight,
  vaultInputs: hybridVaultInputs, // full EIP-12 boxes (boxId, transactionId, index, value, assets, ergoTree, creationHeight, additionalRegisters)
  outputs: hybridOutputs,
});
// Hand hybRes.unsignedTx (with inputs[i].extension intact!) to Sigma v6 sigma-rust (develop@e8689340+) or ergo.sign_tx(hybRes.unsignedTx).
// Then call assertEip12CosignExtensionParity(hybRes.unsignedTx, signedTx) (throws if any extension key was stripped,
// altered or added) and verifyStatelessSlhDsaTx({ signedTx, inputBoxes: hybridVaultInputs, height, vaultKind: "hybrid" }) before broadcast.
```

### Verify Your Own Wallet's Real Signed Transactions Against Scala `SigmaPropVerifier`
`SlhDsaSpendVectors.verifyJsBundle` verifies **verbatim external `spendingProof.proofBytes`** (zero Scala re-signing!) when `coSignClassicalInput0: false` and `tx.inputs[i].spendingProof.proofBytes` is populated, asserting exact `expectedTxId` / `tx.id` equality:
```bash
sbt --error "run verify-js-slhdsa-tx docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json"
```
- **Bundle JSON schema:** `{ "cases": [{ "id": "...", "height": 2000000, "expectedValid": true, "coSignClassicalInput0": false, "expectedTxId": "<64-hex>", "inputBoxes": [...], "dataInputBoxes": [], "tx": { "id": "<64-hex>", "inputs": [...], "dataInputs": [], "outputs": [...] } }] }` (see [`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json`](upstream-sigma-rust-hybrid-cosign-bundle-v1.json) for a full 2-case example).
- **Verification scope:** `verifyJsBundle` runs script-level `SigmaPropVerifier` consensus evaluation (`sigma-state 6.0.3`, `treeVersion = 3`, fixed `CPreHeader`, dummy `AvlTreeData`). It does **not** perform full node block validation (ERG/token conservation, mempool fee policy, or block size limits).

---

## 3. Five-Minute Hardware Signer Smoke Test (Ledger Bolos `os_seed.h`)

To verify whether the Ledger Ergo app can derive EIP-0055 Rule B (`"ergo-pq/v1"`) on physical hardware without reading the full specification, run this isolated test inside the Ledger app (using standard BIP39 test mnemonic `"abandon ... about"`, empty passphrase `""`) and compare the returned 32-byte private node `raw_privkey[0..31]` and `chain32` against the pinned vectors below:

```c
#include <string.h>
#include "os_seed.h"
#include "cx.h"

/* Target path: pq / 429' / 0' / 2' / 0' / 0' (all five levels strictly hardened) */
static const uint32_t RULE_B_PATH[5] = {
    0x80000000U | 429U,
    0x80000000U | 0U,
    0x80000000U | 2U,
    0x80000000U | 0U,
    0x80000000U | 0U,
};
static const uint8_t RULE_B_SEED_KEY[10] = {
    'e', 'r', 'g', 'o', '-', 'p', 'q', '/', 'v', '1'
};

/* IMPORTANT: os_seed.h declares raw_privkey[static 64] and calls explicit_bzero(raw_privkey, 64) on error! */
uint8_t raw_privkey[64] = {0};
uint8_t chain32[32] = {0};

cx_err_t err = os_derive_bip32_with_seed_no_throw(
    HDW_ED25519_SLIP10,
    CX_CURVE_Ed25519,
    RULE_B_PATH,
    5,
    raw_privkey,
    chain32,
    (unsigned char *) RULE_B_SEED_KEY,
    sizeof(RULE_B_SEED_KEY)
);
if (err != CX_OK) {
    explicit_bzero(raw_privkey, sizeof(raw_privkey));
    explicit_bzero(chain32, sizeof(chain32));
    return err;
}
/* Expected outputs for mnemonic "abandon ... about" (passphrase ""):
 *   raw_privkey[0..31] (leaf32):
 *             4c3ed6f350b8d9d6f772f15ca6239096daed02cdb51e94315d443f58be66e87f
 *   chain32:
 *             0176c4a0998760ebf0beee4f8c0392c9624cadbe149485a1bd532549fe1dfd4b
 *   expand(leaf32, "slh-dsa-sha2-128s", 48):
 *             9b1a103a2e727a557cb3d321f9c36b88dad9242c9c88ab350739cfb78d7ca9f8
 *             f8739c94ad3953a3f21d4760a2a7d3e1
 *   SLH-DSA-SHA2-128s PK (32 B):
 *             f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69
 */
explicit_bzero(raw_privkey, sizeof(raw_privkey));
explicit_bzero(chain32, sizeof(chain32));
```

Key hardware gates to check on device:
1. Confirm Bolos app-manifest path whitelisting allows `429'` under custom seed key `"ergo-pq/v1"`.
2. Confirm `SLH-DSA-SHA2-128s` streaming (`FORS` + `7` `XMSS` hypertree layers, `7,856 B` output) fits Ledger RAM/APDU framing.
3. For future Layer 1 `0x01` peacetime enrollment, confirm on-screen display of the canonical `ERGO_L1_ENROLL01_V1` P2S sentinel address and ERG amount.
4. For zero-fork `W_1shot-C` / `W_Kshot-C` leaves on a `<= 4 KB` RAM signer, follow the offline-tested, unaudited `Split-R*` host/device protocol (`C_max = 2^17`, `R_max <= 4`, `321` device hashes, `23.9x` cut, unchanged `528 B` signature) in [WALLET-INTEGRATION-SLHDSA.md Section 8.1](WALLET-INTEGRATION-SLHDSA.md#81-hardware-wallet--4-kb-ram-split-r-hostdevice-protocol).

---

## 4. One-Command Conformance Check

```bash
node scripts/evaluate-all.mjs --wallet
```
Runs EIP-0055 Rule B vector parity, `691` negative descriptor/pre-activation `0xBA`/recovery checks, `9/9` classical Ergo derivation vectors, Scheme `101` recovery, `10/10` cross-process + browser HD parity (zero secret leaks), Pure-JS `SLH-DSA-SHA2-128s` (`4/4` ACVP, `8/8` spend vectors, `34` builder guards, `fips205Mod15Oracle=10/10`, live quickstart snippet execution, plus OpenSSL `3.5+` differential on Node `26+`), Wallet-Mode PQ Readiness Scorecard (`scripts/ergo-pq-readiness-scorecard.mjs`, `21/21` tests), and documentation/claims consistency (~40-70s; emits pasteable `REPLICATION_LINE`). Replace `--wallet` with `--full` (~3-4 min) to also execute `sbt test` (`180` tests), JS -> Scala `SigmaPropVerifier` (`6/6`), and unmodified upstream `sigma-rust@e8689340` -> Scala `SigmaPropVerifier` (`2/2`).
