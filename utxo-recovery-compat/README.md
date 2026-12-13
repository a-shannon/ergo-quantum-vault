# UTXO Seed-Proof Compatibility Test Suite (v1)

[Open the interactive viewer](https://a-shannon.github.io/ergo-quantum-vault/utxo-recovery-compat/) or open `viewer/index.html` offline for this exact revision.

**One parent, one hardened step, three public keys.** Take [BIP32 test vector 4](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0032.mediawiki#test-vector-4) at `m/0'`. The parent scalar starts with `00`. Keep the parent and index fixed and derive `m/0'/1'`:

| Rule | Parent scalar field in this example | Compressed public key prefix |
| --- | --- | --- |
| Strict BIP32 | 32 bytes including the leading zero | `032edaf9e5` |
| Bitcore `deriveNonCompliantChild` | 31 bytes | `0209bbe588` |
| btcutil `DeriveNonStandard` | 31 bytes followed by a zero | `030c57e5dd` |

The field excludes the common hardened marker and child index. A verifier checking only this last step under strict BIP32 would not reproduce either historical key from that parent. A design that proves a different relation needs its own test. No proof circuit or wallet prevalence is inferred here.

On [vector 3](https://github.com/bitcoin/bips/blob/c1adae92e056679a24d0849d46a9909e5f3cbf93/bip-0032.mediawiki#test-vector-3), the zero occurs at the master instead: btcutil matches strict, legacy Bitcore differs. The Go oracle checks both expected strict extended public keys. A third case follows [btcd TestLeadingZero](https://github.com/btcsuite/btcd/blob/6097befacb9de3e10d25aa53bc5a3ddf5af2ead3/btcutil/hdkeychain/extendedkey_test.go#L1253) at `m/0'/0'` (counter 399). These are regression cases, not newly discovered bugs. [btcwallet's DeriveChild](https://github.com/btcsuite/btcwallet/blob/52244d5d1ced795d3589cf5c836d416764b7a2e0/wallet/internal/keyvault/derive.go#L130-L170) includes a conditional compatibility fallback. We test the underlying method, not a particular wallet release.

All seeds, mnemonics, keys, and Bitcoin transactions in this suite are public, disposable test fixtures. Never fund any derived address. Never paste private keys or seed phrases into the viewer.

## What this suite tests

The primary deliverable is the machine-readable corpus in `vectors/` plus its JSON Schema (`schema/suite.schema.json`) and zero-dependency fail-closed verifier (`scripts/verify-suite.mjs`). Any external implementation can run these vectors without Ergo, a specific zero-knowledge proof system, or the HTML viewer.

### Exhibit 1: Historical wallet derivation dialects (`vectors/derivation-dialects.json`)

Eleven fixtures cover four historical rules. Each row counts its named rule once. The Bitcore cross-checks on the three btcutil rows are comparisons, not additional rows.

| Dialect ID | Ecosystem | Class | Depth-0 master preserved? | Verification basis & pins | Expected incidence denominator |
| --- | --- | --- | --- | --- | --- |
| `btcutil-issue172` | Bitcoin | `serialization_bug` | Yes | Go [hdkeychain](https://github.com/btcsuite/btcd/blob/6097befacb9de3e10d25aa53bc5a3ddf5af2ead3/btcutil/hdkeychain/extendedkey.go) | Hardened step from a short derived parent |
| `bitcore-noncompliant-bip32` | Bitcoin | `serialization_bug` | No (drops leading zero at depth >= 0) | Executed directly in npm `bitcore-lib@10.10.7` (`gitHead` [bitpay/bitcore@5cf987ea](https://github.com/bitpay/bitcore/commit/5cf987eae0b62332ee995c6dbb1aa6be673f4038)); documented in [bitpay/bitcore@4c4fc8e5](https://github.com/bitpay/bitcore/blob/4c4fc8e5813608c27d4657c8f5c0da38545fe32b/packages/bitcore-lib/docs/hierarchical.md) (v11.11.10). | 1 in 256 per hardened private-parent edge (stated in `hierarchical.md`). Over 3 hardened edges on `m/44'/0'/0'` (depths 0, 1, 2): `1 - (255/256)^3 = 1.167%` of random seeds conditional on legacy Bitcore derivation. Not a real-wallet prevalence estimate. |
| `ergo-pre1627-compact` | Ergo | `serialization_bug` | Yes (32 bytes kept at depth 0; drops leading zero at depth >= 1) | Depth-2 mnemonic pinned from [ergoplatform/ergo@c1a69f65](https://github.com/ergoplatform/ergo/blob/c1a69f65df2228ce26b7d1c2360b472ef79fc55c/ergo-wallet/src/test/scala/org/ergoplatform/wallet/secrets/ExtendedSecretKeySpec.scala); depth-0 and synthetic depth-1 cases are source-modeled from [sigmastate-interpreter@23dd29f6](https://github.com/ergoplatform/sigmastate-interpreter/blob/23dd29f612249c169d09fae9bca76d7cc02e144c/sdk/shared/src/main/scala/org/ergoplatform/sdk/wallet/secrets/ExtendedSecretKey.scala) (`ExtendedSecretKey.scala` L68-77, L93-98; no Ergo binary runs inside this suite). | Derived arithmetic assuming uniform 256-bit scalars (not stated in the linked test file): 1 in 256 per hardened edge at depth >= 1. Over 2 vulnerable edges on `m/44'/429'/0'`: `1 - (255/256)^2 = 0.780%` of random seeds conditional on pre-#1627 derivation. Not a real-wallet prevalence estimate. |
| `ergo-pre-eip3-path` | Ergo | `path_convention` | Yes (non-hardened `m/k`) | Divergent mnemonic pinned from [ergoplatform/ergo@c1a69f65](https://github.com/ergoplatform/ergo/blob/c1a69f65df2228ce26b7d1c2360b472ef79fc55c/ergo-wallet/src/test/scala/org/ergoplatform/wallet/secrets/DerivationPathSpec.scala); convergent `m/1` control is source-modeled (no Ergo binary runs inside this suite) with a `crossDialectCheck` executed in `bitcore-lib@10.10.7`. | Path-convention mismatch whenever a recovery rule scans EIP-3 `m/44'/429'/0'/0/i` while a legacy wallet used `m/1`. Non-hardened `m/k` hashes compressed public keys and is immune to leading-zero hardened serialization bugs. |

**Depth-0 behavioral split (`bitcore-depth0-diverge` vs `ergo-1627-depth0-control`):** `bitcore-lib@10.10.7` (`deriveNonCompliantChild`) strips leading zero bytes at depth 0 (executed directly on both the 32-byte and 64-byte depth-0 seeds). By contrast, `sigmastate-interpreter` `ExtendedSecretKey.scala` L93-98 passes raw 32-byte master scalars directly to `ExtendedSecretKey` and strips leading zero bytes only in `deriveChildSecretKey` L68-77 (source-modeled here). Even two leading-zero serialization bugs therefore do not share identical depth-0 semantics.

**Unimplemented candidates (`status: "candidate_unimplemented"`):** `electrum-v2-seed` (`seed_to_master`) and `bitcoin-core-hd-legacy` (`path_convention`, `m/0'/0'/k'`) are listed without expected keys until reproduced against pinned upstream implementations.

### Exhibit 2: Below the hardened line (`vectors/hardened-boundary.json`, `vectors/bitcoin-inventory.tsv`, `vectors/bitcoin-controls.tsv`)

Uses a synthetic BIP48 2-of-3 P2WSH multisig (`m/48'/0'/0'/2'/0/0`) evaluated with Bitcoin Core 26.0 `libbitcoinconsensus` (single-input SegWit v0 script evaluation under pre-Taproot flags, not full transaction or block validation):

- **64 backup combinations** (`16*Alice + 4*Bob + Carol`; `0` Missing, `1` Leaf key, `2` Depth-4 branch xprv, `3` HD seed): `10` rejected, `44` spend-only, `10` satisfy both script evaluation and a hypothetical two-seed rule. Counts follow from the four synthetic states per signer, not real-wallet prevalence. Serialized transaction sizes span `348` to `350` bytes (`4` at 348 B, `51` at 349 B, `9` at 350 B) due to DER signature encoding; all 54 accepted cases map to 3 distinct transactions across signer masks.
- **Explicit adversary model:** under a hypothetical elliptic-curve break (modeled here as inverting depth-4 public keys to scalars), an adversary holding **Alice's and Bob's exported depth-4 `xpub`s** from the shared BIP48 multisig descriptor reconstructs both depth-4 `Branch xprv`s and both leaf private keys at `/0/0`, forging the exact `349`-byte serialized transaction (`wtxid` `0a0bbfe8260b467c55d480b1d164930a2b13d2e68fb48a758e88bf02d145dd88`) of Cases `60` (two seeds), `52` (Bob leaf key), and `56` (Bob branch xprv) with zero seeds and zero signer cooperation. Assuming no ancestor `xpub` above depth 4 was ever exported, climbing above the hardened edge `m/48'/0'/0' -> m/48'/0'/0'/2'` requires inverting `HMAC-SHA512`.
- **Negative controls:** `19` distinct negative `(scriptPubKey, amount, tx)` script checks (`31` total executions across 9 rows, rejecting duplicate signatures, nonempty `OP_CHECKMULTISIG` dummy, reversed signatures, 1-bit flipped signatures, altered commitments, and altered prevout amounts with `ERR_SCRIPT`).

#### TSV formats

- `vectors/bitcoin-inventory.tsv` (64 lines, no header, tab-separated): `case_code`, `signer_mask`, `matching_seeds`, `spend_accepted`, `serialized_tx_hex`.
- `vectors/bitcoin-controls.tsv` (9 lines, no header, tab-separated): `label` (`0..7` mask or `adversary_exported_xpubs`), `expected_accept`, `primary_tx_hex`, `dup_sig_tx_hex` (plus `nonempty_dummy_tx_hex`, `reversed_sigs_tx_hex`, `flipped_bit_tx_hex` on accepted mask rows).

### Exhibit 3: Parameterized migration capacity (`vectors/capacity-defaults.json`)

A transparent arithmetic scenario calculator over user-adjustable assumptions (proof witness size in KiB, base non-witness transaction bytes, UTXOs batched per seed proof, block weight share of Bitcoin's 4,000,000 WU cap, and hypothetical target UTXOs). Clearly marked as a parameterized model, not measured throughput or empirical vulnerability prevalence.

## Reproduction

### 1. Zero-dependency verification (Node.js built-ins only)

Run from inside `utxo-recovery-compat/` (or after extracting this directory standalone):

```text
node scripts/verify-suite.mjs
```

Fails closed if `vectors/receipt.json` is missing, malformed, or disagrees with any of the 5 tracked vector/TSV files. (Pass `--skip-receipt` only during pre-Rust bootstrap to check fixture consistency alone without consensus receipt binding.)

### 2. Full upstream oracle regeneration and Bitcoin Core 26.0 script check

Requires Node.js (tested on v26.3.0), Go (tested on 1.26.12), Rust (tested on 1.97.1), and a C++ toolchain for `libbitcoinconsensus`. To replay only the derivation oracles, run the first two commands, then `node scripts/generate-suite.mjs --dialects-only` and `node scripts/verify-suite.mjs`. CI compares the regenerated fixtures and both viewer copies with Git. The Bitcoin receipt binds the fixture bytes; Bitcoin Core does not check HD derivation.

```text
npm ci --prefix oracles --ignore-scripts --no-audit --no-fund
go -C oracles/btcutil test -mod=readonly github.com/btcsuite/btcd/btcutil/v2/hdkeychain -run TestLeadingZero -v
node scripts/generate-suite.mjs
cargo run --locked --manifest-path oracles/consensus-check/Cargo.toml
node scripts/verify-suite.mjs
node scripts/build-viewer.mjs
```

On Windows MSVC, set `$env:CXXFLAGS='/DSECP256K1_STATIC'` and `$env:CFLAGS='/DENABLE_MODULE_ELLSWIFT'` before running `cargo run`.

Optional offline browser regression (requires Playwright + Chromium):

```text
node scripts/test-viewer.cjs
```

## Explicit limits and scope

- **No zero-knowledge proofs or consensus rules:** this suite tests derivation compatibility, backup-topology boundaries, and arithmetic capacity scenarios. It does not implement a STARK/SNARK prover or propose a specific soft fork.
- **No prevalence claims:** synthetic incidence rates (`1 in 256` per hardened private-parent edge) are conditional on a wallet using the affected derivation code; they do not measure how many live Bitcoin or Ergo UTXOs are affected.
- **Single-input script check only:** `libbitcoinconsensus` evaluates input 0 against a fictional 100,000-satoshi prevout with pre-Taproot flags offline. No chain state, mempool policy, or full block validation is exercised, and no live UTXO is referenced or spent.
- **Separate tracks:** Ergo post-quantum custody prototypes (`SLH-DSA-SHA2-128s`, `XMSS/WOTS+`) and `SHRINCS` conformance work live elsewhere in the parent repository and are intentionally excluded from this compatibility suite.
