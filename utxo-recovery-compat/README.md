# UTXO Seed-Proof Compatibility Test Suite (v1)

An open, versioned, proof-system-agnostic test suite for evaluating which historical wallets and backup topologies a specified UTXO seed-proof recovery rule preserves or strands.

All seeds, mnemonics, keys, and Bitcoin transactions in this suite are public, disposable test fixtures. Never fund any derived address. Never paste private keys or seed phrases into the viewer.

## What this suite tests

The primary deliverable is the machine-readable corpus in `vectors/` plus its JSON Schema (`schema/suite.schema.json`) and zero-dependency fail-closed verifier (`scripts/verify-suite.mjs`). Any external implementation can run these vectors without Ergo, a specific zero-knowledge proof system, or the HTML viewer.

### Exhibit 1: Historical wallet derivation dialects (`vectors/derivation-dialects.json`)

Tests whether a specified recovery rule recognizes historical derivation behavior where the same seed and path produce different keys, with both divergent and convergent control vectors for every dialect:

| Dialect ID | Ecosystem | Class | Depth-0 master preserved? | Verification basis & pins | Expected incidence denominator |
| --- | --- | --- | --- | --- | --- |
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

Requires Node.js (tested on v26.3.0), Rust (tested on 1.97.1), and a C++ toolchain for `libbitcoinconsensus`:

```text
npm ci --prefix oracles --ignore-scripts --no-audit --no-fund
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
