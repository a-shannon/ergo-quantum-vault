# EIP-0055: Rule B (`ergo-pq/v1`) Unified Post-Quantum Key Derivation and Wallet Descriptor Standard

* Author: A. Shannon
* Status: Proposed (Submitted as [ergoplatform/eips#112](https://github.com/ergoplatform/eips/pull/112))
* Created: 09-Dec-2026
* License: CC0
* Forking: not needed
* Category: Standards Track (Wallet / Application Layer)
* Discussions-To: https://www.ergoforum.org/t/5385, https://www.ergoforum.org/t/5447

---

## Contents

* [Motivation](#motivation)
* [Specification](#specification)
  * [1. BIP39 Seed Normalization](#1-bip39-seed-normalization)
  * [2. Master Root Node (`ergo-pq/v1`)](#2-master-root-node-ergo-pqv1)
  * [3. Hardened Child Derivation (SLIP-0010 ed25519 Rule)](#3-hardened-child-derivation-slip-0010-ed25519-rule)
  * [4. Canonical Five-Level Path](#4-canonical-five-level-path)
  * [5. Deterministic Seed Expansion (`expand`)](#5-deterministic-seed-expansion-expand)
  * [6. Scheme Registry Allocation Policy](#6-scheme-registry-allocation-policy)
  * [7. Canonical Wallet Descriptor Envelope (`ergo-pq-descriptor/v1`)](#7-canonical-wallet-descriptor-envelope-ergo-pq-descriptorv1)
* [Rationale](#rationale)
* [Backwards Compatibility](#backwards-compatibility)
* [Security Considerations](#security-considerations)
* [Reference Implementations](#reference-implementations)
* [Test Vectors](#test-vectors)

---

## Motivation

Post-quantum custody on Ergo spans multiple hash-based signature families: zero-fork stateful WOTS+/XMSS vaults operable on Sigma v6 today, stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` keys (operable today via zero-fork `64 B` `ErgoTree v3` stubs and reusable without seed migration on a future native `ErgoTree v4` soft fork), rotating one-time schedules, and composite schemes such as `SHRINCS`. Requiring users to manage an independent mnemonic per signature scheme fragments wallet backups and creates severe loss risk.

EIP-3 defines deterministic `secp256k1` derivation under `m/44'/429'/account'/0/index`. Hardware signers and companion wallets commonly export depth-3 `m/44'/429'/account'` extended public keys (`xpub`). Deriving post-quantum secrets beneath the `secp256k1` BIP32 tree would entangle post-quantum custody with classical elliptic-curve derivation nodes and exposed `xpub` surfaces.

This proposal standardizes **Rule B (`ergo-pq/v1`)**:

1. A single scheme-agnostic, strictly hardened SLIP-0010 hierarchy rooted directly in the standard 64-byte BIP39 seed `S`, requiring **zero consensus fork** and **zero change** to existing EIP-3 addresses.
2. A non-colliding `schemeId` registry separating standardized schemes (`1..99`) from experimental application schemes (`100..255`).
3. A canonical non-secret JSON **Wallet Descriptor Envelope (`ergo-pq-descriptor/v1`)** with mandatory Section 7 import authentication rules covering `vaultNftId`-bound vaults, `64 B` stub-tree AST backup (`executeFromVar`), and fail-closed stateful leaf tracking.

---

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHOULD", and "MAY" in this document are to be interpreted as described in RFC 2119.

### 1. BIP39 Seed Normalization

Given a BIP39 mnemonic string `mnemonic` and optional passphrase string `passphrase` (default `""`), implementations MUST normalize both inputs with Unicode **NFKD** before executing standard BIP39 `PBKDF2-HMAC-SHA512`:

```text
S = PBKDF2-HMAC-SHA512(
      password   = UTF8(NFKD(mnemonic)),
      salt       = UTF8(NFKD("mnemonic" || passphrase)),
      iterations = 2048,
      dkLen      = 64
    )
```

### 2. Master Root Node (`ergo-pq/v1`)

Compute the 64-byte master node directly from `S` using ASCII domain key `"ergo-pq/v1"` (`0x65 72 67 6f 2d 70 71 2f 76 31`):

```text
I_root           = HMAC-SHA512(key = ASCII("ergo-pq/v1"), msg = S)
root.key         = I_root[0..31]    (32 bytes)
root.chainCode   = I_root[32..63]   (32 bytes)
```

This construction is identical to SLIP-0010 ed25519 master key derivation with domain key `"ergo-pq/v1"` substituted for `"ed25519 seed"`.

### 3. Hardened Child Derivation (SLIP-0010 ed25519 Rule)

Every derivation edge MUST be hardened. Non-hardened derivation is forbidden.

For any parent node `(parent.key, parent.chainCode)` (32 bytes each) and integer child index `i`:

1. Implementations MUST reject any `i` outside `0 <= i < 2^31` (`0 .. 2,147,483,647`).
2. Compute:

```text
CKD_hard(parent, i):
  data            = 0x00 || parent.key[0..31] || uint32_be(0x80000000 | i)   (37 bytes)
  I               = HMAC-SHA512(key = parent.chainCode[0..31], msg = data)
  child.key       = I[0..31]    (32 bytes)
  child.chainCode = I[32..63]   (32 bytes)
```

Chain codes are secret. An implementation MUST NOT export, log, or return the chain code of any node.

### 4. Canonical Five-Level Path

Every Ergo post-quantum leaf derives along five strictly hardened levels beneath `root`:

```text
pq / 429' / account' / scheme' / use' / index'
```

| Level | Field | Requirement |
| :--- | :--- | :--- |
| 1 | `429'` | Fixed SLIP-0044 Ergo coin type (`429`). |
| 2 | `account'` | Non-negative account index (`0 .. 2^31 - 1`), mirroring EIP-3 account separation. |
| 3 | `scheme'` | Scheme registry identifier (`1 .. 255`, Section 6). |
| 4 | `use'` | Scheme-defined role (`0` = secret seed material; `1` = public seed/tweak material where required). |
| 5 | `index'` | Key, vault, or leaf index within `(account, scheme, use)` (`0 .. 2^31 - 1`). |

The canonical 32-byte leaf output `leaf(account, scheme, use, index)` is `node.key` at depth 5.

### 5. Deterministic Seed Expansion (`expand`)

When a scheme requires `1 <= lengthBytes <= 64` bytes of deterministic seed material from a 32-byte leaf (for example, 48 bytes for NIST FIPS 205 `SLH-DSA-SHA2-128s`), v1 defines:

```text
expand(leaf32, labelAscii, lengthBytes):
  require(leaf32.length == 32)
  require(labelAscii is non-empty printable ASCII 0x20..0x7E)
  require(1 <= lengthBytes <= 64)
  out = HMAC-SHA512(key = leaf32, msg = ASCII(labelAscii))
  return out[0 .. lengthBytes - 1]
```

Any future scheme requiring more than 64 bytes MUST define a separately versioned expansion label and KDF specification so v1 outputs remain immutable.

### 6. Scheme Registry Allocation Policy

| `schemeId` Range | Allocation |
| :--- | :--- |
| `0` | Reserved (invalid; MUST be rejected). |
| `1` | Reference sign-once WOTS+ flag-vault ([ErgoForum #5385](https://www.ergoforum.org/t/5385)): `use = 0` secret, `use = 1` public seed. |
| `2` | Stateless NIST FIPS 205 `SLH-DSA-SHA2-128s`: `expand(leaf(a, 2, 0, i), "slh-dsa-sha2-128s", 48)` -> `SK.seed[0..15] \|\| SK.prf[16..31] \|\| PK.seed[32..47]`. The same 32-byte public key maps to distinct addresses across Layer 0 (`v3` `64 B` stub `ergo-slhdsa-pure-v1`) and future Layer 2 (`v4` native `ergo-slhdsa-native-v1`), disambiguated via Section 7 descriptors. |
| `3` | Rotating 8-leaf key schedule ([ErgoForum #5372](https://www.ergoforum.org/t/5372) / [#5385](https://www.ergoforum.org/t/5385)): `pkSeed = leaf(a, 3, 1, 0)`, 8 leaves `leaf(a, 3, 0, 0..7)`. |
| `4` | Reserved candidate slot for `SHRINCS` (SHA-256 reference composite `48 B` PK once upstream specification freezes; BIP 363, intentionally unfrozen while SL-only key format and specification PRs remain open). |
| `5..15` | Reserved for future standardized core Ergo PQ schemes (require EIP assignment). |
| `16..99` | Reserved for future standardized protocol/application schemes (require EIP assignment). |
| `100..255` | Experimental / pre-standard application range (no cross-wallet compatibility implied without explicit authenticated `schemeParams`; experimental schemes MAY specialize `use'` semantics when documented in their scheme spec, e.g., experimental Scheme `101` separate-cold-seed Hybrid `SLH-DSA-SHA2-128s` uses `use = 0` on the hot seed and `use = 1` on an independent offline cold-escape seed). |

Every standardized `schemeId` MUST freeze its hash function, byte width `n`, Winternitz parameter `w`, tree depth, tweak encoding, and signed message digest format. Altering any cryptographic parameter requires allocating a new `schemeId`. A signer implementation in which any tree node or seed-derived secret has a different value than under the computation specified for the `schemeId` (for example a pruned signer that fills subtrees with dummy nodes) also requires a new `schemeId`, even when the verifier, key format, and signature format are unchanged, so that the `scheme'` path level separates the two sets of keys (see Security Consideration 8). Caching, or another order of computation, that gives the same values is not such a change.

#### 6.1 Frozen Parameters for Schemes 1 and 3

Scheme `2` freezes all cryptographic parameters directly by reference to NIST FIPS 205 (`SLH-DSA-SHA2-128s`, pure mode, empty context) seeded by `expand(leaf(account, 2, 0, index), "slh-dsa-sha2-128s", 48)`.

Schemes `1` and `3` share the following frozen Blake2b-256 WOTS+ public commitment helper (`H = Blake2b-256` per RFC 7693, `n = 32` bytes, Winternitz base `w = 16`, `15` hash steps per chain, `64` message chains + `3` checksum chains = `67` total chains):

```text
referenceWotsCommit(secret, pkSeed, prefix):
  for c in 0..66:
    x = H(secret || byte(c))
    for s in 0..14:
      x = H(pkSeed || prefix || byte(c) || byte(s) || x)
    end[c] = x
  return H(pkSeed || end[0] || end[1] || ... || end[66])
```

- **Scheme `1` (Sign-Once WOTS+ Flag-Vault):**
  - `secret = leaf(account, 1, 0, index)`, `pkSeed = leaf(account, 1, 1, index)`, `prefix = empty (0 bytes)`.
  - `expectedCommitmentHex = hex(referenceWotsCommit(secret, pkSeed, empty))` (32 bytes / 64 hex chars).
  - Signed message digest format: compute `M = SELF.id || B(OUTPUTS[0]) || ... || B(OUTPUTS[m-1])` (at least one output, where `B` is standalone `ErgoBoxCandidate.bytesWithoutRef` in output order and `SELF.id = H(B(SELF) || creatingTransactionId || U(creationOutputIndex))`, where `U(n)` is the Scorex unsigned VLQ encoding of `n`) and `D = H(M)`. Split each unsigned byte of `D` into high nibble then low nibble (`d[0..63]`), compute `T = 960 - sum(d)`, append the 3 big-endian base-16 checksum digits `(T div 256, (T div 16) mod 16, T mod 16)` to form 67 digits, and sign the 2,144-byte WOTS+ signature `X[0, d[0]] || ... || X[66, d[66]]`, where `X[c, k]` is the value `x` of chain `c` after `k` steps of the loop above (`X[c, 0] = H(secret || byte(c))`, `X[c, 15] = end[c]`) (Sigma `Coll[Byte]` prefix `0ee010`), placed in `ContextExtension` slot `1` with empty Sigma proof bytes and exactly one spending input carrying `SELF.propositionBytes`. When constructing a transaction, wallets MUST serialize `ContextExtension` variables in strictly ascending slot order (Sigma serializes extension entries in input order without sorting; while `D` does not cover extension slot order, reordered entries alter `txId` and successor box IDs and MUST be treated as a replacement rather than an unchanged replay).
  - For inline ErgoTree parameterization (Section 7 Rule 2), flag-vault descriptors MAY specify `schemeParams` containing `flagNftId` (64-hex singleton flag NFT ID), `backstopHeight` (positive 32-bit block height), `ownerKeyHex` (66-hex compressed SEC1 public key), and `successorHashHex` (64-hex successor tree hash for `QVault2`).
- **Scheme `3` (Rotating 8-Leaf Key Schedule):**
  - `pkSeed = leaf(account, 3, 1, 0)`, depth `3` (`8` leaves indexed `i in 0..7`).
  - For each `i in 0..7`: `secret_i = leaf(account, 3, 0, i)`, `commit_i = referenceWotsCommit(secret_i, pkSeed, byte(i))`, and `leafHash_i = H(commit_i)`.
  - Compute the 3-level binary Merkle root over `[leafHash_0 .. leafHash_7]` via pairwise `parent = H(left || right)` (`4 -> 2 -> 1` nodes); `expectedMerkleRootHex = hex(root)` (32 bytes / 64 hex chars).
  - Signed message digest format: each leaf signs the same 32-byte digest `D = H(SELF.id || B(OUTPUTS[0]) || ... || B(OUTPUTS[m-1]))` with the 67-chain `64 + 3` nibble encoding, per-leaf `prefix = byte(i)`, empty Sigma proof bytes, ascending `ContextExtension` slot order (`slot 0` = output position `p` as `SInt`, `slot 1` = 2,144-byte signature, `slot 2` = 3-node bottom-up Merkle authentication path for current leaf `i`, and on rekey `slot 3` = 3-node path for successor leaf `j` with `i < j < 8`). Leaf skips (`i -> j`) are valid; when admitting a rekey to `j`, the wallet MUST atomically retire current leaf `i` AND all skipped leaves `i + 1 .. j - 1` (setting `highWaterLeafIndex = j`), and on close (or any terminal/flag spend) MUST atomically retire all remaining leaves (`highWaterLeafIndex = 8`).

#### 6.2 Frozen Layer 0 Scheme `2` (`ergo-slhdsa-pure-v1`) Address Template and Signed Digest Format

Independent wallets deriving Layer 0 (`ErgoTree v3`) Scheme `2` receive addresses from `S` alone MUST construct the exact `1,660`-byte standalone verifier AST and `64`-byte stub ErgoTree below (verified byte-identical between `sigma-state 6.0.3`, unmodified `ergo-6.0.8.jar` / `sigma-state 6.0.7`, and unmodified `ergo-6.0.9.jar` / `sigma-state 6.0.10`):

1. **Base `1,660`-byte Mainnet Standalone Verifier AST Template (32-byte zeroed key slot at byte offsets `61..92`; 33-byte ASCII domain tag at byte offsets `554..586`, with the 7-byte network suffix `"mainnet"` / `"testnet"` at byte offsets `580..586`):**
   ```text
   d805d601e30002d60295e67201e4720102ffd603102300020406080a0c0e10121416181a1c1e20222426282a2c2e30323436383a3c3e404244d6040e20
   <32-byte primaryPqPk at offset 61..92>
   d6050e040000000095ec959372020203d801d606b1a595edededed9272060402907206040493b1a40402928cc7a70104009299a38cc7a70104e09e60d801d607b2a5040000ededededededededec9372060402d801d608b2a5040200ed93cbc272080e20e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb37593b1db63087208040093c27207c2a793db63087207db6308a7efe6c672070404928cc772070199a3040a92c1720799c1a7058092f40190c17207c1a792c17207058092f40190b1c472079ab1c4a7040201000100959372020202ededededed92b1a4040494c5b2a4040000c5a793c2b2a4040000c2a7928cc7b2a404000001040092a38cc7b2a4040000018f99a38cc7b2a4040000010480a980010100d10101959372020200d801d606e3010e95eded0101e6720693b1e4720604e07ad810d607b4720404000420d608b372070e30000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000d6098301020200d60ae47206d60bb3b4720a040004207207d60cb4720404200440d60ddb6501fed60eccb3b3720bccb3b3b3720b720c0e020000b0a5b0720db0a4cbb3b3b3b3b3b30e21
   <33-byte ASCII domainTag "ergo-slhdsa-pure-vault/v1/mainnet" or "ergo-slhdsa-pure-vault/v1/testnet" at offset 554..586>
   8301027202c5a7c2a7db0406b1a4db0406b1720ddb0406b1a5d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c58c720e02d9010e3c0e63cbb38c720e01c48c720e027205d60fdc050a7cb37209b4720e042a04380105feffffffffffff3fd610b3b3720872097a720fd6117eb2720e04380004d6127eb2720e043a0004d6139a9c9e958f721104009a721104800472110404048004958f721204009a72120480047212d614db04067213d615b4720504000400d616b3b3721083010202037214d1938cb0b472030400040e8602b4ccb3b3b3b3b372108301020204721472057205b0b472030400041c7215d901174c0ed807d6198c721702d61a9c9d721904040406d61b7eb2720e9a721a04020004d61c958f721b04009a721b048004721bd61d9a9c721904804095939e721904040400d801d61d7eb2720e721a00049a9c958f721d04009a721d048004721d04209d721c0420d801d61d7eb2720e9a721a040400049a9c9e721c0420048004958f721d04009a721d048004721dd61e9a04209c721904a003d61f9a721e0420b38c7217018cb0b47203040004188602b4ccb3b3b372167205db0406721db4720a721e721f04000420721dd901204c4c0ed807d6228c722002d6238c722001d6248c722302d6259d72240404d6268c722301d6279a721f9c72220420d628b4720a72279a722704208602b4ccb3b3b37216db04069a72220402db0406722595939e722404040400b372267228b3722872260400042072250104000420dc0509dc050c720f010412017e721305d901174c4d0ed80ad6198c721702d61a8c721701d61b8c721a02d61cdc050d721b010412d61db3b372088301027d7219027a721cd61e7ddc050a721b0105fe0704d61fdb0406721ed620b0b47203040004208602b47203040004000400d901204c4c10d805d6228c722001d6237eb28c721a018c7220020004d624958f722304009a72230480047223d6259d72240420d6269e722404208602b38c722201830204722572269a8c7222029999043c72257226d6218c722002d6229a04e02d9c721904800b86028cb0b47203040004128602b4ccb3b3b3b3b3721d8301020201721f72057205b072037215d901234c0ed802d6258c722302d6269a72229c72250420b38c722301b0b4b472030400041eb2b38c7220018303049e9d722104800404209e9d7221042004209e72210420722500041eb4720a72269a72260420d901274c0eb4ccb3b3b3b3b3721d7209721fdb04067225db04068c7227028c7227010400042004000420721ed901234c4c0ed807d6258c722302d6268c722301d6278c722602d6289d72270404d6298c722601d62a9a9a722204e0089c72250420d62bb4720a722a9a722a04208602b4ccb3b3b3b3b3721d83010202027205db04069a72250402db0406722895939e722704040400b37229722bb3722b722904000420722801721c01720cd10100d10100
   ```
2. **Stub Wrapping & P2S Address Encoding:** Compute `astHash = blake2b256(ast1660)` (`32` bytes), construct the `64`-byte Sigma v6 stub with fixed `verifierVarId = 7` (`0x07`) via Section 7 Rule 2 (`1b3e020e20 || hex(astHash) || 0100d801d601e3070e95ede6720193cbe472017300d40807d17301`), and encode the Ergo P2S address as `Base58(prefix || stub64 || blake2b256(prefix || stub64)[0..3])` with `prefix = 0x03` (`mainnet`) or `0x13` (`testnet`).
3. **Signed Message Digest Format (`txDigest`, 32 bytes):** Pure Mode `0` signs `txDigest` directly under NIST FIPS 205 `SLH-DSA-SHA2-128s` (pure mode, empty context: `M' = 0x00 || 0x00 || txDigest`), passed in `ContextExtension` vars `0 -> SByte(0)`, `1 -> Coll[Byte](sig7856)`, `7 -> Coll[Byte](ast1660)` (Mode `2` delegates multi-UTXO batches to non-expired `INPUTS(0)` using `0 -> SByte(2), 7 -> Coll[Byte](ast1660)`; Mode `3` is unsigned solo 3-year rent refresh using `0 -> SByte(3), 7 -> Coll[Byte](ast1660)`):
   ```text
   dom = ASCII("ergo-slhdsa-pure-vault/v1/" || network)   // network in {"mainnet", "testnet"}
   acc = blake2b256(
     dom || byte(mode) || SELF.id[32] || SELF.propositionBytes ||
     uint32_be(INPUTS.size) || uint32_be(CONTEXT.dataInputs.size) || uint32_be(OUTPUTS.size)
   )
   for b in INPUTS:              acc = blake2b256(acc || b.id)
   for d in CONTEXT.dataInputs:  acc = blake2b256(acc || d.id)
   for o in OUTPUTS:             acc = blake2b256(acc || o.bytesWithoutRef)
   txDigest = acc
   ```
4. **Hex Case, Discovery Gap Limit & Classical Derivation Dialects:**
   - **Hex canonicalization:** Conforming writers MUST emit lowercase hexadecimal strings in descriptors and recovery cards; conforming importers MUST accept case-insensitive valid hexadecimal strings and normalize to lowercase before equality checks.
   - **Receive-address discovery gap limit:** Wallets scanning deterministic Scheme `2` receive addresses from mnemonic SHOULD scan consecutive indices per `(account, templateId)` with a default gap limit of at least `20` unused indices (scanning both `ergo-slhdsa-pure-v1` and, once Layer 2 activates, `ergo-slhdsa-native-v1`).
   - **Account discovery:** A restored wallet scans accounts from `0` and stops at the first account without a used address. A wallet MUST NOT open an account while the preceding one is unused, and SHOULD NOT give out an address whose index exceeds the last used one by more than the gap limit. An address counts as used once a box with its `ErgoTree` has existed on the chain, spent or not.
   - **Classical derivation dialects (for experimental Scheme `101` Hybrid recovery):** Because Ergo wallets historically produced three distinct `secp256k1` derivation dialects (`"canonical-eip3"` `m/44'/429'/account'/0/index`, `"pre-1627-eip3"` with Ergo's pre-`#1627` leading-zero scalar bug on the same path, and `"pre-eip3-legacy"` using root `"m"` for index `0` and `"m/<index>"` for `index >= 1`), Scheme `101` descriptors and Public Recovery Cards MAY record `classicalDerivationPath` (allowing `"m"` through depth `10`) and `classicalDerivationDialect` (`"canonical-eip3" | "pre-1627-eip3" | "pre-eip3-legacy"`).

### 7. Canonical Wallet Descriptor Envelope (`ergo-pq-descriptor/v1`)

Rule B can reproduce a signing key only if the key was derived from the corresponding seed and path. An omnibus key generated independently in an HSM cannot be recovered from a Rule B descriptor; continuity or migration for that key depends on a separate custody procedure.

Seed-only recovery may require additional non-secret vault information:

1. Stateful vaults whose Merkle root is domain-separated by an on-chain `vaultNftId` cannot be scanned from `S` alone without knowing `vaultNftId`.
2. Zero-fork `64 B` stub-tree vaults (`executeFromVar[SigmaProp](verifierVarId)`) do not publish their standalone verifier AST bytes on chain before first spend; recovery requires the exact verifier AST or sufficient authenticated information to reconstruct it (Scheme `101` cold-only recovery requires authenticated public material beyond the cold mnemonic, such as a retained descriptor, a verified Public Recovery Card, or a previously disclosed, authenticated on-chain AST).

Conforming wallets SHOULD export and import the following non-secret JSON envelope:

```json
{
  "format": "ergo-pq-descriptor/v1",
  "ruleVersion": "ergo-pq/v1",
  "network": "mainnet",
  "schemeId": 100,
  "schemeParams": {
    "vaultType": "single-device-hash",
    "tier": "L5-256",
    "treeDepth": 10
  },
  "account": 0,
  "index": 0,
  "stateful": true,
  "vaultNftId": "<64-hex-or-null>",
  "expectedMerkleRootHex": "<32-48-or-64-hex-matching-tier-or-null>",
  "expectedCommitmentHex": null,
  "expectedPublicKeyHex": null,
  "expectedErgoTreeHashHex": "<64-hex-blake2b256-of-resting-ergoTree>",
  "isStubWrapped": true,
  "verifierVarId": 7,
  "verifierAstBytesHex": "<even-hex-or-null-if-inline>",
  "verifierAstHashHex": "<64-hex-or-null-if-inline>",
  "highWaterLeafIndex": 0
}
```

#### Mandatory Verification Rules on Import and Funding

1. **Strict Schema Validation (Necessary but NOT Sufficient):**
   - Reject non-plain JSON objects, unknown top-level keys outside the 18 canonical envelope fields above, or objects containing unsafe prototype keys (`__proto__`, `constructor`, `prototype`) or forbidden secret key names (`bip39SeedHex`, `seed64`, `seed64Hex`, `coldSeed64`, `coldSeed64Hex`, `mnemonic`, `passphrase`, `leafHex`, `leafHexes`, `leaf`, `secretHex`, `vaultSeedHex`, `seed48Hex`, `skSeedHex`, `skPrfHex`, `privateKeyHex`, `xprv`, `masterSeedHex`, `chainCode`, `chainCodeHex`, case-insensitive) at ANY nesting depth (Public Recovery Cards MUST apply the same recursive secret-key rejection and an equally strict allowlist of their own top-level fields: `format` (MUST equal `ergo-pq-recovery-card/v1`), `network`, `account`, `index`, `templateId`, `p2sAddress`, `stubErgoTreeHex`, `verifierAstHashHex`, `classicalPkHex`, `primaryPqPkHex`, `escapePqPkHashHex`, and optional or `null` `classicalDerivationPath` and `classicalDerivationDialect`). Reject unrecognized `format` / `ruleVersion` / `network`, non-integer or out-of-range `schemeId` (MUST be an integer in `1..255`) or unassigned `schemeId` (`4..99`), non-integer or out-of-range `account`/`index` (MUST be integers in `0 .. 2^31 - 1`), non-boolean `stateful` or `isStubWrapped`, invalid `vaultNftId` (MUST be `null` or 64-hex), invalid `expectedErgoTreeHashHex` (MUST be 64-hex), or non-null `schemeParams` that is not a plain object or contains unsafe/secret keys. `schemeParams.vaultType` and `schemeParams.templateId` MUST be strings of printable ASCII characters (`0x20` to `0x7E`) when present and non-null. Before an importer compares such a label with one that a rule below forbids, it MUST remove the spaces (`0x20`) before and after the label and change `A` to `Z` into lower case.
   - Enforce `highWaterLeafIndex` consistency with `stateful`: when `stateful = true`, `highWaterLeafIndex` MUST be an integer in `0 .. 2^31 - 1`; when `stateful = false`, `highWaterLeafIndex` MUST be `null`.
   - Enforce mutual exclusion across key-material fields: exactly one of `expectedMerkleRootHex`, `expectedCommitmentHex`, or `expectedPublicKeyHex` MUST be non-null (omitted unused key-material fields MAY be treated as `null` for v1 compatibility), together with exact per-scheme schema constraints:
     - Scheme `1`: `stateful = true`, 64-hex `expectedCommitmentHex`; optional `schemeParams` may contain only `flagNftId` (64-hex), `backstopHeight` (positive 32-bit integer), `ownerKeyHex` (valid 66-hex compressed secp256k1 point), and `successorHashHex` (64-hex); `highWaterLeafIndex <= 1`.
     - Scheme `2`: `stateful = false`, `vaultNftId = null`, `highWaterLeafIndex = null`, 64-hex `expectedPublicKeyHex`. When targeting Layer 0 zero-fork `64 B` stubs (`isStubWrapped = true`), the frozen `ergo-slhdsa-pure-v1` template fixes `verifierVarId = 7`; descriptors SHOULD set `schemeParams = { "vaultType": "stateless-slhdsa-pure", "templateId": "ergo-slhdsa-pure-v1" }` (importers MUST infer either or both fields when `schemeParams` or the field is omitted/`null` on stub-wrapped Scheme `2`, and MUST reject contradictory values or unknown keys in stub Scheme `2` `schemeParams`). Future native Layer 2 (`ErgoTree v4`) inline descriptors (`isStubWrapped = false`) SHOULD set `schemeParams.templateId = "ergo-slhdsa-native-v1"` (and MUST NOT set `templateId = "ergo-slhdsa-pure-v1"` or `vaultType = "stateless-slhdsa-pure"`).
     - Scheme `3`: `stateful = true`, `index = 0`, `highWaterLeafIndex <= 8`, 64-hex `expectedMerkleRootHex`.
     - Experimental Scheme `100`: `stateful = true`, non-null 64-hex `vaultNftId`, non-empty plain `schemeParams` with string `vaultType` in `{"single-device-hash", "hybrid-escape", "multi-device-avl", "fixed-dao", "dynamic-dao", "bridge-guard", "inheritance", "eltoo"}`, string `tier` in `{"L1-128", "L3-192", "L5-256"}` with matching `32`/`48`/`64`-hex `expectedMerkleRootHex`, integer `treeDepth` in `1..16`, and `highWaterLeafIndex <= 2^treeDepth`.
     - Experimental Scheme `101` (`ergo-slhdsa-hybrid-v1`): `stateful = false`, `vaultNftId = null`, `highWaterLeafIndex = null`, `isStubWrapped = true`, fixed `verifierVarId = 7`, 64-hex `expectedPublicKeyHex`, and plain `schemeParams` requiring `vaultType = "stateless-slhdsa-hybrid-escape"`, `templateId = "ergo-slhdsa-hybrid-v1"`, `escapeKeyCustody = "separate-cold-seed"`, valid compressed 33-byte secp256k1 `classicalPkHex` (66-hex), and 64-hex `escapePqPkHashHex != blake2b256(expectedPublicKeyHex)` (plus optional or `null` `classicalDerivationPath` accepting `"m"` through depth `10` and optional or `null` `classicalDerivationDialect` in `{"canonical-eip3", "pre-1627-eip3", "pre-eip3-legacy"}`).
     - Experimental Schemes `102..255`: non-empty plain `schemeParams`, plus key material matching either a `32`/`48`/`64`-hex `expectedMerkleRootHex`, a `64`-hex `expectedCommitmentHex`, or a `64`-hex `expectedPublicKeyHex`.
   - For stub-wrapped descriptors (`isStubWrapped = true`), schema validation MUST verify integer `verifierVarId` in `0..126` (tightened to `4..126` for generic import/recovery and `4..124` for generic new funding by Rule 2 below, and fixed to `7` for the two frozen stateless templates `ergo-slhdsa-pure-v1` and `ergo-slhdsa-hybrid-v1`), non-empty even-length hex `verifierAstBytesHex`, 64-hex `verifierAstHashHex`, and `blake2b256(verifierAstBytes) == verifierAstHashHex`. For non-stub descriptors (`isStubWrapped = false`), `verifierVarId`, `verifierAstBytesHex`, and `verifierAstHashHex` MUST all be explicitly `null`.
2. **Independent Script-Hash and Stub Reconstruction (Mandatory Section 7 Authentication):**
   - Schema validation alone NEVER authorizes funding or import.
   - Before funding or importing an **inline** descriptor, the wallet MUST independently derive the fully parameterized `ErgoTree` for the intended scheme, parameters, and network from its own keys and a contract template it already trusts (never taking the tree or its hash from the descriptor or its sender, and never accepting a hash-only inline import pre-activation), verify `blake2b256(ergoTree) == expectedErgoTreeHashHex`, reject Ergo's 192-bit `Pay2SHAddress` script across ALL schemes, and, as an additional check that never replaces that derivation, verify that the inline `ErgoTree` embeds the scheme's derived public key material (`expectedCommitmentHex` for Scheme `1`, `expectedPublicKeyHex` for Scheme `2`, `expectedMerkleRootHex` for Scheme `3`) for the intended scheme, parameters, and network.
   - Wallets **MUST NOT** wrap Rule B PQ vaults in Ergo's 24-byte `Pay2SHAddress` (`ErgoAddress.scala` slices `blake2b256(getVar[Coll[Byte]](126).get)` to 192 bits, which caps collision resistance at the `2^96` classical birthday bound; see Security Consideration 7); wallets MUST use full `P2S` addresses (inline or 256-bit `64 B` stub).
   - Before funding or importing a **stub-wrapped** descriptor (`isStubWrapped = true`), the wallet MUST require `verifierVarId = 7` for the two frozen stateless templates (`ergo-slhdsa-pure-v1` and `ergo-slhdsa-hybrid-v1`) and for generic stub schemes MUST require `verifierVarId` in `4..124` for **new funding** (default `7`; reserving `0..3` for vault witnesses, `125..126` for `Pay2SHAddress.scriptId` (`126`) and any future `v4` 64-bit storage-rent slot (`125` or `126`), and `127` for legacy statutory storage rent) while preserving `4..126` reconstruction for backwards-compatible **import/recovery** of already-issued generic stub descriptors (authenticated legacy `125..126` imports MUST withhold receiving-address display for new funding, reported by the reference library as `authenticated = true` with `displayAddressAllowed = false`), verify `blake2b256(verifierAstBytes) == verifierAstHashHex`, deterministically reconstruct the `64 B` Sigma v6 (`treeVersion = 3`) stub ErgoTree (where `hex2(verifierVarId)` is the zero-padded 2-character lowercase hex byte, e.g., `07` for `7`):
     ```text
     1b3e020e20 || verifierAstHashHex || 0100d801d601e3 || hex2(verifierVarId) || 0e95ede6720193cbe472017300d408 || hex2(verifierVarId) || d17301
     ```
     verify `blake2b256(stubErgoTree) == expectedErgoTreeHashHex`, and independently authenticate `verifierAstBytes` against the wallet's expected parameterized contract template.
   - When importing into a wallet holding `S`, the wallet SHOULD also re-derive the expected key material from `(S, account, index)` and reject any mismatch.
   - **Pre-Activation `ErgoTree v4+` Gate and Scheme `2` Dual-Template Scanning:** Before displaying or funding any descriptor, wallets MUST reject any `ErgoTree` whose header version nibble (`treeBytes[0] & 0x07`) is `>= 4` (unactivated soft-fork version), any descriptor carrying a pre-activation native template or vault label (`"ergo-slhdsa-native-v1"` or `"stateless-slhdsa-native"`, case-insensitive) across ALL schemes (inline or stub-wrapped), and any hash-only inline import whose `ErgoTree` header bytes cannot be inspected, until independent current activation evidence confirms that native `SLH-DSA-SHA2-128s` is actually active on the selected network and canonical branch (a `blockVersion >= 5`, a `v4` header, or `EIP-0045` opcode `0xB9` activation alone NEVER establishes native `SLH-DSA` activation; recheck activation evidence after any network change or reorganization). When recovering a Scheme `2` account from mnemonic after a future Layer 2 activation, wallets SHOULD scan both Layer 0 (`ergo-slhdsa-pure-v1`) and Layer 2 (`ergo-slhdsa-native-v1`) templates for each derived public key so funds are not missed across the upgrade.
   - **Non-Secret Output Hygiene:** Descriptors, Public Recovery Cards, public address-batch outputs, and wallet logs MUST NEVER expose secret derivation fields (`bip39SeedHex`, `seed64`, `seed64Hex`, `coldSeed64`, `coldSeed64Hex`, `mnemonic`, `passphrase`, `leafHex`, `leafHexes`, `leaf`, `secretHex`, `vaultSeedHex`, `seed48Hex`, `skSeedHex`, `skPrfHex`, `privateKeyHex`, `xprv`, `masterSeedHex`, `chainCode`, `chainCodeHex`), and importers MUST actively reject any descriptor or recovery card containing them.
   - **Singleton Issuance and Backup Gate Before Receive Display:** For every non-null `vaultNftId`, every Scheme `1` `schemeParams.flagNftId`, and any additional template-bound singleton token, script authentication alone leaves the address available only for recovery (`displayAddressAllowed = false`). Before displaying a receiving address or offering a new deposit, the wallet MUST independently verify the authenticated mint transaction on the selected network (matching first input ID to token ID and summing issuance across all mint outputs to confirm total minted supply of exactly `1`; a current box balance of `1` cannot establish issuance), confirm durable backup of the exact descriptor and keys, and pass those wallet observations out-of-band (never inferred from the imported descriptor).
   - **Exhausted One-Time Keys:** Let `N` be the one-time key capacity (`1` for Scheme `1`, `8` for Scheme `3`, `2^treeDepth` for Scheme `100`). When `highWaterLeafIndex = N`, the wallet MUST NOT display a receiving address or offer a new deposit (`displayAddressAllowed = false`). It MAY still import the descriptor for recovery. Wallets SHOULD warn, and ask for an explicit confirmation, when two leaves remain on Scheme `3` or one tenth of the leaves remain on Scheme `100`.
3. **STOP-on-Rollback and Authenticated Signing Journal for Stateful Schemes:**
   - A backup descriptor plus on-chain counter cannot detect an unconfirmed signature previously released off-chain.
   - Production wallets supporting stateful one-time schemes MUST durably reserve each leaf (and on Scheme `3` skips `i -> j`, atomically retire `i..j-1` and set `highWaterLeafIndex = j`; on terminal/close/flag spends, retire all remaining slots with `highWaterLeafIndex = N`) in an **authenticated signing journal** under a single writer BEFORE invoking the signer or releasing a signature.
   - A copy of a wallet is a second signer. After a restore from a backup, a virtual machine snapshot, a copied file, or a forked process, the journal can be older than the last signature. The wallet MUST keep stateful signing disabled until no other copy can sign and the journal agrees with a record kept outside the restored copy. A journal stored in the same file as the seed is not such a record, because an older file brings back an older journal. The on-chain counter is not enough either: it does not show a signature that was released and never confirmed. A wallet rebuilt from the mnemonic alone has no journal, so it cannot sign with a one-time key. Wallets MUST tell the user this before funding Schemes `1` and `3`.
   - When transferring a stateful key to another signer, stop both signers, authenticate the journal, and reconcile it with the receiving signer's records, retaining all reservations and released signatures (including those never broadcast). If records conflict or freshness cannot be established, keep signing disabled; otherwise apply the checks below before enabling only the receiving signer (and apply the same procedure in reverse before reactivating the previous signer).
   - If on-chain `counter < highWaterLeafIndex` (reorg, stale node, or storage-rent recreation), if journal freshness cannot be established, or if an unresolved pending signature exists at `counter`, the wallet MUST **fail closed and refuse to sign**. Never sign using `max(local, on-chain)` and never sign a second transaction with an already-signed one-time leaf. When constructing transactions, emit `ContextExtension` entries in strictly ascending slot order and treat any on-chain transaction with a different slot order as a replacement rather than an unchanged replay.

---

## Rationale

- **Forking directly from `S` via `"ergo-pq/v1"`:** Avoids coupling PQ keys to EIP-3 `secp256k1` nodes or exposed depth-3 `xpub` keys while remaining compatible with standard SLIP-0010 hardware derivation primitives (`HDW_ED25519_SLIP10` with custom seed key).
- **Hardened-only hierarchy:** Post-quantum hash-based keys do not support BIP32 additive public key derivation; hardening every level prevents any compromised sibling leaf or chain code from leaking parent or sibling material.
- **Explicit experimental range (`100..255`):** Lets application prototypes deploy zero-fork vaults today without squatting on low scheme IDs (`1..99`) reserved for formal EIPs.
- **Relation to SLIP-0021, SLIP-0027, and SLIP-0028:** These documents derive post-quantum key inputs as SLIP-0021 secret keys. Rule B uses the hardened SLIP-0010 rule with its own root string. With secret chain codes, both rest on HMAC-SHA512 being a pseudorandom function. Rule B places `scheme'` below `account'` and above the key index, as SLIP-0027 recommends, and takes signing material only from nodes that have no children.

---

## Backwards Compatibility

Rule B is 100% additive at the wallet/application layer. Existing EIP-3 (`m/44'/429'/account'/0/index`) `secp256k1` keys, addresses, transactions, and Ergo node consensus rules remain completely unaffected.

---

## Security Considerations

1. **Depth-3 `xpub` isolation:** Compromising an exported EIP-3 `m/44'/429'/account'` `xpub` (even under Shor's algorithm) provides no direct derivation path to `HMAC-SHA512("ergo-pq/v1", S)` (though an exposed `xpub` remains an offline dictionary-testing oracle against low-entropy mnemonics).
2. **Emergency break-glass boundary:** Because `S` roots both classical EIP-3 keys and Rule B PQ keys, no emergency recovery protocol MAY disclose `S` in plaintext on chain. Any ZK-free commit-reveal fallback MUST disclose at most the hardened coin-level classical node `m/44'/429'`.
3. **Hardware wallet verification boundary:** While `ledger-secure-sdk` (`include/os_seed.h`) exposes `os_perso_derive_node_with_seed_key` / `os_derive_bip32_with_seed_no_throw` accepting `HDW_ED25519_SLIP10` with a custom seed key, physical on-device verification remains required to confirm Bolos app-manifest path-whitelisting policy for `429'` under `"ergo-pq/v1"`.
4. **Mnemonic entropy boundary:** A 12-word mnemonic without an additional secret passphrase supplies 128 bits of entropy (idealized single-target Grover work on the order of `2^64`). With an empty passphrase the BIP39 salt is the constant `"mnemonic"`, so one search tests all such wallets at once: with `2^27` such wallets, finding one takes about `2^101` classical guesses or `2^50` idealized Grover iterations. For 15-word mnemonics (the Ergo node default, `seedStrengthBits = 160`) the figures are about `2^133` and `2^66`. High-value post-quantum migrations SHOULD consider a fresh 24-word (256-bit) mnemonic rather than reusing a weak or historically exposed 12-word seed.
5. **Cross-network one-time key reuse hazard:** The Rule B path `pq/429'/account'/scheme'/use'/index'` is network-agnostic, and `"network"` in `ergo-pq-descriptor/v1` is metadata only. Schemes without on-chain `vaultNftId` or `networkPrefix` domain separation (such as Schemes `1` and `3`) derive identical one-time keys on Testnet and Mainnet. Wallets and users **MUST NOT** reuse a Mainnet mnemonic on Testnet for any stateful/one-time Rule B scheme.
6. **Experimental Scheme `101` custody and cold-recovery boundary:** In the default Scheme `101` (`ergo-slhdsa-hybrid-v1`) layout, custody is "either seed" rather than 2-of-2: with the required public recovery material, either seed can authorize its respective spend mode (`S_hot` via Mode `0`, unless `classicalPk` is held on independent classical hardware that must also sign Mode `0`, and `S_cold` immediately via Mode `1` because v1 has no timelock). Because the `1,799 B` Hybrid AST commits public keys derived from `S_hot` and the escape key hash from `S_cold`, neither mnemonic alone can reconstruct the AST without the counterparty's public commitment; cold-only recovery in particular requires authenticated public material beyond the cold mnemonic (such as a retained descriptor, a verified Public Recovery Card, or a previously disclosed, authenticated on-chain AST via `recoverAstFromChain`; see [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md) and [WALLET-QUICKSTART-CHECKLIST.md](WALLET-QUICKSTART-CHECKLIST.md)).
7. **192-bit `Pay2SHAddress` prohibition:** Wallets **MUST NOT** wrap Rule B PQ vaults in Ergo's 24-byte `Pay2SHAddress`, which truncates `blake2b256(getVar[Coll[Byte]](126).get)` to 192 bits. That caps classical collision resistance at the `2^96` birthday bound, against `2^128` for the full 256-bit hash of `64 B` P2S stub vaults. The BHT quantum algorithm needs fewer queries (`~2^64` vs. `~2^85.3`) but about as much memory as queries, so it is a secondary, memory-bound argument. Always use full `P2S` addresses (inline or `64 B` stub).
8. **Divergent signer builds on one seed:** Two signers that derive the same secret seeds but get different values for lower hypertree nodes can sign two different lower-layer roots with one top-layer one-time key, which can enable forgery. With the `512` top-layer keys of `SLH-DSA-SHA2-128s` (`h' = 9`), and if every lower subtree differs, such a reuse occurs with probability about `5%` after `5` signatures from each build and about `54%` after `20`. Section 6 therefore requires a new `schemeId` for any signer in which a tree node or seed-derived secret has a different value.

---

## Reference Implementations

All reference artifacts are open source in [`a-shannon/ergo-quantum-vault`](https://github.com/a-shannon/ergo-quantum-vault) (companion reference implementation for EIP-0055 proposal [`ergoplatform/eips#112`](https://github.com/ergoplatform/eips/pull/112)). Note: the returned verification scope labels (`section-5-full-authenticated`, `section-5-stub-binding-only`, `section-5-rejected`) retain Section 5 naming from the repository's original draft layout, which corresponds directly to Section 7 of this EIP, alongside explicit `authenticated`, `displayAddressAllowed`, and `coldSeedVerified` booleans.

- **Master Architecture, Wallet Integration & Quickstart:** `docs/PQ-MIGRATION-ARCHITECTURE.md`, `docs/WALLET-INTEGRATION-SLHDSA.md`, and `docs/WALLET-QUICKSTART-CHECKLIST.md`
- **Scala / JVM:** `src/main/scala/ergo/quantum/RuleBKeyDerivation.scala` (`sbt --error "run export-rule-b-vectors"`) and `src/main/scala/ergo/quantum/SlhDsaSpendVectors.scala`
- **Zero-Dependency ESM + TypeScript Library (Rule B + Full Section 7 Import Verifier & Scheme 101 Recovery Helpers):** `scripts/ergo-pq-rule-b.mjs`, `scripts/ergo-pq-rule-b.d.ts`, and `scripts/ergo-pq-rule-b.d.mts`
- **Zero-Dependency Pure-JS `SLH-DSA-SHA2-128s` Wallet Signer & Tx Builder SDK:** `scripts/ergo-pq-slhdsa-wallet.mjs`, `scripts/ergo-pq-slhdsa-wallet.d.ts`, `scripts/ergo-pq-slhdsa-wallet.d.mts`, and `scripts/verify-slhdsa-wallet-sdk.mjs`
- **Browser Pure-JS HD Engine & CLI Demo:** `docs/ergo-pq-rule-b-hd.js` and `scripts/demo-rule-b-hd-slhdsa.mjs`
- **SDK Verification Test Suites:** `scripts/test-rule-b-sdk.mjs` (`691` automated negative checks across Schemes `1, 2, 3, 100, 101`, `9/9` classical Ergo derivation vectors, `10/10` browser HD parity, and Scheme `101` public recovery-card / chain-recovery helpers) and `scripts/verify-rule-b-vectors.mjs`
- **Machine-Readable Vector Packs:** `docs/rule-b-test-vectors.json` and `docs/slhdsa-spend-vectors-v1.json`

---

## Test Vectors

### Vector Set 1: Standard BIP39 Mnemonic, Empty Passphrase

- `mnemonic`: `"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"`
- `passphrase`: `""`
- `bip39Seed`: `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4`
- `root.key`: `6fb665e5d01fa298da3586ac1d91c97396920acc43b1661f82d3dd64af8d6a3a`
- `root.chainCode`: `0a352cd486403761c37992c7131ec9cc20618a1352c63431ff13de3bc3f3121c`
- `pq/429' key`: `968c40d14d85695e0b5c4b67c45502823d0d335161f9ae2386a07e1fa1840fcb`
- `pq/429' chainCode`: `b15f2a2433d6e5dcd43fea2b4e3ff3b4ba110339b0ab6180aa1e972e36996953`
- `pq/429'/0' key`: `f629f5c3c4f943e3dbd2001fdd28399de9d274bbca97a602e4a0a31a98a7c085`
- `pq/429'/0' chainCode`: `f5646588bb5ffa50de95012446cc0ed859fa4315e8bd594cae399f771a98df52`
- Scheme `1` `leaf(0, 1, 0, 0)`: `814126ba88dbcd6ffc6ba0e71bb0d816b977bd0c055fac1b945267d5b80bd8e5`
- Scheme `1` `leaf(0, 1, 1, 0)`: `5d8910702c7736f13675dc8658905481e402c082f390ea3890f2546120bbd14c`
- Scheme `1` `vault0Commitment`: `e0c3312f15ca107b405ebfc24c1f569aab90f6b21eab7f95f96c84e94feaa66e`
- Scheme `2` `leaf(0, 2, 0, 0)`: `4c3ed6f350b8d9d6f772f15ca6239096daed02cdb51e94315d443f58be66e87f`
- Scheme `2` `expand(..., "slh-dsa-sha2-128s", 48)`: `9b1a103a2e727a557cb3d321f9c36b88dad9242c9c88ab350739cfb78d7ca9f8f8739c94ad3953a3f21d4760a2a7d3e1`
- Scheme `2` FIPS 205 `SLH-DSA-SHA2-128s` PK (32 B): `f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69`
- Scheme `2` `ergo-slhdsa-pure-v1` mainnet AST hash (`blake2b256(ast1660)`): `185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf6`
- Scheme `2` `ergo-slhdsa-pure-v1` mainnet `64 B` stub ErgoTree: `1b3e020e20185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf60100d801d601e3070e95ede6720193cbe472017300d40807d17301`
- Scheme `2` `ergo-slhdsa-pure-v1` mainnet P2S address: `2o3LeikNyRC2sTFHTgCHZXQhDF6baFTdNzf8H65oeykCYyBCT2WyVm7RCpPpELQ3zMcuv6fDQvwpBsSArM3L5PSAqrukn6`
- Scheme `2` `ergo-slhdsa-pure-v1` testnet AST hash (`blake2b256(ast1660)`): `90ca26424f334ecfbf3a12c641acfaa3ca06d39936a4c513be4f43b3854b4c4d`
- Scheme `2` `ergo-slhdsa-pure-v1` testnet `64 B` stub ErgoTree: `1b3e020e2090ca26424f334ecfbf3a12c641acfaa3ca06d39936a4c513be4f43b3854b4c4d0100d801d601e3070e95ede6720193cbe472017300d40807d17301`
- Scheme `2` `ergo-slhdsa-pure-v1` testnet P2S address: `C2uzqTNxBFTvsA63CrWWcyBSvUM6LJ6P36eKctEsJe19nARzzKyRMUAbRTqCY8bTC5xXE4GdHsddU95aBrvvr7e2GCcVD4`
- Scheme `2` `leaf(1, 2, 0, 0)`: `2aa3b88c699e55b854b8689e8d88692442f2a392b940ca61e2ce3305e69e4a50`
- Scheme `3` `pkSeed = leaf(0, 3, 1, 0)`: `4027434952d0f0a9cea0efeba2f6394ec51563881fcec1315b380d422e1bf41e`
- Scheme `3` `scheduleRoot`: `eae2740a929f626e61901dae348d8e2f2d26bd0199436f6eca84c303a99bfb88`
- Scheme `100` (provisional) `leaf(0, 100, 0, 0)`: `75256aecc8a5118ae40e53121c1aaa29707bdbbb9b7ec6af1a567e29dd1e5c11`
- Scheme `100` (provisional) `leaf(0, 100, 0, 1)`: `960c07ea6cfc8749d2ae3c800bf0affe360e296f64ad7b0449821dbd9e28b727`

### Vector Set 2: Standard BIP39 Passphrase `"TREZOR"`

- `mnemonic`: same 12-word mnemonic as Vector Set 1 (`"abandon ... about"`)
- `passphrase`: `"TREZOR"`
- `bip39Seed`: `c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04`
- `root.key`: `156557b3f0d46fc4c500dd11935e987c15bdfc82453a8e76ffa465f0ae6955ca`
- `root.chainCode`: `c2bf6b4ef85078bcadaca7df59c1e36cee9509c0a490a8ad541f0286eae304de`
- `leaf(0, 2, 0, 0)`: `eaf695bac441039a3794477e4161f6ff628949d5dbca0159fad72fe8500572d1`
- `expand(..., "slh-dsa-sha2-128s", 48)`: `a33785bf1ffd9cbf27796c2f07f6cb1ed16a58ccf5bfc0fc6494524e9d1296b30c0e98600475c3f5f3f57d2b7521ace9`

### Vector Set 3: Unicode NFKD Passphrase Normalization

- `mnemonic`: same 12-word mnemonic as Vector Set 1 (`"abandon ... about"`)
- `passphraseNfc`: `"caf\u00e9"` vs `passphraseNfd`: `"cafe\u0301"` (both MUST normalize identically)
- `bip39Seed`: `af8bbd2566df7b69d926f2b09dfdbd75db6c994a3399b2cc65f928d63e3fd4e61218ee0d15f8c810be4d45e66d47b43c15a5cc753976b1666912377ff7ae9818`
- `root.key`: `57879a8c7fad21856e39fad6682f7f95fa35c839f25a80464bd5a6e4c63d5a7b`
- `root.chainCode`: `047afa52975b373540dceab0a75c949dfe19542a0783142c24cd19a31c6b6e3b`
- `leaf(0, 2, 0, 0)`: `c3141830ffdb2da97d491b49da656780da2c9810a424f34c3f8fc1039e9fce71`
