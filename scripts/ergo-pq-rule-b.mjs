/**
 * Ergo Rule B (`ergo-pq/v1`, ErgoForum #5385) Zero-Dependency Reference Library &
 * Section 5 Authenticated Wallet Descriptor Import Verifier.
 *
 * Designed for direct adoption by Ergo wallet teams (Nautilus, Satergo, Minotaur,
 * Fleet SDK, and hardware signers). Uses only Node built-in `node:crypto`
 * (PBKDF2-HMAC-SHA512, HMAC-SHA512, SHA-256) and the repository's pure-JS
 * RFC 7693 Blake2b-256 (`docs/ergo-pq-blake2b.js`).
 *
 * MIT License - Copyright (c) 2026 A. Shannon
 */
import crypto from "node:crypto";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const pq = require("../docs/ergo-pq-blake2b.js");

export const RULE_B_DOMAIN_KEY_ASCII = "ergo-pq/v1";
export const DESCRIPTOR_FORMAT_V1 = "ergo-pq-descriptor/v1";
export const ERGO_COIN_TYPE = 429;
export const HARDENED_BIT = 0x80000000;

const DOMAIN_KEY = Buffer.from(RULE_B_DOMAIN_KEY_ASCII, "ascii");
const PAD48 = Buffer.alloc(48, 0);
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Sigma v6 (`treeVersion = 3`, size bit + constant segregation) 64-byte
// `stubHashPinnedVaultScript(verifierVarId)` template bytes around the 32-byte
// `verifierScriptHash` constant and the two 1-byte `verifierVarId` operands (`4..126`).
const STUB_V6_PREFIX_HEX = "1b3e020e20";
const STUB_V6_MID_A_HEX = "0100d801d601e3";
const STUB_V6_MID_B_HEX = "0e95ede6720193cbe472017300d408";
const STUB_V6_SUFFIX_HEX = "d17301";

const SCHEME_100_TIER_ROOT_HEX_LEN = Object.freeze({
  "L1-128": 32,
  "L3-192": 48,
  "L5-256": 64,
});

const SCHEME_100_VAULT_TYPES = new Set([
  "single-device-hash",
  "hybrid-escape",
  "multi-device-avl",
  "fixed-dao",
  "dynamic-dao",
  "bridge-guard",
  "inheritance",
  "eltoo",
]);

const ALLOWED_IMPORT_OPTIONS = new Set([
  "expectedErgoTreeHex",
  "expectedErgoTreeHashHex",
  "expectedVerifierAstBytesHex",
  "expectedVerifierAstHashHex",
  "seed64",
  "maxTreeDepth",
]);

const UNSAFE_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function isPlainObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function hasUnsafeKeys(obj) {
  for (const k of Object.keys(obj)) {
    if (UNSAFE_OBJECT_KEYS.has(k)) return true;
  }
  return false;
}

function hmacSha512(key, data) {
  return crypto.createHmac("sha512", key).update(data).digest();
}

function concatBytes(...chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

export function isHexOfLengths(val, allowedLengths) {
  if (typeof val !== "string") return false;
  if (!allowedLengths.includes(val.length)) return false;
  return /^[0-9a-f]+$/i.test(val);
}

export function isEvenNonEmptyHex(val) {
  return typeof val === "string" && /^([0-9a-f]{2})+$/i.test(val);
}

export function fromHexStrict(hex, label = "hex") {
  if (typeof hex !== "string" || !/^([0-9a-f]{2})*$/i.test(hex)) {
    throw new Error(`Invalid even-length hex string for ${label}`);
  }
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

export function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function base58Encode(bytes) {
  let leadingZeros = 0;
  while (leadingZeros < bytes.length && bytes[leadingZeros] === 0) leadingZeros++;
  let num = 0n;
  for (let i = 0; i < bytes.length; i++) num = (num << 8n) | BigInt(bytes[i]);
  let chars = "";
  while (num > 0n) {
    const rem = Number(num % 58n);
    chars = BASE58_ALPHABET[rem] + chars;
    num /= 58n;
  }
  return "1".repeat(leadingZeros) + chars;
}

/** Encode a serialized ErgoTree hex string as an Ergo Base58Check P2S address. */
export function encodeP2SAddress(ergoTreeHex, network = "mainnet") {
  if (!isEvenNonEmptyHex(ergoTreeHex)) {
    throw new Error("ergoTreeHex must be non-empty even-length hex");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid Ergo network: ${network}`);
  }
  const prefixByte = network === "testnet" ? 0x13 : 0x03;
  const payload = fromHexStrict(ergoTreeHex, "ergoTreeHex");
  const headAndBody = concatBytes(Uint8Array.of(prefixByte), payload);
  const checksum = pq.blake2b256(headAndBody).subarray(0, 4);
  return base58Encode(concatBytes(headAndBody, checksum));
}

/**
 * Deterministically reconstruct the exact 64-byte Sigma v6 (`treeVersion = 3`)
 * `stubHashPinnedVaultScript(verifierVarId)` ErgoTree bytes for any `verifierVarId`
 * in `4..126` and 32-byte `verifierAstHashHex`.
 */
export function buildStubErgoTreeHex(verifierAstHashHex, verifierVarId = 7) {
  if (!isHexOfLengths(verifierAstHashHex, [64])) {
    throw new Error("verifierAstHashHex must be 64-char hex (32 bytes)");
  }
  if (!Number.isInteger(verifierVarId) || verifierVarId < 4 || verifierVarId > 126) {
    throw new Error(`verifierVarId must be an integer in 4..126, got ${verifierVarId}`);
  }
  const varHex = verifierVarId.toString(16).padStart(2, "0");
  return (
    STUB_V6_PREFIX_HEX +
    verifierAstHashHex.toLowerCase() +
    STUB_V6_MID_A_HEX +
    varHex +
    STUB_V6_MID_B_HEX +
    varHex +
    STUB_V6_SUFFIX_HEX
  );
}

/** Compute BIP39 64-byte seed with strict Unicode NFKD normalization. */
export function bip39Seed(mnemonic, passphrase = "") {
  if (typeof mnemonic !== "string" || typeof passphrase !== "string") {
    throw new Error("mnemonic and passphrase must be strings");
  }
  const normMnemonic = Buffer.from(mnemonic.normalize("NFKD"), "utf8");
  const normSalt = Buffer.from(("mnemonic" + passphrase).normalize("NFKD"), "utf8");
  return crypto.pbkdf2Sync(normMnemonic, normSalt, 2048, 64, "sha512");
}

/** Rule B master root node: `HMAC-SHA512("ergo-pq/v1", seed64)`. */
export function deriveRoot(seed64) {
  if (!(seed64 instanceof Uint8Array) || seed64.length !== 64) {
    throw new Error("Expected 64-byte BIP39 seed");
  }
  const out = hmacSha512(DOMAIN_KEY, seed64);
  return {
    key: Buffer.from(out.subarray(0, 32)),
    chainCode: Buffer.from(out.subarray(32, 64)),
  };
}

/** SLIP-0010 ed25519 hardened child derivation (`0 <= index < 2^31`). */
export function deriveHardenedChild(parent, index) {
  if (
    !parent ||
    !(parent.key instanceof Uint8Array) ||
    parent.key.length !== 32 ||
    !(parent.chainCode instanceof Uint8Array) ||
    parent.chainCode.length !== 32
  ) {
    throw new Error("Expected parent node with 32-byte key and 32-byte chainCode");
  }
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED_BIT) {
    throw new Error(`Invalid hardened child index: ${index}`);
  }
  const data = Buffer.alloc(37);
  data[0] = 0x00;
  Buffer.from(parent.key).copy(data, 1, 0, 32);
  data.writeUInt32BE((index | HARDENED_BIT) >>> 0, 33);
  const out = hmacSha512(parent.chainCode, data);
  return {
    key: Buffer.from(out.subarray(0, 32)),
    chainCode: Buffer.from(out.subarray(32, 64)),
  };
}

/** Derive an arbitrary hardened path below the Rule B root node. */
export function deriveHardenedPath(seed64, indices) {
  if (!Array.isArray(indices)) throw new Error("indices must be an array");
  let node = deriveRoot(seed64);
  for (const idx of indices) {
    node = deriveHardenedChild(node, idx);
  }
  return node;
}

/** Canonical five-level Rule B leaf: `pq / 429' / account' / scheme' / use' / index'`. */
export function deriveLeaf(seed64, account, scheme, use, index) {
  return deriveHardenedPath(seed64, [ERGO_COIN_TYPE, account, scheme, use, index]).key;
}

/** Rule B v1 length expansion (`1 <= lengthBytes <= 64`): `HMAC-SHA512(leaf32, ASCII(label))[0..len)`. */
export function expand(leaf32, labelAscii, lengthBytes) {
  if (!(leaf32 instanceof Uint8Array) || leaf32.length !== 32) {
    throw new Error("Expected 32-byte leaf");
  }
  if (typeof labelAscii !== "string" || labelAscii.length === 0) {
    throw new Error("labelAscii must be a non-empty ASCII string");
  }
  if (!/^[\x20-\x7e]+$/.test(labelAscii)) {
    throw new Error("labelAscii must contain printable ASCII only");
  }
  if (!Number.isInteger(lengthBytes) || lengthBytes < 1 || lengthBytes > 64) {
    throw new Error(`Invalid expand length: ${lengthBytes}`);
  }
  const out = hmacSha512(leaf32, Buffer.from(labelAscii, "ascii"));
  return Buffer.from(out.subarray(0, lengthBytes));
}

function referenceWotsCommit(secret, pkSeed, prefix) {
  const totalChains = 67;
  const buf = new Uint8Array(32 + totalChains * 32);
  buf.set(pkSeed, 0);
  for (let c = 0; c < totalChains; c++) {
    let x = pq.blake2b256(concatBytes(secret, Uint8Array.of(c)));
    for (let s = 0; s < 15; s++) {
      x = pq.blake2b256(concatBytes(pkSeed, prefix, Uint8Array.of(c, s), x));
    }
    buf.set(x, 32 + c * 32);
  }
  return pq.blake2b256(buf);
}

/** Scheme 1 (`#5385` reference sign-once WOTS+ flag-vault) public commitment derivation. */
export function deriveScheme1FlagVault(seed64, account = 0, vaultIdx = 0) {
  const secret = deriveLeaf(seed64, account, 1, 0, vaultIdx);
  const pkSeed = deriveLeaf(seed64, account, 1, 1, vaultIdx);
  const commitment = referenceWotsCommit(secret, pkSeed, new Uint8Array(0));
  return {
    secretHex: toHex(secret),
    pkSeedHex: toHex(pkSeed),
    commitmentHex: toHex(commitment),
  };
}

/**
 * Independent FIPS 205 `SLH-DSA-SHA2-128s` public-key derivation (`slh_keygen_internal`,
 * top hypertree layer `d - 1 = 6`, `h' = 9`, `n = 16`, `len = 35`, `w = 16`) from a
 * 48-byte seed (`SK.seed[0..15] || SK.prf[16..31] || PK.seed[32..47]`).
 */
export function deriveSlhDsaSha2_128sPkFromSeed48(seed48) {
  if (!(seed48 instanceof Uint8Array) || seed48.length !== 48) {
    throw new Error("Expected 48-byte SLH-DSA-SHA2-128s seed");
  }
  const s48 = Buffer.from(seed48);
  const skSeed = s48.subarray(0, 16);
  const pkSeed = s48.subarray(32, 48);
  const N = 16;
  const LEN = 35;
  const H_PRIME = 9;
  const NUM_LEAVES = 1 << H_PRIME; // 512

  const prefix = Buffer.alloc(64 + 22 + 32);
  pkSeed.copy(prefix, 0, 0, 16);
  PAD48.copy(prefix, 16);

  function tweakFixed(adrs, bodyLen, bodyA, bodyB) {
    adrs.copy(prefix, 64, 0, 22);
    bodyA.copy(prefix, 86, 0, 16);
    if (bodyB) bodyB.copy(prefix, 102, 0, 16);
    return crypto.createHash("sha256").update(prefix.subarray(0, 86 + bodyLen)).digest().subarray(0, N);
  }

  function tweakTl(adrs, body) {
    adrs.copy(prefix, 64, 0, 22);
    return crypto.createHash("sha256").update(prefix.subarray(0, 86)).update(body).digest().subarray(0, N);
  }

  const skAdrs = Buffer.alloc(22, 0);
  const hashAdrs = Buffer.alloc(22, 0);
  const pkAdrs = Buffer.alloc(22, 0);
  skAdrs[0] = 6;
  hashAdrs[0] = 6;
  pkAdrs[0] = 6;
  skAdrs[9] = 5; // TypeWotsPrf
  hashAdrs[9] = 0; // TypeWotsHash
  pkAdrs[9] = 1; // TypeWotsPk

  const pkParts = Buffer.alloc(LEN * N);
  let level = new Array(NUM_LEAVES);
  for (let kp = 0; kp < NUM_LEAVES; kp++) {
    skAdrs.writeUInt32BE(kp, 10);
    hashAdrs.writeUInt32BE(kp, 10);
    pkAdrs.writeUInt32BE(kp, 10);
    for (let c = 0; c < LEN; c++) {
      skAdrs.writeUInt32BE(c, 14);
      skAdrs.writeUInt32BE(0, 18);
      let x = tweakFixed(skAdrs, 16, skSeed, null);
      hashAdrs.writeUInt32BE(c, 14);
      for (let s = 0; s < 15; s++) {
        hashAdrs.writeUInt32BE(s, 18);
        x = tweakFixed(hashAdrs, 16, x, null);
      }
      x.copy(pkParts, c * N);
    }
    level[kp] = tweakTl(pkAdrs, pkParts);
  }

  const treeAdrs = Buffer.alloc(22, 0);
  treeAdrs[0] = 6;
  treeAdrs[9] = 2; // TypeTree
  for (let h = 1; h <= H_PRIME; h++) {
    treeAdrs.writeUInt32BE(h, 14);
    const next = new Array(level.length >> 1);
    for (let j = 0; j < next.length; j++) {
      treeAdrs.writeUInt32BE(j, 18);
      next[j] = tweakFixed(treeAdrs, 32, level[2 * j], level[2 * j + 1]);
    }
    level = next;
  }
  return Buffer.concat([pkSeed, level[0]]);
}

/** Scheme 2 (stateless FIPS 205 `SLH-DSA-SHA2-128s`) full key derivation. */
export function deriveScheme2SlhDsaSha2_128s(seed64, account = 0, index = 0) {
  const leaf = deriveLeaf(seed64, account, 2, 0, index);
  const seed48 = expand(leaf, "slh-dsa-sha2-128s", 48);
  const publicKey = deriveSlhDsaSha2_128sPkFromSeed48(seed48);
  return {
    leafHex: toHex(leaf),
    seed48Hex: toHex(seed48),
    skSeedHex: toHex(seed48.subarray(0, 16)),
    skPrfHex: toHex(seed48.subarray(16, 32)),
    pkSeedHex: toHex(seed48.subarray(32, 48)),
    pkRootHex: toHex(publicKey.subarray(16, 32)),
    publicKeyHex: toHex(publicKey),
  };
}

/** Scheme 3 (`#5372`/`#5385` 8-leaf rotating schedule) root derivation. */
export function deriveScheme3Schedule(seed64, account = 0) {
  const pkSeed = deriveLeaf(seed64, account, 3, 1, 0);
  const leafHexes = [];
  let level = [];
  for (let i = 0; i < 8; i++) {
    const secret = deriveLeaf(seed64, account, 3, 0, i);
    leafHexes.push(toHex(secret));
    const commit = referenceWotsCommit(secret, pkSeed, Uint8Array.of(i));
    level.push(pq.blake2b256(commit));
  }
  while (level.length > 1) {
    const next = [];
    for (let j = 0; j < level.length; j += 2) {
      next.push(pq.blake2b256(concatBytes(level[j], level[j + 1])));
    }
    level = next;
  }
  return {
    pkSeedHex: toHex(pkSeed),
    leafHexes,
    scheduleRootHex: toHex(level[0]),
  };
}

/** Provisional Scheme 100 (`ergo-quantum-vault`) 32-byte vault seed derivation. */
export function deriveScheme100VaultSeed(seed64, account = 0, vaultIndex = 0) {
  return {
    vaultSeedHex: toHex(deriveLeaf(seed64, account, 100, 0, vaultIndex)),
  };
}

/**
 * Schema-only validation for `ergo-pq-descriptor/v1` (strict JSON types, scheme
 * allocation, hardened bounds, key-material mutual exclusion, and stub AST hash format).
 *
 * Does NOT authenticate `expectedErgoTreeHashHex` or reconstruct the final ErgoTree;
 * use `verifyDescriptorImportV1` for Section 5 wallet import authentication.
 */
export function validateDescriptorSchemaV1(d) {
  const fail = (reason) => ({ ok: false, scope: "schema-only", reason });
  if (!isPlainObject(d) || hasUnsafeKeys(d)) {
    return fail("Descriptor must be a plain JSON object without unsafe keys");
  }
  if (d.format !== DESCRIPTOR_FORMAT_V1) return fail("Invalid format");
  if (d.ruleVersion !== RULE_B_DOMAIN_KEY_ASCII) return fail("Invalid ruleVersion");
  if (d.network !== "mainnet" && d.network !== "testnet") return fail("Invalid network");
  if (!Number.isInteger(d.schemeId) || d.schemeId <= 0 || d.schemeId > 255) {
    return fail("Invalid schemeId");
  }
  const isRecognizedScheme =
    d.schemeId === 1 || d.schemeId === 2 || d.schemeId === 3 || (d.schemeId >= 100 && d.schemeId <= 255);
  if (!isRecognizedScheme) {
    return fail("Reserved or unassigned schemeId (4..99) is not admitted");
  }
  if (
    !Number.isInteger(d.account) ||
    d.account < 0 ||
    d.account >= HARDENED_BIT ||
    !Number.isInteger(d.index) ||
    d.index < 0 ||
    d.index >= HARDENED_BIT
  ) {
    return fail("Account and index must be integers in 0 .. 2^31 - 1");
  }
  if (typeof d.stateful !== "boolean") {
    return fail("stateful must be a boolean");
  }
  if (typeof d.isStubWrapped !== "boolean") {
    return fail("isStubWrapped must be a boolean");
  }
  if (d.vaultNftId !== null && !isHexOfLengths(d.vaultNftId, [64])) {
    return fail("vaultNftId must be null or 64-char hex");
  }
  if (!isHexOfLengths(d.expectedErgoTreeHashHex, [64])) {
    return fail("expectedErgoTreeHashHex must be 64-char hex");
  }

  if (d.stateful === true) {
    if (!Number.isInteger(d.highWaterLeafIndex) || d.highWaterLeafIndex < 0 || d.highWaterLeafIndex >= HARDENED_BIT) {
      return fail("Stateful descriptor requires integer highWaterLeafIndex in 0 .. 2^31 - 1");
    }
  } else {
    if (d.highWaterLeafIndex !== null) {
      return fail("Stateless descriptor must have highWaterLeafIndex=null");
    }
  }

  const merkle = d.expectedMerkleRootHex ?? null;
  const commit = d.expectedCommitmentHex ?? null;
  const pubkey = d.expectedPublicKeyHex ?? null;
  const presentCount = [merkle, commit, pubkey].filter((x) => x !== null).length;
  if (presentCount !== 1) {
    return fail("Exactly one key-material field must be non-null");
  }

  if (
    d.schemeParams !== undefined &&
    d.schemeParams !== null &&
    (!isPlainObject(d.schemeParams) || hasUnsafeKeys(d.schemeParams))
  ) {
    return fail("schemeParams must be a plain JSON object without unsafe keys or null");
  }
  if (d.schemeId >= 100 && d.schemeId <= 255) {
    if (
      !d.schemeParams ||
      !isPlainObject(d.schemeParams) ||
      hasUnsafeKeys(d.schemeParams) ||
      Object.keys(d.schemeParams).length === 0
    ) {
      return fail("Experimental schemeId 100..255 requires non-empty plain schemeParams");
    }
  }

  if (d.schemeId === 1) {
    if (d.stateful !== true) return fail("Scheme 1 must have stateful=true");
    if (!isHexOfLengths(commit, [64])) return fail("Scheme 1 requires 64-hex expectedCommitmentHex");
  } else if (d.schemeId === 2) {
    if (!isHexOfLengths(pubkey, [64])) return fail("Scheme 2 requires 64-hex expectedPublicKeyHex");
    if (d.stateful !== false) return fail("Scheme 2 must have stateful=false");
    if (d.vaultNftId !== null) return fail("Scheme 2 must have vaultNftId=null");
    if (d.highWaterLeafIndex !== null) return fail("Scheme 2 must have highWaterLeafIndex=null");
  } else if (d.schemeId === 3) {
    if (d.stateful !== true) return fail("Scheme 3 must have stateful=true");
    if (d.index !== 0) return fail("Scheme 3 schedule descriptor requires index=0");
    if (d.highWaterLeafIndex > 8) return fail("Scheme 3 highWaterLeafIndex exceeds 8-leaf schedule capacity");
    if (!isHexOfLengths(merkle, [64])) return fail("Scheme 3 requires 64-hex expectedMerkleRootHex");
  } else if (d.schemeId === 100) {
    if (d.stateful !== true) return fail("Scheme 100 must have stateful=true");
    if (d.vaultNftId === null) return fail("Scheme 100 requires non-null 64-hex vaultNftId");
    const vaultType = d.schemeParams.vaultType;
    if (typeof vaultType !== "string" || !SCHEME_100_VAULT_TYPES.has(vaultType)) {
      return fail("Scheme 100 requires recognized string schemeParams.vaultType");
    }
    const tier = d.schemeParams.tier;
    if (typeof tier !== "string" || !Object.prototype.hasOwnProperty.call(SCHEME_100_TIER_ROOT_HEX_LEN, tier)) {
      return fail("Scheme 100 requires string schemeParams.tier in {L1-128, L3-192, L5-256}");
    }
    const tierLen = SCHEME_100_TIER_ROOT_HEX_LEN[tier];
    if (!isHexOfLengths(merkle, [tierLen])) {
      return fail(`Scheme 100 ${tier} requires ${tierLen}-hex expectedMerkleRootHex`);
    }
    const depth = d.schemeParams.treeDepth;
    if (!Number.isInteger(depth) || depth < 1 || depth > 16) {
      return fail("Scheme 100 requires integer schemeParams.treeDepth in 1..16");
    }
    if (d.highWaterLeafIndex > (1 << depth)) {
      return fail(`Scheme 100 highWaterLeafIndex (${d.highWaterLeafIndex}) exceeds leaf capacity (2^${depth})`);
    }
  } else {
    const validAny =
      (merkle !== null && isHexOfLengths(merkle, [32, 48, 64])) ||
      (commit !== null && isHexOfLengths(commit, [64])) ||
      (pubkey !== null && isHexOfLengths(pubkey, [64]));
    if (!validAny) return fail("Invalid key-material hex length for experimental scheme");
  }

  if (d.isStubWrapped === true) {
    if (!Number.isInteger(d.verifierVarId) || d.verifierVarId < 0 || d.verifierVarId > 126) {
      return fail("Stub-wrapped descriptor requires valid verifierVarId in 0..126");
    }
    if (!isEvenNonEmptyHex(d.verifierAstBytesHex)) {
      return fail("Stub-wrapped descriptor requires non-empty even-length hex verifierAstBytesHex");
    }
    if (!isHexOfLengths(d.verifierAstHashHex, [64])) {
      return fail("Stub-wrapped descriptor requires 64-hex verifierAstHashHex");
    }
    const actualHash = pq.toHex(pq.blake2b256(fromHexStrict(d.verifierAstBytesHex, "verifierAstBytesHex")));
    if (actualHash !== d.verifierAstHashHex.toLowerCase()) {
      return fail("verifierAstHashHex mismatch");
    }
  } else {
    if (d.verifierVarId !== null || d.verifierAstBytesHex !== null || d.verifierAstHashHex !== null) {
      return fail("Non-stub descriptor must have explicit null stub verifier fields");
    }
  }

  return { ok: true, scope: "schema-only" };
}

/**
 * Full Section 5 / Section 7 wallet-import verification for `ergo-pq-descriptor/v1`.
 *
 * Enforces:
 *   1. All `validateDescriptorSchemaV1` rules plus strict `options` allowlist.
 *   2. For stub-wrapped vaults (`isStubWrapped === true`):
 *        - Requires `verifierVarId` in `4..126` (canonical stub-tree range reserving 0..3 & 127).
 *        - Recomputes `blake2b256(verifierAstBytes)` == `verifierAstHashHex`.
 *        - Deterministically reconstructs the exact 64-byte Sigma v6 stub ErgoTree.
 *        - Verifies `blake2b256(stubErgoTree)` == `expectedErgoTreeHashHex`.
 *        - Enforces caller-supplied `expectedVerifierAstBytesHex`, `expectedVerifierAstHashHex`,
 *          `expectedErgoTreeHex`, and `expectedErgoTreeHashHex` whenever provided (`scope: "section-5-full-authenticated"`).
 *          If none are provided, returns `scope: "section-5-stub-binding-only"` so wallets know inner AST
 *          provenance still needs template verification.
 *   3. For inline vaults (`isStubWrapped === false`):
 *        - Rejects `expectedVerifierAst*` options explicitly.
 *        - Fails closed unless caller supplies independently derived `expectedErgoTreeHex`
 *          (or `expectedErgoTreeHashHex`) matching `descriptor.expectedErgoTreeHashHex`.
 *   4. Optional `seed64` consistency check:
 *        - Re-derives Scheme 1 commitment, Scheme 2 FIPS 205 `SLH-DSA-SHA2-128s` PK,
 *          Scheme 3 schedule root, or Scheme 100 `single-device-hash` XMSS Merkle root
 *          (bounded by validated `maxTreeDepth` in `1..20`, default `12`) and fails closed on mismatch.
 */
export function verifyDescriptorImportV1(d, options = {}) {
  const safeNet =
    d && (d.network === "mainnet" || d.network === "testnet") ? d.network : null;
  const fail = (reason) => ({
    ok: false,
    scope: "section-5-rejected",
    network: safeNet,
    schemeId: d && Number.isInteger(d.schemeId) ? d.schemeId : null,
    p2sAddress: null,
    ergoTreeHashHex: null,
    stubErgoTreeHex: null,
    seedVerified: false,
    reason,
  });

  if (!isPlainObject(options) || hasUnsafeKeys(options)) {
    return fail("options must be a plain object without unsafe keys");
  }
  for (const key of Object.keys(options)) {
    if (!ALLOWED_IMPORT_OPTIONS.has(key)) {
      return fail(`Unrecognized option key: ${key}`);
    }
  }

  const schema = validateDescriptorSchemaV1(d);
  if (!schema.ok) return fail(schema.reason);

  let stubErgoTreeHex = null;
  let verifiedErgoTreeHex = null;
  let scope = null;
  const expectedTreeHashLower = d.expectedErgoTreeHashHex.toLowerCase();

  if (d.isStubWrapped === true) {
    if (!Number.isInteger(d.verifierVarId) || d.verifierVarId < 4 || d.verifierVarId > 126) {
      return fail("Section 5 stub reconstruction requires verifierVarId in 4..126");
    }
    const astBytes = fromHexStrict(d.verifierAstBytesHex, "verifierAstBytesHex");
    const actualAstHash = pq.toHex(pq.blake2b256(astBytes));
    if (actualAstHash !== d.verifierAstHashHex.toLowerCase()) {
      return fail("verifierAstHashHex mismatch");
    }

    let callerAuthenticated = false;
    if (options.expectedVerifierAstBytesHex !== undefined) {
      if (!isEvenNonEmptyHex(options.expectedVerifierAstBytesHex)) {
        return fail("options.expectedVerifierAstBytesHex must be non-empty even-length hex");
      }
      if (options.expectedVerifierAstBytesHex.toLowerCase() !== d.verifierAstBytesHex.toLowerCase()) {
        return fail("verifierAstBytesHex does not match wallet-derived expectedVerifierAstBytesHex");
      }
      callerAuthenticated = true;
    }
    if (options.expectedVerifierAstHashHex !== undefined) {
      if (!isHexOfLengths(options.expectedVerifierAstHashHex, [64])) {
        return fail("options.expectedVerifierAstHashHex must be 64-char hex");
      }
      if (options.expectedVerifierAstHashHex.toLowerCase() !== actualAstHash) {
        return fail("verifierAstHashHex does not match wallet-derived expectedVerifierAstHashHex");
      }
      callerAuthenticated = true;
    }

    stubErgoTreeHex = buildStubErgoTreeHex(actualAstHash, d.verifierVarId);
    const stubTreeHash = pq.toHex(pq.blake2b256(fromHexStrict(stubErgoTreeHex, "stubErgoTreeHex")));
    if (stubTreeHash !== expectedTreeHashLower) {
      return fail(`Reconstructed 64 B stub ErgoTree hash ${stubTreeHash} != expectedErgoTreeHashHex ${expectedTreeHashLower}`);
    }

    if (options.expectedErgoTreeHex !== undefined) {
      if (!isEvenNonEmptyHex(options.expectedErgoTreeHex)) {
        return fail("options.expectedErgoTreeHex must be non-empty even-length hex");
      }
      if (options.expectedErgoTreeHex.toLowerCase() !== stubErgoTreeHex) {
        return fail("Reconstructed 64 B stub ErgoTree does not match wallet-derived options.expectedErgoTreeHex");
      }
      callerAuthenticated = true;
    }
    if (options.expectedErgoTreeHashHex !== undefined) {
      if (!isHexOfLengths(options.expectedErgoTreeHashHex, [64])) {
        return fail("options.expectedErgoTreeHashHex must be 64-char hex");
      }
      if (options.expectedErgoTreeHashHex.toLowerCase() !== stubTreeHash) {
        return fail("Reconstructed 64 B stub ErgoTree hash does not match wallet-derived options.expectedErgoTreeHashHex");
      }
      callerAuthenticated = true;
    }

    verifiedErgoTreeHex = stubErgoTreeHex;
    scope = callerAuthenticated ? "section-5-full-authenticated" : "section-5-stub-binding-only";
  } else {
    if (
      options.expectedVerifierAstBytesHex !== undefined ||
      options.expectedVerifierAstHashHex !== undefined
    ) {
      return fail("options.expectedVerifierAst* is only valid for stub-wrapped descriptors");
    }
    const hasTreeHex = options.expectedErgoTreeHex !== undefined;
    const hasTreeHash = options.expectedErgoTreeHashHex !== undefined;
    if (!hasTreeHex && !hasTreeHash) {
      return fail("Inline Section 5 import requires wallet-derived options.expectedErgoTreeHex or options.expectedErgoTreeHashHex");
    }
    let derivedHashFromTree = null;
    if (hasTreeHex) {
      if (!isEvenNonEmptyHex(options.expectedErgoTreeHex)) {
        return fail("options.expectedErgoTreeHex must be non-empty even-length hex");
      }
      derivedHashFromTree = pq.toHex(pq.blake2b256(fromHexStrict(options.expectedErgoTreeHex, "expectedErgoTreeHex")));
      if (derivedHashFromTree !== expectedTreeHashLower) {
        return fail(`Wallet-derived ErgoTree hash ${derivedHashFromTree} != expectedErgoTreeHashHex ${expectedTreeHashLower}`);
      }
      verifiedErgoTreeHex = options.expectedErgoTreeHex.toLowerCase();
    }
    if (hasTreeHash) {
      if (!isHexOfLengths(options.expectedErgoTreeHashHex, [64])) {
        return fail("options.expectedErgoTreeHashHex must be 64-char hex");
      }
      const callerHash = options.expectedErgoTreeHashHex.toLowerCase();
      if (callerHash !== expectedTreeHashLower) {
        return fail(`Wallet-derived expectedErgoTreeHashHex ${callerHash} != descriptor ${expectedTreeHashLower}`);
      }
      if (derivedHashFromTree !== null && derivedHashFromTree !== callerHash) {
        return fail("options.expectedErgoTreeHex hash disagrees with options.expectedErgoTreeHashHex");
      }
    }
    scope = "section-5-full-authenticated";
  }

  if (options.maxTreeDepth !== undefined) {
    if (!Number.isInteger(options.maxTreeDepth) || options.maxTreeDepth < 1 || options.maxTreeDepth > 20) {
      return fail("options.maxTreeDepth must be an integer in 1..20");
    }
  }

  let seedVerified = false;
  if (options.seed64 !== undefined) {
    if (!(options.seed64 instanceof Uint8Array) || options.seed64.length !== 64) {
      return fail("options.seed64 must be a 64-byte Uint8Array or Buffer");
    }
    if (d.schemeId === 1) {
      const derived = deriveScheme1FlagVault(options.seed64, d.account, d.index);
      if (derived.commitmentHex !== d.expectedCommitmentHex.toLowerCase()) {
        return fail("Scheme 1 expectedCommitmentHex does not match derived seed64 key material");
      }
      seedVerified = true;
    } else if (d.schemeId === 2) {
      const derived = deriveScheme2SlhDsaSha2_128s(options.seed64, d.account, d.index);
      if (derived.publicKeyHex !== d.expectedPublicKeyHex.toLowerCase()) {
        return fail("Scheme 2 expectedPublicKeyHex does not match derived FIPS 205 SLH-DSA-SHA2-128s public key");
      }
      seedVerified = true;
    } else if (d.schemeId === 3) {
      const derived = deriveScheme3Schedule(options.seed64, d.account);
      if (derived.scheduleRootHex !== d.expectedMerkleRootHex.toLowerCase()) {
        return fail("Scheme 3 expectedMerkleRootHex does not match derived schedule root");
      }
      seedVerified = true;
    } else if (d.schemeId === 100) {
      if (d.schemeParams.vaultType !== "single-device-hash") {
        return fail(`Scheme 100 seed64 verification currently supports vaultType 'single-device-hash', got '${d.schemeParams.vaultType}'`);
      }
      const maxTreeDepth = options.maxTreeDepth !== undefined ? options.maxTreeDepth : 12;
      const depth = d.schemeParams.treeDepth;
      const tier = pq.TIERS[d.schemeParams.tier];
      if (!tier) return fail("Unknown Scheme 100 tier");
      if (depth > maxTreeDepth) {
        return fail(`Scheme 100 seed verification requires treeDepth <= ${maxTreeDepth}, got ${depth}`);
      }
      const vaultSeed = deriveLeaf(options.seed64, d.account, 100, 0, d.index);
      const tree = pq.buildXmssTree(tier, depth, Uint8Array.from(vaultSeed), fromHexStrict(d.vaultNftId, "vaultNftId"), 0);
      const derivedRootHex = pq.toHex(tree.root);
      if (derivedRootHex !== d.expectedMerkleRootHex.toLowerCase()) {
        return fail("Scheme 100 expectedMerkleRootHex does not match derived XMSS Merkle root");
      }
      seedVerified = true;
    } else {
      return fail(`Seed verification is not defined for experimental schemeId ${d.schemeId}`);
    }
  }

  return {
    ok: true,
    scope,
    network: d.network,
    schemeId: d.schemeId,
    p2sAddress: verifiedErgoTreeHex !== null ? encodeP2SAddress(verifiedErgoTreeHex, d.network) : null,
    ergoTreeHashHex: expectedTreeHashLower,
    stubErgoTreeHex,
    seedVerified,
    reason: null,
  };
}
