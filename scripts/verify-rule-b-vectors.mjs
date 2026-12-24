#!/usr/bin/env node
/**
 * Zero-dependency Node.js reference verifier for Rule B (`ergo-pq/v1`, ErgoForum #5385)
 * key derivation, Scheme 2 FIPS 205 `SLH-DSA-SHA2-128s` public-key derivation, and
 * `ergo-pq-descriptor/v1` schema-only validation rules.
 *
 * Uses only Node built-in `node:crypto` (PBKDF2-HMAC-SHA512, HMAC-SHA512, SHA-256) and
 * the repository's pure-JS RFC 7693 Blake2b-256 (`docs/ergo-pq-blake2b.js`).
 *
 * Scope boundary: `validateDescriptorSchemaV1` validates JSON schema syntax, scheme-ID
 * allocation, hardened index bounds, mutual-exclusion rules, and stub AST hash syntax/match
 * only; production wallet import MUST additionally derive and authenticate
 * `expectedErgoTreeHashHex` and reconstruct the final stub ErgoTree per Section 5.
 *
 * Usage:
 *   node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json [scala-export.json]
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { isUint8Array } from "node:util/types";
import vm from "node:vm";
import fs from "node:fs";
import { createRequire } from "node:module";
import { validateDescriptorSchemaV1 } from "./ergo-pq-rule-b.mjs";
export { validateDescriptorSchemaV1 };

const require = createRequire(import.meta.url);
const pq = require("../docs/ergo-pq-blake2b.js");

const DOMAIN_KEY = Buffer.from("ergo-pq/v1", "ascii");
const ERGO_COIN_TYPE = 429;
const HARDENED_BIT = 0x80000000;
const PAD48 = Buffer.alloc(48, 0);

function hmacSha512(key, data) {
  return crypto.createHmac("sha512", key).update(data).digest();
}

export function bip39Seed(mnemonic, passphrase = "") {
  const normMnemonic = Buffer.from(mnemonic.normalize("NFKD"), "utf8");
  const normSalt = Buffer.from(("mnemonic" + passphrase).normalize("NFKD"), "utf8");
  return crypto.pbkdf2Sync(normMnemonic, normSalt, 2048, 64, "sha512");
}

export function deriveRoot(seed64) {
  assert.ok(isUint8Array(seed64) && seed64.length === 64, "Expected 64-byte BIP39 seed");
  const out = hmacSha512(DOMAIN_KEY, seed64);
  return {
    key: Buffer.from(out.subarray(0, 32)),
    chainCode: Buffer.from(out.subarray(32, 64)),
  };
}

export function deriveHardenedChild(parent, index) {
  assert.ok(
    parent &&
      isUint8Array(parent.key) &&
      parent.key.length === 32 &&
      isUint8Array(parent.chainCode) &&
      parent.chainCode.length === 32,
    "Expected parent node with 32-byte key and 32-byte chainCode"
  );
  assert.ok(
    Number.isInteger(index) && index >= 0 && index < HARDENED_BIT,
    `Invalid hardened child index: ${index}`
  );
  const data = Buffer.alloc(37);
  data[0] = 0x00;
  data.set(parent.key, 1);
  data.writeUInt32BE((index | HARDENED_BIT) >>> 0, 33);
  const out = hmacSha512(parent.chainCode, data);
  return {
    key: Buffer.from(out.subarray(0, 32)),
    chainCode: Buffer.from(out.subarray(32, 64)),
  };
}

export function deriveLeaf(seed64, account, scheme, use, index) {
  assert.ok(
    Number.isInteger(scheme) && scheme >= 1 && scheme <= 255,
    "Rule B scheme must be an integer in 1..255"
  );
  const k0 = deriveRoot(seed64);
  const k1 = deriveHardenedChild(k0, ERGO_COIN_TYPE);
  const k2 = deriveHardenedChild(k1, account);
  const k3 = deriveHardenedChild(k2, scheme);
  const k4 = deriveHardenedChild(k3, use);
  return deriveHardenedChild(k4, index).key;
}

export function expand(leaf32, labelAscii, lengthBytes) {
  assert.ok(isUint8Array(leaf32) && leaf32.length === 32, "Expected 32-byte leaf");
  assert.ok(typeof labelAscii === "string" && /^[\x20-\x7e]+$/.test(labelAscii), "Expected a non-empty printable ASCII label");
  assert.ok(
    Number.isInteger(lengthBytes) && lengthBytes >= 1 && lengthBytes <= 64,
    `Invalid expand length: ${lengthBytes}`
  );
  const out = hmacSha512(leaf32, Buffer.from(labelAscii, "utf8"));
  return Buffer.from(out.subarray(0, lengthBytes));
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

export function referenceSlot1VaultCommitment(seed64, account = 0, vaultIdx = 0) {
  const secret = deriveLeaf(seed64, account, 1, 0, vaultIdx);
  const pkSeed = deriveLeaf(seed64, account, 1, 1, vaultIdx);
  return referenceWotsCommit(secret, pkSeed, new Uint8Array(0));
}

export function referenceSlot3ScheduleRoot(seed64, account = 0) {
  const pkSeed = deriveLeaf(seed64, account, 3, 1, 0);
  let level = [];
  for (let i = 0; i < 8; i++) {
    const secret = deriveLeaf(seed64, account, 3, 0, i);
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
  return level[0];
}

/**
 * Independent FIPS 205 `SLH-DSA-SHA2-128s` public-key derivation (`slh_keygen_internal`
 * top hypertree layer d - 1 = 6, h' = 9, n = 16, len = 35, w = 16) from a 48-byte
 * Rule B Scheme 2 seed (`SK.seed[0..15] || SK.prf[16..31] || PK.seed[32..47]`).
 */
export function deriveSlhDsaSha2_128sPkFromSeed48(seed48) {
  assert.equal(seed48.length, 48, "Expected 48-byte SLH-DSA-SHA2-128s seed");
  const skSeed = seed48.subarray(0, 16);
  const pkSeed = seed48.subarray(32, 48);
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
  skAdrs[0] = 6; // layer = d - 1 = 6, tree = 0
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

function readJsonFile(path) {
  const raw = fs.readFileSync(path, "utf8");
  const start = raw.indexOf("{");
  const end = raw.lastIndexOf("}");
  if (start < 0 || end < 0) throw new Error("No JSON object found in " + path);
  return JSON.parse(raw.slice(start, end + 1));
}

function main() {
  const vectorsPath = process.argv[2] || new URL("../docs/rule-b-test-vectors.json", import.meta.url);
  const v = readJsonFile(vectorsPath);
  assert.equal(v.specVersion, "ergo-pq/v1");
  assert.equal(v.descriptorFormat, "ergo-pq-descriptor/v1");
  assert.equal(v.domainKeyAscii, "ergo-pq/v1");
  assert.equal(v.coinType, 429);

  // Set 1: standard abandon mnemonic, empty passphrase
  const set1 = v.vectorSets.find((s) => s.id === "bip39-abandon-empty");
  assert.ok(set1, "Missing bip39-abandon-empty vector set");
  const seed1 = bip39Seed(set1.mnemonic, set1.passphrase);
  assert.equal(seed1.toString("hex"), set1.bip39SeedHex, "Set 1 bip39Seed mismatch");

  const root1 = deriveRoot(seed1);
  assert.equal(root1.key.toString("hex"), set1.rootKeyHex, "Set 1 rootKey mismatch");
  assert.equal(root1.chainCode.toString("hex"), set1.rootChainCodeHex, "Set 1 rootChainCode mismatch");

  for (const seed of [new Uint8Array(63), new Uint8Array(65), new Uint16Array(64), "a".repeat(64), Array.from(seed1)]) {
    assert.throws(() => deriveRoot(seed), /64-byte BIP39 seed/);
  }
  assert.deepEqual(deriveRoot(vm.runInNewContext("Uint8Array.from(bytes)", { bytes: seed1 })), root1);

  const n429 = deriveHardenedChild(root1, ERGO_COIN_TYPE);
  for (const field of ["key", "chainCode"]) {
    for (const width of [31, 33]) {
      assert.throws(() => deriveHardenedChild({ ...root1, [field]: Buffer.alloc(width) }, 0), /32-byte/);
    }
  }
  const foreignChain = vm.runInNewContext("Uint8Array.from(bytes)", { bytes: root1.chainCode });
  assert.deepEqual(deriveHardenedChild({ ...root1, chainCode: foreignChain }, ERGO_COIN_TYPE), n429);
  assert.equal(n429.key.toString("hex"), set1.path429KeyHex, "Set 1 path429 key mismatch");
  assert.equal(n429.chainCode.toString("hex"), set1.path429ChainCodeHex, "Set 1 path429 chainCode mismatch");

  const nAcc0 = deriveHardenedChild(n429, 0);
  assert.equal(nAcc0.key.toString("hex"), set1.path429Account0KeyHex, "Set 1 account 0 key mismatch");
  assert.equal(nAcc0.chainCode.toString("hex"), set1.path429Account0ChainCodeHex, "Set 1 account 0 chainCode mismatch");
  for (const scheme of [0, 256]) assert.throws(() => deriveLeaf(seed1, 0, scheme, 0, 0), /scheme/);
  assert.equal(deriveLeaf(seed1, 0, 255, 0, 0).length, 32);

  assert.equal(deriveLeaf(seed1, 0, 1, 0, 0).toString("hex"), set1.scheme1.leaf_0_1_0_0_hex);
  assert.equal(deriveLeaf(seed1, 0, 1, 1, 0).toString("hex"), set1.scheme1.leaf_0_1_1_0_hex);
  assert.equal(pq.toHex(referenceSlot1VaultCommitment(seed1, 0, 0)), set1.scheme1.vault0CommitmentHex);

  const s2Leaf0 = deriveLeaf(seed1, 0, 2, 0, 0);
  assert.equal(s2Leaf0.toString("hex"), set1.scheme2.leaf_0_2_0_0_hex);
  const s2Seed48 = expand(s2Leaf0, set1.scheme2.expandLabel, 48);
  assert.equal(s2Seed48.toString("hex"), set1.scheme2.expand48Hex);
  for (const leaf of [new Uint8Array(31), new Uint8Array(33), new Uint16Array(32), "a".repeat(32)]) {
    assert.throws(() => expand(leaf, set1.scheme2.expandLabel, 48), /32-byte leaf/);
  }
  for (const label of ["", "line\nend", "end\n", "\u00e9", ["slh-dsa-sha2-128s"], null]) {
    assert.throws(() => expand(s2Leaf0, label, 48), /printable ASCII label/);
  }
  const s2Pk = deriveSlhDsaSha2_128sPkFromSeed48(s2Seed48);
  assert.equal(s2Pk.toString("hex"), set1.scheme2.slhDsaSha2_128sPkHex, "Scheme 2 FIPS 205 SLH-DSA-SHA2-128s PK mismatch");

  const s2Acc1 = deriveLeaf(seed1, 1, 2, 0, 0);
  assert.equal(s2Acc1.toString("hex"), set1.scheme2.leaf_1_2_0_0_hex);
  assert.equal(expand(s2Acc1, set1.scheme2.expandLabel, 48).toString("hex"), set1.scheme2.account1Expand48Hex);

  assert.equal(deriveLeaf(seed1, 0, 3, 1, 0).toString("hex"), set1.scheme3.pkSeed_0_3_1_0_hex);
  assert.equal(set1.scheme3.leaves_0_3_0_0_to_7_hex.length, 8);
  for (let i = 0; i < 8; i++) {
    assert.equal(deriveLeaf(seed1, 0, 3, 0, i).toString("hex"), set1.scheme3.leaves_0_3_0_0_to_7_hex[i]);
  }
  assert.equal(pq.toHex(referenceSlot3ScheduleRoot(seed1, 0)), set1.scheme3.scheduleRootHex);

  assert.equal(deriveLeaf(seed1, 0, 100, 0, 0).toString("hex"), set1.scheme100Provisional.vault0SeedHex);
  assert.equal(deriveLeaf(seed1, 0, 100, 0, 1).toString("hex"), set1.scheme100Provisional.vault1SeedHex);

  // Set 2: TREZOR passphrase
  const set2 = v.vectorSets.find((s) => s.id === "bip39-abandon-trezor");
  assert.ok(set2, "Missing bip39-abandon-trezor vector set");
  const seed2 = bip39Seed(set2.mnemonic, set2.passphrase);
  assert.equal(seed2.toString("hex"), set2.bip39SeedHex);
  const root2 = deriveRoot(seed2);
  assert.equal(root2.key.toString("hex"), set2.rootKeyHex);
  assert.equal(root2.chainCode.toString("hex"), set2.rootChainCodeHex);
  const tS2 = deriveLeaf(seed2, 0, 2, 0, 0);
  assert.equal(tS2.toString("hex"), set2.leaf_0_2_0_0_hex);
  assert.equal(expand(tS2, "slh-dsa-sha2-128s", 48).toString("hex"), set2.expand48Hex);

  // Set 3: Unicode NFKD passphrase normalization
  const set3 = v.vectorSets.find((s) => s.id === "bip39-abandon-nfkd-passphrase");
  assert.ok(set3, "Missing bip39-abandon-nfkd-passphrase vector set");
  assert.notEqual(set3.passphraseNfc, set3.passphraseNfd, "NFC and NFD inputs must differ before normalization");
  const seed3Nfc = bip39Seed(set3.mnemonic, set3.passphraseNfc);
  const seed3Nfd = bip39Seed(set3.mnemonic, set3.passphraseNfd);
  assert.equal(seed3Nfc.toString("hex"), set3.bip39SeedHex, "NFKD NFC seed mismatch");
  assert.equal(seed3Nfd.toString("hex"), set3.bip39SeedHex, "NFKD NFD seed mismatch");
  const root3 = deriveRoot(seed3Nfc);
  assert.equal(root3.key.toString("hex"), set3.rootKeyHex);
  assert.equal(root3.chainCode.toString("hex"), set3.rootChainCodeHex);
  assert.equal(deriveLeaf(seed3Nfc, 0, 2, 0, 0).toString("hex"), set3.leaf_0_2_0_0_hex);

  // Schema-only descriptor cases
  assert.ok(Array.isArray(v.descriptorSchemaCases) && v.descriptorSchemaCases.length === 13, "Expected 13 descriptorSchemaCases");
  for (const tc of v.descriptorSchemaCases) {
    const res = validateDescriptorSchemaV1(tc.descriptor);
    assert.equal(res.scope, "schema-only");
    assert.equal(
      res.ok,
      tc.expectedSchemaValid,
      `Descriptor schema case ${tc.id} expected=${tc.expectedSchemaValid} got=${res.ok} (${res.reason || "ok"})`
    );
  }
  const baseValidDesc = v.descriptorSchemaCases.find((tc) => tc.id === "valid-scheme-2-stateless-slhdsa").descriptor;
  for (const omittedField of ["vaultNftId", "verifierVarId", "verifierAstBytesHex", "verifierAstHashHex"]) {
    const clone = { ...baseValidDesc };
    delete clone[omittedField];
    const r = validateDescriptorSchemaV1(clone);
    assert.equal(r.ok, false, `Omitting ${omittedField} must fail schema validation`);
    assert.equal(r.scope, "schema-only");
  }

  // Optional exact deep comparison against live Scala export
  if (process.argv[3]) {
    const live = readJsonFile(process.argv[3]);
    assert.deepEqual(live, v, "Live Scala export differs from pinned docs/rule-b-test-vectors.json");
  }

  console.log(
    `RULE_B_JS_PARITY=100% BIT-EXACT (vectorSets=${v.vectorSets.length}, slhDsaPk=VERIFIED, descriptorSchemaCases=${v.descriptorSchemaCases.length}[schema-only], NFKD=OK${process.argv[3] ? ", liveScalaMatch=EXACT" : ""})`
  );
}

main();
