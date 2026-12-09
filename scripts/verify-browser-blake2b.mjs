#!/usr/bin/env node
/**
 * Cross-language bit-for-bit parity verifier:
 * Proves that `docs/ergo-pq-blake2b.js` (pure zero-dependency browser JS) produces
 * EXACTLY identical RFC 7693 Blake2b-256 digests, XMSS Merkle roots, WOTS+ randomizers,
 * signatures, and Merkle authentication paths to `WotsPlus.scala` (Ergo Sigma v6 JVM)!
 *
 * Usage: node scripts/verify-browser-blake2b.mjs <vectors.json>
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const pq = require("../docs/ergo-pq-blake2b.js");

const vectorsPath = process.argv[2];
const raw = vectorsPath ? fs.readFileSync(vectorsPath, "utf8")
  : execSync('sbt -batch -error "runMain ergo.quantum.VaultDemoApp export-vectors"', { cwd: repoRoot, encoding: "utf8" });
const start = raw.indexOf("{");
const end = raw.lastIndexOf("}");
if (start < 0 || end < 0) throw new Error("No JSON object found in " + vectorsPath);
const v = JSON.parse(raw.slice(start, end + 1));

// 1. RFC 7693 Blake2b-256 test vectors (empty, short, multi-block > 128 bytes)
assert.equal(pq.toHex(pq.blake2b256(new Uint8Array(0))), v.blake2b_empty, "blake2b256(empty) mismatch");
assert.equal(pq.toHex(pq.blake2b256("abc")), v.blake2b_abc, "blake2b256('abc') mismatch");
assert.equal(pq.toHex(pq.blake2b256(v.blake2b_long_input)), v.blake2b_long, "blake2b256(200B multi-block) mismatch");

// 2. Full XMSS Merkle root + WOTS+ signature parity on BOTH L1-128 and L5-256!
const masterSeed = pq.fromHex(v.masterSeedHex);
const vaultNft = pq.fromHex(v.vaultNftHex);
const outsDigest = pq.fromHex(v.outsDigestHex);

const treeL1 = pq.buildXmssTree(pq.TIERS["L1-128"], v.depth, masterSeed, vaultNft, 0);
assert.equal(pq.toHex(treeL1.root), v.l1_rootHex, "L1-128 XMSS Merkle root mismatch!");
const sigL1 = pq.signOutputs(treeL1, 3, outsDigest);
assert.equal(pq.toHex(sigL1.randomizerR), v.l1_leaf3_randHex, "L1-128 randomizerR mismatch!");
assert.equal(pq.toHex(sigL1.sigFlat), v.l1_leaf3_sigHex, "L1-128 WOTS+ signature mismatch!");
assert.equal(pq.toHex(sigL1.authPathFlat), v.l1_leaf3_pathHex, "L1-128 Merkle auth path mismatch!");
assert.equal(pq.verifyOffchain(pq.TIERS["L1-128"], vaultNft, 0, 3, treeL1.root, v.depth, outsDigest, sigL1), true, "L1-128 offchain verify failed!");

const treeL5 = pq.buildXmssTree(pq.TIERS["L5-256"], v.depth, masterSeed, vaultNft, 0);
assert.equal(pq.toHex(treeL5.root), v.l5_rootHex, "L5-256 XMSS Merkle root mismatch!");
const sigL5 = pq.signOutputs(treeL5, 7, outsDigest);
assert.equal(pq.toHex(sigL5.randomizerR), v.l5_leaf7_randHex, "L5-256 randomizerR mismatch!");
assert.equal(pq.toHex(sigL5.sigFlat), v.l5_leaf7_sigHex, "L5-256 WOTS+ signature mismatch!");
assert.equal(pq.toHex(sigL5.authPathFlat), v.l5_leaf7_pathHex, "L5-256 Merkle auth path mismatch!");
assert.equal(pq.verifyOffchain(pq.TIERS["L5-256"], vaultNft, 0, 7, treeL5.root, v.depth, outsDigest, sigL5), true, "L5-256 offchain verify failed!");

// Negative check: tampering 1 byte of outsDigest MUST fail verification!
const evilOuts = new Uint8Array(outsDigest);
evilOuts[0] ^= 0x01;
assert.equal(pq.verifyOffchain(pq.TIERS["L5-256"], vaultNft, 0, 7, treeL5.root, v.depth, evilOuts, sigL5), false, "Tampered digest must fail!");

for (const hex of ["f", "0g", "xx"]) assert.throws(() => pq.fromHex(hex));
for (const depth of [0, 17]) assert.throws(() => pq.buildXmssTree(treeL5.tier, depth, masterSeed, vaultNft));
for (const field of ["randomizerR", "sigFlat", "authPathFlat"]) {
  const bundle = { ...sigL5, [field]: Uint8Array.from([...sigL5[field], 0]) };
  assert.equal(pq.verifyOffchain(treeL5.tier, vaultNft, 0, 7, treeL5.root, v.depth, outsDigest, bundle), false);
}
for (const [depth, leaf] of [[0, 0], [17, 0], [v.depth, -1], [v.depth, 1 << v.depth]]) {
  assert.equal(pq.verifyOffchain(treeL5.tier, vaultNft, 0, leaf, treeL5.root, depth, outsDigest, sigL5), false);
}
console.log("JS_SCALA_BLAKE2B_WOTS_PARITY=100% BIT-EXACT (RFC7693 Blake2b-256 + L1-128 + L5-256 XMSS/WOTS+ VERIFIED!)");
