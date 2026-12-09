#!/usr/bin/env node
/**
 * Comprehensive unit & integration test suite for `scripts/ergo-pq-rule-b.mjs`
 * (Rule B `ergo-pq/v1` derivation + Section 5 authenticated wallet descriptor import).
 *
 * Usage:
 *   node scripts/test-rule-b-sdk.mjs
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import {
  bip39Seed,
  buildStubErgoTreeHex,
  deriveHardenedChild,
  deriveLeaf,
  deriveRoot,
  deriveScheme100VaultSeed,
  deriveScheme1FlagVault,
  deriveScheme2SlhDsaSha2_128s,
  deriveScheme3Schedule,
  encodeP2SAddress,
  expand,
  fromHexStrict,
  validateDescriptorSchemaV1,
  verifyDescriptorImportV1,
} from "./ergo-pq-rule-b.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const pq = require(path.join(repoRoot, "docs/ergo-pq-blake2b.js"));
const txSdk = require(path.join(repoRoot, "docs/ergo-pq-tx-sdk.js"));

function main() {
  const vectors = JSON.parse(
    fs.readFileSync(path.join(repoRoot, "docs/rule-b-test-vectors.json"), "utf8")
  );
  const set1 = vectors.vectorSets.find((s) => s.id === "bip39-abandon-empty");
  const seed1 = bip39Seed(set1.mnemonic, set1.passphrase);
  assert.equal(seed1.toString("hex"), set1.bip39SeedHex);

  // 1. Verify high-level scheme derivation helpers against pinned vector set 1
  const s1 = deriveScheme1FlagVault(seed1, 0, 0);
  assert.equal(s1.secretHex, set1.scheme1.leaf_0_1_0_0_hex);
  assert.equal(s1.pkSeedHex, set1.scheme1.leaf_0_1_1_0_hex);
  assert.equal(s1.commitmentHex, set1.scheme1.vault0CommitmentHex);

  const s2 = deriveScheme2SlhDsaSha2_128s(seed1, 0, 0);
  assert.equal(s2.leafHex, set1.scheme2.leaf_0_2_0_0_hex);
  assert.equal(s2.seed48Hex, set1.scheme2.expand48Hex);
  assert.equal(s2.publicKeyHex, set1.scheme2.slhDsaSha2_128sPkHex);

  const s3 = deriveScheme3Schedule(seed1, 0);
  assert.equal(s3.pkSeedHex, set1.scheme3.pkSeed_0_3_1_0_hex);
  assert.deepEqual(s3.leafHexes, set1.scheme3.leaves_0_3_0_0_to_7_hex);
  assert.equal(s3.scheduleRootHex, set1.scheme3.scheduleRootHex);

  const s100v0 = deriveScheme100VaultSeed(seed1, 0, 0);
  assert.equal(s100v0.vaultSeedHex, set1.scheme100Provisional.vault0SeedHex);

  // 2. Verify NFKD normalization (Set 3)
  const set3 = vectors.vectorSets.find((s) => s.id === "bip39-abandon-nfkd-passphrase");
  assert.equal(bip39Seed(set3.mnemonic, set3.passphraseNfc).toString("hex"), set3.bip39SeedHex);
  assert.equal(bip39Seed(set3.mnemonic, set3.passphraseNfd).toString("hex"), set3.bip39SeedHex);

  // 3. Verify strict bounds / error handling on hardened derivation & expand
  const root1 = deriveRoot(seed1);
  assert.throws(() => deriveHardenedChild(root1, -1));
  assert.throws(() => deriveHardenedChild(root1, 0x80000000));
  assert.throws(() => deriveHardenedChild(root1, 1.5));
  assert.throws(() => expand(root1.key, "", 32));
  assert.throws(() => expand(root1.key, "bad\u00e9", 32));
  assert.throws(() => expand(root1.key, "ok", 0));
  assert.throws(() => expand(root1.key, "ok", 65));
  assert.throws(() => buildStubErgoTreeHex("aa".repeat(32), 3));
  assert.throws(() => buildStubErgoTreeHex("aa".repeat(32), 127));
  assert.throws(() => fromHexStrict("zz"));

  // 4. Deterministic 64 B stub ErgoTree reconstruction parity against `docs/ergo-pq-tx-sdk.js`
  const vaultNftHex = "22".repeat(32);
  const stubDerived = txSdk.deriveStubVault("STUB_HASH_L5_D4", vaultNftHex);
  const reconstructedStubHex = buildStubErgoTreeHex(stubDerived.verifierHashHex, 7);
  assert.equal(reconstructedStubHex, stubDerived.stubErgoTreeHex, "64 B stub ErgoTree mismatch vs ergo-pq-tx-sdk.js");
  assert.equal(reconstructedStubHex.length, 128, "Expected 64 bytes (128 hex chars)");
  const reconstructedP2s = encodeP2SAddress(reconstructedStubHex, "mainnet");
  assert.equal(reconstructedP2s, stubDerived.mainnetP2s, "94-char Mainnet P2S address mismatch");
  assert.equal(encodeP2SAddress(reconstructedStubHex, "testnet"), stubDerived.testnetP2s, "Testnet P2S address mismatch");

  // Also verify buildStubErgoTreeHex produces valid 64 B trees for varId = 4, 42, 126
  for (const varId of [4, 7, 42, 126]) {
    const h = buildStubErgoTreeHex(stubDerived.verifierHashHex, varId);
    assert.equal(h.length, 128);
    assert.equal(h.slice(0, 10), "1b3e020e20");
    const vHex = varId.toString(16).padStart(2, "0");
    assert.equal(h.slice(88, 90), vHex);
    assert.equal(h.slice(120, 122), vHex);
  }

  // 5. Section 5 POSITIVE tests: stub-wrapped Scheme 100 (full auth + stub-binding-only + seed64 XMSS root!)
  const vaultSeedBytes = Uint8Array.from(deriveLeaf(seed1, 0, 100, 0, 0));
  const xmss = pq.buildXmssTree(pq.TIERS["L5-256"], 4, vaultSeedBytes, fromHexStrict(vaultNftHex), 0);
  const xmssRootHex = pq.toHex(xmss.root);
  const stubTreeHashHex = pq.toHex(pq.blake2b256(fromHexStrict(reconstructedStubHex)));
  assert.equal(stubTreeHashHex, stubDerived.stubErgoTreeHashHex);

  const stubDesc = {
    format: "ergo-pq-descriptor/v1",
    ruleVersion: "ergo-pq/v1",
    network: "mainnet",
    schemeId: 100,
    schemeParams: { vaultType: "single-device-hash", tier: "L5-256", treeDepth: 4 },
    account: 0,
    index: 0,
    stateful: true,
    vaultNftId: vaultNftHex,
    expectedMerkleRootHex: xmssRootHex,
    expectedCommitmentHex: null,
    expectedPublicKeyHex: null,
    expectedErgoTreeHashHex: stubTreeHashHex,
    isStubWrapped: true,
    verifierVarId: 7,
    verifierAstBytesHex: stubDerived.verifierAstHex,
    verifierAstHashHex: stubDerived.verifierHashHex,
    highWaterLeafIndex: 0,
  };

  const stubFullRes = verifyDescriptorImportV1(stubDesc, {
    expectedVerifierAstHashHex: stubDerived.verifierHashHex,
    expectedErgoTreeHashHex: stubTreeHashHex,
    seed64: seed1,
  });
  assert.equal(stubFullRes.ok, true, stubFullRes.reason || "");
  assert.equal(stubFullRes.scope, "section-5-full-authenticated");
  assert.equal(stubFullRes.seedVerified, true);
  assert.equal(stubFullRes.p2sAddress, stubDerived.mainnetP2s);
  assert.equal(stubFullRes.stubErgoTreeHex, reconstructedStubHex);

  const stubBindOnly = verifyDescriptorImportV1(stubDesc, { seed64: seed1 });
  assert.equal(stubBindOnly.ok, true);
  assert.equal(stubBindOnly.scope, "section-5-stub-binding-only");
  assert.equal(stubBindOnly.seedVerified, true);

  // 6. Section 5 POSITIVE tests: inline Schemes 1, 2, 3 with wallet-derived tree & seed64
  const dummyInlineTreeHex = "10010100d17300";
  const dummyInlineHashHex = pq.toHex(pq.blake2b256(fromHexStrict(dummyInlineTreeHex)));

  const s2Desc = {
    format: "ergo-pq-descriptor/v1",
    ruleVersion: "ergo-pq/v1",
    network: "mainnet",
    schemeId: 2,
    account: 0,
    index: 0,
    stateful: false,
    vaultNftId: null,
    expectedMerkleRootHex: null,
    expectedCommitmentHex: null,
    expectedPublicKeyHex: s2.publicKeyHex,
    expectedErgoTreeHashHex: dummyInlineHashHex,
    isStubWrapped: false,
    verifierVarId: null,
    verifierAstBytesHex: null,
    verifierAstHashHex: null,
    highWaterLeafIndex: null,
  };
  const s2Res = verifyDescriptorImportV1(s2Desc, {
    expectedErgoTreeHex: dummyInlineTreeHex,
    seed64: seed1,
  });
  assert.equal(s2Res.ok, true);
  assert.equal(s2Res.scope, "section-5-full-authenticated");
  assert.equal(s2Res.seedVerified, true);
  assert.equal(s2Res.p2sAddress, encodeP2SAddress(dummyInlineTreeHex, "mainnet"));

  const s1Desc = {
    ...s2Desc,
    schemeId: 1,
    stateful: true,
    expectedPublicKeyHex: null,
    expectedCommitmentHex: s1.commitmentHex,
    highWaterLeafIndex: 0,
  };
  const s1Res = verifyDescriptorImportV1(s1Desc, {
    expectedErgoTreeHashHex: dummyInlineHashHex,
    seed64: seed1,
  });
  assert.equal(s1Res.ok, true);
  assert.equal(s1Res.seedVerified, true);

  const s3Desc = {
    ...s2Desc,
    schemeId: 3,
    stateful: true,
    expectedPublicKeyHex: null,
    expectedMerkleRootHex: s3.scheduleRootHex,
    highWaterLeafIndex: 0,
  };
  const s3Res = verifyDescriptorImportV1(s3Desc, {
    expectedErgoTreeHashHex: dummyInlineHashHex,
    seed64: seed1,
  });
  assert.equal(s3Res.ok, true);
  assert.equal(s3Res.seedVerified, true);

  // 7. Section 5 NEGATIVE fail-closed tests
  // 7a. Inline descriptor WITHOUT caller-derived tree/hash MUST fail closed (even though schema passes!)
  assert.equal(validateDescriptorSchemaV1(s2Desc).ok, true);
  assert.equal(verifyDescriptorImportV1(s2Desc, {}).ok, false);

  // 7b. Placeholder expectedErgoTreeHashHex on stub descriptor MUST fail Section 5 stub reconstruction
  const stubBadTreeHash = { ...stubDesc, expectedErgoTreeHashHex: "00".repeat(31) + "03" };
  assert.equal(validateDescriptorSchemaV1(stubBadTreeHash).ok, true);
  assert.equal(verifyDescriptorImportV1(stubBadTreeHash, {}).ok, false);

  // 7c. Stub verifierVarId = 3 (reserved for vault witness vars 0..3) MUST fail Section 5
  const stubBadVarId = { ...stubDesc, verifierVarId: 3 };
  assert.equal(verifyDescriptorImportV1(stubBadVarId, {}).ok, false);

  // 7d. Mismatched wallet-derived expectedVerifierAstHashHex MUST fail
  assert.equal(
    verifyDescriptorImportV1(stubDesc, { expectedVerifierAstHashHex: "ff".repeat(32) }).ok,
    false
  );

  // 7e. Wrong seed64 MUST fail for Schemes 1, 2, 3, and 100
  const wrongSeed = Buffer.from(seed1);
  wrongSeed[0] ^= 0x01;
  assert.equal(verifyDescriptorImportV1(s1Desc, { expectedErgoTreeHashHex: dummyInlineHashHex, seed64: wrongSeed }).ok, false);
  assert.equal(verifyDescriptorImportV1(s2Desc, { expectedErgoTreeHex: dummyInlineTreeHex, seed64: wrongSeed }).ok, false);
  assert.equal(verifyDescriptorImportV1(s3Desc, { expectedErgoTreeHashHex: dummyInlineHashHex, seed64: wrongSeed }).ok, false);
  assert.equal(verifyDescriptorImportV1(stubDesc, { seed64: wrongSeed }).ok, false);

  // 7f. Hostile Scheme 100 treeDepth > maxTreeDepth or out-of-range maxTreeDepth MUST fail closed without throwing
  const hugeDepthDesc = {
    ...stubDesc,
    schemeParams: { ...stubDesc.schemeParams, treeDepth: 16 },
  };
  assert.equal(verifyDescriptorImportV1(hugeDepthDesc, { seed64: seed1 }).ok, false);
  assert.equal(verifyDescriptorImportV1(stubDesc, { seed64: seed1, maxTreeDepth: 31 }).ok, false);
  assert.equal(verifyDescriptorImportV1(stubDesc, { seed64: seed1, maxTreeDepth: "4" }).ok, false);

  // 7g. Invalid highWaterLeafIndex on stateful vs stateless descriptors MUST fail (schema + import)
  assert.equal(validateDescriptorSchemaV1({ ...s2Desc, highWaterLeafIndex: 0 }).ok, false);
  assert.equal(verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex: null }, {}).ok, false);
  assert.equal(verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex: -1 }, {}).ok, false);
  assert.equal(verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex: 999999 }, {}).ok, false);
  assert.equal(verifyDescriptorImportV1({ ...s2Desc, highWaterLeafIndex: 0 }, { expectedErgoTreeHex: dummyInlineTreeHex }).ok, false);

  // 7h. Option bypasses, unknown options, non-plain objects, prototype keys, and invalid network MUST fail closed
  assert.equal(verifyDescriptorImportV1(stubDesc, { expectedErgoTreeHashHex: "ff".repeat(32) }).ok, false);
  assert.equal(verifyDescriptorImportV1(stubDesc, { expectedErgoTreeHex: "10010100d17300" }).ok, false);
  assert.equal(verifyDescriptorImportV1(s2Desc, { expectedErgoTreeHex: dummyInlineTreeHex, expectedVerifierAstHashHex: "ff".repeat(32) }).ok, false);
  assert.equal(verifyDescriptorImportV1(stubDesc, { unknownOpt: true }).ok, false);
  assert.equal(verifyDescriptorImportV1(stubDesc, new Date()).ok, false);
  const badNetRes = verifyDescriptorImportV1({ ...stubDesc, network: "evilnet" }, {});
  assert.equal(badNetRes.ok, false);
  assert.equal(badNetRes.network, null);
  assert.equal(validateDescriptorSchemaV1({ ...s1Desc, stateful: false, highWaterLeafIndex: null }).ok, false);
  assert.equal(validateDescriptorSchemaV1({ ...s3Desc, index: 1 }).ok, false);
  assert.equal(verifyDescriptorImportV1({ ...stubDesc, schemeParams: { ...stubDesc.schemeParams, vaultType: "hybrid-escape" } }, { seed64: seed1 }).ok, false);
  const protoParams = JSON.parse('{"__proto__": {"polluted": true}}');
  assert.equal(validateDescriptorSchemaV1({ ...stubDesc, schemeId: 101, schemeParams: protoParams }).ok, false);

  console.log("RULE_B_SDK_SECTION5_TESTS=PASS (schemes=1,2,3,100 stub64Parity=EXACT negativeCases=25)");
}

main();
