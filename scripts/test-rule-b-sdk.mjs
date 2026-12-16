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
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import {
  bip39Seed,
  buildStatelessSlhDsaHybridAstHex,
  buildStatelessSlhDsaHybridStubDescriptor,
  buildStatelessSlhDsaPureAstHex,
  buildStatelessSlhDsaPureStubDescriptor,
  buildStubErgoTreeHex,
  deriveHardenedChild,
  deriveLeaf,
  deriveRoot,
  deriveScheme100VaultSeed,
  deriveScheme101SlhDsaColdEscape,
  deriveScheme101SlhDsaPrimary,
  deriveScheme1FlagVault,
  deriveScheme2SlhDsaSha2_128s,
  deriveScheme3Schedule,
  encodeP2SAddress,
  expand,
  fromHexStrict,
  isValidCompressedSecp256k1Hex,
  validateDescriptorSchemaV1,
  verifyDescriptorImportV1,
} from "./ergo-pq-rule-b.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const pq = require(path.join(repoRoot, "docs/ergo-pq-blake2b.js"));
const txSdk = require(path.join(repoRoot, "docs/ergo-pq-tx-sdk.js"));

async function main() {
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
  assert.equal(stubFullRes.authenticated, true);
  assert.equal(stubFullRes.displayAddressAllowed, true);
  assert.equal(stubFullRes.scope, "section-5-full-authenticated");
  assert.equal(stubFullRes.seedVerified, true);
  assert.equal(stubFullRes.coldSeedVerified, false);
  assert.equal(stubFullRes.p2sAddress, stubDerived.mainnetP2s);
  assert.equal(stubFullRes.stubErgoTreeHex, reconstructedStubHex);

  const stubBindOnly = verifyDescriptorImportV1(stubDesc, { seed64: seed1 });
  assert.equal(stubBindOnly.ok, true);
  assert.equal(stubBindOnly.authenticated, false);
  assert.equal(stubBindOnly.displayAddressAllowed, false);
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

  // 7. Section 5 NEGATIVE fail-closed tests (counted programmatically)
  let negativeCases = 0;
  function expectFail(result, label) {
    assert.equal(result.ok, false, `Expected failure for: ${label}`);
    negativeCases += 1;
  }
  function expectThrows(fn, label) {
    assert.throws(fn, `Expected throw for: ${label}`);
    negativeCases += 1;
  }

  // 7a. Inline descriptor WITHOUT caller-derived tree/hash MUST fail closed (even though schema passes!)
  assert.equal(validateDescriptorSchemaV1(s2Desc).ok, true);
  expectFail(verifyDescriptorImportV1(s2Desc, {}), "inline s2 without caller tree/hash");

  // 7b. Placeholder expectedErgoTreeHashHex on stub descriptor MUST fail Section 5 stub reconstruction
  const stubBadTreeHash = { ...stubDesc, expectedErgoTreeHashHex: "00".repeat(31) + "03" };
  assert.equal(validateDescriptorSchemaV1(stubBadTreeHash).ok, true);
  expectFail(verifyDescriptorImportV1(stubBadTreeHash, {}), "placeholder stub tree hash");

  // 7c. Stub verifierVarId = 3 (reserved for vault witness vars 0..3) MUST fail Section 5
  const stubBadVarId = { ...stubDesc, verifierVarId: 3 };
  expectFail(verifyDescriptorImportV1(stubBadVarId, {}), "stub varId=3");

  // 7d. Mismatched wallet-derived expectedVerifierAstHashHex MUST fail
  expectFail(
    verifyDescriptorImportV1(stubDesc, { expectedVerifierAstHashHex: "ff".repeat(32) }),
    "mismatched expectedVerifierAstHashHex"
  );

  // 7e. Wrong seed64 MUST fail for Schemes 1, 2, 3, and 100
  const wrongSeed = Buffer.from(seed1);
  wrongSeed[0] ^= 0x01;
  expectFail(verifyDescriptorImportV1(s1Desc, { expectedErgoTreeHashHex: dummyInlineHashHex, seed64: wrongSeed }), "wrong seed s1");
  expectFail(verifyDescriptorImportV1(s2Desc, { expectedErgoTreeHex: dummyInlineTreeHex, seed64: wrongSeed }), "wrong seed s2");
  expectFail(verifyDescriptorImportV1(s3Desc, { expectedErgoTreeHashHex: dummyInlineHashHex, seed64: wrongSeed }), "wrong seed s3");
  expectFail(verifyDescriptorImportV1(stubDesc, { seed64: wrongSeed }), "wrong seed s100");

  // 7f. Hostile Scheme 100 treeDepth > maxTreeDepth or out-of-range maxTreeDepth MUST fail closed without throwing
  const hugeDepthDesc = {
    ...stubDesc,
    schemeParams: { ...stubDesc.schemeParams, treeDepth: 16 },
  };
  expectFail(verifyDescriptorImportV1(hugeDepthDesc, { seed64: seed1 }), "s100 depth > maxTreeDepth");
  expectFail(verifyDescriptorImportV1(stubDesc, { seed64: seed1, maxTreeDepth: 31 }), "maxTreeDepth > 20");
  expectFail(verifyDescriptorImportV1(stubDesc, { seed64: seed1, maxTreeDepth: "4" }), "string maxTreeDepth");

  // 7g. Invalid highWaterLeafIndex on stateful vs stateless descriptors MUST fail (schema + import)
  expectFail(validateDescriptorSchemaV1({ ...s2Desc, highWaterLeafIndex: 0 }), "stateless s2 non-null highWater");
  expectFail(verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex: null }, {}), "stateful s100 null highWater");
  expectFail(verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex: -1 }, {}), "negative highWater");
  expectFail(verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex: 999999 }, {}), "overflow highWater");
  expectFail(verifyDescriptorImportV1({ ...s2Desc, highWaterLeafIndex: 0 }, { expectedErgoTreeHex: dummyInlineTreeHex }), "import stateless non-null highWater");

  // 7h. Option bypasses, unknown options, non-plain objects, prototype keys, and invalid network MUST fail closed
  expectFail(verifyDescriptorImportV1(stubDesc, { expectedErgoTreeHashHex: "ff".repeat(32) }), "bad expectedErgoTreeHashHex");
  expectFail(verifyDescriptorImportV1(stubDesc, { expectedErgoTreeHex: "10010100d17300" }), "bad expectedErgoTreeHex");
  expectFail(verifyDescriptorImportV1(s2Desc, { expectedErgoTreeHex: dummyInlineTreeHex, expectedVerifierAstHashHex: "ff".repeat(32) }), "ast option on inline");
  expectFail(verifyDescriptorImportV1(stubDesc, { unknownOpt: true }), "unknown option");
  expectFail(verifyDescriptorImportV1(stubDesc, new Date()), "non-plain options");
  const badNetRes = verifyDescriptorImportV1({ ...stubDesc, network: "evilnet" }, {});
  expectFail(badNetRes, "invalid network");
  assert.equal(badNetRes.network, null);
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, stateful: false, highWaterLeafIndex: null }), "s1 stateless");
  expectFail(validateDescriptorSchemaV1({ ...s3Desc, index: 1 }), "s3 non-zero index");
  expectFail(verifyDescriptorImportV1({ ...stubDesc, schemeParams: { ...stubDesc.schemeParams, vaultType: "hybrid-escape" } }, { seed64: seed1 }), "s100 unsupported vaultType seed");
  const protoParams = JSON.parse('{"__proto__": {"polluted": true}}');
  expectFail(validateDescriptorSchemaV1({ ...stubDesc, schemeId: 101, schemeParams: protoParams }), "proto pollution schemeParams");

  // 8. Stateless SLH-DSA-SHA2-128s zero-compiler frozen templates & EIP-0055 Scheme 2 / Scheme 101 descriptors
  // Independently pinned reference vectors exported by unmodified ergo-6.0.8.jar (sigma-state 6.0.7):
  const PINNED_608_VECTORS = {
    pure: {
      mainnet: {
        astHash: "185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf6",
        stub: "1b3e020e20185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf60100d801d601e3070e95ede6720193cbe472017300d40807d17301",
        p2s: "2o3LeikNyRC2sTFHTgCHZXQhDF6baFTdNzf8H65oeykCYyBCT2WyVm7RCpPpELQ3zMcuv6fDQvwpBsSArM3L5PSAqrukn6",
      },
      testnet: {
        astHash: "90ca26424f334ecfbf3a12c641acfaa3ca06d39936a4c513be4f43b3854b4c4d",
        stub: "1b3e020e2090ca26424f334ecfbf3a12c641acfaa3ca06d39936a4c513be4f43b3854b4c4d0100d801d601e3070e95ede6720193cbe472017300d40807d17301",
        p2s: "C2uzqTNxBFTvsA63CrWWcyBSvUM6LJ6P36eKctEsJe19nARzzKyRMUAbRTqCY8bTC5xXE4GdHsddU95aBrvvr7e2GCcVD4",
      },
    },
    hybrid: {
      classicalPkHex: "02566cd94257933827b7835ba365d09dfb52bf11f667bcb20aa8f30678c3b72247",
      escapePqPkHashHex: "809192460e5a434c3bf8b9828ebf1158d4b57a2a0613c0e51d4a55cca99eaea7",
      mainnet: {
        astHash: "315fa829bce4cc7188a44677d030e36cd762e5978ded81fb5e1cf230e2e78b1b",
        stub: "1b3e020e20315fa829bce4cc7188a44677d030e36cd762e5978ded81fb5e1cf230e2e78b1b0100d801d601e3070e95ede6720193cbe472017300d40807d17301",
        p2s: "2o3LeikP5zQ5q3FfmKEfnhmvE7bkz6BPjx5Lxy4aArBHfDWgXPoRTS3QLPzBn7KCjumUZYsheLWhFwwQG6wnXr7UrUvDsp",
      },
      testnet: {
        astHash: "a542d6a09a0c65feefc7eade767572496368c9b4909274ef4c0f2f828409213c",
        stub: "1b3e020e20a542d6a09a0c65feefc7eade767572496368c9b4909274ef4c0f2f828409213c0100d801d601e3070e95ede6720193cbe472017300d40807d17301",
        p2s: "C2uzqTNxGdQc4Yq276KenLkLvxzTV9Yd1oNzmBQ5yp5xqDvGyMirPfE53cRKZrfRQy1QLBfuFzUiAJ4TLtuXQ9orn7iHBo",
      },
    },
  };

  // 8a. Pure Scheme 2 (single BIP39 seed, 1,660 B AST, 64 B stub, 94-char P2S, mainnet & testnet pinned vs ergo-6.0.8.jar)
  for (const net of ["mainnet", "testnet"]) {
    const pureDesc = buildStatelessSlhDsaPureStubDescriptor(s2.publicKeyHex, { network: net, account: 0, index: 0 });
    assert.equal(pureDesc.schemeId, 2);
    assert.equal(pureDesc.verifierAstBytesHex.length, 1660 * 2);
    assert.equal(pureDesc.verifierAstHashHex, PINNED_608_VECTORS.pure[net].astHash);

    // Without wallet-selected expectedNetwork, seed64 alone MUST remain section-5-stub-binding-only
    const pureNoNetRes = verifyDescriptorImportV1(pureDesc, { seed64: seed1 });
    assert.equal(pureNoNetRes.ok, true);
    assert.equal(pureNoNetRes.scope, "section-5-stub-binding-only");
    assert.equal(pureNoNetRes.seedVerified, true);

    // With wallet-selected expectedNetwork + seed64, canonical Pure template achieves section-5-full-authenticated
    const pureRes = verifyDescriptorImportV1(pureDesc, { expectedNetwork: net, seed64: seed1 });
    assert.equal(pureRes.ok, true, pureRes.reason || "");
    assert.equal(pureRes.scope, "section-5-full-authenticated");
    assert.equal(pureRes.seedVerified, true);
    assert.equal(pureRes.stubErgoTreeHex, PINNED_608_VECTORS.pure[net].stub);
    assert.equal(pureRes.p2sAddress, PINNED_608_VECTORS.pure[net].p2s);
  }
  assert.notEqual(
    buildStatelessSlhDsaPureAstHex(s2.publicKeyHex, "mainnet"),
    buildStatelessSlhDsaPureAstHex(s2.publicKeyHex, "testnet"),
    "Mainnet and testnet Pure ASTs must be domain-separated"
  );

  // 8b. Hybrid Scheme 101 pinned ergo-6.0.8.jar parity + isolated Rule B Scheme 101 primary key derivation
  const generatorG = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
  assert.equal(isValidCompressedSecp256k1Hex(generatorG), true);
  assert.equal(isValidCompressedSecp256k1Hex("00".repeat(33)), false);
  assert.equal(isValidCompressedSecp256k1Hex("04" + "11".repeat(32)), false);
  // Real in-range off-curve x = 5 (5^3 + 7 = 132 is a quadratic non-residue mod p) AND out-of-range x = p:
  assert.equal(isValidCompressedSecp256k1Hex("02" + "00".repeat(31) + "05"), false);
  assert.equal(isValidCompressedSecp256k1Hex("02fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"), false);

  for (const net of ["mainnet", "testnet"]) {
    const pinnedHybDesc = buildStatelessSlhDsaHybridStubDescriptor(
      PINNED_608_VECTORS.hybrid.classicalPkHex,
      s2.publicKeyHex,
      PINNED_608_VECTORS.hybrid.escapePqPkHashHex,
      { network: net, escapeKeyCustody: "separate-cold-seed" }
    );
    assert.equal(pinnedHybDesc.verifierAstHashHex, PINNED_608_VECTORS.hybrid[net].astHash);
    const pinnedHybRes = verifyDescriptorImportV1(pinnedHybDesc, {
      expectedNetwork: net,
      expectedErgoTreeHex: PINNED_608_VECTORS.hybrid[net].stub,
    });
    assert.equal(pinnedHybRes.ok, true, pinnedHybRes.reason || "");
    assert.equal(pinnedHybRes.scope, "section-5-full-authenticated");
    assert.equal(pinnedHybRes.stubErgoTreeHex, PINNED_608_VECTORS.hybrid[net].stub);
    assert.equal(pinnedHybRes.p2sAddress, PINNED_608_VECTORS.hybrid[net].p2s);
  }

  // Scheme 101 primary PQ key (use=0) & cold escape key (use=1) MUST be isolated from Scheme 2
  const s101 = deriveScheme101SlhDsaPrimary(seed1, 0, 0);
  assert.notEqual(s101.publicKeyHex, s2.publicKeyHex, "Scheme 101 and Scheme 2 keys must be domain-separated");
  assert.equal(s101.publicKeyHex, "7dc4b0a573ad96e9f3fadeec7b4ab8a027c9201527f2c48366bbc4948f06dd98");

  const coldSeed = bip39Seed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "");
  const coldEscLegacy = deriveScheme2SlhDsaSha2_128s(coldSeed, 0, 0);
  assert.equal(
    pq.toHex(pq.blake2b256(fromHexStrict(coldEscLegacy.publicKeyHex))),
    PINNED_608_VECTORS.hybrid.escapePqPkHashHex
  );
  const s101ColdEsc = deriveScheme101SlhDsaColdEscape(coldSeed, 0, 0);
  assert.notEqual(s101ColdEsc.publicKeyHex, coldEscLegacy.publicKeyHex, "Scheme 101 escape (use=1) must be isolated from Scheme 2");
  assert.equal(s101ColdEsc.publicKeyHex, "bb1e53d225db3d51e62e5da5c2ccf9cabf4d874bab4f111db4850756c4f1b5f9");
  assert.equal(s101ColdEsc.publicKeyHashHex, "93986446b0f6b09511da941011109ec39e0951b1b932c36e128279ad10a102bc");
  const coldEscHashHex = s101ColdEsc.publicKeyHashHex;

  // Cross-runtime Scala <-> JS Scheme 101 derived-key parity vector (matched in StatelessSlhDsaVaultSpec Test 1 & Test 3)
  const PINNED_SCHEME101_VECTORS = {
    mainnet: {
      astHash: "b79bc5b8f082e65f70ae054625e567f75cccf76b93fa08d6bdedd4d65b240317",
      stub: "1b3e020e20b79bc5b8f082e65f70ae054625e567f75cccf76b93fa08d6bdedd4d65b2403170100d801d601e3070e95ede6720193cbe472017300d40807d17301",
      p2s: "2o3LeikPhFrvpxawPWvRr8Lu8Je7Rtz2mJRCaqUhsUWHZNzUTuizRB2PggtWJPvL1qnnYrNiWXrSDEGEFnJeEEFgDb5mfh",
    },
    testnet: {
      astHash: "f1b2c1432f60931df856eddc70731aeaf46a638811c0c41fcd5c3da8bbbbd4a4",
      stub: "1b3e020e20f1b2c1432f60931df856eddc70731aeaf46a638811c0c41fcd5c3da8bbbbd4a40100d801d601e3070e95ede6720193cbe472017300d40807d17301",
      p2s: "C2uzqTNxci9qfM1GNwYgPEaFqbQmbENmSkbBBZRjgSX2rGK9WfxQGkbr58qofcdgEXu8SqGasKV9TJ9CNkgRfkyUevTvtP",
    },
  };

  for (const net of ["mainnet", "testnet"]) {
    const hybDesc = buildStatelessSlhDsaHybridStubDescriptor(
      PINNED_608_VECTORS.hybrid.classicalPkHex,
      s101.publicKeyHex,
      coldEscHashHex,
      {
        network: net,
        account: 0,
        index: 0,
        escapeKeyCustody: "separate-cold-seed",
      }
    );
    assert.equal(hybDesc.schemeId, 101);
    assert.equal(hybDesc.verifierAstBytesHex.length, 1799 * 2);
    assert.equal(hybDesc.verifierAstHashHex, PINNED_SCHEME101_VECTORS[net].astHash);

    // seed64 alone OR missing either external key -> MUST stay section-5-stub-binding-only
    const hybSeedOnly = verifyDescriptorImportV1(hybDesc, { expectedNetwork: net, seed64: seed1 });
    assert.equal(hybSeedOnly.ok, true);
    assert.equal(hybSeedOnly.seedVerified, true);
    assert.equal(hybSeedOnly.scope, "section-5-stub-binding-only");

    const hybMissingEscape = verifyDescriptorImportV1(hybDesc, {
      expectedNetwork: net,
      expectedClassicalPkHex: PINNED_608_VECTORS.hybrid.classicalPkHex,
      seed64: seed1,
    });
    assert.equal(hybMissingEscape.ok, true);
    assert.equal(hybMissingEscape.scope, "section-5-stub-binding-only");

    const hybMissingClassical = verifyDescriptorImportV1(hybDesc, {
      expectedNetwork: net,
      expectedEscapePqPkHashHex: coldEscHashHex,
      seed64: seed1,
    });
    assert.equal(hybMissingClassical.ok, true);
    assert.equal(hybMissingClassical.scope, "section-5-stub-binding-only");

    // Full wallet authentication via expectedEscapePqPkHashHex OR direct coldSeed64 verification
    const hybFull = verifyDescriptorImportV1(hybDesc, {
      expectedNetwork: net,
      expectedClassicalPkHex: PINNED_608_VECTORS.hybrid.classicalPkHex,
      expectedEscapePqPkHashHex: coldEscHashHex,
      seed64: seed1,
    });
    assert.equal(hybFull.ok, true, hybFull.reason || "");
    assert.equal(hybFull.authenticated, true);
    assert.equal(hybFull.displayAddressAllowed, true);
    assert.equal(hybFull.scope, "section-5-full-authenticated");
    assert.equal(hybFull.seedVerified, true);
    assert.equal(hybFull.coldSeedVerified, false);
    assert.equal(hybFull.stubErgoTreeHex, PINNED_SCHEME101_VECTORS[net].stub);
    assert.equal(hybFull.p2sAddress, PINNED_SCHEME101_VECTORS[net].p2s);

    const hybFullColdSeed = verifyDescriptorImportV1(hybDesc, {
      expectedNetwork: net,
      expectedClassicalPkHex: PINNED_608_VECTORS.hybrid.classicalPkHex,
      seed64: seed1,
      coldSeed64: coldSeed,
    });
    assert.equal(hybFullColdSeed.ok, true, hybFullColdSeed.reason || "");
    assert.equal(hybFullColdSeed.authenticated, true);
    assert.equal(hybFullColdSeed.displayAddressAllowed, true);
    assert.equal(hybFullColdSeed.scope, "section-5-full-authenticated");
    assert.equal(hybFullColdSeed.seedVerified, true);
    assert.equal(hybFullColdSeed.coldSeedVerified, true);
    assert.equal(hybFullColdSeed.p2sAddress, PINNED_SCHEME101_VECTORS[net].p2s);
  }

  // 8c. Negative guards on Scheme 2 & Scheme 101 (explicit custody, BIP-32 path, varId=7, inline rejection, swapped keys, AST smuggling)
  const primaryHashHex = pq.toHex(pq.blake2b256(fromHexStrict(s101.publicKeyHex)));
  expectThrows(() => buildStatelessSlhDsaHybridAstHex(generatorG, s101.publicKeyHex, primaryHashHex, "mainnet"), "hyb escape == hash(primary)");
  expectThrows(() => buildStatelessSlhDsaHybridAstHex("00".repeat(33), s101.publicKeyHex, coldEscHashHex, "mainnet"), "hyb infinity sec1");
  expectThrows(() => buildStatelessSlhDsaHybridStubDescriptor(generatorG, s101.publicKeyHex, coldEscHashHex, { network: "mainnet" }), "hyb missing explicit escapeKeyCustody");
  expectThrows(() => buildStatelessSlhDsaHybridStubDescriptor(generatorG, s101.publicKeyHex, coldEscHashHex, { escapeKeyCustody: "same-seed" }), "hyb wrong escapeKeyCustody");
  expectThrows(() => buildStatelessSlhDsaHybridStubDescriptor(generatorG, s101.publicKeyHex, coldEscHashHex, { escapeKeyCustody: "separate-cold-seed", classicalDerivationPath: "not-a-bip32-path" }), "hyb bad derivation path");
  expectThrows(() => buildStatelessSlhDsaHybridStubDescriptor(generatorG, s101.publicKeyHex, coldEscHashHex, { escapeKeyCustody: "separate-cold-seed", classicalDerivationPath: "m/44'/429'/2147483648'/0/0" }), "hyb out-of-range bip32 index");
  expectThrows(() => buildStatelessSlhDsaHybridStubDescriptor(generatorG, s101.publicKeyHex, coldEscHashHex, { escapeKeyCustody: "separate-cold-seed", verifierVarId: 8 }), "hyb non-7 varId");
  expectThrows(() => buildStatelessSlhDsaPureStubDescriptor(s2.publicKeyHex, { verifierVarId: 8 }), "pure non-7 varId");

  const validPure = buildStatelessSlhDsaPureStubDescriptor(s2.publicKeyHex, { network: "mainnet" });
  const validHyb = buildStatelessSlhDsaHybridStubDescriptor(generatorG, s101.publicKeyHex, coldEscHashHex, {
    network: "mainnet",
    escapeKeyCustody: "separate-cold-seed",
  });
  expectFail(validateDescriptorSchemaV1({ ...validHyb, schemeParams: { ...validHyb.schemeParams, escapeKeyCustody: "same-seed" } }), "schema hyb same-seed");
  expectFail(validateDescriptorSchemaV1({ ...validHyb, schemeParams: { ...validHyb.schemeParams, escapePqPkHashHex: primaryHashHex } }), "schema hyb escape == primary");
  expectFail(validateDescriptorSchemaV1({ ...validHyb, schemeParams: { ...validHyb.schemeParams, classicalDerivationPath: "foo/bar" } }), "schema hyb bad path");
  expectFail(validateDescriptorSchemaV1({ ...validHyb, schemeParams: { ...validHyb.schemeParams, classicalDerivationPath: "m/44'/429'/2147483648'/0/0" } }), "schema hyb out-of-range bip32 index");
  expectFail(verifyDescriptorImportV1(validHyb, { seed64: wrongSeed }), "hyb wrong seed64");
  expectFail(verifyDescriptorImportV1(validPure, { expectedNetwork: "testnet", seed64: seed1 }), "pure expectedNetwork mismatch");
  expectFail(verifyDescriptorImportV1(validHyb, { expectedNetwork: "mainnet", expectedClassicalPkHex: PINNED_608_VECTORS.hybrid.classicalPkHex, seed64: seed1 }), "hyb expectedClassicalPkHex mismatch");
  expectFail(verifyDescriptorImportV1(validHyb, { expectedNetwork: "mainnet", expectedEscapePqPkHashHex: "ff".repeat(32), seed64: seed1 }), "hyb expectedEscapePqPkHashHex mismatch");
  expectFail(verifyDescriptorImportV1(validPure, { expectedClassicalPkHex: generatorG }), "expectedClassicalPkHex on non-101");
  expectFail(verifyDescriptorImportV1(validPure, { expectedEscapePqPkHashHex: coldEscHashHex }), "expectedEscapePqPkHashHex on non-101");
  expectFail(verifyDescriptorImportV1(validPure, { coldSeed64: coldSeed }), "coldSeed64 on non-101");
  expectFail(verifyDescriptorImportV1(validHyb, { expectedNetwork: "mainnet", expectedClassicalPkHex: generatorG, seed64: seed1, coldSeed64: seed1 }), "coldSeed64 identical to hot seed64");
  expectFail(verifyDescriptorImportV1(validHyb, { expectedNetwork: "mainnet", expectedClassicalPkHex: generatorG, seed64: seed1, coldSeed64: wrongSeed }), "wrong coldSeed64");

  // 8d. Smuggled AST / Probe P1b, P1c, P3, P4b: MUST fail closed even WITHOUT seed64 and WITH seed64!
  const evilAstHex = "d10101";
  const evilAstHashHex = pq.toHex(pq.blake2b256(fromHexStrict(evilAstHex)));
  const evilStubTreeHex = buildStubErgoTreeHex(evilAstHashHex, 7);
  const evilStubHashHex = pq.toHex(pq.blake2b256(fromHexStrict(evilStubTreeHex)));
  const smuggledPure = {
    ...validPure,
    verifierAstBytesHex: evilAstHex,
    verifierAstHashHex: evilAstHashHex,
    expectedErgoTreeHashHex: evilStubHashHex,
  };
  expectFail(verifyDescriptorImportV1(smuggledPure, {}), "smuggled pure AST");
  // Probe P1b/P1c: stub-wrapped Scheme 2 with null schemeParams or unknown templateId MUST fail closed even with valid seed64
  expectFail(verifyDescriptorImportV1({ ...smuggledPure, schemeParams: null }, { seed64: seed1 }), "P1b stub Scheme 2 null schemeParams");
  expectFail(verifyDescriptorImportV1({ ...smuggledPure, schemeParams: { vaultType: "stateless-slhdsa-pure", templateId: "evil-v1" } }, { seed64: seed1 }), "P1c stub Scheme 2 unknown templateId");
  expectFail(verifyDescriptorImportV1({ ...smuggledPure, schemeParams: { vaultType: "other", templateId: "ergo-slhdsa-pure-v1" } }, { seed64: seed1 }), "stub Scheme 2 bad vaultType");
  // Probe P3: non-7 verifierVarId on stub Scheme 2 or Scheme 101 MUST fail closed
  const var8StubHex = buildStubErgoTreeHex(validPure.verifierAstHashHex, 8);
  const var8StubHash = pq.toHex(pq.blake2b256(fromHexStrict(var8StubHex)));
  expectFail(verifyDescriptorImportV1({ ...validPure, verifierVarId: 8, expectedErgoTreeHashHex: var8StubHash }, { expectedNetwork: "mainnet", seed64: seed1 }), "P3 pure varId=8");
  const hybVar8StubHex = buildStubErgoTreeHex(validHyb.verifierAstHashHex, 8);
  const hybVar8StubHash = pq.toHex(pq.blake2b256(fromHexStrict(hybVar8StubHex)));
  expectFail(verifyDescriptorImportV1({ ...validHyb, verifierVarId: 8, expectedErgoTreeHashHex: hybVar8StubHash }, { expectedNetwork: "mainnet", seed64: seed1 }), "P3 hybrid varId=8");
  // Probe P4b: inline Scheme 101 or inline Scheme 2 claiming stateless-slhdsa-pure template MUST fail closed
  expectFail(
    verifyDescriptorImportV1(
      { ...validHyb, isStubWrapped: false, verifierVarId: null, verifierAstBytesHex: null, verifierAstHashHex: null, expectedErgoTreeHashHex: dummyInlineHashHex },
      { expectedErgoTreeHex: dummyInlineTreeHex }
    ),
    "P4b inline Scheme 101"
  );
  expectFail(
    validateDescriptorSchemaV1({
      ...s2Desc,
      schemeParams: { vaultType: "stateless-slhdsa-pure", templateId: "ergo-slhdsa-pure-v1" },
    }),
    "P4b inline Scheme 2 claiming pure template"
  );
  const smuggledHyb = {
    ...validHyb,
    verifierAstBytesHex: evilAstHex,
    verifierAstHashHex: evilAstHashHex,
    expectedErgoTreeHashHex: evilStubHashHex,
  };
  expectFail(verifyDescriptorImportV1(smuggledHyb, {}), "smuggled hybrid AST");

  // 9. Pure-JS browser HD engine (`docs/ergo-pq-rule-b-hd.js`) parity & negative tamper probes
  const browserHd = require(path.join(repoRoot, "docs/ergo-pq-rule-b-hd.js"));
  const hdSet2 = vectors.vectorSets.find((s) => s.id === "bip39-abandon-trezor");
  const hdSet3 = vectors.vectorSets.find((s) => s.id === "bip39-abandon-nfkd-passphrase");
  // 9a. Exact BIP-39 PBKDF2-HMAC-SHA512 + Unicode NFKD parity across all vector sets
  assert.equal(browserHd.toHex(browserHd.bip39Seed(set1.mnemonic, set1.passphrase)), set1.bip39SeedHex);
  assert.equal(browserHd.toHex(browserHd.bip39Seed(hdSet2.mnemonic, hdSet2.passphrase)), hdSet2.bip39SeedHex);
  assert.equal(browserHd.toHex(browserHd.bip39Seed(hdSet3.mnemonic, hdSet3.passphraseNfc)), hdSet3.bip39SeedHex);
  assert.equal(browserHd.toHex(browserHd.bip39Seed(hdSet3.mnemonic, hdSet3.passphraseNfd)), hdSet3.bip39SeedHex);
  // 9b. Exact Rule B root + leaf parity
  const brRoot = browserHd.deriveRoot(browserHd.bip39Seed(set1.mnemonic, set1.passphrase));
  assert.equal(browserHd.toHex(brRoot.key), set1.rootKeyHex);
  assert.equal(browserHd.toHex(brRoot.chainCode), set1.rootChainCodeHex);
  expectThrows(() => browserHd.expand(brRoot.key, "", 32), "browserHd expand empty label");
  expectThrows(() => browserHd.expand(brRoot.key, "bad\nlabel", 32), "browserHd expand control char");
  expectThrows(() => browserHd.buildStatelessSlhDsaPureAstHex("aa".repeat(16), "mainnet"), "browserHd short primaryPqPkHex");
  // 9c. Exact pinned ergo-6.0.8.jar Pure Scheme 2 mainnet & testnet stub/P2S parity
  const brSeed1 = browserHd.bip39Seed(set1.mnemonic, set1.passphrase);
  for (const net of ["mainnet", "testnet"]) {
    const br0 = browserHd.deriveScheme2SlhDsaAddressAt(brSeed1, 0, { network: net, account: 0 });
    assert.equal(br0.publicKeyHex, set1.scheme2.slhDsaSha2_128sPkHex);
    assert.equal(br0.verifierAstHashHex, PINNED_608_VECTORS.pure[net].astHash);
    assert.equal(br0.stubErgoTreeHex, PINNED_608_VECTORS.pure[net].stub);
    assert.equal(br0.address, PINNED_608_VECTORS.pure[net].p2s);
  }
  // 9d. Full 10-address generate/restore equivalence + deterministic Blake2b-256 batch fingerprint + fail-closed tamper probes
  const genBatch = browserHd.deriveScheme2SlhDsaBatch(browserHd.PUBLIC_TEST_MNEMONIC, { count: 10, network: "mainnet" });
  assert.equal("bip39SeedHex" in genBatch, false, "deriveScheme2SlhDsaBatch must not leak raw bip39SeedHex");
  for (const item of genBatch.items) {
    for (const secretKey of ["leafHex", "leafHexes", "leaf", "seed48Hex", "skSeedHex", "skPrfHex", "secretHex", "vaultSeedHex", "bip39SeedHex"]) {
      assert.equal(secretKey in item, false, `Browser HD address item must not expose secret field ${secretKey}`);
    }
  }
  // Empty / whitespace-only mnemonic must be rejected in BOTH Node and Browser BIP39 derivation (parity with Scala)
  assert.throws(() => bip39Seed("", ""), /must not be empty/);
  assert.throws(() => bip39Seed("   ", ""), /must not be empty/);
  assert.throws(() => browserHd.bip39Seed("", ""), /must not be empty/);
  negativeCases += 3;

  // Single-seed Hybrid Scheme 101 custody MUST be rejected even when coldSeed64 is NOT passed
  const singleSeedHybPrimary = deriveScheme101SlhDsaPrimary(seed1, 0, 0);
  const singleSeedHybBadEscape = deriveScheme101SlhDsaColdEscape(seed1, 0, 0);
  const singleSeedHybDesc = buildStatelessSlhDsaHybridStubDescriptor(
    generatorG,
    singleSeedHybPrimary.publicKeyHex,
    singleSeedHybBadEscape.publicKeyHashHex,
    { network: "mainnet", account: 0, index: 0, escapeKeyCustody: "separate-cold-seed" }
  );
  const singleSeedRes = verifyDescriptorImportV1(singleSeedHybDesc, {
    expectedNetwork: "mainnet",
    seed64: seed1,
    expectedClassicalPkHex: generatorG,
    expectedEscapePqPkHashHex: singleSeedHybBadEscape.publicKeyHashHex,
  });
  expectFail(
    singleSeedRes,
    "single-seed Hybrid Scheme 101 custody detected via hot seed64 negative derivation"
  );
  assert.match(singleSeedRes.reason || "", /hot seed64 cold-escape path/);

  // Pre-activation Layer 2 native SLH-DSA (`ergo-slhdsa-native-v1` / ErgoTree v4+ `0xBA`) MUST fail closed
  // regardless of descriptor label, case, schemeId, or hash-only import, unless nativeSlhDsaActivated=true!
  const dummyV4InlineTreeHex = "14010100d17300"; // header 0x14 => treeVersion = (0x14 & 0x07) = 4
  const dummyV4InlineHashHex = pq.toHex(pq.blake2b256(fromHexStrict(dummyV4InlineTreeHex)));
  const nativeV4Desc = {
    ...s2Desc,
    expectedErgoTreeHashHex: dummyV4InlineHashHex,
    schemeParams: { vaultType: "stateless-slhdsa-native", templateId: "ergo-slhdsa-native-v1" },
  };
  const nativePreActRes = verifyDescriptorImportV1(nativeV4Desc, {
    expectedErgoTreeHex: dummyV4InlineTreeHex,
    seed64: seed1,
  });
  expectFail(nativePreActRes, "pre-activation ergo-slhdsa-native-v1 refused without nativeSlhDsaActivated=true");
  assert.match(nativePreActRes.reason || "", /pre-activation.*0xBA/i);

  // Bypass 1: Unlabeled inline Scheme 2 carrying a v4 ErgoTree header MUST fail closed pre-activation
  const unlabeledV4Desc = { ...s2Desc, expectedErgoTreeHashHex: dummyV4InlineHashHex };
  const unlabeledV4Res = verifyDescriptorImportV1(unlabeledV4Desc, {
    expectedErgoTreeHex: dummyV4InlineTreeHex,
    seed64: seed1,
  });
  expectFail(unlabeledV4Res, "unlabeled inline Scheme 2 with ErgoTree v4 header refused pre-activation");
  assert.match(unlabeledV4Res.reason || "", /ErgoTree v4/i);

  // Bypass 2: Mixed-case native templateId label MUST fail closed pre-activation
  const mixedCaseNativeDesc = {
    ...s2Desc,
    schemeParams: { vaultType: "Stateless-SLHDSA-Native", templateId: "Ergo-SLHDSA-Native-V1" },
  };
  const mixedCaseRes = verifyDescriptorImportV1(mixedCaseNativeDesc, {
    expectedErgoTreeHex: dummyInlineTreeHex,
    seed64: seed1,
  });
  expectFail(mixedCaseRes, "mixed-case native label refused pre-activation");
  assert.match(mixedCaseRes.reason || "", /pre-activation.*0xBA/i);

  // Bypass 3: Experimental schemeId 102 with native label / v4 header MUST fail closed pre-activation
  const scheme102V4Desc = {
    ...s2Desc,
    schemeId: 102,
    expectedErgoTreeHashHex: dummyV4InlineHashHex,
    schemeParams: { templateId: "ergo-slhdsa-native-v1" },
  };
  const scheme102Res = verifyDescriptorImportV1(scheme102V4Desc, {
    expectedErgoTreeHex: dummyV4InlineTreeHex,
  });
  expectFail(scheme102Res, "schemeId 102 native/v4 refused pre-activation");
  assert.match(scheme102Res.reason || "", /pre-activation.*0xBA/i);

  // Bypass 4: Hash-only inline Scheme 2 import (header version uninspectable) MUST fail closed pre-activation
  const hashOnlyS2Res = verifyDescriptorImportV1(unlabeledV4Desc, {
    expectedErgoTreeHashHex: dummyV4InlineHashHex,
    seed64: seed1,
  });
  expectFail(hashOnlyS2Res, "hash-only inline Scheme 2 refused pre-activation");
  assert.match(hashOnlyS2Res.reason || "", /expectedErgoTreeHex/i);

  // Explicit opt-in after Layer 2 activation authorizes the verified v4 descriptor cleanly
  const nativePostActRes = verifyDescriptorImportV1(nativeV4Desc, {
    expectedErgoTreeHex: dummyV4InlineTreeHex,
    seed64: seed1,
    nativeSlhDsaActivated: true,
  });
  assert.equal(nativePostActRes.ok, true);
  assert.equal(nativePostActRes.authenticated, true);
  assert.equal(nativePostActRes.displayAddressAllowed, true);
  const rstBatch = browserHd.deriveScheme2SlhDsaBatch(browserHd.PUBLIC_TEST_MNEMONIC, { count: 10, network: "mainnet" });
  const eqOk = browserHd.verifyRestoreEquivalence(genBatch.items, rstBatch.items);
  assert.equal(eqOk.ok, true);
  assert.equal(eqOk.distinctPublicKeys, 10);
  assert.equal(eqOk.distinctAddresses, 10);
  assert.equal(eqOk.matchedCount, 10);

  const fpInit = browserHd.computeBatchFingerprint(genBatch.items);
  assert.deepEqual(Object.keys(fpInit).sort(), ["count", "digestHex", "version"]);
  assert.equal(fpInit.count, 10);
  assert.match(fpInit.digestHex, /^[0-9a-f]{64}$/);
  const fpOk = browserHd.verifyRestoreByFingerprint(fpInit, rstBatch.items);
  assert.equal(fpOk.ok, true);
  assert.equal(fpOk.matchedCount, 10);
  assert.equal(fpOk.restoredDigestHex, fpInit.digestHex);

  const tamperedAddr = rstBatch.items.map((x, idx) => (idx === 5 ? { ...x, address: x.address.slice(0, -1) + (x.address.endsWith("1") ? "2" : "1") } : x));
  expectFail(browserHd.verifyRestoreEquivalence(genBatch.items, tamperedAddr), "browser HD tampered address");
  expectFail(browserHd.verifyRestoreByFingerprint(fpInit, tamperedAddr), "browser HD digest tampered address");
  const tamperedPk = rstBatch.items.map((x, idx) => (idx === 2 ? { ...x, publicKeyHex: "00".repeat(32) } : x));
  expectFail(browserHd.verifyRestoreEquivalence(genBatch.items, tamperedPk), "browser HD tampered public key");
  expectFail(browserHd.verifyRestoreByFingerprint(fpInit, tamperedPk), "browser HD digest tampered public key");
  const truncated = rstBatch.items.slice(0, 9);
  expectFail(browserHd.verifyRestoreEquivalence(genBatch.items, truncated), "browser HD truncated restore");
  expectFail(browserHd.verifyRestoreByFingerprint(fpInit, truncated), "browser HD digest truncated restore");
  expectFail(
    browserHd.verifyRestoreByFingerprint({ ...fpInit, digestHex: "00".repeat(32) }, rstBatch.items),
    "browser HD wrong expected digest"
  );
  expectFail(
    browserHd.verifyRestoreByFingerprint({ ...fpInit, version: "wrong/v0" }, rstBatch.items),
    "browser HD wrong digest version"
  );

  // 9e. Execute actual `docs/index.html` Tab 8 UI workflow (Generate -> Reset -> Restore) + hash-route wiring with zero network calls (real layout/scroll validated separately in Chrome)
  const indexHtml = fs.readFileSync(path.join(repoRoot, "docs/index.html"), "utf8");
  const inlineJs = [...indexHtml.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]).join("\n");
  assert.ok(!inlineJs.includes(".innerHTML"), "docs/index.html must not use .innerHTML");
  assert.ok(!inlineJs.includes("Math.random"), "docs/index.html must not use Math.random");
  assert.ok(indexHtml.includes("One mnemonic. Ten post-quantum addresses. No elliptic curves."));
  const tab8Start = inlineJs.indexOf("// --- TAB 8:");
  const tab8End = inlineJs.indexOf("renderLiveInspector(", tab8Start);
  const hashRouteStart = inlineJs.indexOf("function applyHashRoute(");
  assert.ok(tab8Start > 0 && tab8End > tab8Start && hashRouteStart > tab8End, "Tab 8 and hash-route blocks must exist in docs/index.html");

  function makeNode(tag) {
    const node = {
      tag,
      className: "",
      style: { cssText: "" },
      disabled: false,
      textContent: "",
      children: [],
      listeners: {},
      scrollCalls: [],
      get firstChild() { return this.children[0] || null; },
      append(...kids) {
        for (const k of kids) this.children.push(typeof k === "string" ? { textContent: k } : k);
      },
      replaceChildren(...kids) {
        this.children = [];
        this.append(...kids);
      },
      addEventListener(ev, fn) { this.listeners[ev] = fn; },
      scrollIntoView(opts) { this.scrollCalls.push(opts); },
    };
    return node;
  }
  const domNodes = new Map();
  const getNode = id => {
    if (!domNodes.has(id)) domNodes.set(id, makeNode("div"));
    return domNodes.get(id);
  };
  let fetchCalls = 0;
  let activatedTab = null;
  let testnetSyncCalls = 0;
  const windowListeners = {};
  const tab8Ctx = vm.createContext({
    window: {
      ErgoPqRuleBHd: browserHd,
      addEventListener(ev, fn) { windowListeners[ev] = fn; },
    },
    location: { hash: "#hd-slhdsa" },
    requestAnimationFrame(fn) { fn(); },
    performance,
    setTimeout,
    fetch: () => { fetchCalls++; throw new Error("Network calls forbidden in Tab 8 HD demo"); },
    document: { getElementById: getNode, createElement: makeNode },
    qvTestnetAutoSynced: false,
    syncQvTestnet() { testnetSyncCalls++; },
    activateTab(tabId) { activatedTab = tabId; return true; },
    scrollToTabPanel(tabId, behavior) {
      const panel = getNode("tab-" + tabId);
      panel.scrollIntoView({ behavior: behavior || "auto", block: "start" });
    },
    element(tag, className, style, ...children) {
      const n = makeNode(tag);
      if (className) n.className = className;
      if (style) n.style.cssText = style;
      n.append(...children);
      return n;
    },
  });
  vm.runInContext(inlineJs.slice(tab8Start, tab8End) + "\n" + inlineJs.slice(hashRouteStart), tab8Ctx);
  assert.equal(activatedTab, "hd-slhdsa", "Hash-route wiring: direct #hd-slhdsa load must activate Tab 8");
  assert.ok(getNode("tab-hd-slhdsa").scrollCalls.length >= 1, "Hash-route wiring: direct #hd-slhdsa load must invoke scrollIntoView");
  assert.equal(testnetSyncCalls, 0, "Hash-route wiring: direct #hd-slhdsa load must not auto-sync Testnet");
  assert.equal(getNode("qvLiveBadge").textContent, "Offline Local Mode (0 Network Calls)");
  // If a Testnet sync has already run from another tab, hash-route navigation to #hd-slhdsa must NOT claim offline zero-network mode
  getNode("qvLiveBadge").textContent = "LIVE Testnet: #691,233";
  vm.runInContext("qvTestnetAutoSynced = true; applyHashRoute('smooth');", tab8Ctx);
  assert.equal(
    getNode("qvLiveBadge").textContent,
    "LIVE Testnet: #691,233",
    "Must not overwrite badge with Offline Local Mode after a Testnet sync has already started"
  );

  await tab8Ctx.hdGenerateAddresses();
  assert.equal(getNode("hdAddrTableBody").children.length, 10, "Generate must render 10 address rows");
  assert.equal(getNode("hdResetBtn").disabled, false);
  assert.equal(getNode("hdRestoreBtn").disabled, true);

  tab8Ctx.hdResetWallet();
  assert.equal(getNode("hdAddrTableBody").children.length, 1, "Reset must clear all 10 address rows");
  assert.equal(getNode("hdResetBtn").disabled, true);
  assert.equal(getNode("hdRestoreBtn").disabled, false);
  // Verify no derived keys or addresses are retained in demo state after reset (only the 32-byte Blake2b-256 batch digest)
  const postResetSnapshot = vm.runInContext("({ items: hdWalletItems, digest: hdWipedBatchDigest })", tab8Ctx);
  assert.equal(postResetSnapshot.items, null, "hdWalletItems must be null after reset");
  assert.deepEqual(Object.keys(postResetSnapshot.digest).sort(), ["count", "digestHex", "version"]);
  assert.equal(postResetSnapshot.digest.digestHex, fpInit.digestHex);
  assert.ok(
    getNode("hdStatusText").textContent.includes("No derived keys or addresses retained in demo state") &&
      getNode("hdStatusText").textContent.includes("Blake2b-256 batch digest"),
    "Reset status must disclose demo-state wording and retained Blake2b-256 batch digest"
  );
  assert.ok(
    getNode("hdDigestInfo").textContent.includes("No derived keys or addresses retained in demo state") &&
      getNode("hdDigestInfo").textContent.includes(fpInit.digestHex),
    "hdDigestInfo immediately after reset must display demo-state wording and exact Blake2b-256 batch digest"
  );

  await tab8Ctx.hdRestoreWallet();
  assert.equal(getNode("hdAddrTableBody").children.length, 10, "Restore must re-render 10 address rows");
  const checklistLines = getNode("hdChecklist").children.map(c => c.children[0].textContent);
  assert.deepEqual(checklistLines, [
    "\u2713 10 distinct public keys",
    "\u2713 10 distinct Ergo addresses",
    "\u2713 10/10 addresses restored",
    "\u2713 No elliptic curve operations",
    "\u2713 No signature counter required",
    "\u2713 One mnemonic backup",
  ]);
  assert.ok(getNode("hdDigestInfo").textContent.includes(fpInit.digestHex));
  assert.equal(fetchCalls, 0, "Tab 8 HD demo must make 0 network calls");

  console.log(`RULE_B_SDK_SECTION5_TESTS=PASS (schemes=1,2,3,100,101 stub64Parity=EXACT statelessTemplates=EXACT browserHdParity=10/10 tab8DigestAndHashRouteWiring=PASS pinnedVectors=6/6 negativeCases=${negativeCases})`);
}

main();
