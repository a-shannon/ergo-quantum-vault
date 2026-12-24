#!/usr/bin/env node
/**
 * Comprehensive unit & integration test suite for `scripts/ergo-pq-rule-b.mjs`
 * (Rule B `ergo-pq/v1` derivation + Section 5 authenticated wallet descriptor import), including the
 * Scheme 101 dual-seed recovery helpers: all four `#1627` classical dialect vectors plus upstream
 * pre-EIP-3 vectors, `recoverScheme101Candidates`, `recoverAstFromChain` (real upstream sigma-rust
 * signed transaction) and the public `ergo-pq-recovery-card/v1`, with zero secret fields.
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
  CLASSICAL_ERGO_DIALECTS,
  STATELESS_SLHDSA_PURE_TEMPLATE_ID,
  bip39Seed,
  buildScheme101RecoveryCard,
  buildStatelessSlhDsaHybridAstHex,
  buildStatelessSlhDsaHybridStubDescriptor,
  buildStatelessSlhDsaPureAstHex,
  buildStatelessSlhDsaPureStubDescriptor,
  buildStubErgoTreeHex,
  classicalDerivationPathFor,
  deriveClassicalErgoPublicKeyHex,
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
  parseStatelessSlhDsaVerifierAst,
  recoverAstFromChain,
  recoverScheme101Candidates,
  validateDescriptorSchemaV1,
  verifyDescriptorImportV1,
  verifyScheme101RecoveryCard,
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
  const testnetKit = require(path.join(repoRoot, "docs/ergo-testnet-kit.js"));
  const hdEncoder = require(path.join(repoRoot, "docs/ergo-pq-rule-b-hd.js")).encodeP2SAddress;
  for (const encode of [encodeP2SAddress, hdEncoder, txSdk.encodeP2SAddress, testnetKit.encodeP2S]) {
    assert.throws(() => encode("", "mainnet"), /non-empty/);
    assert.equal(encode(reconstructedStubHex, "mainnet"), reconstructedP2s);
    assert.equal(encode(reconstructedStubHex, "testnet"), stubDerived.testnetP2s);
  }
  assert.throws(() => testnetKit.encodeP2S("0x"), /non-empty/);

  // Also verify buildStubErgoTreeHex produces valid 64 B trees for new-funding varId = 4, 7, 42, 124
  // and reconstructs legacy varId = 125, 126 ONLY when { allowLegacyVerifierVarId: true } is explicitly passed
  for (const varId of [4, 7, 42, 124]) {
    const h = buildStubErgoTreeHex(stubDerived.verifierHashHex, varId);
    assert.equal(h.length, 128);
    assert.equal(h.slice(0, 10), "1b3e020e20");
    const vHex = varId.toString(16).padStart(2, "0");
    assert.equal(h.slice(88, 90), vHex);
    assert.equal(h.slice(120, 122), vHex);
  }
  for (const legacyVarId of [125, 126]) {
    const h = buildStubErgoTreeHex(stubDerived.verifierHashHex, legacyVarId, { allowLegacyVerifierVarId: true });
    assert.equal(h.length, 128);
    assert.equal(h.slice(0, 10), "1b3e020e20");
    const vHex = legacyVarId.toString(16).padStart(2, "0");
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
  assert.equal(stubFullRes.displayAddressAllowed, false, "XMSS and script checks alone cannot authorize a deposit");
  assert.equal(stubFullRes.scope, "section-5-full-authenticated");
  assert.equal(stubFullRes.seedVerified, true);
  assert.equal(stubFullRes.coldSeedVerified, false);
  assert.equal(stubFullRes.p2sAddress, stubDerived.mainnetP2s);
  assert.equal(stubFullRes.stubErgoTreeHex, reconstructedStubHex);

  const singletonEvidence = {
    network: "mainnet",
    vaultNftId: vaultNftHex,
    ergoTreeHashHex: stubTreeHashHex,
    mintedSupply: 1,
    backupConfirmed: true,
  };
  const receive = (evidence) =>
    verifyDescriptorImportV1(stubDesc, {
      expectedVerifierAstBytesHex: stubDerived.verifierAstHex,
      singletonEvidence: evidence,
    });
  assert.equal(receive(singletonEvidence).displayAddressAllowed, true);
  for (const change of [
    { mintedSupply: 0 },
    { mintedSupply: 2 },
    { mintedSupply: "1" },
    { backupConfirmed: false },
    { backupConfirmed: "true" },
    { network: "testnet" },
    { vaultNftId: "aa".repeat(32) },
    { ergoTreeHashHex: "bb".repeat(32) },
  ]) {
    const r = receive({ ...singletonEvidence, ...change });
    assert.equal(r.authenticated, true);
    assert.equal(r.displayAddressAllowed, false);
    assert.equal(r.p2sAddress, stubDerived.mainnetP2s);
  }
  const selfAttestedDesc = verifyDescriptorImportV1(
    { ...stubDesc, singletonEvidence },
    { expectedVerifierAstBytesHex: stubDerived.verifierAstHex }
  );
  assert.equal(selfAttestedDesc.ok, false, "unknown top-level singletonEvidence key on descriptor must fail schema");
  assert.equal(selfAttestedDesc.displayAddressAllowed, false, "descriptor cannot attest its own mint or backup");
  assert.equal(verifyDescriptorImportV1(stubDesc, { singletonEvidence }).displayAddressAllowed, false);

  const stubBindOnly = verifyDescriptorImportV1(stubDesc, { seed64: seed1 });
  assert.equal(stubBindOnly.ok, true);
  assert.equal(stubBindOnly.authenticated, false);
  assert.equal(stubBindOnly.displayAddressAllowed, false);
  assert.equal(stubBindOnly.scope, "section-5-stub-binding-only");
  assert.equal(stubBindOnly.seedVerified, true);

  // 6. Section 5 POSITIVE tests: inline Schemes 1, 2, 3 with wallet-derived tree & seed64
  const dummyInlineTreeHex = "10010100d17300";
  const dummyInlineHashHex = pq.toHex(pq.blake2b256(fromHexStrict(dummyInlineTreeHex)));

  const s2InlineTreeHex = "00080e20" + s2.publicKeyHex;
  const s2InlineHashHex = pq.toHex(pq.blake2b256(fromHexStrict(s2InlineTreeHex)));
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
    expectedErgoTreeHashHex: s2InlineHashHex,
    isStubWrapped: false,
    verifierVarId: null,
    verifierAstBytesHex: null,
    verifierAstHashHex: null,
    highWaterLeafIndex: null,
  };
  const s2Res = verifyDescriptorImportV1(s2Desc, {
    expectedErgoTreeHex: s2InlineTreeHex,
    seed64: seed1,
  });
  assert.equal(s2Res.ok, true);
  assert.equal(s2Res.scope, "section-5-full-authenticated");
  assert.equal(s2Res.seedVerified, true);
  assert.equal(s2Res.p2sAddress, encodeP2SAddress(s2InlineTreeHex, "mainnet"));

  const s1InlineTreeHex = "00080e20" + s1.commitmentHex;
  const s1InlineHashHex = pq.toHex(pq.blake2b256(fromHexStrict(s1InlineTreeHex)));
  const s1Desc = {
    ...s2Desc,
    schemeId: 1,
    stateful: true,
    expectedPublicKeyHex: null,
    expectedCommitmentHex: s1.commitmentHex,
    expectedErgoTreeHashHex: s1InlineHashHex,
    highWaterLeafIndex: 0,
  };
  const s1Res = verifyDescriptorImportV1(s1Desc, {
    expectedErgoTreeHex: s1InlineTreeHex,
    seed64: seed1,
  });
  assert.equal(s1Res.ok, true);
  assert.equal(s1Res.seedVerified, true);
  assert.equal(s1Res.authenticated, true);
  assert.equal(s1Res.p2sAddress, encodeP2SAddress(s1InlineTreeHex, "mainnet"));
  assert.equal(s1Res.displayAddressAllowed, true);
  // Post-activation hash-only inline auth cannot derive p2sAddress and must keep displayAddressAllowed=false
  const s1HashOnlyPostAct = verifyDescriptorImportV1(s1Desc, {
    expectedErgoTreeHashHex: s1InlineHashHex,
    nativeSlhDsaActivated: true,
    seed64: seed1,
  });
  assert.equal(s1HashOnlyPostAct.ok, true);
  assert.equal(s1HashOnlyPostAct.authenticated, true);
  assert.equal(s1HashOnlyPostAct.p2sAddress, null);
  assert.equal(s1HashOnlyPostAct.displayAddressAllowed, false);

  const s3InlineTreeHex = "00080e20" + s3.scheduleRootHex;
  const s3InlineHashHex = pq.toHex(pq.blake2b256(fromHexStrict(s3InlineTreeHex)));
  const s3Desc = {
    ...s2Desc,
    schemeId: 3,
    stateful: true,
    expectedPublicKeyHex: null,
    expectedMerkleRootHex: s3.scheduleRootHex,
    expectedErgoTreeHashHex: s3InlineHashHex,
    highWaterLeafIndex: 0,
  };
  const s3Res = verifyDescriptorImportV1(s3Desc, {
    expectedErgoTreeHex: s3InlineTreeHex,
    seed64: seed1,
  });
  assert.equal(s3Res.ok, true);
  assert.equal(s3Res.seedVerified, true);

  // Scheme 1 can have a flag NFT without a vault token. Exercise the display decision in isolation.
  const flagNftId = "cc".repeat(32);
  const flagDesc = { ...s1Desc, schemeParams: { flagNftId } };
  const flagEvidence = {
    network: "mainnet",
    ergoTreeHashHex: s1InlineHashHex,
    backupConfirmed: true,
    flagNftId,
    flagMintedSupply: 1,
  };
  const receiveFlag = (descriptor, evidence) =>
    verifyDescriptorImportV1(descriptor, {
      expectedErgoTreeHex: s1InlineTreeHex,
      singletonEvidence: evidence,
    });
  const unrelated = { ...s2Desc, schemeParams: { flagNftId } };
  assert.equal(
    verifyDescriptorImportV1(unrelated, { expectedErgoTreeHex: s2InlineTreeHex }).displayAddressAllowed,
    true,
    "Unrelated metadata cannot define a scheme 2 token role"
  );
  assert.equal(receiveFlag(flagDesc, flagEvidence).displayAddressAllowed, true);
  assert.equal(
    verifyDescriptorImportV1(flagDesc, { expectedErgoTreeHex: s1InlineTreeHex }).displayAddressAllowed,
    false
  );
  const both = { ...flagDesc, vaultNftId: vaultNftHex };
  const bothEvidence = { ...flagEvidence, vaultNftId: vaultNftHex, mintedSupply: 1 };
  assert.equal(receiveFlag(both, bothEvidence).displayAddressAllowed, true);
  for (const [descriptor, evidence] of [
    [flagDesc, { ...flagEvidence, backupConfirmed: false }],
    [flagDesc, { ...flagEvidence, flagMintedSupply: 2 }],
    [flagDesc, { ...flagEvidence, flagNftId: "dd".repeat(32) }],
    [both, flagEvidence],
    [both, { ...singletonEvidence, ergoTreeHashHex: s1InlineHashHex }],
    [both, { ...bothEvidence, mintedSupply: 2 }],
    [both, { ...bothEvidence, flagMintedSupply: 2 }],
  ]) {
    const r = receiveFlag(descriptor, evidence);
    assert.equal(r.authenticated, true);
    assert.equal(r.displayAddressAllowed, false);
    assert.equal(r.p2sAddress, encodeP2SAddress(s1InlineTreeHex, "mainnet"));
  }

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
  for (const [key, label] of [["vaultType", "stateless-slhdsa-pure"], ["templateId", "ergo-slhdsa-pure-v1"]]) {
    for (const value of [label, label.toUpperCase(), ` ${label}  `]) {
      const res = validateDescriptorSchemaV1({ ...s2Desc, schemeParams: { [key]: value } });
      assert.equal(res.ok, false, `inline Scheme 2 with ${key} ${JSON.stringify(value)} must be rejected`);
      assert.match(res.reason, /Pure template requires isStubWrapped=true/);
    }
    // other blanks and letters which only some languages trim or fold can not hide a label
    for (const value of [`${label}\n`, `\u00a0${label}`, `${label}\x1f`, `${label}\x7f`, label.replace("s", "\u017f")]) {
      const res = validateDescriptorSchemaV1({ ...s2Desc, schemeParams: { [key]: value } });
      assert.equal(res.ok, false, `${key} ${JSON.stringify(value)} must be rejected`);
      assert.match(res.reason, new RegExp(`schemeParams\\.${key} must be a string of printable ASCII characters`));
    }
    for (const value of [null, "", " my own ~label~ "]) {
      assert.equal(validateDescriptorSchemaV1({ ...s2Desc, schemeParams: { [key]: value } }).ok, true, `${key} ${JSON.stringify(value)}`);
    }
  }
  const smuggledHyb = {
    ...validHyb,
    verifierAstBytesHex: evilAstHex,
    verifierAstHashHex: evilAstHashHex,
    expectedErgoTreeHashHex: evilStubHashHex,
  };
  expectFail(verifyDescriptorImportV1(smuggledHyb, {}), "smuggled hybrid AST");

  // 9. Pure-JS browser HD engine (`docs/ergo-pq-rule-b-hd.js`) parity & negative tamper probes
  const browserHd = require(path.join(repoRoot, "docs/ergo-pq-rule-b-hd.js"));
  for (const leaf of [deriveLeaf, browserHd.deriveLeaf]) {
    for (const scheme of [0, 256, 1.5, "1"]) assert.throws(() => leaf(seed1, 0, scheme, 0, 0), /scheme/);
    for (const scheme of [1, 255]) {
      const expected = browserHd.deriveHardenedPath(seed1, [429, 0, scheme, 0, 0]).key;
      assert.equal(browserHd.toHex(leaf(seed1, 0, scheme, 0, 0)), browserHd.toHex(expected));
    }
  }
  assert.equal(deriveHardenedChild(root1, 256).key.length, 32);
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
  for (const field of ["key", "chainCode"]) {
    for (const invalid of [new Uint8Array(31), new Uint8Array(33), new Uint16Array(32), new Uint16Array(16)]) {
      assert.throws(() => browserHd.deriveHardenedChild({ ...brRoot, [field]: invalid }, 0), /32-byte/);
    }
  }
  const br429 = browserHd.deriveHardenedChild(brRoot, 429);
  for (const field of ["key", "chainCode"]) {
    const foreign = vm.runInNewContext("Uint8Array.from(bytes)", { bytes: brRoot[field] });
    assert.deepEqual(browserHd.deriveHardenedChild({ ...brRoot, [field]: foreign }, 429), br429);
  }
  assert.equal(browserHd.toHex(br429.key), set1.path429KeyHex);
  assert.equal(browserHd.toHex(br429.chainCode), set1.path429ChainCodeHex);
  expectThrows(() => browserHd.expand(brRoot.key, "", 32), "browserHd expand empty label");
  expectThrows(() => browserHd.expand(brRoot.key, "bad\nlabel", 32), "browserHd expand control char");
  expectThrows(() => browserHd.buildStatelessSlhDsaPureAstHex("aa".repeat(16), "mainnet"), "browserHd short primaryPqPkHex");
  // EIP-0055 Section 7 Rule 2 new-funding (4..124) vs legacy-recovery (125..126) stub verifierVarId boundary
  assert.equal(
    browserHd.buildStubErgoTreeHex(stubDerived.verifierHashHex, 124),
    buildStubErgoTreeHex(stubDerived.verifierHashHex, 124)
  );
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 125), "default new-funding stub rejects verifierVarId=125");
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 126), "default new-funding stub rejects verifierVarId=126");
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 3, { allowLegacyVerifierVarId: true }), "legacy stub recovery still rejects witness slot 3");
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 127, { allowLegacyVerifierVarId: true }), "legacy stub recovery still rejects rent slot 127");
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 7, []), "buildStubErgoTreeHex rejects non-plain options");
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 7, { unknownOpt: true }), "buildStubErgoTreeHex rejects unknown option key");
  expectThrows(() => buildStubErgoTreeHex(stubDerived.verifierHashHex, 7, { allowLegacyVerifierVarId: "yes" }), "buildStubErgoTreeHex rejects non-boolean allowLegacyVerifierVarId");
  Object.defineProperty(Object.prototype, "allowLegacyVerifierVarId", {
    value: true,
    configurable: true,
    writable: true,
  });
  try {
    expectThrows(
      () => buildStubErgoTreeHex(stubDerived.verifierHashHex, 125, {}),
      "buildStubErgoTreeHex ignores inherited Object.prototype.allowLegacyVerifierVarId"
    );
  } finally {
    delete Object.prototype.allowLegacyVerifierVarId;
  }
  expectThrows(() => browserHd.buildStubErgoTreeHex(stubDerived.verifierHashHex, 125), "browserHd rejects new-funding verifierVarId=125");
  expectThrows(() => browserHd.buildStubErgoTreeHex(stubDerived.verifierHashHex, 126), "browserHd rejects new-funding verifierVarId=126");
  expectThrows(() => browserHd.buildStubErgoTreeHex(stubDerived.verifierHashHex, 127), "browserHd rejects storage-rent verifierVarId=127");
  expectThrows(() => browserHd.buildStubErgoTreeHex(stubDerived.verifierHashHex, 3), "browserHd rejects witness verifierVarId=3");
  expectThrows(() => browserHd.buildStubErgoTreeHex("aa".repeat(31), 124), "browserHd rejects 31-byte verifierAstHashHex");
  expectThrows(() => browserHd.buildStubErgoTreeHex("aa".repeat(33), 124), "browserHd rejects 33-byte verifierAstHashHex");
  expectThrows(() => browserHd.buildStubErgoTreeHex("zz".repeat(32), 124), "browserHd rejects non-hex verifierAstHashHex");

  // Funding-vs.-recovery descriptor import parity at verifierVarId = 124 (funding allowed) vs. 125/126 (recovery-only)
  const stub124Hex = buildStubErgoTreeHex(stubDerived.verifierHashHex, 124);
  const stub124Desc = {
    ...stubDesc,
    verifierVarId: 124,
    expectedErgoTreeHashHex: pq.toHex(pq.blake2b256(fromHexStrict(stub124Hex))),
  };
  const stub124Auth = verifyDescriptorImportV1(stub124Desc, {
    expectedVerifierAstBytesHex: stubDerived.verifierAstHex,
    singletonEvidence: { ...singletonEvidence, ergoTreeHashHex: stub124Desc.expectedErgoTreeHashHex },
    seed64: seed1,
  });
  assert.equal(stub124Auth.ok, true, stub124Auth.reason);
  assert.equal(stub124Auth.authenticated, true);
  assert.equal(stub124Auth.displayAddressAllowed, true);
  assert.equal(stub124Auth.p2sAddress, encodeP2SAddress(stub124Hex, "mainnet"));

  for (const legacyVarId of [125, 126]) {
    const legacyStubHex = buildStubErgoTreeHex(stubDerived.verifierHashHex, legacyVarId, {
      allowLegacyVerifierVarId: true,
    });
    const legacyDesc = {
      ...stubDesc,
      verifierVarId: legacyVarId,
      expectedErgoTreeHashHex: pq.toHex(pq.blake2b256(fromHexStrict(legacyStubHex))),
    };
    assert.equal(validateDescriptorSchemaV1(legacyDesc).ok, true, `Rule 1 schema must retain legacy varId=${legacyVarId}`);
    const legacyAuth = verifyDescriptorImportV1(legacyDesc, {
      expectedVerifierAstBytesHex: stubDerived.verifierAstHex,
      singletonEvidence: { ...singletonEvidence, ergoTreeHashHex: legacyDesc.expectedErgoTreeHashHex },
      seed64: seed1,
    });
    assert.equal(legacyAuth.ok, true, legacyAuth.reason);
    assert.equal(legacyAuth.scope, "section-5-full-authenticated");
    assert.equal(legacyAuth.authenticated, true, `Legacy varId=${legacyVarId} must authenticate for recovery`);
    assert.equal(legacyAuth.displayAddressAllowed, false, `Legacy varId=${legacyVarId} must forbid display for new funding`);
    assert.equal(legacyAuth.p2sAddress, encodeP2SAddress(legacyStubHex, "mainnet"));
    assert.equal(legacyAuth.stubErgoTreeHex, legacyStubHex);

    const legacyUnauth = verifyDescriptorImportV1(legacyDesc, {});
    assert.equal(legacyUnauth.ok, true, legacyUnauth.reason);
    assert.equal(legacyUnauth.scope, "section-5-stub-binding-only");
    assert.equal(legacyUnauth.authenticated, false);
    assert.equal(legacyUnauth.displayAddressAllowed, false);
  }
  // 9c. Exact pinned ergo-6.0.8.jar Pure Scheme 2 mainnet & testnet stub/P2S parity
  const brSeed1 = browserHd.bip39Seed(set1.mnemonic, set1.passphrase);
  for (const bad of [{}, { length: 0 }, new DataView(new ArrayBuffer(4))]) {
    assert.throws(() => browserHd.deriveHardenedPath(brSeed1, bad), /indices/);
  }
  assert.equal(browserHd.toHex(browserHd.deriveHardenedPath(brSeed1, []).key), set1.rootKeyHex);
  assert.equal(browserHd.toHex(browserHd.deriveHardenedPath(brSeed1, Uint32Array.of(429)).key), set1.path429KeyHex);
  for (const net of ["mainnet", "testnet"]) {
    const br0 = browserHd.deriveScheme2SlhDsaAddressAt(brSeed1, 0, { network: net, account: 0 });
    assert.equal(br0.publicKeyHex, set1.scheme2.slhDsaSha2_128sPkHex);
    assert.equal(br0.verifierAstHashHex, PINNED_608_VECTORS.pure[net].astHash);
    assert.equal(br0.stubErgoTreeHex, PINNED_608_VECTORS.pure[net].stub);
    assert.equal(br0.address, PINNED_608_VECTORS.pure[net].p2s);
  }
  // 9d. Full 10-address generate/restore equivalence + deterministic Blake2b-256 batch fingerprint + fail-closed tamper probes
  const genBatch = browserHd.deriveScheme2SlhDsaBatch(browserHd.PUBLIC_TEST_MNEMONIC, { count: 10, network: "mainnet" });
  assert.equal(genBatch.count, genBatch.items.length);
  const emptyBatch = browserHd.deriveScheme2SlhDsaBatch(set1.mnemonic, { count: 0 });
  assert.equal(emptyBatch.count, 0);
  assert.deepEqual(emptyBatch.items, []);
  for (const count of [null, -1, 0.5, "1", NaN, Infinity, 2 ** 31 + 1]) {
    assert.throws(() => browserHd.deriveScheme2SlhDsaBatch(set1.mnemonic, { count }), /count/);
  }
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
  const dummyV4InlineTreeHex = "14010100d173000e20" + s2.publicKeyHex; // header 0x14 => treeVersion = (0x14 & 0x07) = 4, embeds s2.publicKeyHex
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
  // A label which is not a string can not hide the native template from this check.
  for (const [label, value] of Object.entries(nativeV4Desc.schemeParams)) {
    const arrayLabelRes = verifyDescriptorImportV1(
      { ...scheme102V4Desc, schemeParams: { [label]: [value] } },
      { expectedErgoTreeHex: dummyV4InlineTreeHex }
    );
    assert.equal(arrayLabelRes.ok, false, `array ${label} must be rejected`);
    assert.match(arrayLabelRes.reason, new RegExp(`schemeParams\\.${label} must be a string of printable ASCII characters when provided`));
  }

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


  // 10. Scheme 101 dual-seed recovery helpers (public-only outputs, counted negatives)
  const forbiddenSecretKeys = new Set([
    "seed48", "seed48Hex", "skSeed", "skSeedHex", "skPrf", "skPrfHex", "bip39SeedHex",
    "leafHex", "leafHexes", "leaf", "secretHex", "vaultSeedHex", "privateKeyHex", "scalarHex", "chainCodeHex",
  ]);
  function assertNoSecretFields(obj, label, secretHexValues = []) {
    const seen = new Set();
    (function walk(x, p) {
      if (!x || typeof x !== "object" || seen.has(x)) return;
      seen.add(x);
      for (const [k, v] of Object.entries(x)) {
        if (forbiddenSecretKeys.has(k)) throw new Error(`${label}: forbidden secret field leaked at ${p}.${k}`);
        walk(v, `${p}.${k}`);
      }
    })(obj, label);
    const json = JSON.stringify(obj).toLowerCase();
    for (const s of secretHexValues) {
      if (json.includes(String(s).toLowerCase())) throw new Error(`${label}: secret value leaked into public output`);
    }
  }
  function expectNotFound(result, label) {
    assert.equal(result.found, false, `Expected found=false for: ${label}`);
    assert.equal(typeof result.reason, "string");
    negativeCases += 1;
  }

  // 10a. Pin all four Layer 1 Rev 5 Section 4.4 `#1627` vectors (S = 60 zero bytes || 000000cd, account 0, index 0)
  const seed1627 = Buffer.alloc(64);
  seed1627[63] = 0xcd;
  const vectors1627 = [
    ["canonical-eip3", 0, "02f532d4cf53c7429d7d09009912ce23c55fa5a4bd3e5c6a6732676c263ac7a661"],
    ["canonical-eip3", 1, "0380cb90382945d0816f19ab240a830cba5edab133f5f34130d8c58c5f8f44a011"],
    ["pre-1627-eip3", 0, "024ac9f5f6f921676af6f30037257aea12b74f3af2a0664f2bcf91ce62eec45366"],
    ["pre-1627-eip3", 1, "02ee12c7af5fe5cc96dc14a148cb0ed99dc74c18de77a9674aa1a4c63d31b6ca1b"],
  ];
  let classicalDialectVectors = 0;
  for (const [dialect, change, expectedPk] of vectors1627) {
    assert.equal(deriveClassicalErgoPublicKeyHex(seed1627, { dialect, account: 0, change, index: 0 }), expectedPk, `#1627 ${dialect} change=${change}`);
    classicalDialectVectors += 1;
  }
  // Upstream ergoplatform/ergo DerivationPathSpec vectors (pre-EIP-3 `m`, `m/1`; EIP-3 m/44'/429'/0'/0/0) + m/2, m/3 continuations
  const liarSeed = bip39Seed("liar exercise solve delay betray sheriff method empower disease river recall vacuum", "");
  const legacyVectors = [
    [0, "038ca7b6df7b833b2151b70aabf46fee219da230220566c5f6f6540df1d93eda28"],
    [1, "0355f1844244afc5fc8026dd963ddd19ddf8e1e0120bb4df284875ebcacd04d0bc"],
    [2, "037285fb873b5a45116c9fca4c2c13c48924f400ad5c7829ca666cc9c784c345f9"],
    [3, "03c3a0ef1ec619bf9dcba61f56c724704f40d06a6ea39be33b59f8670ce9500791"],
  ];
  for (const [index, expectedPk] of legacyVectors) {
    assert.equal(deriveClassicalErgoPublicKeyHex(liarSeed, { dialect: "pre-eip3-legacy", index }), expectedPk, `pre-EIP-3 m/${index}`);
    classicalDialectVectors += 1;
  }
  assert.equal(deriveClassicalErgoPublicKeyHex(liarSeed, {}), "035d7d758b5a4a67c0ffec26421f7ee90809b0e3fdb8f66448235b89cec668bb64");
  classicalDialectVectors += 1;
  assert.deepEqual([...CLASSICAL_ERGO_DIALECTS], ["canonical-eip3", "pre-1627-eip3", "pre-eip3-legacy"]);
  assert.equal(classicalDerivationPathFor({ dialect: "pre-eip3-legacy", index: 0 }), "m");
  assert.equal(classicalDerivationPathFor({ dialect: "pre-eip3-legacy", index: 7 }), "m/7");
  assert.equal(classicalDerivationPathFor({ dialect: "pre-1627-eip3", account: 2, change: 1, index: 5 }), "m/44'/429'/2'/1/5");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "electrum-v2" }), "unknown classical dialect");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627, { change: 2 }), "classical change = 2");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627, { account: -1 }), "negative classical account");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627, { index: 2 ** 31 }), "classical index >= 2^31");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "pre-eip3-legacy", account: 1 }), "pre-EIP-3 legacy with account 1");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "pre-eip3-legacy", change: 1, index: 1 }), "pre-EIP-3 legacy with change 1");
  expectThrows(() => deriveClassicalErgoPublicKeyHex(seed1627.subarray(0, 32), {}), "32-byte classical seed");

  // 10b. recoverScheme101Candidates finds real Scheme 101 stubs across dialects (hot seed = #1627 seed, where dialects diverge)
  const coldRecoverySeed = bip39Seed("zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", "");
  const hotPrimary1 = deriveScheme101SlhDsaPrimary(seed1627, 0, 1);
  const hotPrimary2 = deriveScheme101SlhDsaPrimary(seed1627, 0, 2);
  const coldEsc1 = deriveScheme101SlhDsaColdEscape(coldRecoverySeed, 0, 1);
  const coldEsc2 = deriveScheme101SlhDsaColdEscape(coldRecoverySeed, 0, 2);
  const descPre1627 = buildStatelessSlhDsaHybridStubDescriptor(
    deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "pre-1627-eip3", index: 1 }),
    hotPrimary1.publicKeyHex,
    coldEsc1.publicKeyHashHex,
    { account: 0, index: 1, escapeKeyCustody: "separate-cold-seed", classicalDerivationPath: "m/44'/429'/0'/0/1" }
  );
  const descLegacy = buildStatelessSlhDsaHybridStubDescriptor(
    deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "pre-eip3-legacy", index: 2 }),
    hotPrimary2.publicKeyHex,
    coldEsc2.publicKeyHashHex,
    { account: 0, index: 2, escapeKeyCustody: "separate-cold-seed", classicalDerivationPath: "m/2" }
  );
  const stubPre1627 = buildStubErgoTreeHex(descPre1627.verifierAstHashHex, 7);
  const stubLegacy = buildStubErgoTreeHex(descLegacy.verifierAstHashHex, 7);
  const recovered = recoverScheme101Candidates({ hotSeed64: seed1627, coldSeed64: coldRecoverySeed, gapLimit: 3 });
  assert.equal(recovered.length, 9, "3 indices x 3 divergent dialects must yield 9 distinct candidates on the #1627 seed");
  const hitPre1627 = recovered.filter((c) => c.stubErgoTreeHex === stubPre1627);
  assert.equal(hitPre1627.length, 1);
  assert.equal(hitPre1627[0].dialect, "pre-1627-eip3");
  assert.deepEqual(hitPre1627[0].equivalentDialects, ["pre-1627-eip3"]);
  assert.equal(hitPre1627[0].index, 1);
  assert.equal(hitPre1627[0].verifierAstHashHex, descPre1627.verifierAstHashHex);
  assert.equal(hitPre1627[0].p2sAddress, encodeP2SAddress(stubPre1627, "mainnet"));
  const hitLegacy = recovered.filter((c) => c.stubErgoTreeHex === stubLegacy);
  assert.equal(hitLegacy.length, 1);
  assert.equal(hitLegacy[0].dialect, "pre-eip3-legacy");
  assert.equal(hitLegacy[0].classicalDerivationPath, "m/2");
  const firstLegacy = recovered.find((c) => c.dialect === "pre-eip3-legacy" && c.index === 0);
  assert.equal(firstLegacy.classicalDerivationPath, "m");
  const firstDesc = buildStatelessSlhDsaHybridStubDescriptor(
    firstLegacy.classicalPkHex,
    firstLegacy.primaryPqPkHex,
    firstLegacy.escapePqPkHashHex,
    { escapeKeyCustody: "separate-cold-seed", classicalDerivationPath: firstLegacy.classicalDerivationPath }
  );
  assert.equal(validateDescriptorSchemaV1(firstDesc).ok, true);
  const firstImport = verifyDescriptorImportV1(firstDesc, {
    expectedNetwork: "mainnet",
    seed64: seed1627,
    expectedClassicalPkHex: deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "pre-eip3-legacy" }),
    expectedEscapePqPkHashHex: firstLegacy.escapePqPkHashHex,
  });
  assert.equal(firstImport.authenticated, true, firstImport.reason);
  assert.equal(firstImport.p2sAddress, firstLegacy.p2sAddress);
  const firstCard = buildScheme101RecoveryCard(firstDesc);
  assert.equal(firstCard.classicalDerivationPath, "m");
  assert.equal(firstCard.stubErgoTreeHex, firstLegacy.stubErgoTreeHex);
  assert.equal(verifyScheme101RecoveryCard(firstCard).ok, true);
  for (const badPath of ["", "M", "m/", "m/00", "m/2147483648", "m" + "/0".repeat(11)]) {
    assert.equal(
      validateDescriptorSchemaV1({
        ...firstDesc,
        schemeParams: { ...firstDesc.schemeParams, classicalDerivationPath: badPath },
      }).ok,
      false
    );
  }
  const recoverySecretValues = [
    seed1627.toString("hex"), coldRecoverySeed.toString("hex"),
    hotPrimary1.seed48Hex, hotPrimary1.leafHex, hotPrimary2.seed48Hex, coldEsc1.seed48Hex, coldEsc1.leafHex, coldEsc2.seed48Hex,
  ];
  assertNoSecretFields(recovered, "recoverScheme101Candidates", recoverySecretValues);
  // Cold-device export variant (no cold seed on the scanning device): public escape hashes only
  const recoveredFromHashes = recoverScheme101Candidates({
    hotSeed64: seed1627,
    escapePqPkHashHexByPath: { "0/1": coldEsc1.publicKeyHashHex },
    gapLimit: 3,
    dialects: ["pre-1627-eip3"],
  });
  assert.equal(recoveredFromHashes.length, 1);
  assert.equal(recoveredFromHashes[0].stubErgoTreeHex, stubPre1627);
  // On an ordinary seed the canonical and pre-#1627 dialects coincide and are merged into one candidate
  const merged = recoverScheme101Candidates({
    hotSeed64: seed1,
    escapePqPkHashHexByPath: { "0/0": coldEsc1.publicKeyHashHex },
    gapLimit: 1,
    dialects: ["canonical-eip3", "pre-1627-eip3"],
  });
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].equivalentDialects, ["canonical-eip3", "pre-1627-eip3"]);
  assertNoSecretFields(merged, "mergedCandidates", [seed1.toString("hex")]);
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, coldSeed64: Buffer.from(seed1627) }), "recovery with cold seed == hot seed");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627 }), "recovery without any cold escape source");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, escapePqPkHashHexByPath: { "0/x": coldEsc1.publicKeyHashHex } }), "malformed escape hash map key");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, escapePqPkHashHexByPath: { "0/1": "abcd" } }), "short escape hash map value");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, coldSeed64: coldRecoverySeed, gapLimit: 0 }), "gapLimit 0");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, coldSeed64: coldRecoverySeed, dialects: ["bitcore"] }), "unknown recovery dialect");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, coldSeed64: coldRecoverySeed, changes: [2] }), "recovery change 2");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627.subarray(0, 32), coldSeed64: coldRecoverySeed }), "32-byte hot seed");
  expectThrows(() => recoverScheme101Candidates({ hotSeed64: seed1627, coldSeed64: coldRecoverySeed, network: "devnet" }), "unknown recovery network");

  // 10c. recoverAstFromChain recovers the AST from a real signed transaction (unmodified upstream sigma-rust Hybrid Mode 0 + Mode 2)
  const upstreamBundle = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json"), "utf8"));
  const spendVec = JSON.parse(fs.readFileSync(path.join(repoRoot, "docs/slhdsa-spend-vectors-v1.json"), "utf8"));
  const upCase = upstreamBundle.cases.find((c) => c.tx.inputs.length === 2) || upstreamBundle.cases[0];
  const hybStub = upCase.inputBoxes[0].ergoTree;
  const astRec = recoverAstFromChain(hybStub, upCase.tx.inputs, { vaultKind: "hybrid", network: "mainnet" });
  assert.equal(astRec.found, true, astRec.reason);
  assert.equal(astRec.inputIndex, 0);
  assert.equal(astRec.verifierAstBytesHex.length, 1799 * 2);
  assert.equal(buildStubErgoTreeHex(pq.toHex(pq.blake2b256(fromHexStrict(astRec.verifierAstBytesHex))), 7), hybStub);
  assert.equal(astRec.escapePqPkHashHex, spendVec.fixtures.hybridScheme101Isolated.coldEscapePqPkHashHex);
  assert.equal(astRec.primaryPqPkHex, spendVec.fixtures.hybridScheme101Isolated.primaryPqPkHex);
  assert.equal(astRec.classicalPkHex, spendVec.fixtures.hybridScheme101Isolated.classicalPkSec1Hex);
  assertNoSecretFields(astRec, "recoverAstFromChain");
  // Cold-mnemonic-only holder can now confirm the escape commitment and spend via Mode 1 with the recovered AST
  const vecColdSeed = bip39Seed(spendVec.fixtures.coldMnemonic, spendVec.fixtures.passphrase);
  assert.equal(deriveScheme101SlhDsaColdEscape(vecColdSeed, 0, 0).publicKeyHashHex, astRec.escapePqPkHashHex);
  // Pure AST from the Scala-exported Mode 2 batch, found on a later input when INPUTS(0) carries no var 7
  const pureBatchCase = spendVec.positiveCases.find((c) => c.id === "pure-mode2-multitoken-batch");
  const pureRec = recoverAstFromChain(
    pureBatchCase.inputs[0].ergoTree,
    [{ boxId: "00".repeat(32), spendingProof: { proofBytes: "", extension: {} } }, ...pureBatchCase.extensionsHex.map((e) => ({ extension: e }))],
    { vaultKind: "pure" }
  );
  assert.equal(pureRec.found, true, pureRec.reason);
  assert.equal(pureRec.inputIndex, 1);
  assert.equal(pureRec.primaryPqPkHex, spendVec.fixtures.pureScheme2.pkHex);
  const v7 = upCase.tx.inputs[0].spendingProof.extension["7"];
  expectNotFound(recoverAstFromChain(pureBatchCase.inputs[0].ergoTree, upCase.tx.inputs, { vaultKind: "hybrid" }), "AST hash does not match a different expected stub");
  expectNotFound(recoverAstFromChain(hybStub, upCase.tx.inputs, { vaultKind: "pure" }), "hybrid AST scanned as pure (length)");
  expectNotFound(recoverAstFromChain(hybStub, upCase.tx.inputs, { vaultKind: "hybrid", network: "testnet" }), "mainnet AST scanned as testnet (domain)");
  const flipAt = 2 * (4 + 100);
  const tamperedV7 = v7.slice(0, flipAt) + (parseInt(v7.slice(flipAt, flipAt + 2), 16) ^ 0x01).toString(16).padStart(2, "0") + v7.slice(flipAt + 2);
  expectNotFound(recoverAstFromChain(hybStub, [{ extension: { "7": tamperedV7 } }], { vaultKind: "hybrid" }), "tampered AST byte");
  expectNotFound(recoverAstFromChain(hybStub, [{ extension: { "7": "0f" + v7.slice(2) } }], { vaultKind: "hybrid" }), "var 7 with wrong Sigma type code");
  expectNotFound(recoverAstFromChain(hybStub, [{ extension: { "7": v7 + "00" } }], { vaultKind: "hybrid" }), "var 7 with trailing bytes");
  const testnetAst = buildStatelessSlhDsaHybridAstHex(astRec.classicalPkHex, astRec.primaryPqPkHex, astRec.escapePqPkHashHex, "testnet");
  expectNotFound(recoverAstFromChain(hybStub, [{ extension: { "7": "0e870e" + testnetAst } }], { vaultKind: "hybrid", network: "mainnet" }), "wrong-domain testnet AST against mainnet stub");
  expectNotFound(recoverAstFromChain(hybStub, [], { vaultKind: "hybrid" }), "empty spent input list");
  expectNotFound(recoverAstFromChain("00", upCase.tx.inputs, { vaultKind: "hybrid" }), "non-stub expected ErgoTree");

  // 10d. Public Scheme 101 recovery card + parseStatelessSlhDsaVerifierAst canonical-template parsing
  const card = buildScheme101RecoveryCard(descPre1627);
  assert.deepEqual(Object.keys(card), [
    "format", "network", "account", "index", "templateId", "p2sAddress", "stubErgoTreeHex",
    "verifierAstHashHex", "classicalPkHex", "primaryPqPkHex", "escapePqPkHashHex", "classicalDerivationPath",
  ]);
  assert.equal(card.format, "ergo-pq-recovery-card/v1");
  assert.equal(card.stubErgoTreeHex, stubPre1627);
  assertNoSecretFields(card, "recoveryCard", recoverySecretValues);
  const cardCheck = verifyScheme101RecoveryCard(card);
  assert.equal(cardCheck.ok, true, cardCheck.reason);
  assert.equal(cardCheck.verifierAstBytesHex, descPre1627.verifierAstBytesHex);
  // Lost hot mnemonic: card + cold mnemonic alone rebuild the AST and confirm the escape commitment
  assert.equal(deriveScheme101SlhDsaColdEscape(coldRecoverySeed, card.account, card.index).publicKeyHashHex, card.escapePqPkHashHex);
  const parsedHyb = parseStatelessSlhDsaVerifierAst(descPre1627.verifierAstBytesHex, { vaultKind: "hybrid", network: "mainnet" });
  assert.equal(parsedHyb.stubErgoTreeHex, stubPre1627);
  assert.equal(parsedHyb.primaryPqPkHex, hotPrimary1.publicKeyHex);
  const parsedPure = parseStatelessSlhDsaVerifierAst(buildStatelessSlhDsaPureAstHex(s2.publicKeyHex, "testnet"), { vaultKind: "pure", network: "testnet" });
  assert.equal(parsedPure.primaryPqPkHex, s2.publicKeyHex);
  assert.equal(parsedPure.classicalPkHex, null);
  expectThrows(() => buildScheme101RecoveryCard(buildStatelessSlhDsaPureStubDescriptor(s2.publicKeyHex)), "recovery card from a Pure Scheme 2 descriptor");
  expectThrows(() => buildScheme101RecoveryCard({ ...descPre1627, verifierAstBytesHex: descLegacy.verifierAstBytesHex }), "recovery card with swapped AST bytes");
  expectThrows(() => buildScheme101RecoveryCard({ ...descPre1627, verifierAstHashHex: "00".repeat(32) }), "recovery card with wrong AST hash");
  expectThrows(() => buildScheme101RecoveryCard({ ...descPre1627, expectedErgoTreeHashHex: "00".repeat(32) }), "recovery card with wrong stub hash");
  expectFail(verifyScheme101RecoveryCard({ ...card, p2sAddress: encodeP2SAddress(stubLegacy, "mainnet") }), "recovery card with substituted address");
  expectFail(verifyScheme101RecoveryCard({ ...card, primaryPqPkHex: hotPrimary2.publicKeyHex }), "recovery card with substituted primary PQ key");
  expectFail(verifyScheme101RecoveryCard({ ...card, format: "ergo-pq-recovery-card/v0" }), "recovery card with unknown format");
  // A one-element JSON array converts to the same text as its string, but it is not a valid field.
  for (const field of ["verifierAstHashHex", "stubErgoTreeHex"]) {
    const result = verifyScheme101RecoveryCard({ ...card, [field]: [card[field]] });
    assert.equal(result.ok, false, `recovery card accepted an array as ${field}`);
    assert.match(result.reason, new RegExp(`card ${field} must be`));
  }
  for (const field of ["expectedPublicKeyHex", "verifierAstHashHex", "expectedErgoTreeHashHex"]) {
    assert.throws(() => buildScheme101RecoveryCard({ ...descPre1627, [field]: [descPre1627[field]] }), new RegExp(field));
  }
  for (const field of ["classicalPkHex", "escapePqPkHashHex"]) {
    const schemeParams = { ...descPre1627.schemeParams, [field]: [descPre1627.schemeParams[field]] };
    assert.throws(() => buildScheme101RecoveryCard({ ...descPre1627, schemeParams }), new RegExp(field));
  }
  assert.throws(() => buildScheme101RecoveryCard({ ...descPre1627, stateful: "no" }), /stateful/);
  assert.throws(() => buildScheme101RecoveryCard({ ...descPre1627, unknownExtraKey: 1 }), /unknownExtraKey/);
  assert.equal(
    recoverAstFromChain([hybStub], upCase.tx.inputs, { vaultKind: "hybrid" }).reason,
    "expectedStubHex must be a string"
  );
  const nonCanonical = fromHexStrict(descPre1627.verifierAstBytesHex);
  nonCanonical[0] ^= 0x01;
  expectThrows(() => parseStatelessSlhDsaVerifierAst(nonCanonical, { vaultKind: "hybrid" }), "non-canonical template byte");
  expectThrows(() => parseStatelessSlhDsaVerifierAst(descPre1627.verifierAstBytesHex, { vaultKind: "hybrid", network: "testnet" }), "AST parsed under the wrong network");
  expectThrows(() => parseStatelessSlhDsaVerifierAst(descPre1627.verifierAstBytesHex, { vaultKind: "pure" }), "hybrid AST parsed as pure");

  // 11. Interoperability, secret-field, Pay2SH, inline key-binding, legacy path "m", dialect & browser HD hardening
  // 11a. Stub-wrapped Scheme 2 omitting vaultType / schemeParams infers canonical Pure template (EIP-0055 alignment)
  const s2NoVaultType = { ...validPure, schemeParams: { templateId: STATELESS_SLHDSA_PURE_TEMPLATE_ID } };
  assert.equal(validateDescriptorSchemaV1(s2NoVaultType).ok, true);
  const s2NoVaultTypeRes = verifyDescriptorImportV1(s2NoVaultType, { expectedNetwork: "mainnet", seed64: seed1 });
  assert.equal(s2NoVaultTypeRes.ok, true);
  assert.equal(s2NoVaultTypeRes.authenticated, true);
  assert.equal(s2NoVaultTypeRes.displayAddressAllowed, true);
  const s2NullParams = { ...validPure, schemeParams: null };
  assert.equal(validateDescriptorSchemaV1(s2NullParams).ok, true);
  assert.equal(verifyDescriptorImportV1(s2NullParams, { expectedNetwork: "mainnet", seed64: seed1 }).authenticated, true);
  const s2UndefinedParams = { ...validPure };
  delete s2UndefinedParams.schemeParams;
  assert.equal(validateDescriptorSchemaV1(s2UndefinedParams).ok, true);
  assert.equal(verifyDescriptorImportV1(s2UndefinedParams, { expectedNetwork: "mainnet", seed64: seed1 }).authenticated, true);
  expectFail(validateDescriptorSchemaV1({ ...validPure, schemeParams: { templateId: STATELESS_SLHDSA_PURE_TEMPLATE_ID, extra: 1 } }), "stub Scheme 2 unknown schemeParams key");
  for (const [contradictoryParams, contradictoryReason] of [
    [{ vaultType: "stateless-slhdsa-hybrid-escape" }, /requires schemeParams\.vaultType/],
    [{ templateId: "ergo-slhdsa-hybrid-v1" }, /requires schemeParams\.templateId/],
  ]) {
    const contradictoryRes = validateDescriptorSchemaV1({ ...validPure, schemeParams: contradictoryParams });
    assert.equal(contradictoryRes.ok, false, "stub Scheme 2 contradictory schemeParams value must be rejected");
    assert.match(contradictoryRes.reason, contradictoryReason);
  }
  const s3OverCapacityRes = validateDescriptorSchemaV1({ ...s3Desc, highWaterLeafIndex: 9 });
  assert.equal(s3OverCapacityRes.ok, false, "Scheme 3 highWaterLeafIndex 9 must be rejected");
  assert.match(s3OverCapacityRes.reason, /8-leaf schedule capacity/);
  const statelessHighWaterRes = validateDescriptorSchemaV1({ ...s2Desc, schemeId: 102, schemeParams: { note: "x" }, highWaterLeafIndex: 0 });
  assert.equal(statelessHighWaterRes.ok, false, "stateless descriptor with highWaterLeafIndex 0 must be rejected");
  assert.match(statelessHighWaterRes.reason, /Stateless descriptor must have highWaterLeafIndex=null/);

  // 11b. Reject secret fields (top-level & nested) and unknown top-level keys in descriptors and recovery cards
  for (const [k, v] of [
    ["leafHex", "aa".repeat(32)],
    ["seed48Hex", "bb".repeat(48)],
    ["mnemonic", set1.mnemonic],
    ["passphrase", "secret"],
    ["seed64", "cc".repeat(64)],
    ["unknownExtraKey", "x"],
  ]) {
    expectFail(validateDescriptorSchemaV1({ ...validPure, [k]: v }), `descriptor rejects field ${k}`);
    expectFail(verifyDescriptorImportV1({ ...validPure, [k]: v }, { expectedNetwork: "mainnet", seed64: seed1 }), `import rejects field ${k}`);
    expectFail(verifyScheme101RecoveryCard({ ...card, [k]: v }), `recovery card rejects field ${k}`);
  }
  expectFail(
    validateDescriptorSchemaV1({ ...validHyb, schemeParams: { ...validHyb.schemeParams, skSeedHex: "11".repeat(16) } }),
    "descriptor rejects nested schemeParams.skSeedHex"
  );
  assert.equal(validateDescriptorSchemaV1({ ...validHyb, schemeParams: { ...validHyb.schemeParams, notes: [{ label: "x" }] } }).ok, true);
  for (const secretName of [
    "bip39SeedHex", "seed64", "seed64Hex", "coldSeed64", "coldSeed64Hex", "mnemonic", "passphrase", "leafHex", "leafHexes",
    "leaf", "secretHex", "vaultSeedHex", "seed48Hex", "skSeedHex", "skPrfHex", "privateKeyHex", "xprv", "masterSeedHex",
  ]) {
    for (const nestedParams of [
      { ...validHyb.schemeParams, [secretName]: "aa" },
      { ...validHyb.schemeParams, notes: [{ [secretName.toUpperCase()]: "aa" }] },
    ]) {
      const nestedSecretRes = validateDescriptorSchemaV1({ ...validHyb, schemeParams: nestedParams });
      assert.equal(nestedSecretRes.ok, false, `descriptor must reject nested secret field ${secretName}`);
      assert.match(nestedSecretRes.reason, /secret or unsafe field/);
    }
  }
  expectThrows(
    () => buildScheme101RecoveryCard({ ...descPre1627, mnemonic: set1.mnemonic }),
    "buildScheme101RecoveryCard rejects secret field"
  );

  // 11c. Reject 192-bit Pay2SHAddress scripts (var 126 and var 1) and unrelated inline trees across schemes
  const pay2shVar126 = "00ea02d193b4cbe4e37e0e040004300e18b5adb761feb9c68f55f2684251df92707540e44d8fea2c24d4087e";
  const pay2shVar1 = pay2shVar126.replace("e4e37e0e", "e4e3010e").replace(/d4087e$/, "d40801");
  for (const p2shTree of [pay2shVar126, pay2shVar1]) {
    const p2shHash = pq.toHex(pq.blake2b256(fromHexStrict(p2shTree)));
    for (const [p2shDesc, p2shLabel] of [[s1Desc, "Pay2SH rejected for Scheme 1"], [s2Desc, "Pay2SH rejected for Scheme 2"], [s3Desc, "Pay2SH rejected for Scheme 3"]]) {
      const p2shRes = verifyDescriptorImportV1({ ...p2shDesc, expectedErgoTreeHashHex: p2shHash }, { expectedErgoTreeHex: p2shTree, seed64: seed1 });
      expectFail(p2shRes, p2shLabel);
      assert.match(p2shRes.reason, /192-bit Pay2SHAddress/);
    }
    expectFail(
      verifyDescriptorImportV1(
        { ...s2Desc, schemeId: 102, schemeParams: { note: "x" }, expectedErgoTreeHashHex: p2shHash },
        { expectedErgoTreeHex: p2shTree }
      ),
      "Pay2SH rejected for Scheme 102"
    );
  }
  const inlineHashMismatchRes = verifyDescriptorImportV1(
    { ...s2Desc, schemeId: 102, schemeParams: { note: "x" }, expectedErgoTreeHashHex: "00".repeat(32) },
    { expectedErgoTreeHex: dummyInlineTreeHex }
  );
  assert.equal(inlineHashMismatchRes.ok, false, "inline tree whose hash differs from expectedErgoTreeHashHex must be rejected");
  assert.match(inlineHashMismatchRes.reason, /Wallet-derived ErgoTree hash/);
  const unrelatedP2pk = "0008cd" + generatorG;
  const unrelatedP2pkHash = pq.toHex(pq.blake2b256(fromHexStrict(unrelatedP2pk)));
  expectFail(verifyDescriptorImportV1({ ...s1Desc, expectedErgoTreeHashHex: unrelatedP2pkHash }, { expectedErgoTreeHex: unrelatedP2pk, seed64: seed1 }), "Scheme 1 inline rejects tree without commitment");
  expectFail(verifyDescriptorImportV1({ ...s2Desc, expectedErgoTreeHashHex: unrelatedP2pkHash }, { expectedErgoTreeHex: unrelatedP2pk, seed64: seed1 }), "Scheme 2 inline rejects tree without pubkey");
  expectFail(verifyDescriptorImportV1({ ...s3Desc, expectedErgoTreeHashHex: unrelatedP2pkHash }, { expectedErgoTreeHex: unrelatedP2pk, seed64: seed1 }), "Scheme 3 inline rejects tree without scheduleRoot");

  // 11d. Hash-only inline import refused pre-activation for Schemes 1, 3, 102 (not just Scheme 2)
  expectFail(verifyDescriptorImportV1(s1Desc, { expectedErgoTreeHashHex: s1InlineHashHex, seed64: seed1 }), "hash-only inline Scheme 1 refused pre-activation");
  expectFail(verifyDescriptorImportV1(s3Desc, { expectedErgoTreeHashHex: s3InlineHashHex, seed64: seed1 }), "hash-only inline Scheme 3 refused pre-activation");
  expectFail(
    verifyDescriptorImportV1({ ...s2Desc, schemeId: 102, schemeParams: { note: "x" } }, { expectedErgoTreeHashHex: s2InlineHashHex }),
    "hash-only inline Scheme 102 refused pre-activation"
  );

  // 11e. Stub-wrapped Scheme 102 with pre-activation native label refused
  const s102NativeStub = {
    ...validPure,
    schemeId: 102,
    schemeParams: { templateId: "ergo-slhdsa-native-v1" },
  };
  expectFail(verifyDescriptorImportV1(s102NativeStub, { expectedVerifierAstHashHex: validPure.verifierAstHashHex }), "stub Scheme 102 pre-activation native label refused");
  assert.equal(
    verifyDescriptorImportV1({ ...validPure, schemeId: 102, schemeParams: { vaultType: "other" } }, { expectedVerifierAstHashHex: validPure.verifierAstHashHex }).ok,
    true
  );
  for (const nativeParams of [
    { vaultType: "stateless-slhdsa-native" },
    { vaultType: "Stateless-SLHDSA-Native" },
    { templateId: "Ergo-SLHDSA-Native-V1" },
  ]) {
    const nativeLabelRes = verifyDescriptorImportV1(
      { ...validPure, schemeId: 102, schemeParams: nativeParams },
      { expectedVerifierAstHashHex: validPure.verifierAstHashHex }
    );
    assert.equal(nativeLabelRes.ok, false, `native label ${JSON.stringify(nativeParams)} must be refused pre-activation`);
    assert.match(nativeLabelRes.reason, /pre-activation Layer 2 native/);
  }

  // 11f. Scheme 1 optional schemeParams validation (flagNftId & backstopHeight)
  assert.equal(validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { flagNftId: "ab".repeat(32), backstopHeight: 2000000 } }).ok, true);
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { flagNftId: "not-hex" } }), "Scheme 1 invalid flagNftId");
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { backstopHeight: -5 } }), "Scheme 1 negative backstopHeight");

  // 11g. Legacy path "m" (pre-eip3-legacy index 0) + classicalDerivationDialect round-trip
  const hotPrimary0 = deriveScheme101SlhDsaPrimary(seed1627, 0, 0);
  const coldEsc0 = deriveScheme101SlhDsaColdEscape(coldRecoverySeed, 0, 0);
  const legacyRootPk = deriveClassicalErgoPublicKeyHex(seed1627, { dialect: "pre-eip3-legacy", index: 0 });
  const legacyRootPath = classicalDerivationPathFor({ dialect: "pre-eip3-legacy", index: 0 });
  assert.equal(legacyRootPath, "m");
  const descLegacyRoot = buildStatelessSlhDsaHybridStubDescriptor(
    legacyRootPk,
    hotPrimary0.publicKeyHex,
    coldEsc0.publicKeyHashHex,
    {
      network: "mainnet",
      account: 0,
      index: 0,
      classicalDerivationPath: legacyRootPath,
      classicalDerivationDialect: "pre-eip3-legacy",
      escapeKeyCustody: "separate-cold-seed",
    }
  );
  assert.equal(validateDescriptorSchemaV1(descLegacyRoot).ok, true);
  assert.equal(
    verifyDescriptorImportV1(descLegacyRoot, {
      expectedNetwork: "mainnet",
      expectedClassicalPkHex: legacyRootPk,
      seed64: seed1627,
      coldSeed64: coldRecoverySeed,
    }).authenticated,
    true
  );
  const cardLegacyRoot = buildScheme101RecoveryCard(descLegacyRoot);
  assert.equal(cardLegacyRoot.classicalDerivationPath, "m");
  assert.equal(cardLegacyRoot.classicalDerivationDialect, "pre-eip3-legacy");
  assert.equal(verifyScheme101RecoveryCard(cardLegacyRoot).ok, true);
  expectThrows(
    () =>
      buildStatelessSlhDsaHybridStubDescriptor(legacyRootPk, hotPrimary0.publicKeyHex, coldEsc0.publicKeyHashHex, {
        escapeKeyCustody: "separate-cold-seed",
        classicalDerivationDialect: "bogus-dialect",
      }),
    "hybrid descriptor rejects unknown classicalDerivationDialect"
  );
  expectFail(
    validateDescriptorSchemaV1({ ...descLegacyRoot, schemeParams: { ...descLegacyRoot.schemeParams, classicalDerivationDialect: "bogus" } }),
    "schema rejects unknown classicalDerivationDialect"
  );

  // 11h. Recovery card validates account, index, classicalDerivationPath, classicalDerivationDialect
  expectFail(verifyScheme101RecoveryCard({ ...card, index: -1 }), "recovery card rejects negative index");
  expectFail(verifyScheme101RecoveryCard({ ...card, index: "zero" }), "recovery card rejects string index");
  const cardNoAccount = { ...card };
  delete cardNoAccount.account;
  expectFail(verifyScheme101RecoveryCard(cardNoAccount), "recovery card rejects missing account");
  expectFail(verifyScheme101RecoveryCard({ ...card, classicalDerivationPath: "invalid/path" }), "recovery card rejects invalid path");
  expectFail(verifyScheme101RecoveryCard({ ...card, classicalDerivationDialect: "unknown" }), "recovery card rejects unknown dialect");

  // 11i. Browser HD engine rejects missing mnemonic, empty P2S tree hex, and handles null items without TypeError
  expectThrows(() => browserHd.deriveScheme2SlhDsaBatch(undefined), "browserHd rejects undefined mnemonic");
  expectThrows(() => browserHd.deriveScheme2SlhDsaBatch(""), "browserHd rejects empty mnemonic");
  expectThrows(() => browserHd.encodeP2SAddress("", "mainnet"), "browserHd encodeP2SAddress rejects empty hex");
  expectThrows(() => browserHd.encodeP2SAddress("abc", "mainnet"), "browserHd encodeP2SAddress rejects odd hex");
  assert.equal(browserHd.verifyRestoreEquivalence([null], [null]).ok, false);

  // 11j. Parity & hardening regressions: null Scheme 2 inference, optional Scheme 101 path,
  //      Scheme 1 allowlist/cap/exhaustion/flagNftId=undefined, size-bit/v1 Pay2SH, nibble-shifted inline key
  assert.equal(
    validateDescriptorSchemaV1({ ...validPure, schemeParams: { vaultType: null, templateId: "ergo-slhdsa-pure-v1" } }).ok,
    true
  );
  assert.equal(
    validateDescriptorSchemaV1({ ...validPure, schemeParams: { vaultType: "stateless-slhdsa-pure", templateId: null } }).ok,
    true
  );
  const hybNoPathParams = { ...descLegacyRoot.schemeParams };
  delete hybNoPathParams.classicalDerivationPath;
  assert.equal(validateDescriptorSchemaV1({ ...descLegacyRoot, schemeParams: hybNoPathParams }).ok, true);
  assert.equal(
    validateDescriptorSchemaV1({ ...descLegacyRoot, schemeParams: { ...descLegacyRoot.schemeParams, classicalDerivationPath: null } }).ok,
    true
  );
  assert.equal(
    validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { ownerKeyHex: generatorG, successorHashHex: "ab".repeat(32) } }).ok,
    true
  );
  assert.equal(
    verifyDescriptorImportV1({ ...s1Desc, schemeParams: { flagNftId: undefined } }, { expectedErgoTreeHex: s1InlineTreeHex, seed64: seed1 }).displayAddressAllowed,
    true
  );
  // Exhausted stateful descriptors remain authenticated for recovery but withhold new receive-address display.
  const s1Exhausted = verifyDescriptorImportV1({ ...s1Desc, highWaterLeafIndex: 1 }, { expectedErgoTreeHex: s1InlineTreeHex, seed64: seed1 });
  assert.equal(s1Exhausted.ok, true);
  assert.equal(s1Exhausted.authenticated, true);
  assert.equal(s1Exhausted.displayAddressAllowed, false);
  const s3Exhausted = verifyDescriptorImportV1({ ...s3Desc, highWaterLeafIndex: 8 }, { expectedErgoTreeHex: s3InlineTreeHex, seed64: seed1 });
  assert.equal(s3Exhausted.ok, true);
  assert.equal(s3Exhausted.authenticated, true);
  assert.equal(s3Exhausted.displayAddressAllowed, false);
  const s100Capacity = 1 << stubDesc.schemeParams.treeDepth;
  const s100Import = (highWaterLeafIndex) =>
    verifyDescriptorImportV1({ ...stubDesc, highWaterLeafIndex }, { expectedVerifierAstHashHex: stubDesc.verifierAstHashHex, singletonEvidence });
  assert.equal(s100Import(s100Capacity - 1).displayAddressAllowed, true);
  assert.equal(s100Import(s100Capacity).authenticated, true);
  assert.equal(s100Import(s100Capacity).displayAddressAllowed, false);
  // Byte arrays from another realm must give the same result as local ones.
  const foreignBytes = (bytes) => vm.runInNewContext("Uint8Array.from(b)", { b: bytes });
  const localAst = fromHexStrict(buildStatelessSlhDsaPureAstHex(s2.publicKeyHex));
  assert.equal(pq.toHex(pq.blake2b256(foreignBytes(localAst))), pq.toHex(pq.blake2b256(localAst)));
  assert.deepEqual(parseStatelessSlhDsaVerifierAst(foreignBytes(localAst), { vaultKind: "pure" }), parseStatelessSlhDsaVerifierAst(localAst, { vaultKind: "pure" }));
  assert.equal(verifyDescriptorImportV1(s1Desc, { expectedErgoTreeHex: s1InlineTreeHex, seed64: foreignBytes(seed1) }).seedVerified, true);
  const hdLeaf = browserHd.deriveLeaf(seed1, 0, 2, 0, 0);
  const hdSeed48 = browserHd.expand(hdLeaf, "slh-dsa-sha2-128s", 48);
  assert.deepEqual(browserHd.deriveScheme2SlhDsaAddressAt(foreignBytes(seed1), 0), browserHd.deriveScheme2SlhDsaAddressAt(seed1, 0));
  assert.deepEqual(browserHd.expand(foreignBytes(hdLeaf), "slh-dsa-sha2-128s", 48), hdSeed48);
  assert.deepEqual(
    browserHd.deriveSlhDsaSha2_128sPkFromSeed48(foreignBytes(hdSeed48)),
    browserHd.deriveSlhDsaSha2_128sPkFromSeed48(hdSeed48)
  );
  for (const notBytes of [new Uint8ClampedArray(64), new Uint8Array(63), Array(64).fill(0)]) {
    assert.throws(() => browserHd.deriveRoot(notBytes), /64-byte/);
  }
  // Negative guards: Scheme 1 capacity & schemeParams allowlist/validation, 192-bit Pay2SH encodings, nibble-shifted key.
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, highWaterLeafIndex: 2 }), "Scheme 1 highWaterLeafIndex > 1 rejected");
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { flagNftID: "ab".repeat(32) } }), "Scheme 1 unknown schemeParams key typo rejected");
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { ownerKeyHex: "zz" } }), "Scheme 1 invalid ownerKeyHex rejected");
  expectFail(validateDescriptorSchemaV1({ ...s1Desc, schemeParams: { successorHashHex: 5 } }), "Scheme 1 invalid successorHashHex rejected");
  for (const p2shVarTree of [
    `082bea02d193b4cbe4e37e0e040004300e18${"aa".repeat(24)}d4087e`,
    `0b2bea02d193b4cbe4e37e0e040004300e18${"bb".repeat(24)}d4087e`,
    `1003040004300e18${"aa".repeat(24)}ea02d193b4cbe4e37e0e730073017302d4087e`,
    `1b3203040004300e18${"bb".repeat(24)}ea02d193b4cbe4e37e0e730073017302d4087e`,
  ]) {
    const p2shVarHash = pq.toHex(pq.blake2b256(fromHexStrict(p2shVarTree)));
    // Scheme 102 has no key-embedding check, so only the Pay2SH guard can reject this tree.
    const p2shVarResult = verifyDescriptorImportV1(
      { ...s2Desc, schemeId: 102, schemeParams: { note: "x" }, expectedErgoTreeHashHex: p2shVarHash },
      { expectedErgoTreeHex: p2shVarTree }
    );
    expectFail(p2shVarResult, "size-bit / non-v0 / segregated 192-bit Pay2SH rejected");
    assert.match(p2shVarResult.reason, /192-bit Pay2SHAddress/);
  }
  for (const p2shSeg1Tree of [
    `10010e18${"aa".repeat(24)}ea02d193b4cbe4e37e0e040004307300d4087e`,
    `1b21010e18${"bb".repeat(24)}ea02d193b4cbe4e37e0e040004307300d4087e`,
  ]) {
    const p2shSeg1Result = verifyDescriptorImportV1(
      { ...s2Desc, schemeId: 102, schemeParams: { note: "x" }, expectedErgoTreeHashHex: pq.toHex(pq.blake2b256(fromHexStrict(p2shSeg1Tree))) },
      { expectedErgoTreeHex: p2shSeg1Tree }
    );
    assert.equal(p2shSeg1Result.ok, false, "1-constant segregated 192-bit Pay2SH must be rejected");
    assert.match(p2shSeg1Result.reason, /192-bit Pay2SHAddress/);
  }
  const nibbleShiftedTree = "00080e20f" + s2Desc.expectedPublicKeyHex + "0";
  const nibbleShiftedHash = pq.toHex(pq.blake2b256(fromHexStrict(nibbleShiftedTree)));
  expectFail(
    verifyDescriptorImportV1({ ...s2Desc, expectedErgoTreeHashHex: nibbleShiftedHash }, { expectedErgoTreeHex: nibbleShiftedTree, seed64: seed1 }),
    "nibble-shifted inline Scheme 2 key rejected"
  );

  console.log(`RULE_B_SDK_SECTION5_TESTS=PASS (schemes=1,2,3,100,101 stub64Parity=EXACT statelessTemplates=EXACT browserHdParity=10/10 tab8DigestAndHashRouteWiring=PASS pinnedVectors=6/6 classicalDialectVectors=${classicalDialectVectors}/9 scheme101Recovery=PASS secretLeakCheck=CLEAN negativeCases=${negativeCases})`);
}

main();
