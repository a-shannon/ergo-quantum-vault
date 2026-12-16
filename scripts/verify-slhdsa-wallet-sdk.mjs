#!/usr/bin/env node
/**
 * End-to-end verification suite for `scripts/ergo-pq-slhdsa-wallet.mjs`:
 *   1. Official NIST FIPS 205 ACVP `SLH-DSA-SHA2-128s` Pure Mode `sigVer` vectors (`4/4` cases),
 *      plus optional independent OpenSSL 3.5+ keygen/sign/verify differential when supported.
 *   2. Bit-exact parity against Scala-exported `docs/slhdsa-spend-vectors-v1.json` (`8/8` positive
 *      cases: `6/6` signature-bearing + `2/2` Mode 3 rent refresh, including `index = 128` 2-byte
 *      VLQ `box.id`, `dataInputs` + `R4`, `digestMode`, full `extensionsHex`, and `sigB64`).
 *   3. Fail-closed wallet builder & digest-serializer unit guards (sub-0.001 ERG consensus digest
 *      serialization, `> 2^53` number guard & lossless string serialization, EIP-12 full unsigned
 *      input envelope, ERG/token conservation & explicit `allowTokenBurn`, canonical fee floor,
 *      `ergo#2251` `<= 858 B` own-stub cap, monotonic output heights, `R4: ""` rejection, `digestMode`
 *      restriction `{0, 1}`, malformed hex `verifySlhDsaSha2_128s -> false`, empty `""` msg support,
 *      Mode 3 `1`-nanoERG fee & wrong-network AST rejection, 5 signature bit-flips, and zero secret
 *      fields including `leafHex`/`leaf`/`secretHex`).
 *   4. Optional `--emit-bundle <path>` emitting a 6-case JSON transaction bundle (`5` accept + `1` reject)
 *      for direct consensus verification by Scala `SigmaPropVerifier` (`sbt "run verify-js-slhdsa-tx <path>"`).
 *
 * Usage:
 *   node scripts/verify-slhdsa-wallet-sdk.mjs [--emit-bundle <path>]
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

import {
  bip39Seed,
  buildStatelessSlhDsaHybridAstHex,
  buildStatelessSlhDsaPureAstHex,
  deriveScheme101SlhDsaColdEscape,
  deriveScheme101SlhDsaPrimary,
  deriveScheme2SlhDsaSha2_128s,
} from "./ergo-pq-rule-b.mjs";
import {
  CONSENSUS_STORAGE_PERIOD,
  DEFAULT_STORAGE_RENT_REFRESH_AGE,
  HYBRID_DOMAIN_MAINNET,
  MINER_FEE_ERGO_TREE_HEX,
  PURE_DOMAIN_MAINNET,
  buildStatelessSlhDsaHybridEscapeTx,
  buildStatelessSlhDsaHybridMode0Tx,
  buildStatelessSlhDsaPureSpendTx,
  buildStatelessSlhDsaRentRefreshTx,
  computeErgoBoxIdHex,
  computeStatelessSlhDsaTxDigest,
  keygenSlhDsaSha2_128s,
  serializeBoxCandidateBytesWithoutRefForDigest,
  signSlhDsaSha2_128s,
  verifySlhDsaSha2_128s,
} from "./ergo-pq-slhdsa-wallet.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const require = createRequire(import.meta.url);
const pq = require(path.join(repoRoot, "docs/ergo-pq-blake2b.js"));

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function assertNoSecretFields(obj, label) {
  const forbidden = new Set([
    "seed48",
    "seed48Hex",
    "skSeed",
    "skSeedHex",
    "skPrf",
    "skPrfHex",
    "bip39SeedHex",
    "leafHex",
    "leafHexes",
    "leaf",
    "secretHex",
    "vaultSeedHex",
  ]);
  const seen = new Set();
  function walk(x, pathStr) {
    if (!x || typeof x !== "object" || seen.has(x)) return;
    seen.add(x);
    if (Array.isArray(x)) {
      for (let i = 0; i < x.length; i++) walk(x[i], `${pathStr}[${i}]`);
      return;
    }
    for (const [k, v] of Object.entries(x)) {
      if (forbidden.has(k)) {
        throw new Error(`${label}: forbidden secret field leaked at ${pathStr}.${k}`);
      }
      walk(v, `${pathStr}.${k}`);
    }
  }
  walk(obj, label);
}

function makeBox(value, ergoTreeHex, creationHeight, label, assets = [], index = 0) {
  const txIdHex = pq.toHex(pq.blake2b256(Buffer.from(label, "ascii")));
  const cand = {
    value,
    ergoTree: ergoTreeHex,
    creationHeight,
    assets,
    additionalRegisters: {},
  };
  const boxId = computeErgoBoxIdHex(cand, txIdHex, index);
  return {
    boxId,
    transactionId: txIdHex,
    index,
    ...cand,
  };
}

// Optional independent OpenSSL 3.5+ differential check (RFC 9909 SPKI OID 2.16.840.1.101.3.4.3.20 = SLH-DSA-SHA2-128s, no NULL parameters)
function runOptionalOpenSslDifferential(kp) {
  let pair;
  try {
    pair = crypto.generateKeyPairSync("slh-dsa-sha2-128s");
  } catch {
    return "skipped-openssl-slhdsa-unsupported";
  }
  // Once OpenSSL 3.5+ SLH-DSA support is detected, any SPKI import or verification failure MUST fail hard.
  const spkiPrefix = Buffer.from("3030300b0609608648016503040314032100", "hex");
  const spkiDer = Buffer.concat([spkiPrefix, Buffer.from(kp.pkBytes)]);
  const pubKey = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });

  const msgDet = Buffer.from("ergo-pq-openssl-differential-det", "utf8");
  const msgHedged = Buffer.from("ergo-pq-openssl-differential-hedged", "utf8");
  const sigDet = signSlhDsaSha2_128s(kp, msgDet, { deterministic: true });
  const sigHedged = signSlhDsaSha2_128s(kp, msgHedged, { deterministic: false });
  assert.equal(crypto.verify(null, msgDet, pubKey, Buffer.from(sigDet)), true, "OpenSSL failed to verify JS deterministic SLH-DSA sig");
  assert.equal(crypto.verify(null, msgHedged, pubKey, Buffer.from(sigHedged)), true, "OpenSSL failed to verify JS hedged SLH-DSA sig");
  const badJsSig = Buffer.from(sigDet);
  badJsSig[0] ^= 0x01;
  assert.equal(crypto.verify(null, msgDet, pubKey, badJsSig), false, "OpenSSL accepted tampered JS SLH-DSA sig");

  // OpenSSL keygen -> OpenSSL sign -> JS verify (positive + tampered negative)
  const rawPub = pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
  const osslSig = crypto.sign(null, msgDet, pair.privateKey);
  assert.equal(verifySlhDsaSha2_128s(Uint8Array.from(rawPub), Uint8Array.from(msgDet), Uint8Array.from(osslSig)), true, "JS failed to verify OpenSSL SLH-DSA sig");
  const badOsslSig = Uint8Array.from(osslSig);
  badOsslSig[0] ^= 0x01;
  assert.equal(verifySlhDsaSha2_128s(Uint8Array.from(rawPub), Uint8Array.from(msgDet), badOsslSig), false, "JS accepted tampered OpenSSL SLH-DSA sig");
  return "PASS";
}

function main() {
  const args = process.argv.slice(2);
  const emitIdx = args.indexOf("--emit-bundle");
  const emitPath = emitIdx >= 0 ? args[emitIdx + 1] : null;

  // 1. Official NIST FIPS 205 ACVP pure sigVer vectors (4/4)
  const acvpPath = path.join(repoRoot, "src/test/resources/nist-acvp-slhdsa-pure-subset.json");
  const acvp = JSON.parse(fs.readFileSync(acvpPath, "utf8"));
  let acvpMatched = 0;
  for (const tc of acvp.cases) {
    const expect = tc.testPassed && tc.context.length === 0;
    const actual = verifySlhDsaSha2_128s(tc.pk, tc.message, tc.signature);
    assert.equal(actual, expect, `ACVP tcId=${tc.tcId} mismatch`);
    acvpMatched += 1;
  }
  assert.equal(acvpMatched, 4);

  // 2. Bit-exact parity against Scala-exported `docs/slhdsa-spend-vectors-v1.json` (8/8 positive cases)
  const vecPath = path.join(repoRoot, "docs/slhdsa-spend-vectors-v1.json");
  const vec = JSON.parse(fs.readFileSync(vecPath, "utf8"));
  assertNoSecretFields(vec, "slhdsa-spend-vectors-v1.json");
  const primarySeed = bip39Seed(vec.fixtures.primaryMnemonic, vec.fixtures.passphrase);
  const coldSeed = bip39Seed(vec.fixtures.coldMnemonic, vec.fixtures.passphrase);

  const pureMat = deriveScheme2SlhDsaSha2_128s(primarySeed, 0, 0);
  const hybPrimMat = deriveScheme101SlhDsaPrimary(primarySeed, 0, 0);
  const hybEscMat = deriveScheme101SlhDsaColdEscape(coldSeed, 0, 0);

  assert.equal(pureMat.publicKeyHex, vec.fixtures.pureScheme2.pkHex);
  assert.equal(hybPrimMat.publicKeyHex, vec.fixtures.hybridScheme101Isolated.primaryPqPkHex);
  assert.equal(hybEscMat.publicKeyHex, vec.fixtures.hybridScheme101Isolated.coldEscapePqPkHex);
  assert.equal(hybEscMat.publicKeyHashHex, vec.fixtures.hybridScheme101Isolated.coldEscapePqPkHashHex);

  const pureKp = keygenSlhDsaSha2_128s(pureMat.seed48Hex);
  const hybPrimKp = keygenSlhDsaSha2_128s(hybPrimMat.seed48Hex);
  const hybEscKp = keygenSlhDsaSha2_128s(hybEscMat.seed48Hex);
  assert.equal(pureKp.publicKeyHex, pureMat.publicKeyHex);
  assert.equal(hybPrimKp.publicKeyHex, hybPrimMat.publicKeyHex);
  assert.equal(hybEscKp.publicKeyHex, hybEscMat.publicKeyHex);

  const opensslDiffStatus = runOptionalOpenSslDifferential(pureKp);

  // Empty message "" round-trip & malformed hex returning false
  const emptySig = signSlhDsaSha2_128s(pureKp, "", { deterministic: true });
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, "", emptySig), true, "Empty hex message must sign & verify");
  assert.equal(verifySlhDsaSha2_128s("not-hex", "", emptySig), false, "Malformed pk hex must return false");
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, "zzz", emptySig), false, "Malformed msg hex must return false");
  assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, "", "deadbeef"), false, "Short/bad sig hex must return false");

  let verifiedSpendVectors = 0;
  let verifiedSigCases = 0;
  for (const c of vec.positiveCases) {
    assert.equal(c.scalaVerifiedOk, true);
    // Recompute every input and dataInput boxId from (bytesWithoutRef, transactionId, index)
    for (const inp of c.inputs) {
      assert.equal(typeof inp.transactionId, "string", `[${c.id}] missing input transactionId`);
      assert.equal(Number.isInteger(inp.index), true, `[${c.id}] missing input index`);
      const recomputedId = computeErgoBoxIdHex(inp, inp.transactionId, inp.index);
      assert.equal(recomputedId, inp.boxId, `[${c.id}] input boxId recomputation mismatch (index=${inp.index})`);
    }
    for (const dinp of c.dataInputs) {
      const recomputedId = computeErgoBoxIdHex(dinp, dinp.transactionId, dinp.index);
      assert.equal(recomputedId, dinp.boxId, `[${c.id}] dataInput boxId recomputation mismatch`);
    }
    for (const o of c.outputs) {
      const bwrHex = Buffer.from(serializeBoxCandidateBytesWithoutRefForDigest(o)).toString("hex");
      assert.equal(bwrHex, o.bytesWithoutRefHex, `[${c.id}] output bytesWithoutRef mismatch`);
    }
    assert.equal(Array.isArray(c.extensionsHex) && c.extensionsHex.length === c.inputs.length, true, `[${c.id}] missing full extensionsHex`);
    if (c.txDigestHex) {
      const vaultKind = c.schemeId === 2 ? "pure" : "hybrid";
      assert.ok(c.digestMode === 0 || c.digestMode === 1, `[${c.id}] expected explicit digestMode 0 or 1`);
      const dig = computeStatelessSlhDsaTxDigest({
        vaultKind,
        network: "mainnet",
        mode: c.digestMode,
        selfBoxIdHex: c.inputs[0].boxId,
        selfErgoTreeHex: c.inputs[0].ergoTree,
        inputBoxIdsHex: c.inputs.map((x) => x.boxId),
        dataInputBoxIdsHex: c.dataInputs.map((x) => x.boxId),
        outputs: c.outputs,
      });
      assert.equal(Buffer.from(dig).toString("hex"), c.txDigestHex, `[${c.id}] txDigest mismatch`);

      const signerKp = c.schemeId === 2 ? pureKp : c.digestMode === 0 ? hybPrimKp : hybEscKp;
      const sig = signSlhDsaSha2_128s(signerKp, dig, { deterministic: true });
      assert.equal(sha256Hex(sig), c.sigSha256Hex, `[${c.id}] deterministic sig SHA-256 mismatch vs Scala`);
      assert.equal(verifySlhDsaSha2_128s(signerKp.pkBytes, dig, sig), true);
      assert.equal(typeof c.sigB64, "string", `[${c.id}] every signature-bearing positive case must export sigB64`);
      assert.equal(Buffer.from(sig).toString("base64"), c.sigB64, `[${c.id}] sigB64 mismatch vs Scala`);
      // Verify exact Sigma ByteArrayConstant prefix (0e + b0 3d VLQ for 7,856 B) in exported extensionsHex[0]["1"]
      const expectedExt1Hex = "0eb03d" + Buffer.from(sig).toString("hex");
      assert.equal(c.extensionsHex[0]["1"], expectedExt1Hex, `[${c.id}] exported extensionsHex[0]['1'] VLQ/sig mismatch`);
      verifiedSigCases += 1;
    } else {
      assert.equal(c.digestMode, null);
    }
    verifiedSpendVectors += 1;
  }
  assert.equal(verifiedSpendVectors, 8);
  assert.equal(verifiedSigCases, 6);
  // Confirm every negative/behavioral control exports replayable transaction fields
  for (const ctrl of vec.negativeAndBehavioralControls) {
    assert.ok(Array.isArray(ctrl.inputs) && ctrl.inputs.length >= 1, `[${ctrl.id}] control must export replayable inputs`);
    assert.ok(Array.isArray(ctrl.outputs) && ctrl.outputs.length >= 1, `[${ctrl.id}] control must export replayable outputs`);
    assert.ok(Array.isArray(ctrl.extensionsHex) && ctrl.extensionsHex.length === ctrl.inputs.length, `[${ctrl.id}] control must export replayable extensionsHex`);
  }

  // 3. Consensus digest serializer handles sub-0.001 ERG values cleanly
  const subDustOut = {
    value: 50_000,
    ergoTree: "0008cd" + vec.fixtures.hybridScheme101Isolated.classicalPkSec1Hex,
    creationHeight: 2_000_000,
    assets: [],
    additionalRegisters: {},
  };
  assert.ok(serializeBoxCandidateBytesWithoutRefForDigest(subDustOut).length > 36);

  // 4. Bit-flip rejection (R, FORS sk, FORS auth, WOTS chain, HT auth)
  const sampleDig = Buffer.from(vec.positiveCases[0].txDigestHex, "hex");
  const sampleSig = Buffer.from(vec.positiveCases[0].sigB64, "base64");
  for (const off of [0, 16, 1000, 3000, 7855]) {
    const bad = Uint8Array.from(sampleSig);
    bad[off] ^= 0x01;
    assert.equal(verifySlhDsaSha2_128s(pureKp.pkBytes, sampleDig, bad), false, `Bit-flip at ${off} must fail`);
  }

  // 5. Build 6 real JS transactions (5 positive + 1 negative) for Scala SigmaPropVerifier cross-check
  const H = 2_000_000;
  const ERG = 1_000_000_000;
  const pureStubHex = vec.fixtures.pureScheme2.mainnetStubHex;
  const hybStubHex = vec.fixtures.hybridScheme101Isolated.mainnetStubHex;
  const classicalPkHex = vec.fixtures.hybridScheme101Isolated.classicalPkSec1Hex;
  const payTreeHex = "0008cd" + classicalPkHex;
  const feeOut = { value: 2_000_000, ergoTree: MINER_FEE_ERGO_TREE_HEX, creationHeight: H, assets: [], additionalRegisters: {} };
  const tokA = pq.toHex(pq.blake2b256(Buffer.from("js-tok-A", "ascii")));
  const tokB = pq.toHex(pq.blake2b256(Buffer.from("js-tok-B", "ascii")));

  // Case A: Pure Mode 0 single spend
  const jsPure0 = makeBox(10 * ERG, pureStubHex, H - 10, "js_pure_m0");
  const pureSingle = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    network: "mainnet",
    height: H,
    vaultInputs: [jsPure0],
    outputs: [
      { value: 6 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      { value: 4 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(pureSingle, "pureSingle");

  // Case B: Pure Mode 0 + Mode 2 multi-token 3-UTXO consolidation
  const jsMt0 = makeBox(3 * ERG, pureStubHex, H - 3, "js_mt_0", [{ tokenId: tokA, amount: 100 }, { tokenId: tokB, amount: 50 }]);
  const jsMt1 = makeBox(4 * ERG, pureStubHex, H - 9, "js_mt_1", [{ tokenId: tokA, amount: 25 }]);
  const jsMt2 = makeBox(5 * ERG, pureStubHex, H - 15, "js_mt_2", [{ tokenId: tokB, amount: 30 }], 128);
  const pureBatch = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    network: "mainnet",
    height: H,
    vaultInputs: [jsMt0, jsMt1, jsMt2],
    outputs: [
      { value: 2 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 40 }], additionalRegisters: {} },
      { value: 10 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 85 }, { tokenId: tokB, amount: 80 }], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(pureBatch, "pureBatch");

  // Case C: Pure Mode 3 solo 3-year rent refresh with tokens
  const jsOld = makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_pure_m3", [{ tokenId: tokA, amount: 85 }, { tokenId: tokB, amount: 80 }]);
  const pureAstHex = buildStatelessSlhDsaPureAstHex(pureMat.publicKeyHex, "mainnet");
  const pureRefresh = buildStatelessSlhDsaRentRefreshTx({
    vaultKind: "pure",
    network: "mainnet",
    height: H,
    vaultBox: jsOld,
    verifierAstBytesHex: pureAstHex,
    feeNano: 2_000_000n,
  });
  assertNoSecretFields(pureRefresh, "pureRefresh");

  // Case D: Hybrid Mode 0 dual-sign (full EIP-12 unsigned envelope with decimal-string amounts & inputs[i].extension)
  const jsHyb0 = makeBox(10 * ERG, hybStubHex, H - 10, "js_hyb_m0");
  const hybMode0 = buildStatelessSlhDsaHybridMode0Tx({
    primarySeed48: hybPrimMat.seed48Hex,
    classicalPkHex,
    escapePqPkHashHex: hybEscMat.publicKeyHashHex,
    network: "mainnet",
    height: H,
    vaultInputs: [jsHyb0],
    outputs: [
      { value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(hybMode0, "hybMode0");
  assert.equal(hybMode0.requiresSchnorrCoSign, true);
  // Verify complete EIP-12 unsignedTx input & output shape
  const eipIn0 = hybMode0.unsignedTx.inputs[0];
  assert.equal(eipIn0.transactionId, jsHyb0.transactionId);
  assert.equal(eipIn0.index, jsHyb0.index);
  assert.equal(eipIn0.value, String(10 * ERG));
  assert.equal(eipIn0.ergoTree, hybStubHex);
  assert.equal(eipIn0.creationHeight, H - 10);
  assert.ok(eipIn0.extension && typeof eipIn0.extension["1"] === "string");
  assert.equal(hybMode0.unsignedTx.outputs[0].value, String(10 * ERG - 2_000_000));

  // Case E: Hybrid Mode 1 + Mode 2 cold escape batch (2 inputs, 0 B Schnorr)
  const jsHyb1 = makeBox(15 * ERG, hybStubHex, H - 4, "js_hyb_m1_b1");
  const hybEscape = buildStatelessSlhDsaHybridEscapeTx({
    escapeColdSeed48: hybEscMat.seed48Hex,
    classicalPkHex,
    primaryPqPkHex: hybPrimMat.publicKeyHex,
    escapeKeyCustody: "separate-cold-seed",
    network: "mainnet",
    height: H,
    vaultInputs: [jsHyb1, jsHyb0],
    outputs: [
      { value: 25 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} },
      feeOut,
    ],
    deterministic: true,
  });
  assertNoSecretFields(hybEscape, "hybEscape");

  // Case F (Negative): 1-bit flipped SLH-DSA signature inside a JS-built Pure Mode 0 tx
  const tamperedTx = JSON.parse(JSON.stringify(pureSingle.tx));
  const origExt1 = tamperedTx.inputs[0].spendingProof.extension["1"];
  const flippedByte = (parseInt(origExt1.slice(-2), 16) ^ 0x01).toString(16).padStart(2, "0");
  tamperedTx.inputs[0].spendingProof.extension["1"] = origExt1.slice(0, -2) + flippedByte;

  // 6. Comprehensive negative & >2^53 builder guards (15 guards)
  let guardCount = 0;

  // G1: Values & token amounts > 2^53 rejected in default number mode, preserved bit-exact in string mode
  const bigVal = 100_000_000_000_000_001n;
  const bigTok = 1_152_921_504_606_846_977n;
  const bigBox = makeBox(bigVal, pureStubHex, H - 5, "js_big_u64", [{ tokenId: tokA, amount: bigTok }]);
  const bigOuts = [
    { value: bigVal - 2_000_000n, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: bigTok }], additionalRegisters: {} },
    feeOut,
  ];
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [bigBox], outputs: bigOuts, deterministic: true }),
    /MAX_SAFE_INTEGER/
  );
  const bigStrTx = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    height: H,
    vaultInputs: [bigBox],
    outputs: bigOuts,
    deterministic: true,
    amountFormat: "string",
  });
  assert.equal(bigStrTx.tx.outputs[0].value, (bigVal - 2_000_000n).toString());
  assert.equal(bigStrTx.tx.outputs[0].assets[0].amount, bigTok.toString());
  guardCount += 1;

  // G2: Expired INPUTS(0) at CONSENSUS_STORAGE_PERIOD rejected in Mode 2
  const expiredIn0 = makeBox(5 * ERG, pureStubHex, H - CONSENSUS_STORAGE_PERIOD, "js_expired");
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [expiredIn0, jsPure0], outputs: [{ value: 15 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /CONSENSUS_STORAGE_PERIOD|Mode 2 delegation requires non-expired/
  );
  guardCount += 1;

  // G3: Missing canonical miner fee output rejected
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({ seed48: pureMat.seed48Hex, height: H, vaultInputs: [jsPure0], outputs: [{ value: 10 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }], deterministic: true }),
    /missing canonical token-free miner fee output/
  );
  guardCount += 1;

  // G4: Silent token burn blocked unless allowTokenBurn explicitly lists tokenId
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsMt0],
      outputs: [
        { value: 3 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 100 }], additionalRegisters: {} },
        feeOut,
      ],
      deterministic: true,
    }),
    /silent token burn blocked/
  );
  const explicitBurnOk = buildStatelessSlhDsaPureSpendTx({
    seed48: pureMat.seed48Hex,
    height: H,
    vaultInputs: [jsMt0],
    outputs: [
      { value: 3 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [{ tokenId: tokA, amount: 100 }], additionalRegisters: {} },
      feeOut,
    ],
    allowTokenBurn: [tokB],
    deterministic: true,
  });
  assert.equal(explicitBurnOk.mode, 0);
  guardCount += 1;

  // G5: ERG conservation mismatch rejected
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsPure0],
      outputs: [{ value: 5 * ERG, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /ERG conservation mismatch/
  );
  guardCount += 1;

  // G6: Own-stub output > 858 B rejected (ergo#2251 safety cap)
  const manyTokens = Array.from({ length: 24 }, (_, i) => ({
    tokenId: pq.toHex(pq.blake2b256(Buffer.from(`overflow-tok-${i}`, "ascii"))),
    amount: 1000,
  }));
  const tokRichIn = makeBox(10 * ERG, pureStubHex, H - 5, "js_rich_in", manyTokens);
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [tokRichIn],
      outputs: [
        { value: 10 * ERG - 2_000_000, ergoTree: pureStubHex, creationHeight: H, assets: manyTokens, additionalRegisters: {} },
        feeOut,
      ],
      deterministic: true,
    }),
    /ergo#2251 safety cap/
  );
  guardCount += 1;

  // G7: Output creationHeight > height or < maxInputCreationHeight rejected (and null/"" creationHeight rejected in serializer)
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsPure0],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H + 1, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /exceeds height/
  );
  assert.throws(
    () => buildStatelessSlhDsaPureSpendTx({
      seed48: pureMat.seed48Hex,
      height: H,
      vaultInputs: [jsPure0],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: jsPure0.creationHeight - 1, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /precedes max input creationHeight/
  );
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: null, assets: [], additionalRegisters: {} }),
    /Invalid creationHeight/
  );
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: "", assets: [], additionalRegisters: {} }),
    /Invalid creationHeight/
  );
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: "0x10", assets: [], additionalRegisters: {} }),
    /Invalid creationHeight/
  );
  // Hybrid Mode 0 EIP-12 boxId mismatch (on vault input AND on full dataInput) & missing transactionId rejected
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [jsHyb0],
      dataInputs: [{ ...jsPure0, boxId: "ee".repeat(32) }],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /dataInputs\[0\]\.boxId .* does not match consensus ErgoBox\.id/
  );
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [{ ...jsHyb0, boxId: "ff".repeat(32) }],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /does not match consensus ErgoBox\.id/
  );
  const { transactionId: _omittedTxId, ...hybNoTxId } = jsHyb0;
  assert.throws(
    () => buildStatelessSlhDsaHybridMode0Tx({
      primarySeed48: hybPrimMat.seed48Hex,
      classicalPkHex,
      escapePqPkHashHex: hybEscMat.publicKeyHashHex,
      height: H,
      vaultInputs: [hybNoTxId],
      outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut],
      deterministic: true,
    }),
    /transactionId/
  );
  guardCount += 1;

  // G8: Empty register hex R4: "" rejected by consensus serializer
  assert.throws(
    () => serializeBoxCandidateBytesWithoutRefForDigest({ value: 1_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: { R4: "" } }),
    /non-empty even hex/
  );
  guardCount += 1;

  // G9: computeStatelessSlhDsaTxDigest rejects mode 2 and mode 3
  assert.throws(
    () => computeStatelessSlhDsaTxDigest({ vaultKind: "pure", network: "mainnet", mode: 2, selfBoxIdHex: jsPure0.boxId, selfErgoTreeHex: pureStubHex, inputBoxIdsHex: [jsPure0.boxId], outputs: [feeOut] }),
    /txDigest mode must be 0 or 1/
  );
  assert.throws(
    () => computeStatelessSlhDsaTxDigest({ vaultKind: "pure", network: "mainnet", mode: 3, selfBoxIdHex: jsPure0.boxId, selfErgoTreeHex: pureStubHex, inputBoxIdsHex: [jsPure0.boxId], outputs: [feeOut] }),
    /txDigest mode must be 0 or 1/
  );
  guardCount += 1;

  // G10: Hybrid Mode 1 missing separate-cold-seed rejected
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybEscMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "same-seed", height: H, vaultInputs: [jsHyb0], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /separate-cold-seed/
  );
  guardCount += 1;

  // G11: Hybrid Mode 1 identical escape == primary key rejected
  assert.throws(
    () => buildStatelessSlhDsaHybridEscapeTx({ escapeColdSeed48: hybPrimMat.seed48Hex, classicalPkHex, primaryPqPkHex: hybPrimMat.publicKeyHex, escapeKeyCustody: "separate-cold-seed", height: H, vaultInputs: [jsHyb0], outputs: [{ value: 10 * ERG - 2_000_000, ergoTree: payTreeHex, creationHeight: H, assets: [], additionalRegisters: {} }, feeOut], deterministic: true }),
    /must differ from primaryPqPkHex/
  );
  guardCount += 1;

  // G12: Mode 3 early age rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: makeBox(10 * ERG, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE + 1, "js_early"), verifierAstBytesHex: pureAstHex }),
    /age >=/
  );
  guardCount += 1;

  // G13: Mode 3 below floor rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: makeBox(2_500_000, pureStubHex, H - DEFAULT_STORAGE_RENT_REFRESH_AGE, "js_low"), verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n }),
    /floor/
  );
  guardCount += 1;

  // G14: Mode 3 sub-min-box-value 1-nanoERG fee & wrong-network AST rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", network: "mainnet", height: H, vaultBox: jsOld, verifierAstBytesHex: pureAstHex, feeNano: 1n }),
    /Mode 3 fee must be 0 or in/
  );
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", network: "testnet", height: H, vaultBox: jsOld, verifierAstBytesHex: pureAstHex, feeNano: 1_000_000n }),
    /domain tag/
  );
  guardCount += 1;

  // G15: Mode 3 +2 B VLQ bloat rejected
  assert.throws(
    () => buildStatelessSlhDsaRentRefreshTx({ vaultKind: "pure", height: H, vaultBox: makeBox(10 * ERG, pureStubHex, 10, "js_bloat"), verifierAstBytesHex: pureAstHex, feeNano: 0n }),
    /exceeds SELF\.bytesWithoutRef\.size \+ 1/
  );
  guardCount += 1;

  assert.equal(buildStatelessSlhDsaHybridAstHex(classicalPkHex, hybPrimMat.publicKeyHex, hybEscMat.publicKeyHashHex, "mainnet").length, 1799 * 2);

  if (emitPath) {
    fs.mkdirSync(path.dirname(path.resolve(emitPath)), { recursive: true });
    const bundle = {
      format: "ergo-js-slhdsa-bundle/v1",
      cases: [
        {
          id: "js-pure-mode0-single",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          domainTagAscii: PURE_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: pureSingle.txDigestHex,
          inputBoxes: [jsPure0],
          tx: pureSingle.tx,
        },
        {
          id: "js-pure-mode2-multitoken-batch",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          domainTagAscii: PURE_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: pureBatch.txDigestHex,
          inputBoxes: [jsMt0, jsMt1, jsMt2],
          tx: pureBatch.tx,
        },
        {
          id: "js-pure-mode3-rent-refresh",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          inputBoxes: [jsOld],
          tx: pureRefresh.tx,
        },
        {
          id: "js-hybrid-mode0-dual",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: true,
          domainTagAscii: HYBRID_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: hybMode0.txDigestHex,
          inputBoxes: [jsHyb0],
          tx: hybMode0.unsignedTx,
        },
        {
          id: "js-hybrid-mode1-cold-escape-batch",
          height: H,
          expectedValid: true,
          coSignClassicalInput0: false,
          domainTagAscii: HYBRID_DOMAIN_MAINNET,
          mode: 1,
          txDigestHex: hybEscape.txDigestHex,
          inputBoxes: [jsHyb1, jsHyb0],
          tx: hybEscape.tx,
        },
        {
          id: "js-pure-mode0-negative-bitflip",
          height: H,
          expectedValid: false,
          coSignClassicalInput0: false,
          domainTagAscii: PURE_DOMAIN_MAINNET,
          mode: 0,
          txDigestHex: pureSingle.txDigestHex,
          inputBoxes: [jsPure0],
          tx: tamperedTx,
        },
      ],
    };
    fs.writeFileSync(emitPath, JSON.stringify(bundle, null, 2) + "\n", "utf8");
  }

  console.log(
    `SLHDSA_WALLET_SDK_VERIFIED=PASS (acvp=4/4 spendVectors=${verifiedSpendVectors}/8 sigCases=${verifiedSigCases}/6 opensslDiff=${opensslDiffStatus} bitFlipRejects=5 builderNegativeGuards=${guardCount} secretLeakCheck=CLEAN)`
  );
}

main();
