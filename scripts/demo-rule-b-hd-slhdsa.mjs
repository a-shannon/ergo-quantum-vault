#!/usr/bin/env node
/**
 * Ergo Rule B (Draft EIP-0055, `ergo-pq/v1`) CLI Demonstrator:
 * "One mnemonic. Ten post-quantum addresses. No elliptic curves."
 *
 * Uses ONLY the standard public BIP-39 test mnemonic (`abandon ... about`) to derive
 * 10 distinct stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` (Scheme 2) public keys and
 * 10 distinct Ergo Mainnet `64 B`-stub P2S addresses across two completely independent
 * OS processes (zero shared memory or disk state), plus a third independent process
 * running the pure-JS browser engine (`docs/ergo-pq-rule-b-hd.js`) for bit-exact parity.
 *
 * Restoration assumes identical derivation parameters (mnemonic, passphrase, network,
 * account, scheme, use, index range, and template). Test mnemonic only - do NOT send
 * real funds to these addresses.
 *
 * Usage:
 *   node scripts/demo-rule-b-hd-slhdsa.mjs [--json]
 *
 * MIT License - Copyright (c) 2026 A. Shannon
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  bip39Seed,
  buildStatelessSlhDsaPureStubDescriptor,
  buildStubErgoTreeHex,
  deriveScheme2SlhDsaSha2_128s,
  encodeP2SAddress,
} from "./ergo-pq-rule-b.mjs";

const require = createRequire(import.meta.url);
const browserHd = require("../docs/ergo-pq-rule-b-hd.js");

const PUBLIC_TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ACCOUNT = 0;
const COUNT = 10;
const NETWORK = "mainnet";
const PASSPHRASE = "";

function deriveWithNodeReference() {
  const t0 = performance.now();
  const seed64 = bip39Seed(PUBLIC_TEST_MNEMONIC, PASSPHRASE);
  const items = [];
  for (let i = 0; i < COUNT; i++) {
    const derived = deriveScheme2SlhDsaSha2_128s(seed64, ACCOUNT, i);
    const desc = buildStatelessSlhDsaPureStubDescriptor(derived.publicKeyHex, {
      network: NETWORK,
      account: ACCOUNT,
      index: i,
      verifierVarId: 7,
    });
    const stubErgoTreeHex = buildStubErgoTreeHex(desc.verifierAstHashHex, desc.verifierVarId);
    const address = encodeP2SAddress(stubErgoTreeHex, NETWORK);
    items.push({
      index: i,
      path: `pq/429'/${ACCOUNT}'/2'/0'/${i}'`,
      publicKeyHex: derived.publicKeyHex,
      verifierAstHashHex: desc.verifierAstHashHex,
      stubErgoTreeHex,
      ergoTreeHashHex: desc.expectedErgoTreeHashHex,
      address,
    });
  }
  return {
    engine: "node-reference",
    pid: process.pid,
    elapsedMs: Number((performance.now() - t0).toFixed(1)),
    items,
  };
}

function deriveWithBrowserEngine() {
  const t0 = performance.now();
  const res = browserHd.deriveScheme2SlhDsaBatch(PUBLIC_TEST_MNEMONIC, {
    count: COUNT,
    passphrase: PASSPHRASE,
    account: ACCOUNT,
    network: NETWORK,
  });
  return {
    engine: "browser-pure-js",
    pid: process.pid,
    elapsedMs: Number((performance.now() - t0).toFixed(1)),
    items: res.items.map(it => ({
      index: it.index,
      path: it.path,
      publicKeyHex: it.publicKeyHex,
      verifierAstHashHex: it.verifierAstHashHex,
      stubErgoTreeHex: it.stubErgoTreeHex,
      ergoTreeHashHex: it.ergoTreeHashHex,
      address: it.address,
    })),
  };
}

const args = process.argv.slice(2);
const phaseArg = args.find(a => a.startsWith("--phase="));
const engineArg = args.find(a => a.startsWith("--engine="));
const jsonMode = args.includes("--json");

if (phaseArg) {
  const engine = engineArg ? engineArg.slice("--engine=".length) : "node";
  if (engine !== "node" && engine !== "browser") {
    throw new Error(`Unknown engine: ${engine}`);
  }
  const result = engine === "browser" ? deriveWithBrowserEngine() : deriveWithNodeReference();
  process.stdout.write(JSON.stringify(result) + "\n");
  process.exit(0);
}

const selfPath = fileURLToPath(import.meta.url);
function runIsolatedProcess(phase, engine) {
  const raw = execFileSync(
    process.execPath,
    [selfPath, `--phase=${phase}`, `--engine=${engine}`],
    { encoding: "utf8" }
  );
  return JSON.parse(raw);
}

// Run 1: Initial wallet generation in an isolated Node process
const run1 = runIsolatedProcess("generate", "node");
// Run 2: Full wallet restoration in a second independent Node process (zero shared state)
const run2 = runIsolatedProcess("restore", "node");
// Run 3: Independent restoration using the exact pure-JS browser module served by docs/index.html
const run3 = runIsolatedProcess("restore", "browser");

assert.notEqual(run1.pid, run2.pid, "Run 1 and Run 2 must execute in distinct OS processes");
assert.notEqual(run2.pid, run3.pid, "Run 2 and Run 3 must execute in distinct OS processes");
assert.equal("bip39SeedHex" in run3, false, "Browser HD batch must not expose raw bip39SeedHex");
for (const run of [run1, run2, run3]) {
  for (const it of run.items) {
    for (const k of ["leafHex", "leafHexes", "leaf", "seed48Hex", "secretHex", "vaultSeedHex"]) {
      assert.equal(k in it, false, `HD address output must not expose secret ${k}`);
    }
  }
}

const restoreCheck = browserHd.verifyRestoreEquivalence(run1.items, run2.items);
const browserParityCheck = browserHd.verifyRestoreEquivalence(run1.items, run3.items);
const initialFp = browserHd.computeBatchFingerprint(run1.items);
const fpRestoreCheck = browserHd.verifyRestoreByFingerprint(initialFp, run2.items);
const fpBrowserCheck = browserHd.verifyRestoreByFingerprint(initialFp, run3.items);

assert.equal(restoreCheck.ok, true, `Restore verification failed: ${JSON.stringify(restoreCheck)}`);
assert.equal(browserParityCheck.ok, true, `Browser parity failed: ${JSON.stringify(browserParityCheck)}`);
assert.equal(fpRestoreCheck.ok, true, `Batch digest restore verification failed: ${JSON.stringify(fpRestoreCheck)}`);
assert.equal(fpBrowserCheck.ok, true, `Batch digest browser parity failed: ${JSON.stringify(fpBrowserCheck)}`);

// Cross-check index 0 against the pinned Rule B test vector fixture
const vectors = JSON.parse(
  fs.readFileSync(new URL("../docs/rule-b-test-vectors.json", import.meta.url), "utf8")
);
const pinnedPk0 = vectors.vectorSets[0].scheme2.slhDsaSha2_128sPkHex;
assert.equal(run1.items[0].publicKeyHex, pinnedPk0, "Index 0 SLH-DSA PK diverged from pinned Rule B vector");
assert.equal(run2.items[0].publicKeyHex, pinnedPk0, "Restored index 0 PK diverged from pinned Rule B vector");
assert.equal(run3.items[0].publicKeyHex, pinnedPk0, "Browser index 0 PK diverged from pinned Rule B vector");

for (const item of run1.items) {
  assert.equal(item.publicKeyHex.length, 64, "SLH-DSA-SHA2-128s PK must be 32 bytes (64 hex)");
  assert.equal(item.stubErgoTreeHex.length, 128, "Stub ErgoTree must be 64 bytes (128 hex)");
  assert.equal(item.address.length, 94, "Mainnet 64 B stub P2S address must be 94 Base58 chars");
}

const summary = {
  title: "One mnemonic. Ten post-quantum addresses. No elliptic curves.",
  spec: "Draft EIP-0055 (Rule B, ergo-pq/v1)",
  scheme: "Scheme 2 - Stateless NIST FIPS 205 SLH-DSA-SHA2-128s (64 B Sigma v6 stub)",
  network: NETWORK,
  testMnemonicOnly: PUBLIC_TEST_MNEMONIC,
  derivationParams: {
    passphrase: PASSPHRASE,
    coinType: 429,
    account: ACCOUNT,
    schemeId: 2,
    use: 0,
    indexRange: `0..${COUNT - 1}`,
    templateId: "ergo-slhdsa-pure-v1",
    verifierVarId: 7,
  },
  processes: {
    generateNodePid: run1.pid,
    generateNodeMs: run1.elapsedMs,
    restoreNodePid: run2.pid,
    restoreNodeMs: run2.elapsedMs,
    restoreBrowserEnginePid: run3.pid,
    restoreBrowserEngineMs: run3.elapsedMs,
  },
  checks: {
    distinctPublicKeys: restoreCheck.distinctPublicKeys,
    distinctAddresses: restoreCheck.distinctAddresses,
    restoredMatched: restoreCheck.matchedCount,
    browserParityMatched: browserParityCheck.matchedCount,
    batchDigestHex: initialFp.digestHex,
    batchDigestMatched: fpRestoreCheck.ok && fpBrowserCheck.ok,
    ellipticCurveOps: 0,
    signatureCounterRequired: false,
    pinnedIndex0VectorMatch: true,
    ok: true,
  },
  addresses: run1.items.map(it => ({
    index: it.index,
    path: it.path,
    publicKeyHex: it.publicKeyHex,
    address: it.address,
  })),
};

if (jsonMode) {
  process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
} else {
  console.log("========================================================================");
  console.log("  One mnemonic. Ten post-quantum addresses. No elliptic curves.");
  console.log("  Draft EIP-0055 (Rule B, ergo-pq/v1) + FIPS 205 SLH-DSA-SHA2-128s");
  console.log("========================================================================");
  console.log(`Test mnemonic (PUBLIC VECTOR ONLY - DO NOT USE FOR REAL FUNDS):`);
  console.log(`  "${PUBLIC_TEST_MNEMONIC}" (passphrase: "")`);
  console.log(`Derivation params: pq/429'/${ACCOUNT}'/2'/0'/0'..${COUNT - 1}' | network=${NETWORK} | template=ergo-slhdsa-pure-v1 (64 B stub)`);
  console.log(`Run 1 (generate, Node ref, PID ${run1.pid}): ${run1.elapsedMs} ms`);
  console.log(`Run 2 (restore,  Node ref, PID ${run2.pid}, no shared state): ${run2.elapsedMs} ms`);
  console.log(`Run 3 (restore,  Browser pure-JS engine, PID ${run3.pid}): ${run3.elapsedMs} ms`);
  console.log("");
  console.log("Idx | Path                 | SLH-DSA-SHA2-128s PK (32 B)                                      | Ergo Mainnet P2S (94 chars)");
  console.log("----+----------------------+------------------------------------------------------------------+----------------------------");
  for (const it of run1.items) {
    console.log(
      `${String(it.index).padStart(3)} | ${it.path.padEnd(20)} | ${it.publicKeyHex} | ${it.address}`
    );
  }
  console.log("");
  console.log("Verification:");
  console.log(`  [OK] ${restoreCheck.distinctPublicKeys} distinct public keys`);
  console.log(`  [OK] ${restoreCheck.distinctAddresses} distinct Ergo addresses`);
  console.log(`  [OK] ${restoreCheck.matchedCount}/${COUNT} addresses restored identically across two independent processes`);
  console.log(`  [OK] ${browserParityCheck.matchedCount}/${COUNT} bit-exact parity with pure-JS browser engine (docs/ergo-pq-rule-b-hd.js)`);
  console.log(`  [OK] Blake2b-256 batch digest verified: ${initialFp.digestHex}`);
  console.log("  [OK] No elliptic curve operations");
  console.log("  [OK] No signature counter required (stateless FIPS 205 SLH-DSA-SHA2-128s)");
  console.log("  [OK] One mnemonic backup (restoration assumes identical derivation parameters)");
}
