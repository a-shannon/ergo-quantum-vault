#!/usr/bin/env node
/**
 * Builds and signs a complete Ergo Node v6 `/transactions` JSON strictly in pure JavaScript
 * (`docs/ergo-pq-tx-sdk.js` + `docs/ergo-pq-blake2b.js`) from a Scala-exported UTXO fixture,
 * so Scala's real `SigmaPropVerifier` (`sigma-state 6.0.3`) can verify it end-to-end!
 *
 * Usage: node scripts/verify-js-tx-sdk.mjs <fixture.json> <out-signed-tx.json>
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const sdk = require("../docs/ergo-pq-tx-sdk.js");

const [fixturePath, outPath] = process.argv.slice(2);
if (!fixturePath || !outPath) {
  console.error("Usage: node scripts/verify-js-tx-sdk.mjs <fixture.json> <out-signed-tx.json>");
  process.exit(1);
}

const raw = fs.readFileSync(fixturePath, "utf8");
const fixture = JSON.parse(raw.slice(raw.indexOf("{"), raw.lastIndexOf("}") + 1));

const built = sdk.buildAndSignHashVaultTx({
  tierName: fixture.tierName,
  treeDepth: fixture.treeDepth,
  masterSeedHex: fixture.masterSeedHex,
  vaultNftHex: fixture.vaultNftHex,
  vaultErgoTreeHex: fixture.vaultErgoTreeHex,
  recipientErgoTreeHex: fixture.recipientErgoTreeHex,
  inputBoxIdHex: fixture.inputBoxIdHex,
  inputValue: fixture.inputValue,
  inputCreationHeight: fixture.inputCreationHeight,
  leafIndex: fixture.leafIndex,
  sendAmount: fixture.sendAmount,
  feeAmount: fixture.feeAmount,
  height: fixture.height,
  isTerminal: false
});

assert.equal(built.merkleRootHex, fixture.merkleRootHex, "JS merkleRoot mismatch with Scala fixture!");
fs.writeFileSync(outPath, JSON.stringify(built, null, 2), "utf8");
console.log(`JS_TX_BUILT tier=${fixture.tierName} outsDigest=${built.outsDigestHex.slice(0, 16)}... outputs=${built.tx.outputs.length}`);
