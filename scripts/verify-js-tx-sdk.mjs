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
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { execSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const sdk = require("../docs/ergo-pq-tx-sdk.js");

const [fixturePath, outPath] = process.argv.slice(2);
if (Boolean(fixturePath) !== Boolean(outPath)) throw new Error("Specify both fixture and output, or neither");
const raw = fixturePath ? fs.readFileSync(fixturePath, "utf8")
  : execSync('sbt -batch -error "runMain ergo.quantum.VaultDemoApp export-js-tx-fixture L5-256"', { cwd: repoRoot, encoding: "utf8" });
const fixture = JSON.parse(raw.slice(raw.indexOf("{"), raw.lastIndexOf("}") + 1));

const params = {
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
};

const kit = require("../docs/ergo-testnet-kit.js");
const pq = require("../docs/ergo-pq-blake2b.js");
for (const [n, hex] of [[-2147483648,"04ffffffffffffffffff01"],[-1073741824,"04ffffffff07"],[-1073741823,"04fdffffff07"],[1073741823,"04feffffff07"],[1073741824,"0480808080f8ffffffff01"],[2147483647,"04feffffffffffffffff01"]]) {
  assert.equal(pq.toHex(sdk.encodeIntConst(n)), hex);
  assert.equal(kit.Sigma.encodeInt(n), hex);
  assert.equal(kit.Sigma.decodeInt(hex), n);
}
for (const n of [2147483648, -2147483649, 0.1]) assert.throws(() => sdk.encodeIntConst(n));
for (const hex of ["040000", "0480", "04" + "ff".repeat(10)]) assert.throws(() => kit.Sigma.decodeInt(hex));
for (const hex of ["0e01", "0e0000"]) assert.throws(() => kit.Sigma.decodeByteArray(hex));
for (const hex of ["110280", "110001"]) assert.throws(() => kit.Sigma.decodeLongArray(hex));
assert.throws(() => kit.Sigma.decodeGroupElementArray("130100"));
assert.equal(kit.Sigma.decodeByteArray(kit.Sigma.encodeByteArray("ab")), "ab");
const foreignBytes = vm.runInNewContext("Uint8Array.of(0xab, 0xcd)");
assert.equal(kit.Sigma.encodeByteArray(foreignBytes), kit.Sigma.encodeByteArray("abcd"));
assert.equal(kit.Sigma.encodeByteArrayColl([foreignBytes]), kit.Sigma.encodeByteArrayColl(["abcd"]));
assert.throws(() => kit.fromHex("0z"));
// A box holds what a node reads: an amount is a positive Int64, a height a non-negative Int32, and at most 255 tokens.
const box = { value: 1, ergoTreeHex: "00", creationHeight: 0 };
const maxLong = (1n << 63n) - 1n;
const maxHeight = 2147483647;
const tokens = (count, amount = 1) => Array.from({ length: count }, (_, i) => ({ tokenId: pq.toHex(pq.blake2b256(`token ${i}`)), amount }));
for (const valid of [{}, { value: maxLong }, { creationHeight: maxHeight }, { assets: tokens(255) }, { assets: tokens(1, maxLong) }]) {
  assert.ok(sdk.serializeBoxCandidateBytesWithoutRef({ ...box, ...valid }).length > 0);
}
for (const [reason, ...invalid] of [
  [/Invalid box value/, { value: 0 }, { value: -1 }, { value: maxLong + 1n }],
  [/Invalid box creation height/, { creationHeight: -1 }, { creationHeight: 1.5 }, { creationHeight: maxHeight + 1 }, { creationHeight: "1" }],
  [/Too many assets/, { assets: tokens(256) }, { assets: { length: 0 } }],
  [/TokenId must be 32 bytes/, { assets: [{ tokenId: "ab", amount: 1 }] }],
  [/Invalid asset amount/, { assets: tokens(1, 0) }, { assets: tokens(1, maxLong + 1n) }],
  [/dense from R4/, { additionalRegisters: { R5: "0400" } }],
]) for (const change of invalid) assert.throws(() => sdk.serializeBoxCandidateBytesWithoutRef({ ...box, ...change }), reason);

// A script is refused if it is not well formed. A public key is told from another script, which only a node can read.
const point = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const byte = (n) => n.toString(16).padStart(2, "0");
const isP2pk = (hex) => sdk.assertErgoTree(hex, "script");
const anyHeader = Array.from({ length: 256 }, (_, header) => header);
// the size if the header announces one, no constants if it announces a list of them, and sigmaProp(true)
const withHeader = (header) => byte(header) + (header & 0x08 ? (header & 0x10 ? "03" : "02") : "") + (header & 0x10 ? "00" : "") + "08d3";
for (const header of anyHeader) {
  if ([0x00, 0x08, 0x09, 0x0a, 0x0b, 0x10, 0x18, 0x19, 0x1a, 0x1b].includes(header)) assert.equal(isP2pk(withHeader(header)), false);
  else assert.throws(() => isP2pk(withHeader(header)), new RegExp(`script is not a valid script: 0x${byte(header)} is not the header of a script of version 0 to 3`));
}
for (const hex of [`0008cd${point}`, `0823${`08cd${point}`}`, `0b2308cd${point}`]) assert.equal(isP2pk(hex), true);
for (const hex of ["0b8001" + "00".repeat(128), "0b808001" + "00".repeat(16384), "10010101d17300", sdk.MINER_FEE_ERGO_TREE_HEX]) assert.equal(isP2pk(hex), false);
// Only a node can tell whether it takes a constant which this library does not read: a type, a point, or a number.
for (const constants of [`08cd${point}`, "0109", `0107${"00".repeat(33)}`, "0108d3", "0104" + "ff".repeat(11), "0104" + "80".repeat(10) + "00"]) assert.equal(isP2pk(`10${constants}`), false);
for (const [reason, ...invalid] of [
  [/script is not a valid script: it is missing/, undefined, null, "", ["00d3"], 7],
  [/its size is not the length of its bytes/, "08", "0802", "080108d3", "080308d3", "08820008d3", "0b80" + "01".repeat(127)],
  [/it has no expression/, "00", "0800", "0b00", "1000", "10010400", "100104" + "80".repeat(9) + "00", "180100", "190100", "1a0100", "1b0100"],
  [/its constants are not complete/, "10", "1800", "1001", "100101", "10020101", "10010e02ab", "1080", "1b0101", `100107${point.slice(2)}`, "10011aff"],
  [/it does not hold exactly one public key/, "0008cd", `0008cd${point}00`, `0008cd${point.slice(2)}`, `0b2408cd${point}00`, `0008cd${"00".repeat(33)}`, `0008cd02${"ff".repeat(32)}`],
  [/hex/i, "0", "00zz", "0x00d3"],
]) for (const hex of invalid) assert.throws(() => isP2pk(hex), reason);
const kitBox = { value: "3000000", assets: [], additionalRegisters: {
  R5: kit.Sigma.encodeGroupElementArray([]), R6: kit.Sigma.encodeByteArray("00"),
  R7: kit.Sigma.encodeLongArray([1, 2, 10, 4]) } };
for (const fee of [-1, 1, 2100000]) assert.throws(() => kit.buildEip12SocialFinalizeTx({
  walletBox: kitBox, feeNanoErg: fee, creationHeight: 5 }));
assert.throws(() => kit.buildEip12SocialFinalizeTx({
  walletBox: { ...kitBox, value: "1500000" }, feeNanoErg: 1000000, creationHeight: 5 }));
assert.equal(kit.buildEip12SocialFinalizeTx({ walletBox: kitBox, feeNanoErg: 0, creationHeight: 5 }).outputs.length, 1);
const addressBody = Uint8Array.from([0x12, ...new Uint8Array(24)]);
assert.throws(() => kit.decodeAddress(kit.base58Encode(kit.concatBytes(addressBody, kit.blake2b256(addressBody).slice(0, 4)))));
const originalFetch = globalThis.fetch;
let sent = 0;
const txId = "ab".repeat(32);
let network = "mainnet";
let responseId = txId;
globalThis.fetch = async (url, opts) => {
  if (url.endsWith("/info")) return { ok: true, json: async () => ({ network, fullHeight: 99 }) };
  if (opts.method === "POST") { sent++; return { ok: true, json: async () => responseId }; }
  throw new Error("No explorer route on fixture node");
};
try {
  const endpoint = "https://node.invalid";
  await assert.rejects(kit.submitSignedTx({}, endpoint), /testnet/);
  assert.equal(sent, 0);
  network = "testnet";
  assert.equal((await kit.submitSignedTx({}, endpoint)).txId, txId);
  responseId = txId + "?";
  await assert.rejects(kit.submitSignedTx({}, endpoint), /transaction ID/);
  assert.equal(sent, 2);
} finally { globalThis.fetch = originalFetch; }

const html = fs.readFileSync(new URL("../docs/index.html", import.meta.url), "utf8");
const inline = [...html.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)].map(m => m[1]).join("\n");
new vm.Script(inline);
assert.ok(!inline.includes(".innerHTML") && !inline.includes("Math.random"));
const amount = { value: "9007199.254740993" };
const helpers = vm.createContext({ document: { getElementById: () => amount } });
vm.runInContext(inline.slice(inline.indexOf("function nanoErg("), inline.indexOf("function buildPersonalRegisters(")), helpers);
assert.equal(helpers.nanoErg("amount"), 9007199254740993n);
amount.value = "0.0000000001";
assert.throws(() => helpers.nanoErg("amount"));
const fields = new Map();
const nodeText = (item) => (typeof item === "string" ? item : item && item.text ? item.text : "");
const docListeners = new Map();
const documentStub = {
  addEventListener(ev, fn) { if (!docListeners.has(ev)) docListeners.set(ev, []); docListeners.get(ev).push(fn); },
  getElementById(id) {
    if (!fields.has(id)) {
      fields.set(id, {
        id, value: "", style: {}, textContent: "", listeners: new Map(),
        addEventListener(ev, fn) { if (!this.listeners.has(ev)) this.listeners.set(ev, []); this.listeners.get(ev).push(fn); },
        dispatch(ev) {
          for (const fn of this.listeners.get(ev) || []) fn({ target: this });
          for (const fn of docListeners.get(ev) || []) fn({ target: this });
        },
        replaceChildren(...kids) { this.textContent = kids.map(nodeText).join(""); }
      });
    }
    return fields.get(id);
  },
  createElement: () => ({ click() {} })
};
const demoCalls = [];
const ui = vm.createContext({
  document: documentStub, performance, PQ: pq, TN_KIT: {}, TX_FIXTURES: { [fixture.tierName]: fixture },
  URL: { createObjectURL: () => "blob:test", revokeObjectURL() {} },
  Blob: class { constructor(parts) { this.parts = parts; } },
  element: (_tag, _cls, _style, ...kids) => ({ text: kids.map(nodeText).join("") }),
  window: { crypto: globalThis.crypto, ErgoPqTxSdk: {
    encodeP2SAddress: sdk.encodeP2SAddress, deriveStubVault: sdk.deriveStubVault,
    verifyStubDescriptor: sdk.verifyStubDescriptor, VAULT_TEMPLATES: sdk.VAULT_TEMPLATES,
    patchTemplateErgoTree: sdk.patchTemplateErgoTree,
    buildAndSignHashVaultTx(input) {
      demoCalls.push(input);
      return { outsDigestHex: "00", tx: {} };
    }
  } },
  buildBrowserTx() {}, renderLiveInspector() {},
  getSelectedProfile: () => ({ id: "hash", label: "Hash", kind: "hash", bytes: 1500, maxLeaves: 2 ** fixture.treeDepth, tierName: fixture.tierName, treeDepth: fixture.treeDepth }),
  patchL1ErgoTreeForNft: () => fixture.vaultErgoTreeHex, buildPersonalRegisters: () => ({}),
  formRevision: 0, lastPersonalSignedTx: {}, lastPersonalIsPreview: false, qvWalletCtx: null, qvActiveApi: "https://node.invalid",
  importedVaultErgoTreeHex: "tree", importedVerifierAstHex: "ast",
  sessionHighWaterNextLeaf: new Map(), sessionLeafField: new Map(), rescuedSeedNftPairs: new Map(), verifiedImports: new Map()
});
for (const name of ["explorerLink", "randomHex32", "buildFixtureTx", "normalizeHex32Field", "seedNftKey",
    "sessionLeafMark", "rememberLeafField", "currentSeedNftKey", "restoreImportedScript", "activeRescueInfo", "isRescueLocked",
    "updatePersonalSummary", "assertNotRescueMode", "invalidatePersonalTx",
    "connectQvNautilus", "mintPersonalPqVault", "nanoErg", "syncQvTestnet", "parseStrictHeightField", "parseStrictLeafField",
    "buildPersonalZeroSchnorrSpend", "buildPersonalRentTopUp", "exportEncryptedKeystore", "handleKeystoreImport",
    "broadcastPersonalZeroSchnorrTx", "exportAndVerifyStubDescriptor"]) {
  const source = inline.match(new RegExp("^    (?:async )?function " + name + "\\([^]*?^    }", "m"));
  assert.ok(source, name);
  vm.runInContext(source[0], ui);
}
// Wire the real document-level personal-tx invalidation and personal form/keystore listeners from docs/index.html.
const docListenerBlock = inline.match(/const PERSONAL_TX_FIELD_IDS = new Set\([\s\S]*?document\.addEventListener\("change", onPersonalFieldChange, true\);/);
assert.ok(docListenerBlock, "document-level personal-tx listeners");
vm.runInContext(docListenerBlock[0], ui);
const listenerBlock = inline.match(/document\.getElementById\("qvGenSeedBtn"\)\.addEventListener\([\s\S]*?document\.getElementById\("qvPersonalNft"\)\.addEventListener\([^\n]+\);/);
assert.ok(listenerBlock, "personal form listeners");
vm.runInContext(listenerBlock[0], ui);
const ksListenerBlock = inline.match(/document\.getElementById\("qvImportKsFile"\)\.addEventListener\([\s\S]*?document\.getElementById\("qvRescueKsFile"\)\.addEventListener\([\s\S]*?\r?\n    \}\);/);
assert.ok(ksListenerBlock, "keystore file listeners");
vm.runInContext(ksListenerBlock[0], ui);
for (const [kind, id] of [["transactions", txId], ["addresses", "abc"]]) {
  assert.ok(ui.explorerLink(kind, id, false, "link").href.endsWith("/" + kind + "/" + id));
}
assert.throws(() => ui.explorerLink("blocks", txId, false, "link"), /link kind/);
documentStub.getElementById("txTier").value = fixture.tierName;
documentStub.getElementById("txHeight").value = "1900001";
await ui.buildFixtureTx();
documentStub.getElementById("txAmountErg").value = "35";
await ui.buildFixtureTx();
assert.notEqual(demoCalls[0].masterSeedHex, demoCalls[1].masterSeedHex);
for (const input of demoCalls) {
  assert.match(input.masterSeedHex, /^[0-9a-f]{64}$/);
  for (const key of ["vaultNftHex", "vaultErgoTreeHex", "verifierAstHex"]) assert.equal(input[key], fixture[key]);
}
ui.TN_KIT.fetchBestNetworkState = async () => ({ height: 900000 });
ui.TN_KIT.encodeP2S = () => "abc";
ui.TX_FIXTURES = { "L1-128": fixture, "L5-256": fixture };
ui.LIVE_PQ_BLOCK670037 = { nftId: fixture.vaultNftHex };
ui.TN_KIT.fetchUnspentByTokenId = ui.TN_KIT.fetchUnspentBoxes = async () => ({ items: [], total: 0 });
ui.renderQvP2S = () => {};
await ui.syncQvTestnet();
assert.equal(documentStub.getElementById("txHeight").value, "900000");
assert.equal(ui.lastPersonalSignedTx, null);
assert.equal(ui.importedVerifierAstHex, "ast");
const wallet = { changeAddress: "abc", height: 900001, balanceNano: 0, utxos: [{ boxId: fixture.vaultNftHex }] };
ui.TN_KIT.connectNautilus = async () => wallet;
ui.lastPersonalSignedTx = {};
await ui.connectQvNautilus();
assert.equal(documentStub.getElementById("qvPersonalNft").value, fixture.vaultNftHex);
assert.equal(ui.lastPersonalSignedTx, null);
assert.equal(ui.importedVaultErgoTreeHex, null);
assert.equal(ui.importedVerifierAstHex, null);
documentStub.getElementById("qvPersonalSeed").value = fixture.masterSeedHex;
documentStub.getElementById("qvPersonalLockErg").value = "1";
const mintId = "cd".repeat(32);
ui.TN_KIT.buildEip12LockTx = () => ({ inputs: [{ boxId: mintId }], outputs: [{}] });
ui.lastPersonalSignedTx = {};
ui.importedVerifierAstHex = "ast";
const mintRevision = ui.formRevision;
documentStub.getElementById("qvPersonalLeafIdx").value = "1";
await ui.mintPersonalPqVault(false);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "0");
assert.equal(documentStub.getElementById("qvPersonalNft").value, mintId);
assert.equal(ui.formRevision, mintRevision + 2);
assert.equal(ui.lastPersonalSignedTx, null);
assert.equal(ui.importedVerifierAstHex, null);
// Every form builds with the heights as typed, or builds and signs nothing.
const setFields = (values) => { for (const [id, value] of Object.entries(values)) documentStub.getElementById(id).value = value; };
const formCalls = [];
const recordCall = (input) => { formCalls.push(input); return { outsDigestHex: "00", tx: {} }; };
Object.assign(ui.window.ErgoPqTxSdk, { buildAndSignHashVaultTx: recordCall, buildSoloRentRefreshTx: recordCall });
ui.TN_KIT.buildEip12LockTx = (input) => { formCalls.push(input); return { inputs: [{ boxId: mintId }], outputs: [{}] }; };
ui.TN_KIT.decodeAddress = () => ({ ergoTreeHex: fixture.recipientErgoTreeHex });
ui.resolvePersonalVerifierAstHex = () => fixture.verifierAstHex;
ui.sessionHighWaterNextLeaf = new Map();
const hashProfile = ui.getSelectedProfile();
ui.getSelectedProfile = () => ({ ...hashProfile, maxLeaves: 2 ** fixture.treeDepth });
setFields({ qvPersonalVaultBoxId: mintId, qvRecipientAddr: "abc", qvPersonalSpendErg: "0.5" });
const typedHeights = { txHeight: "900005", qvPersonalCreationHeight: "900001" };
for (const [form, ids] of Object.entries({
  buildFixtureTx: ["txHeight"], mintPersonalPqVault: ["txHeight"],
  buildPersonalZeroSchnorrSpend: ["txHeight", "qvPersonalCreationHeight"], buildPersonalRentTopUp: ["txHeight", "qvPersonalCreationHeight"]
})) {
  formCalls.length = 0;
  ui.sessionHighWaterNextLeaf.clear();
  setFields({ ...typedHeights, qvPersonalLeafIdx: "0" });
  await ui[form](false);
  assert.equal(formCalls.length, 1, form);
  assert.equal(formCalls[0].height ?? formCalls[0].creationHeight, 900005, form);
  if (ids.length === 2) assert.equal(formCalls[0].inputCreationHeight, 900001, form);
  ui.sessionHighWaterNextLeaf.clear();
  for (const id of ids) {
    for (const typed of ["", "abc", "900001x", "9e5", "900,001", "900001.5", "-1", "0900001"]) {
      setFields({ ...typedHeights, qvPersonalLeafIdx: "0", [id]: typed });
      let reason = "";
      documentStub.getElementById("qvPersonalStatus").textContent = "";
      try { await ui[form](false); reason = documentStub.getElementById("qvPersonalStatus").textContent; }
      catch (e) { reason = e.message; }
      const expectedReason = (id === "qvPersonalCreationHeight" && typed === "") ? /Creation Height/ : /must be a non-negative decimal integer/;
      assert.match(reason, expectedReason, `${form}: ${id} "${typed}"`);
      assert.equal(formCalls.length, 1, `${form}: ${id} "${typed}"`);
    }
  }
}
// Seed-Rescue Mode on docs/index.html recovers seed/NFT/leaf, renders no vault P2S, resists no-op/0x/case/Nautilus/profile
// edits on the rescued pair, and blocks minting, signing, refresh, broadcast, keystore export and stub descriptor export.
ui.window.ErgoPqTxSdk.decryptKeystoreV1 = async (_env, _pass, opts) => {
  if (!opts || !opts.allowUncheckedScript) throw new Error("Keystore has no vaultErgoTreeHex");
  ui.lastPersonalSignedTx = { builtWhileDecrypting: true };
  return {
    masterSeedHex: ` ${fixture.masterSeedHex.toUpperCase()} `, vaultNftHex: `0X${fixture.vaultNftHex.toUpperCase()}`,
    tierName: fixture.tierName, treeDepth: fixture.treeDepth,
    merkleRootHex: "aa".repeat(16), nextLeafIndex: 20, templateId: "HASH_L1_D4"
  };
};
await ui.handleKeystoreImport({ text: async () => "{}" });
assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /Keystore Import Error: Keystore has no vaultErgoTreeHex/);
assert.equal(ui.isRescueLocked(), false);
// Trigger Rescue Seed Only through the actual qvRescueKsFile change listener so { allowUncheckedScript: true } wiring is pinned.
const rescueInput = documentStub.getElementById("qvRescueKsFile");
rescueInput.files = [{ text: async () => "{}" }];
rescueInput.dispatch("change");
await new Promise((r) => setImmediate(r));
assert.equal(rescueInput.value, "");
assert.equal(ui.isRescueLocked(), true);
assert.equal(ui.lastPersonalSignedTx, null);
assert.equal(documentStub.getElementById("qvPersonalSeed").value.trim().toLowerCase(), fixture.masterSeedHex);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "20");
assert.match(documentStub.getElementById("qvPersonalSummary").textContent, /Seed-Rescue Mode \(Read-Only\)/);
assert.doesNotMatch(documentStub.getElementById("qvPersonalSummary").textContent, /Testnet .*P2S:/);
// No-op edits (trailing spaces, uppercase, 0x/0X prefixes on seed/NFT, profile switch, Nautilus connect) MUST stay locked.
for (const [seedVal, nftVal] of [
  [`${fixture.masterSeedHex} `, fixture.vaultNftHex],
  [fixture.masterSeedHex.toUpperCase(), `${fixture.vaultNftHex} `],
  [`0x${fixture.masterSeedHex}`, fixture.vaultNftHex],
  [fixture.masterSeedHex, ` 0X${fixture.vaultNftHex.toUpperCase()} `],
  [`0x${fixture.masterSeedHex}`, `0x${fixture.vaultNftHex}`]
]) {
  documentStub.getElementById("qvPersonalSeed").value = seedVal;
  documentStub.getElementById("qvPersonalSeed").dispatch("input");
  documentStub.getElementById("qvPersonalNft").value = nftVal;
  documentStub.getElementById("qvPersonalNft").dispatch("input");
  assert.equal(ui.isRescueLocked(), true, `expected rescue lock for (${seedVal}, ${nftVal})`);
  assert.match(documentStub.getElementById("qvPersonalSummary").textContent, /Seed-Rescue Mode \(Read-Only\)/);
}
documentStub.getElementById("qvPersonalSeed").value = fixture.masterSeedHex;
documentStub.getElementById("qvPersonalNft").value = fixture.vaultNftHex;
documentStub.getElementById("qvPersonalProfile").dispatch("change");
assert.equal(ui.isRescueLocked(), true);
ui.TN_KIT.connectNautilus = async () => ({ changeAddress: "abc", height: 900002, balanceNano: 0, utxos: [{ boxId: "ff".repeat(32) }] });
await ui.connectQvNautilus();
assert.equal(ui.isRescueLocked(), true);
assert.equal(documentStub.getElementById("qvPersonalNft").value.toLowerCase(), fixture.vaultNftHex);
formCalls.length = 0;
let submitCalls = 0;
ui.TN_KIT.submitSignedTx = async () => { submitCalls++; return { txId }; };
ui.lastPersonalSignedTx = { injected: true };
setFields({ txHeight: "900005", qvPersonalCreationHeight: "900001", qvPersonalLeafIdx: "0" });
for (const [fn, expected] of [
  ["buildPersonalZeroSchnorrSpend", /Refusing to sign a spend in Seed-Rescue Mode/],
  ["buildPersonalRentTopUp", /Refusing to build a storage-rent refresh in Seed-Rescue Mode/],
  ["exportEncryptedKeystore", /Refusing to export a keystore in Seed-Rescue Mode/],
  ["exportAndVerifyStubDescriptor", /Refusing to export a stub descriptor in Seed-Rescue Mode/],
  ["mintPersonalPqVault", /Refusing to mint or export a lock transaction in Seed-Rescue Mode/],
  ["broadcastPersonalZeroSchnorrTx", /Refusing to broadcast a transaction in Seed-Rescue Mode/]
]) {
  await ui[fn](false);
  assert.match(documentStub.getElementById("qvPersonalStatus").textContent, expected);
}
assert.equal(formCalls.length, 0);
assert.equal(submitCalls, 0);
// Pasting a different seed (keeping rescued NFT) unlocks, and pasting the rescued seed back re-locks immediately.
documentStub.getElementById("qvPersonalSeed").value = "cc".repeat(32);
documentStub.getElementById("qvPersonalSeed").dispatch("input");
assert.equal(ui.isRescueLocked(), false);
documentStub.getElementById("qvPersonalSeed").value = fixture.masterSeedHex;
documentStub.getElementById("qvPersonalSeed").dispatch("input");
assert.equal(ui.isRescueLocked(), true);
documentStub.getElementById("qvPersonalNft").value = "ee".repeat(32);
documentStub.getElementById("qvPersonalNft").dispatch("input");
assert.equal(ui.isRescueLocked(), false);
ui.qvWalletCtx = { changeAddress: "abc", height: 900002, balanceNano: 0, utxos: [{ boxId: fixture.vaultNftHex }] };
await ui.mintPersonalPqVault(false);
assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /Refusing to mint or export a lock transaction in Seed-Rescue Mode/);
assert.equal(formCalls.length, 0);
assert.equal(documentStub.getElementById("qvPersonalNft").value, "ee".repeat(32));
// Pasting the rescued NFT back re-locks immediately.
documentStub.getElementById("qvPersonalNft").value = fixture.vaultNftHex;
documentStub.getElementById("qvPersonalNft").dispatch("input");
assert.equal(ui.isRescueLocked(), true);
// Clicking Regenerate generates a new seed, replaces a stale rescued NFT with the connected wallet's UTXO boxId, resets leaf to 0 and exits Seed-Rescue Mode.
ui.qvWalletCtx = { changeAddress: "abc", height: 900002, balanceNano: 0, utxos: [{ boxId: "ff".repeat(32) }] };
documentStub.getElementById("qvPersonalLeafIdx").value = "20";
documentStub.getElementById("qvGenSeedBtn").dispatch("click");
assert.equal(ui.isRescueLocked(), false);
assert.equal(documentStub.getElementById("qvPersonalNft").value, "ff".repeat(32));
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "0");
// Signing leaf 0 with 0x-prefixed NFT advances sessionHighWaterNextLeaf under the normalized (seed, nft) key so exporting
// without/with 0x cannot regress nextLeafIndex, while a different seed with the same NFT starts at mark 0.
ui.sessionHighWaterNextLeaf.clear();
ui.sessionLeafField.clear();
setFields({ qvPersonalSeed: fixture.masterSeedHex, qvPersonalNft: `0x${"dd".repeat(32)}`, qvPersonalLeafIdx: "0", qvPersonalVaultBoxId: mintId, qvRecipientAddr: "abc", qvPersonalSpendErg: "0.5", txHeight: "900005", qvPersonalCreationHeight: "900001" });
await ui.buildPersonalZeroSchnorrSpend();
const ddSessionKey = ui.seedNftKey(fixture.masterSeedHex, "dd".repeat(32));
assert.equal(ui.sessionHighWaterNextLeaf.get(ddSessionKey), 1);
assert.equal(ui.sessionLeafMark("cc".repeat(32), "dd".repeat(32)), 0);
// Broadcast never silently signs a new leaf when lastPersonalSignedTx is null, while editing non-tx fields
// (#qvKeystorePass, #qvApiUrl) and exporting a keystore after signing preserves lastPersonalSignedTx for Broadcast,
// and editing a real tx field (#qvPersonalSpendErg) still invalidates lastPersonalSignedTx.
let exportedLeafIdx = null;
ui.window.ErgoPqTxSdk.encryptKeystoreV1 = async (payload) => { exportedLeafIdx = payload.nextLeafIndex; return { merkleRootHex: "aa".repeat(16) }; };
assert.ok(ui.lastPersonalSignedTx);
documentStub.getElementById("qvKeystorePass").value = "fixture-passphrase";
documentStub.getElementById("qvKeystorePass").dispatch("input");
documentStub.getElementById("qvKeystorePass").dispatch("change");
documentStub.getElementById("qvApiUrl").value = "http://127.0.0.1:9052";
documentStub.getElementById("qvApiUrl").dispatch("input");
documentStub.getElementById("qvApiUrl").dispatch("change");
assert.ok(ui.lastPersonalSignedTx, "editing passphrase or API URL must not clear lastPersonalSignedTx");
setFields({ qvPersonalNft: "dd".repeat(32), qvPersonalLeafIdx: "0" });
await ui.exportEncryptedKeystore();
assert.equal(exportedLeafIdx, 1);
submitCalls = 0;
await ui.broadcastPersonalZeroSchnorrTx();
assert.equal(submitCalls, 1);
documentStub.getElementById("qvPersonalSpendErg").value = "0.4";
documentStub.getElementById("qvPersonalSpendErg").dispatch("input");
assert.equal(ui.lastPersonalSignedTx, null, "editing a tx field must invalidate lastPersonalSignedTx");
formCalls.length = 0;
await ui.broadcastPersonalZeroSchnorrTx();
assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /No signed personal transaction ready to broadcast/);
assert.equal(formCalls.length, 0);
assert.equal(submitCalls, 1);
exportedLeafIdx = null;
setFields({ qvPersonalNft: `0x${"dd".repeat(32)}`, qvPersonalLeafIdx: "0", qvKeystorePass: "fixture-passphrase" });
await ui.exportEncryptedKeystore();
assert.equal(exportedLeafIdx, 1);
// Typed leaf index on an unimported vault is remembered across direct NFT switches, minting another vault, and returning.
const manualNft = "99".repeat(32);
setFields({ qvPersonalSeed: fixture.masterSeedHex, qvPersonalNft: manualNft, qvPersonalLeafIdx: "3" });
documentStub.getElementById("qvPersonalLeafIdx").dispatch("input");
documentStub.getElementById("qvPersonalNft").value = "77".repeat(32);
documentStub.getElementById("qvPersonalNft").dispatch("input");
documentStub.getElementById("qvPersonalLeafIdx").value = "0";
documentStub.getElementById("qvPersonalNft").value = manualNft;
documentStub.getElementById("qvPersonalNft").dispatch("input");
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "3");
const secondFreshMint = "88".repeat(32);
ui.TN_KIT.buildEip12LockTx = () => ({ inputs: [{ boxId: secondFreshMint }], outputs: [{}] });
ui.qvWalletCtx = { changeAddress: "abc", height: 900002, balanceNano: 0, utxos: [{ boxId: secondFreshMint }] };
await ui.mintPersonalPqVault(false);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "0");
documentStub.getElementById("qvPersonalNft").value = manualNft;
documentStub.getElementById("qvPersonalNft").dispatch("input");
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "3");
// Importing a strictly verified keystore clears Seed-Rescue Mode for that pair, records its normalized session HWM across
// all profiles/depths/tiers for that (seed, nft), preserves higher reconciled leaf fields, survives no-op/paste-back/profile
// edits via verifiedImports, prevents leaf reuse after minting another vault or switching depth/tier, and refuses misleading
// template descriptor export.
const template = sdk.deriveStubVault("STUB_HASH_L5_D4", fixture.vaultNftHex);
const customStubVerifier = template.verifierAstHex.replace(/..$/, (b) => (b === "00" ? "01" : "00"));
const customStubTree = template.stubErgoTreeHex.replace(template.verifierHashHex, pq.toHex(pq.blake2b256(pq.fromHex(customStubVerifier))));
ui.getSelectedProfile = () => sdk.VAULT_TEMPLATES.STUB_HASH_L5_D4;
let mockImportLeaf = 1;
ui.window.ErgoPqTxSdk.decryptKeystoreV1 = async () => ({
  masterSeedHex: fixture.masterSeedHex, vaultNftHex: `0X${fixture.vaultNftHex.toUpperCase()}`,
  tierName: "L5-256", treeDepth: 4, merkleRootHex: "aa".repeat(32), nextLeafIndex: mockImportLeaf,
  templateId: "STUB_HASH_L5_D4", vaultErgoTreeHex: customStubTree, verifierAstHex: customStubVerifier
});
await ui.handleKeystoreImport({ text: async () => "{}" });
assert.equal(ui.isRescueLocked(), false);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "1");
// Re-importing an older stale backup (nextLeafIndex=0) preserves the higher session HWM (1) in both map and form field.
mockImportLeaf = 0;
await ui.handleKeystoreImport({ text: async () => "{}" });
assert.equal(ui.sessionLeafMark(fixture.masterSeedHex, fixture.vaultNftHex), 1);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "1");
mockImportLeaf = 1;
// Raising the leaf field manually to on-chain 3 (above mark 1) is preserved across minting another vault and returning.
documentStub.getElementById("qvPersonalLeafIdx").value = "3";
documentStub.getElementById("qvPersonalLeafIdx").dispatch("input");
const freshMintId = "bb".repeat(32);
ui.TN_KIT.buildEip12LockTx = () => ({ inputs: [{ boxId: freshMintId }], outputs: [{}] });
ui.qvWalletCtx = { changeAddress: "abc", height: 900002, balanceNano: 0, utxos: [{ boxId: freshMintId }] };
await ui.mintPersonalPqVault(false);
assert.equal(documentStub.getElementById("qvPersonalNft").value, freshMintId);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "0");
// Return to restored vault X via NFT edit: leaf index rises back to reconciled 3 (not lowered to mark 1), and forcing leaf 0 refuses to sign.
documentStub.getElementById("qvPersonalNft").value = fixture.vaultNftHex;
documentStub.getElementById("qvPersonalNft").dispatch("input");
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "3");
assert.equal(ui.importedVaultErgoTreeHex, customStubTree);
assert.equal(ui.importedVerifierAstHex, customStubVerifier);
formCalls.length = 0;
documentStub.getElementById("qvPersonalLeafIdx").value = "0";
await ui.buildPersonalZeroSchnorrSpend();
assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /STOP-on-rollback: leafIndex 0 is below session high-water mark 1/);
assert.equal(formCalls.length, 0);
// Even if a user types 0 into the leaf field (recording kept="0"), restoreImportedScript still raises the field back to mark 1.
documentStub.getElementById("qvPersonalLeafIdx").dispatch("input");
documentStub.getElementById("qvPersonalProfile").dispatch("change");
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "1");
// Restore reconciled leaf 3 before testing cross-depth / cross-tier retention.
documentStub.getElementById("qvPersonalLeafIdx").value = "3";
documentStub.getElementById("qvPersonalLeafIdx").dispatch("input");
// Switching to a different depth (STUB_HASH_L5_D6) or tier (HASH_L1_D4) STILL enforces the session HWM for (seed, nft)
// because deriveLeafSecrets is independent of treeDepth and L1-128 truncates L5-256 leaf secrets.
for (const otherProf of [sdk.VAULT_TEMPLATES.STUB_HASH_L5_D6, sdk.VAULT_TEMPLATES.HASH_L1_D4]) {
  ui.getSelectedProfile = () => otherProf;
  documentStub.getElementById("qvPersonalLeafIdx").value = "0";
  documentStub.getElementById("qvPersonalProfile").dispatch("change");
  assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "3", otherProf.id);
  documentStub.getElementById("qvPersonalLeafIdx").value = "0";
  await ui.buildPersonalZeroSchnorrSpend();
  assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /STOP-on-rollback: leafIndex 0 is below session high-water mark 1/, otherProf.id);
  assert.equal(formCalls.length, 0, otherProf.id);
}
ui.getSelectedProfile = () => sdk.VAULT_TEMPLATES.STUB_HASH_L5_D4;
documentStub.getElementById("qvPersonalProfile").dispatch("change");
// Connecting Nautilus when unlocked remembers the outgoing vault's leaf field and restores a known incoming vault's script and mark.
documentStub.getElementById("qvPersonalNft").value = manualNft;
documentStub.getElementById("qvPersonalNft").dispatch("input");
documentStub.getElementById("qvPersonalLeafIdx").value = "5";
ui.TN_KIT.connectNautilus = async () => ({ changeAddress: "abc", height: 900003, balanceNano: 0, utxos: [{ boxId: fixture.vaultNftHex }] });
await ui.connectQvNautilus();
assert.equal(ui.sessionLeafField.get(ui.seedNftKey(fixture.masterSeedHex, manualNft)), "5");
assert.equal(ui.importedVaultErgoTreeHex, customStubTree);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "3");
// Minting again with the restored vault's own boxId keeps mark 1 instead of resetting to 0.
ui.TN_KIT.buildEip12LockTx = () => ({ inputs: [{ boxId: fixture.vaultNftHex }], outputs: [{}] });
ui.qvWalletCtx = { changeAddress: "abc", height: 900002, balanceNano: 0, utxos: [{ boxId: fixture.vaultNftHex }] };
await ui.mintPersonalPqVault(false);
assert.equal(documentStub.getElementById("qvPersonalLeafIdx").value, "1");
// No-op seed/NFT edits and profile round-trips preserve or drop verifiedImports accurately.
documentStub.getElementById("qvPersonalSeed").value = `${fixture.masterSeedHex} `;
documentStub.getElementById("qvPersonalSeed").dispatch("input");
assert.equal(ui.importedVaultErgoTreeHex, customStubTree);
assert.equal(ui.importedVerifierAstHex, customStubVerifier);
documentStub.getElementById("qvPersonalSeed").value = fixture.masterSeedHex;
documentStub.getElementById("qvPersonalSeed").dispatch("input");
for (const nftVal of [`${fixture.vaultNftHex} `, `0x${fixture.vaultNftHex}`, fixture.vaultNftHex]) {
  documentStub.getElementById("qvPersonalNft").value = nftVal;
  documentStub.getElementById("qvPersonalNft").dispatch("input");
  assert.equal(ui.importedVaultErgoTreeHex, customStubTree);
  assert.equal(ui.importedVerifierAstHex, customStubVerifier);
}
ui.getSelectedProfile = () => sdk.VAULT_TEMPLATES.STUB_HASH_L5_D6;
documentStub.getElementById("qvPersonalProfile").dispatch("change");
assert.equal(ui.importedVaultErgoTreeHex, null);
assert.equal(ui.importedVerifierAstHex, null);
ui.getSelectedProfile = () => sdk.VAULT_TEMPLATES.STUB_HASH_L5_D4;
documentStub.getElementById("qvPersonalProfile").dispatch("change");
assert.equal(ui.importedVaultErgoTreeHex, customStubTree);
assert.equal(ui.importedVerifierAstHex, customStubVerifier);
assert.ok(documentStub.getElementById("qvPersonalSummary").textContent.includes(sdk.encodeP2SAddress(customStubTree, "testnet")));
// Rescue-importing the same pair clears its cached verifiedImports entry.
const savedPairKey = ui.seedNftKey(fixture.masterSeedHex, fixture.vaultNftHex);
assert.equal(ui.verifiedImports.has(savedPairKey), true);
await ui.handleKeystoreImport({ text: async () => "{}" }, { allowUncheckedScript: true });
assert.equal(ui.verifiedImports.has(savedPairKey), false);
assert.equal(ui.isRescueLocked(), true);
// Re-import strictly so subsequent descriptor assertions run outside Seed-Rescue Mode.
await ui.handleKeystoreImport({ text: async () => "{}" });
assert.equal(ui.isRescueLocked(), false);
documentStub.getElementById("qvPersonalNft").value = fixture.vaultNftHex;
ui.updatePersonalSummary();
assert.ok(!documentStub.getElementById("qvPersonalSummary").textContent.includes(template.testnetP2s));
ui.exportAndVerifyStubDescriptor();
assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /Imported custom stub script does not match compiled template/);
// A mislabeled STUB_HASH_* keystore carrying an inline non-stub script (no verifierAstHex) renders its real inline P2S and byte length.
const customInlineTree = `00aa${fixture.vaultNftHex}`;
ui.importedVaultErgoTreeHex = customInlineTree;
ui.importedVerifierAstHex = null;
ui.updatePersonalSummary();
const mislabeledSummary = documentStub.getElementById("qvPersonalSummary").textContent;
assert.ok(mislabeledSummary.includes(`(${customInlineTree.length / 2} B Sigma v6)`));
assert.ok(mislabeledSummary.includes(sdk.encodeP2SAddress(customInlineTree, "testnet").slice(0, 56)));
assert.ok(!mislabeledSummary.includes(template.testnetP2s));
// A genuine compiled template stub exports its verified descriptor cleanly.
ui.importedVaultErgoTreeHex = template.stubErgoTreeHex;
ui.importedVerifierAstHex = template.verifierAstHex;
ui.exportAndVerifyStubDescriptor();
assert.match(documentStub.getElementById("qvPersonalStatus").textContent, /Verified & exported STUB_HASH_L5_D4 Descriptor JSON/);
assert.equal(sdk.verifyStubDescriptor(template).ok, true);
assert.throws(() => sdk.verifyStubDescriptor({ ...template, vaultNftHex: "bb".repeat(32) }));
for (const field of ["templateId", "vaultNftHex", "verifierAstHex", "verifierHashHex", "stubErgoTreeHex"]) {
  assert.throws(() => sdk.verifyStubDescriptor({ ...template, [field]: [template[field]] }), new RegExp(`string: ${field}`));
}
for (const prefix of ["0x", "  "]) {
  assert.throws(() => sdk.verifyStubDescriptor({ ...template, vaultNftHex: prefix + template.vaultNftHex }), /mismatch: vaultNftHex/);
}
for (const field of ["mainnetP2s", "testnetP2s"]) {
  for (const value of ["", null, false, 0]) {
    assert.throws(() => sdk.verifyStubDescriptor({ ...template, [field]: value }), /P2S mismatch/);
  }
  assert.equal(sdk.verifyStubDescriptor({ ...template, [field]: undefined }).ok, true);
}
// Every refusal below comes with its reason, for an input in which nothing else is wrong.
const refuses = (reason, values, call) => { for (const value of values) assert.throws(() => call(value), reason); };
const rejects = async (reason, values, call) => { for (const value of values) await assert.rejects(async () => call(value), reason); };
const altered = (hex) => hex.slice(0, -1) + (hex.endsWith("0") ? "1" : "0");
refuses(/^Error: Invalid descriptor format/, [null, { ...template, format: "ergo-pq-stub-descriptor-v2" }], sdk.verifyStubDescriptor);
refuses(/^Error: Stub verifier AST or tree hash mismatch with compiled template$/, ["verifierAstHex", "stubErgoTreeHex"], (name) => sdk.verifyStubDescriptor({ ...template, [name]: altered(template[name]) }));
refuses(/^Error: Stub verifier AST hash mismatch/, [altered(template.verifierHashHex)], (verifierHashHex) => sdk.verifyStubDescriptor({ ...template, verifierHashHex }));
for (const name of ["templateVersion", "tierName", "treeDepth", "maxLeaves", "verifierVarId", "verifierAstByteLength", "stubErgoTreeByteLength", "stubErgoTreeHashHex"]) {
  refuses(new RegExp(`^Error: Stub descriptor mismatch: ${name}$`), [undefined], (value) => sdk.verifyStubDescriptor({ ...template, [name]: value }));
}
const inUpperCase = Object.fromEntries(["vaultNftHex", "verifierAstHex", "verifierHashHex", "stubErgoTreeHex"].map((name) => [name, template[name].toUpperCase()]));
assert.equal(sdk.verifyStubDescriptor({ ...template, ...inUpperCase }).ok, true);
refuses(/^Error: Template '\w+' is not a 64 B stub-hash template/, ["HASH_L5_D4", "DEPOSIT_BOX_L5", "other"], (id) => sdk.deriveStubVault(id, fixture.vaultNftHex));
refuses(/^Error: Unknown vault templateId: other$/, ["other"], (id) => sdk.patchTemplateErgoTree(id, fixture.vaultNftHex));
refuses(/^Error: Deposit templates pin 3 parameters/, ["DEPOSIT_BOX_L5"], (id) => sdk.patchTemplateErgoTree(id, fixture.vaultNftHex));
assert.equal(sdk.patchTemplateErgoTree("STUB_HASH_L5_D4", fixture.vaultNftHex), template.stubErgoTreeHex);
const notKeys = [point.slice(2), `${point}00`, `04${point.slice(2)}`];
refuses(/^Error: Compressed secp256k1 pubkey must be 33 bytes/, notKeys, (key) => sdk.encodeP2PKAddress(key));
refuses(/^Error: GroupElement must be a 33-byte compressed secp256k1 point/, [...notKeys, ...notKeys.map(pq.fromHex)], sdk.encodeGroupElementConst);
const pointAt = (x) => `02${x.toString(16).padStart(64, "0")}`;
const fieldSize = 2n ** 256n - 2n ** 32n - 977n;
assert.equal(pq.toHex(sdk.encodeGroupElementConst(pointAt(1n))), `07${pointAt(1n)}`);
refuses(/^Error: Invalid secp256k1 point$/, [pointAt(5n), pointAt(fieldSize + 1n)], sdk.encodeGroupElementConst); // off the curve, and x = 1 in another form
refuses(/^Error: ergoTreeHex must be non-empty$/, [""], (tree) => sdk.encodeP2SAddress(tree));
refuses(/^Error: Negative value passed to unsigned VLQ: -1$/, [-1, -1n], sdk.putULongVlq);

// The encrypted keystore
const passphrase = "fixture-passphrase";
const keyParams = { ...params, templateId: "HASH_L5_D4", treeDepth: 4, tierName: "L5-256", vaultErgoTreeHex: sdk.patchTemplateErgoTree("HASH_L5_D4", params.vaultNftHex) };
const encrypt = (changes, options) => sdk.encryptKeystoreV1({ ...keyParams, ...changes }, passphrase, options);
const ks = await encrypt({});
assert.equal(ks.kdf.iterations, 310000, "default browser keystore PBKDF2 iterations must match 310,000");
const opened = await sdk.decryptKeystoreV1(ks, passphrase);
assert.deepEqual([opened.masterSeedHex, opened.nextLeafIndex, opened.templateId], [params.masterSeedHex, 0, "HASH_L5_D4"]);
assert.equal((await sdk.decryptKeystoreV1(await encrypt({ nextLeafIndex: 16 }), passphrase)).nextLeafIndex, 16); // every leaf is used
assert.equal((await encrypt({ templateId: undefined }, { iterations: 2000000 })).templateId, "HASH_L5_D4");
await rejects(/^Error: PBKDF2 iterations must be >= 310,000 and <= 2,000,000/, [309999, 2000001], (iterations) => encrypt({}, { iterations }));
await rejects(/^Error: Passphrase must be at least 8 characters long\.$/, [undefined, null, "", "1234567"], (short) => sdk.encryptKeystoreV1(keyParams, short));
assert.equal((await sdk.encryptKeystoreV1(keyParams, "12345678")).format, "ergo-pq-keystore-v1");
await rejects(/^Error: treeDepth must be in 1\.\.16, got: (0|17)$/, [0, 17], (treeDepth) => encrypt({ treeDepth }));
await rejects(/^Error: Unsupported keystore templateId: /, ["DEPOSIT_BOX_L5", "other"], (templateId) => encrypt({ templateId }));
await rejects(/^Error: Keystore templateId \(.*\) does not match payload/, [{ treeDepth: 1 }, { treeDepth: 16 }, { tierName: "L1-128" }], encrypt);
await rejects(/^Error: No compiled browser template exists/, [5], (treeDepth) => encrypt({ templateId: undefined, vaultErgoTreeHex: undefined, treeDepth }));
await rejects(/^Error: nextLeafIndex \(17\) exceeds maxLeaves \(16\)/, [17], (nextLeafIndex) => encrypt({ nextLeafIndex }));
const decrypt = (changes) => sdk.decryptKeystoreV1({ ...ks, ...changes }, passphrase);
await rejects(/^Error: Unsupported keystore format/, [null, { ...ks, format: "ergo-pq-keystore-v2" }, { version: 1, cipher: "AES-256-GCM" }, { version: 2, cipher: "other" }], (envelope) => sdk.decryptKeystoreV1(envelope, passphrase));
await rejects(/^Error: Detected Scala CLI EncryptedXmssKeystore v2 envelope/, [{ version: 2, cipher: "AES-256-GCM" }], (envelope) => sdk.decryptKeystoreV1(envelope, passphrase));
await rejects(/^Error: Invalid keystore parameters$/, [...[{ name: "HKDF" }, { hash: "SHA-1" }, { saltHex: "00".repeat(15) }].map((change) => ({ kdf: { ...ks.kdf, ...change } })),
  ...[{ name: "AES-CBC" }, { ivHex: "00".repeat(16) }].map((change) => ({ cipher: { ...ks.cipher, ...change } }))], decrypt);
await rejects(/^Error: Unsupported keystore KDF iterations/, [99999, 2000001], (iterations) => decrypt({ kdf: { ...ks.kdf, iterations } }));
await rejects(/^Error: Keystore decryption failed/, [{ kdf: { ...ks.kdf, iterations: 100000 } }, { kdf: { ...ks.kdf, iterations: 2000000 } }, { templateVersion: "other" }, { tierName: "L1-128" }, { treeDepth: 6 },
  ...["vaultNftHex", "merkleRootHex", "vaultErgoTreeHashHex"].map((name) => ({ [name]: altered(ks[name]) }))], decrypt);
// what a keystore holds is checked too, also when it was encrypted with the right passphrase
const sealer = async (envelope) => {
  const { subtle } = globalThis.crypto;
  const content = await sdk.decryptKeystoreV1(envelope, passphrase);
  const secret = await subtle.importKey("raw", pq.utf8(passphrase), "PBKDF2", false, ["deriveKey"]);
  const kdf = { name: "PBKDF2", hash: "SHA-256", salt: pq.fromHex(envelope.kdf.saltHex), iterations: envelope.kdf.iterations };
  const key = await subtle.deriveKey(kdf, secret, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const { templateVersion, vaultNftHex, merkleRootHex, tierName, treeDepth } = envelope;
  return async (changes, options, hash = envelope.vaultErgoTreeHashHex) => {
    const vault = [vaultNftHex, merkleRootHex, tierName, treeDepth];
    const additionalData = pq.utf8(["ergo-pq-keystore-v1", ...(hash ? [templateVersion, ...vault, hash] : vault)].join(":"));
    const data = await subtle.encrypt({ name: "AES-GCM", iv: pq.fromHex(envelope.cipher.ivHex), additionalData }, key, pq.utf8(JSON.stringify({ ...content, ...changes })));
    return sdk.decryptKeystoreV1({ ...envelope, vaultErgoTreeHashHex: hash, cipher: { ...envelope.cipher, ciphertextHex: pq.toHex(new Uint8Array(data)) } }, passphrase, options);
  };
};
const holding = await sealer(ks);
assert.deepEqual(await holding({}), opened);
assert.equal((await holding({ vaultErgoTreeHex: ` ${opened.vaultErgoTreeHex} ` })).vaultErgoTreeHex, opened.vaultErgoTreeHex);
await rejects(/^Error: Invalid tier inside decrypted keystore\.$/, [{ tierName: "L9-512" }, { tierName: "constructor" }, { tierName: "toString" }], holding);
await rejects(/^Error: Invalid treeDepth \((0|17)\) inside decrypted keystore\.$/, [{ treeDepth: 0 }, { treeDepth: 17 }], holding);
await rejects(/^Error: Invalid nextLeafIndex \(17\) exceeds maxLeaves \(16\) inside decrypted keystore\..*allowUncheckedScript: true/, [{ nextLeafIndex: 17 }], holding);
await rejects(/decoded\.nextLeafIndex.*allowUncheckedScript: true/, [{ nextLeafIndex: 2 ** 53 }, { nextLeafIndex: -1 }, { nextLeafIndex: 1.5 }, { nextLeafIndex: null }], holding);
for (const badLeaf of [17, 2 ** 53, -1, 1.5, null]) {
  assert.equal((await holding({ nextLeafIndex: badLeaf }, { allowUncheckedScript: true })).masterSeedHex, params.masterSeedHex);
}
await rejects(/^Error: Keystore integrity check failed: derived XMSS Merkle root does not match envelope!$/,
  [{ treeDepth: 1, nextLeafIndex: 0 }, ...["masterSeedHex", "vaultNftHex", "merkleRootHex"].map((name) => ({ [name]: altered(opened[name]) }))], holding);
await rejects(/^Error: Keystore integrity check failed: derived XMSS Merkle root does not match envelope!$/,
  [{ merkleRootHex: altered(opened.merkleRootHex) }], (changes) => holding(changes, { allowUncheckedScript: true }));
await rejects(/^Error: Keystore integrity check failed: vaultErgoTreeHex hash does not match envelope!$/, [{ vaultErgoTreeHex: altered(opened.vaultErgoTreeHex) }, { vaultErgoTreeHex: undefined }], holding);
const stubKeystore = { templateId: "STUB_HASH_L5_D4", vaultErgoTreeHex: undefined };
const holdingStub = await sealer(await encrypt(stubKeystore));
const { verifierAstHex, verifierHashHex, stubErgoTreeHex } = template;
const openedStub = await holdingStub({});
assert.deepEqual([openedStub.vaultErgoTreeHex, openedStub.verifierAstHex, openedStub.verifierHashHex], [stubErgoTreeHex, verifierAstHex, verifierHashHex]);
assert.equal((await holdingStub({ verifierAstHex: ` ${verifierAstHex} ` })).verifierAstHex, verifierAstHex);
await rejects(/^Error: Stub-Tree keystore integrity check failed: missing verifierAstHex!/, [{ verifierAstHex: undefined }], holdingStub);
await rejects(/^Error: Stub-Tree keystore integrity check failed: verifierAstHex hash does not match stub ErgoTree!/, [{ verifierAstHex: altered(template.verifierAstHex) }], holdingStub);
// so no keystore is made which could not be opened, or which holds the script of another vault
const stubScript = { templateId: undefined, vaultErgoTreeHex: stubErgoTreeHex.toUpperCase() };
assert.deepEqual(await sdk.decryptKeystoreV1(await encrypt({ ...stubScript, verifierAstHex: ` ${verifierAstHex.toUpperCase()} ` }), passphrase), openedStub);
await rejects(/^Error: Keystore templateId is required when vaultErgoTreeHex or verifierAstHex is not a known template\.$/, [stubScript, { ...stubScript, verifierAstHex: "other" }, { templateId: undefined, vaultErgoTreeHex: undefined, verifierAstHex: "0a020101" }], encrypt);
await rejects(/requires params\.verifierAstHex matching the pinned/, [{ ...stubScript, templateId: "HASH_L5_D4" }, { ...stubScript, templateId: "HASH_L5_D4", verifierAstHex: "other" }, { ...stubScript, templateId: "STUB_HASH_L5_D4", verifierAstHex: "other" }], encrypt);
await rejects(/^Error: Stub verifierAstHex hash mismatch/, [{ ...stubKeystore, verifierAstHex: altered(verifierAstHex) }], encrypt);
const scriptOf = (id, nftHex = params.vaultNftHex) => sdk.patchTemplateErgoTree(id, nftHex);
const stubOf = (verifierHex) => ({ vaultErgoTreeHex: stubErgoTreeHex.replace(verifierHashHex, pq.toHex(pq.blake2b256(pq.fromHex(verifierHex)))), verifierAstHex: verifierHex });
const oldScript = sdk.HISTORICAL_TEMPLATES.HASH_L1_D4_V1_BLOCK670037.ergoTreeHex.replace(sdk.SENTINEL_NFT_HEX, params.vaultNftHex);
const depositScript = sdk.patchDepositBoxTemplate(params.vaultNftHex, "0e".repeat(32), "0f".repeat(32));
const otherScripts = [{ vaultErgoTreeHex: scriptOf("HASH_L5_D4", "0f".repeat(32)) }, stubOf(verifierAstHex.replace(params.vaultNftHex, "0f".repeat(32))), // another NFT
  stubOf(scriptOf("HASH_L5_D4")), // a script with its header is not a verifier
  { vaultErgoTreeHex: "0a020101" }]; // no template, and without the NFT
for (const script of otherScripts.slice(0, 3)) await rejects(/^Error: vaultErgoTreeHex is not the script of a hash vault of tier L5-256, depth 4 and this NFT\.$/, [{ ...script, templateId: undefined }], encrypt);
await rejects(/^Error: Keystore templateId is required when vaultErgoTreeHex or verifierAstHex is not a known template\.$/, [{ vaultErgoTreeHex: "0a020101", templateId: undefined }], encrypt);
await rejects(/^Error: vaultErgoTreeHex is not the script of a hash vault of tier L5-256, depth 4 and this NFT\.$/, [{ vaultErgoTreeHex: "0a020101", templateId: "HASH_L5_D4" }], encrypt);
await rejects(/^Error: vaultErgoTreeHex is not a valid script: its size is not the length of its bytes\.$/, [{ vaultErgoTreeHex: `0801${params.vaultNftHex}` }], encrypt);
// the template, tier and depth are the ones of the script, also if they are not stated (all 7 other templates besides HASH_L5_D4)
for (const id of ["HASH_L5_D6", "STUB_HASH_L5_D6", "HASH_L1_D4", "HASH_L1_D6", "HYBRID_L1_D4", "HYBRID_L5_D4", "STUB_HASH_L5_D4"]) {
  const { tierName, treeDepth, kind } = sdk.VAULT_TEMPLATES[id];
  const script = kind === "stub-hash" ? stubOf(sdk.deriveStubVault(id, params.vaultNftHex).verifierAstHex) : { vaultErgoTreeHex: scriptOf(id) };
  if (treeDepth === 4) { // a key tree of depth 6 takes four times as long
    const { templateId, vaultErgoTreeHex } = await sdk.decryptKeystoreV1(await encrypt({ ...script, templateId: undefined, tierName, treeDepth }), passphrase);
    assert.deepEqual([templateId, vaultErgoTreeHex], [id, script.vaultErgoTreeHex]);
  }
  await rejects(new RegExp(`^Error: The given vaultErgoTreeHex or verifierAstHex is of ${id}, not of HASH_L5_D4\\.$`), [script], encrypt);
  if (tierName !== "L5-256" || treeDepth !== 4) {
    await rejects(new RegExp(`^Error: Keystore templateId \\(${id}: ${tierName}/d${treeDepth}\\) does not match payload \\(L5-256/d4\\)\\.$`), [{ ...script, templateId: undefined, tierName: undefined, treeDepth: undefined }], encrypt);
  }
}
assert.deepEqual(await sdk.decryptKeystoreV1(await encrypt({ templateId: undefined, vaultErgoTreeHex: undefined, verifierAstHex }), passphrase), openedStub); // the verifier alone
const inlineWithUnusedVerifier = await sdk.decryptKeystoreV1(await encrypt({ templateId: undefined, verifierAstHex }), passphrase);
assert.equal(inlineWithUnusedVerifier.templateId, "HASH_L5_D4");
assert.equal(inlineWithUnusedVerifier.verifierAstHex, undefined); // unused verifierAstHex is dropped for non-stub inline scripts
// A custom wrapper script (not the 64 B stub) that pins a verifier's hash retains its verifierAstHex on export.
const customWrapper = `00aa${params.vaultNftHex}${verifierHashHex}`;
const openedWrapper = await sdk.decryptKeystoreV1(await encrypt({ templateId: "HASH_L5_D4", vaultErgoTreeHex: customWrapper, verifierAstHex }), passphrase);
assert.equal(openedWrapper.vaultErgoTreeHex, customWrapper);
assert.equal(openedWrapper.verifierAstHex, verifierAstHex);
await rejects(/^Error: Unsupported keystore templateId: (DEPOSIT_BOX_L5|HASH_L1_D4_V1_BLOCK670037)$/, [depositScript, oldScript].map((vaultErgoTreeHex) => ({ vaultErgoTreeHex, templateId: undefined })), encrypt);
const ownScript = scriptOf("HASH_L5_D4").replace(/..$/, (end) => (end === "00" ? "01" : "00")); // not one of the templates
assert.notEqual(ownScript, scriptOf("HASH_L5_D4"));
await rejects(/^Error: Keystore templateId is required when vaultErgoTreeHex or verifierAstHex is not a known template\.$/, [{ vaultErgoTreeHex: ownScript, templateId: undefined }], encrypt);
assert.equal((await sdk.decryptKeystoreV1(await encrypt({ vaultErgoTreeHex: ownScript }), passphrase)).vaultErgoTreeHex, ownScript);
// a keystore of an earlier version could hold any script, and the default template
const openWith = ({ templateId, vaultErgoTreeHex, verifierAstHex }, options, open = holding) =>
  open({ templateId, vaultErgoTreeHex, verifierAstHex }, options, pq.toHex(pq.blake2b256(pq.fromHex(vaultErgoTreeHex))));
const wrongScript = /^Error: Keystore integrity check failed: vaultErgoTreeHex is not the script of a vault with this tier, depth and NFT!/;
for (const script of [...otherScripts, { vaultErgoTreeHex: scriptOf("HASH_L5_D6") }, { vaultErgoTreeHex: scriptOf("HASH_L1_D4") }, { vaultErgoTreeHex: depositScript }, { vaultErgoTreeHex: oldScript }]) {
  await rejects(wrongScript, [undefined], (options) => openWith(script, options));
}
await rejects(wrongScript, [{}, { allowUncheckedScript: false }], (options) => openWith({ vaultErgoTreeHex: depositScript }, options));
assert.equal((await openWith({ vaultErgoTreeHex: depositScript }, { allowUncheckedScript: true })).masterSeedHex, params.masterSeedHex);
assert.equal((await holding({ vaultErgoTreeHex: undefined }, { allowUncheckedScript: true })).masterSeedHex, params.masterSeedHex);
await rejects(wrongScript, [""], (hash) => holding({ vaultErgoTreeHex: depositScript }, {}, hash)); // also without a hash of the script
// a keystore made with the first published version (commit a1f8995): holds neither the script nor its hash, and names the cipher AES-256-GCM
const firstKeystore = {
  format: "ergo-pq-keystore-v1", templateId: "HYBRID_L1_D4", tierName: "L1-128", treeDepth: 4, vaultNftHex: "2a".repeat(32), merkleRootHex: "96b029d8009d4d6affa53f3f004d5411",
  kdf: { name: "PBKDF2", hash: "SHA-256", iterations: 200000, saltHex: "9c0b0377c984a8fc09cf6e6bc818eed8" },
  cipher: { name: "AES-256-GCM", ivHex: "66ae139734dc612c35144ab9", ciphertextHex: "91e94d66b27387156f9a58e6f4f13096efb37ded96cd1177e752f5c041ccd051f137403aa3492874ed88826f78dc7ed9545ef4c89898fffa726fdc5e566c34974dd3717acb0d9e63065a1301a6849691543e44695cf705c14d50e10dd908b3f11a7469509e4ae727c628ab3039b372bc651aa703a2a3e791e9b1875d599bd8ac373019d963c185a77de93b247c873dcaeab4179fde384b0c1d658c010a2a33cda262bf432de9740cdff511c2c0c33cb96dbe2d66e0ebd0441c22458e95f5b8a4e84511d99adfdb81f683981921ba8f47e16e844a4a343e8b406f678b3de6efc107acadc328e08930ee54d5c37a64856d9cd1e8892f5d7d09f25fafa88616be08edeac025854a3d1d694ff793b553bb1c190b06f4cb340df2faaa07d234ecbc1625b7cb55b3ded87abdcc7300979830d7051b74b817369113" }
};
await rejects(/^Error: Keystore has no vaultErgoTreeHex \(written by an early pre-script version such as a1f8995 or 1ecf918/, [undefined, {}, { allowUncheckedScript: false }], (options) => sdk.decryptKeystoreV1(firstKeystore, passphrase, options));
assert.deepEqual(await sdk.decryptKeystoreV1(firstKeystore, passphrase, { allowUncheckedScript: true }), {
  masterSeedHex: "11".repeat(32), vaultNftHex: "2a".repeat(32), tierName: "L1-128", treeDepth: 4, merkleRootHex: firstKeystore.merkleRootHex, nextLeafIndex: 3, templateId: "HYBRID_L1_D4"
});
await rejects(/^Error: allowUncheckedScript must be a boolean$/, ["true", 1], (allowUncheckedScript) => sdk.decryptKeystoreV1(ks, passphrase, { allowUncheckedScript }));
await rejects(/^Error: vaultErgoTreeHex is not a valid script/, [{ vaultErgoTreeHex: `0801${params.vaultNftHex}` }], (script) => openWith(script));
for (const [id, script] of [["HYBRID_L5_D4", { vaultErgoTreeHex: scriptOf("HYBRID_L5_D4") }], ["STUB_HASH_L5_D4", { ...stubOf(verifierAstHex), verifierAstHex: verifierAstHex.toUpperCase() }], ["HASH_L5_D4", { vaultErgoTreeHex: ownScript }]]) {
  assert.equal((await openWith({ ...script, templateId: "HASH_L5_D4" })).templateId, id);
}
const smallKeystore = await encrypt({ templateId: undefined, vaultErgoTreeHex: undefined, tierName: "L1-128" });
assert.equal((await openWith({ vaultErgoTreeHex: oldScript, templateId: "HASH_L1_D4" }, {}, await sealer(smallKeystore))).templateId, "HASH_L1_D4");
for (const badNet of ["devnet", "regtest", "invalid"]) {
  assert.throws(() => sdk.encodeP2SAddress("00", badNet), /Unsupported Ergo network/);
  assert.throws(() => kit.encodeP2S("00", badNet), /Unsupported Ergo network/);
}
// Enough of IndexedDB for the reservations: writes reach `records` when the transaction completes.
function fakeIndexedDb(records) {
  const transaction = () => {
    const writes = new Map();
    let pending = 0;
    let aborted = false;
    const write = (value, key) => { writes.set(key, value); };
    const get = (key) => {
      const request = {};
      pending += 1;
      queueMicrotask(() => {
        request.result = records.get(key);
        request.onsuccess();
        pending -= 1;
        if (pending > 0 || aborted) return;
        for (const [k, v] of writes) records.set(k, v);
        tx.oncomplete();
      });
      return request;
    };
    const tx = {
      objectStore: () => ({ get, add: write, put: write }),
      abort: () => { aborted = true; queueMicrotask(() => tx.onabort()); },
    };
    return tx;
  };
  return {
    open: () => {
      const request = { result: { createObjectStore() {}, close() {}, transaction } };
      queueMicrotask(() => { request.onupgradeneeded(); request.onsuccess(); });
      return request;
    },
  };
}
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fixture-reservations-"));
process.env.ERGO_XMSS_RESERVATIONS = dir;
try {
  for (const inputBoxIdHex of ["00", [params.inputBoxIdHex]]) {
    assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, inputBoxIdHex }), /inputBoxIdHex must be 64/);
  }
  for (const badLeaf of ["", "   ", "0x3", "1.5", "-1", "01"]) {
    assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, leafIndex: badLeaf }), /non-negative (?:decimal )?integer/);
  }
  const built = sdk.buildAndSignHashVaultTx(params);
  const leaf0Files = fs.readdirSync(dir).filter((f) => f.startsWith("xmss-") && !f.startsWith("xmss-hwm-"));
  assert.equal(leaf0Files.length, 1, "expected exactly one leaf-0 reservation file");
  const retry = sdk.buildAndSignHashVaultTx(params);
  assert.deepEqual(retry.tx, built.tx);
  assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, height: params.height + 1 }), /reserved/);
  const extraTokens = [{ tokenId: "ee".repeat(32), amount: 7 }];
  const preserved = sdk.buildAndSignHashVaultTx({ ...params, leafIndex: 1, extraTokens });
  assert.deepEqual(preserved.tx.outputs[0].assets.slice(1), extraTokens);
  // STOP-on-rollback: leaf 1 raised the durable high-water mark to 2, so an unreserved leaf 0 MUST fail closed
  // even if leaf 0's individual reservation file is cleared.
  fs.unlinkSync(path.join(dir, leaf0Files[0]));
  assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, leafIndex: 0, height: params.height + 2 }), /STOP-on-rollback/);
  // The same for leaf 1, just below the mark: the transaction it signed may still be unconfirmed.
  const [leaf1File] = fs.readdirSync(dir).filter((name) => name.startsWith("xmss-") && !name.startsWith("xmss-hwm-")).map((name) => path.join(dir, name));
  const leaf1Text = fs.readFileSync(leaf1File);
  fs.unlinkSync(leaf1File);
  assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, leafIndex: 1, extraTokens, height: params.height + 2 }), /STOP-on-rollback: leafIndex 1 is below durable high-water mark 2/);
  fs.writeFileSync(leaf1File, leaf1Text);
  // Corrupted/unreadable HWM file MUST also fail closed without signing or overwriting the HWM file.
  const hwmFiles = fs.readdirSync(dir).filter((name) => name.startsWith("xmss-hwm-"));
  assert.equal(hwmFiles.length, 1);
  const hwmPath = path.join(dir, hwmFiles[0]);
  const savedHwmText = fs.readFileSync(hwmPath, "utf8");
  for (const badHwm of ["corrupt", "", "-1", "2x", "9007199254740992"]) {
    fs.writeFileSync(hwmPath, badHwm, "utf8");
    assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, leafIndex: 0, height: params.height + 3 }), /STOP-on-rollback/);
    assert.equal(fs.readFileSync(hwmPath, "utf8"), badHwm);
  }
  fs.writeFileSync(hwmPath, savedHwmText, "utf8");
  const refresh = { ...params, kind: "hash", merkleRootHex: fixture.merkleRootHex,
    height: params.inputCreationHeight + 800000, storageRentRefreshAge: 800000,
    topUpAmount: 0, feeAmount: 0, extraTokens };
  assert.deepEqual(sdk.buildSoloRentRefreshTx(refresh).tx.outputs[0].assets.slice(1), extraTokens);
  for (const invalid of [{}, [...extraTokens, ...extraTokens], [{ tokenId: params.vaultNftHex, amount: 1 }]]) {
    assert.throws(() => sdk.buildSoloRentRefreshTx({ ...refresh, extraTokens: invalid }));
  }
  assert.throws(() => sdk.buildSoloRentRefreshTx({ ...refresh, storageRentRefreshAge: 0,
    inputCreationHeight: refresh.height, creationHeight: refresh.height - 1 }), /creationHeight .* < inputCreationHeight/);
  assert.equal(sdk.buildSoloRentRefreshTx({ ...refresh, storageRentRefreshAge: 0, inputCreationHeight: refresh.height,
    creationHeight: refresh.height }).tx.outputs[0].creationHeight, refresh.height); // the youngest box it may spend
  for (const vaultErgoTreeHex of [undefined, "0802"]) {
    assert.throws(() => sdk.buildSoloRentRefreshTx({ ...refresh, vaultErgoTreeHex }), /outputs\[0\]\.ergoTreeHex is not a valid script/);
  }
  const refreshed = (changes) => sdk.buildSoloRentRefreshTx({ ...refresh, ...changes }).tx.outputs;
  const paidFee = (feeAmount) => ({ feeAmount, feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX });
  for (const [reason, ...changes] of [
    [/^Error: Invalid refresh vault kind: other /, { kind: "other" }],
    [/^Error: Invalid creationHeight \(\d+\) > height/, { creationHeight: refresh.height + 1 }],
    [/^Error: Storage-rent freshness violation/, { creationHeight: refresh.height - 6 }],
    [/^Error: inputCreationHeight is required to verify/, { inputCreationHeight: undefined }, { inputCreationHeight: null }],
    [/^Error: Invalid inputCreationHeight \(\d+\) > height/, { inputCreationHeight: refresh.height + 1, storageRentRefreshAge: 0 }],
    [/^Error: Box age \(799999\) is below storageRentRefreshAge \(800000\)/, { inputCreationHeight: refresh.inputCreationHeight + 1 }],
    [/^Error: Box age \(788399\) is below storageRentRefreshAge \(788400\)/, { inputCreationHeight: refresh.height - 788399, storageRentRefreshAge: undefined }],
    [/^Error: Any-height singleton top-up is disabled/, { topUpAmount: 1 }],
    [/^Error: Solo rent refresh self-funded fee cannot exceed 2,000,000 nanoERG/, paidFee(2000001)],
    [/^Error: feeErgoTreeHex is required when feeAmount > 0/, ...[undefined, null, ""].map((feeErgoTreeHex) => ({ feeAmount: 1000000, feeErgoTreeHex }))],
    [/^Error: Solo rent refresh restricts OUTPUTS\(1\) strictly to/, { feeAmount: 1000000, feeErgoTreeHex: params.recipientErgoTreeHex }],
    [/^Error: Refreshed vault value must remain >= 2,000,000 nanoERG/, { inputValue: 1999999 }, { inputValue: 2999999, ...paidFee(1000000) }],
  ]) for (const change of changes) assert.throws(() => refreshed(change), reason);
  assert.equal(refreshed({ creationHeight: refresh.height - 5 })[0].creationHeight, refresh.height - 5);
  assert.equal(refreshed({ inputCreationHeight: refresh.height - 788400, storageRentRefreshAge: undefined }).length, 1);
  assert.deepEqual(refreshed({ inputValue: 4000000, ...paidFee(2000000) }).map((output) => output.value), [2000000, 2000000]);
  assert.throws(() => sdk._testOnlyBuildUnsafeRefreshTx({ ...refresh, inputValue: 1, feeAmount: 2, feeErgoTreeHex: "00" }), /^Error: Negative nanoERG value for newVaultVal: -1$/);
  const stubRefresh = sdk.buildSoloRentRefreshTx({ ...refresh, kind: "stub-hash", vaultErgoTreeHex: template.stubErgoTreeHex, verifierAstHex: template.verifierAstHex }).tx;
  assert.deepEqual(Object.keys(stubRefresh.inputs[0].spendingProof.extension), ["7"]);
  assert.deepEqual(stubRefresh.outputs[0].additionalRegisters, refreshed({})[0].additionalRegisters);
  const [hybridSuccessor] = refreshed({ kind: "hybrid", hotOwnerPkHex: point, leafIndex: 3 });
  assert.deepEqual(hybridSuccessor.additionalRegisters, { R4: `07${point}`, R5: "0400", R6: "0406", R7: `0e${byte(fixture.merkleRootHex.length / 2)}${fixture.merkleRootHex}`, R8: "0400", R9: "0e00" });
  const depositScript = (nftHex, vaultScriptHex, rootHex) =>
    sdk.patchDepositBoxTemplate(nftHex, pq.toHex(pq.blake2b256(pq.fromHex(vaultScriptHex))), rootHex);
  for (const length of [0, 15, 20, 31, 33]) {
    assert.throws(() => depositScript(params.vaultNftHex, params.vaultErgoTreeHex, "ab".repeat(length)), /expectedRootHex must be an XMSS root of 16, 24 or 32 bytes/);
  }
  const deposit = { value: 1000000, boxIdHex: "bc".repeat(32), creationHeight: params.height,
    ergoTreeHex: depositScript(params.vaultNftHex, params.vaultErgoTreeHex, fixture.merkleRootHex) };
  const merge = sdk.buildDepositMergeTx({ ...params, leafIndex: 2, extraTokens, depositInputs: [deposit] });
  assert.deepEqual(merge.tx.outputs[0].assets.slice(1), extraTokens);
  // A terminal spend retires all the remaining leaves before it is signed (EIP-0055 Section 7).
  const leafCount = 1 << params.treeDepth;
  const closeAt = (leafIndex) => ({ ...params, leafIndex, isTerminal: true, extraTokens,
    sendAmount: BigInt(params.inputValue) - BigInt(params.feeAmount) });
  assert.equal(fs.readFileSync(hwmPath, "utf8"), "3");
  const hybridClosing = { ...closeAt(3),
    vaultErgoTreeHex: sdk.patchTemplateErgoTree(params.tierName === "L1-128" ? "HYBRID_L1_D4" : "HYBRID_L5_D4", params.vaultNftHex) };
  const hybrid = sdk.buildAndSignHybridEscapeTx(hybridClosing);
  assert.deepEqual(hybrid.tx.outputs[0].assets, extraTokens);
  assert.equal(fs.readFileSync(hwmPath, "utf8"), String(leafCount));
  assert.deepEqual(sdk.buildAndSignHybridEscapeTx(hybridClosing).tx, hybrid.tx);
  // The vault NFT can not be moved to a box with the root retired by the same spend.
  const registersWith = (rootHex) => ({ R4: pq.toHex(sdk.encodeIntConst(4)), R5: `0e20${rootHex}` });
  const moveNftTo = (rootHex) => ({ ...hybridClosing, carryNftToRecipient: true, recipientRegisters: registersWith(rootHex) });
  for (const rootHex of [fixture.merkleRootHex.toLowerCase(), fixture.merkleRootHex.toUpperCase()]) {
    assert.throws(() => sdk.buildAndSignHybridEscapeTx(moveNftTo(rootHex)), /distinct XMSS root/);
  }
  for (const isTerminal of ["false", "true", 0, 1, null]) {
    assert.throws(() => sdk.buildAndSignHybridEscapeTx({ ...hybridClosing, isTerminal }), /isTerminal must be a boolean/);
    assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, isTerminal }), /isTerminal must be a boolean/);
    assert.throws(() => sdk.buildAndSignHybridEscapeTx({ ...hybridClosing, carryNftToRecipient: isTerminal }), /carryNftToRecipient must be a boolean/);
  }
  assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, leafIndex: 4 }), /STOP-on-rollback/);
  for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
  const moved = sdk.buildAndSignHybridEscapeTx(moveNftTo("ab".repeat(32))).tx.outputs[0];
  assert.deepEqual(moved.assets, [{ tokenId: params.vaultNftHex, amount: 1 }, ...extraTokens]);
  assert.deepEqual(moved.additionalRegisters, registersWith("ab".repeat(32)));
  for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
  // A request which can not give a valid transaction, or which pays a box nobody could spend, is refused before its leaf
  // is reserved. A tree of two leaves, which no template of the library has, keeps these tests fast.
  const own = `00aa${params.vaultNftHex}`;
  const custom = { treeDepth: 1, vaultErgoTreeHex: own };
  const rootOf = (depth) => pq.toHex(pq.buildXmssTree(pq.TIERS[params.tierName], depth, pq.fromHex(params.masterSeedHex), pq.fromHex(params.vaultNftHex), 0).root);
  const root = rootOf(1);
  const customDeposit = { ...deposit, ergoTreeHex: depositScript(params.vaultNftHex, custom.vaultErgoTreeHex, root) };
  const partial = (changes) => sdk.buildAndSignHashVaultTx({ ...params, ...custom, ...changes });
  const closing = (changes) => sdk.buildAndSignHashVaultTx({ ...closeAt(1), ...custom, ...changes });
  const escape = (changes) => sdk.buildAndSignHybridEscapeTx({ ...hybridClosing, ...custom, leafIndex: 1, ...changes });
  const rotating = (changes) => sdk.buildAndSignHybridEscapeTx({ ...params, ...custom, newHotOwnerPkHex: point, ...changes });
  const merging = (changes) => sdk.buildDepositMergeTx({ ...params, ...custom, depositInputs: [customDeposit], ...changes });
  const everyBuilder = [partial, closing, escape, rotating, merging];
  const refuse = (build, changes, reason) => {
    assert.throws(() => build(changes), reason);
    assert.deepEqual(fs.readdirSync(dir), []);
  };
  const sign = (build, changes) => {
    const { tx } = build(changes);
    for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
    return tx;
  };
  const accept = (build, changes) => sign(build, changes).outputs;
  const int = (n) => pq.toHex(sdk.encodeIntConst(n));
  const coll = (hex) => pq.toHex(sdk.encodeByteArrayConst(pq.fromHex(hex)));
  const long = (n) => pq.toHex(sdk.encodeLongConst(n));
  for (const build of everyBuilder) accept(build, {});
  for (const build of [partial, rotating]) refuse(build, { leafIndex: 1 }, /^Error: Leaf #1 is the final leaf \(maxLeaves=2\); must use isTerminal=true/);
  for (const build of [partial, rotating, closing, escape]) refuse(build, { leafIndex: 2 }, /^Error: leafIndex \(2\) out of range for maxLeaves=2/);
  refuse(merging, { leafIndex: 1 }, /^Error: Cannot merge deposits on final leaf #1 \(maxLeaves=2\)/);
  const bigDeposit = [{ ...customDeposit, value: 4_000_000 }];
  for (const inputValue of [undefined, null, "", 0, "0", 0n]) {
    refuse(merging, { inputValue, depositInputs: bigDeposit }, /^Error: inputValue must be a positive integer nanoERG value\.$/);
  }
  accept(merging, { inputValue: 1, depositInputs: bigDeposit });
  for (const build of everyBuilder) {
    for (const leafIndex of [1.5, -1, NaN, true, null, [0]]) refuse(build, { leafIndex }, /^Error: leafIndex must be a non-negative/);
    refuse(build, { leafIndex: "9007199254740992" }, /^Error: leafIndex exceeds safe integer range/);
    refuse(build, { inputCreationHeight: null }, /^Error: inputCreationHeight is required/);
    refuse(build, { extraTokens: "" }, /^Error: Expected extraTokens array$/);
    accept(build, { inputCreationHeight: params.height - 787399 });
    refuse(build, { inputCreationHeight: params.height - 787400 }, /^Error: Refusing to sign WOTS\+ spend on a box approaching\/past 3-year/);
  }
  accept(partial, { leafIndex: "0" });
  // A spend pays out what it takes in: a terminal one leaves nothing, another one needs a successor.
  const all = BigInt(params.inputValue) - BigInt(params.feeAmount);
  refuse(partial, { sendAmount: all }, /^Error: Insufficient inputValue for partial spend \+ fee$/);
  refuse(rotating, { sendAmount: all }, /^Error: Insufficient inputValue for rotating veto \+ sendAmount \+ feeAmount$/);
  refuse(rotating, { newHotOwnerPkHex: undefined }, /^Error: newHotOwnerPkHex .* required when isTerminal=false$/);
  for (const build of [closing, escape]) for (const sendAmount of [all - 1n, all + 1n]) refuse(build, { sendAmount }, /^Error: ERG conservation violation/);
  refuse(escape, { sendAmount: 0 }, /^Error: Sweep amount must be positive$/);
  const largest = 2n ** 53n - 1n; // a number in JSON
  assert.equal(accept(partial, { inputValue: largest + BigInt(params.sendAmount) })[0].value, Number(largest));
  refuse(partial, { inputValue: largest + 1n + BigInt(params.sendAmount) }, /^Error: Value exceeds JS Number\.MAX_SAFE_INTEGER .*\(changeErg=9007199254740992\)/);
  assert.equal(accept(merging, { inputValue: 2000000 - customDeposit.value })[0].value, 2000000);
  refuse(merging, { inputValue: 1999999 - customDeposit.value }, /^Error: Merged vault value must remain >= 2,000,000 nanoERG/);

  // The script of the vault is a template for this kind of vault, tier, depth and NFT, or one the library does not know and
  // which holds the NFT. For a 64-byte stub, which holds only a hash, this is said of its verifier.
  const other = "0f".repeat(32);
  const level = params.tierName.slice(0, 2); // L1 or L5
  const templateFor = (id, nftHex = params.vaultNftHex) => sdk.patchTemplateErgoTree(id, nftHex);
  const stubOf = ({ stubErgoTreeHex, verifierAstHex }) => ({ vaultErgoTreeHex: stubErgoTreeHex, verifierAstHex });
  const stubFor = (id, nftHex = params.vaultNftHex) => stubOf(sdk.deriveStubVault(id, nftHex));
  const customStub = (verifierAstHex) => ({ verifierAstHex,
    vaultErgoTreeHex: sdk.STUB_WRAPPER_V7_HEX.replace(sdk.SENTINEL_HASH_HEX, pq.toHex(pq.blake2b256(pq.fromHex(verifierAstHex)))) });
  const historical = (nftHex) => sdk.HISTORICAL_TEMPLATES.HASH_L1_D4_V1_BLOCK670037.ergoTreeHex.replace(sdk.SENTINEL_NFT_HEX, nftHex);
  const notThisVault = (kind) => new RegExp(`vaultErgoTreeHex is not the script of a ${kind} vault of tier ${params.tierName}, depth \\d and this NFT`);
  for (const changes of [{ vaultErgoTreeHex: params.vaultErgoTreeHex }, { vaultErgoTreeHex: depositScript(params.vaultNftHex, own, root) }, { vaultErgoTreeHex: `0008cd${point}` },
    { vaultErgoTreeHex: "00aa" }, { vaultErgoTreeHex: `00aa${other}` }, { vaultErgoTreeHex: template.stubErgoTreeHex.replace("e3070e", "e3060e") },
    stubFor("STUB_HASH_L5_D4"), stubFor("STUB_HASH_L5_D4", other), customStub("d3"), customStub(`d3${other}`)]) {
    for (const build of [partial, merging]) refuse(build, changes, notThisVault("hash"));
    for (const build of [escape, rotating]) refuse(build, changes, notThisVault("hybrid"));
  }
  const otherLevel = level === "L1" ? "L5" : "L1";
  for (const vaultErgoTreeHex of [templateFor(`HASH_${level}_D4`, other), templateFor(`HASH_${otherLevel}_D4`), templateFor(`HASH_${level}_D6`),
    templateFor(`HYBRID_${level}_D4`), historical(params.vaultNftHex)]) {
    refuse(partial, { treeDepth: 4, vaultErgoTreeHex }, notThisVault("hash"));
  }
  for (const stub of [stubFor("STUB_HASH_L5_D6"), stubFor("STUB_HASH_L5_D4", other)]) {
    for (const build of [partial, merging]) refuse(build, { treeDepth: 4, ...stub }, notThisVault("hash"));
  }
  for (const changes of [{ vaultErgoTreeHex: params.vaultErgoTreeHex }, stubFor("STUB_HASH_L5_D4")]) refuse(escape, { treeDepth: 4, ...changes }, notThisVault("hybrid"));
  // a stub with a verifier which the library does not know
  const ownStub = customStub(`d3${params.vaultNftHex}`);
  const intoOwnStub = { depositInputs: [{ ...deposit, ergoTreeHex: depositScript(params.vaultNftHex, ownStub.vaultErgoTreeHex, root) }] };
  for (const [build, changes] of [[partial, {}], [closing, {}], [merging, intoOwnStub], [rotating, {}], [escape, {}]]) {
    assert.equal(sign(build, { ...ownStub, ...changes }).inputs[0].spendingProof.extension["7"], coll(ownStub.verifierAstHex));
  }
  for (const tierName of ["L9-512", "constructor", "__proto__"]) {
    for (const build of everyBuilder) refuse(build, { tierName }, /Unknown tier/);
    await assert.rejects(sdk.encryptKeystoreV1({ ...params, tierName }, "fixture-passphrase"), /Unknown tier/);
  }
  for (const build of everyBuilder) refuse(build, { vaultErgoTreeHex: undefined }, /vaultErgoTreeHex is not a valid script: it is missing/);
  // The 64-byte stub vault of the library holds only the hash of its verifier: a spend has to bring this verifier.
  const stubVault = { treeDepth: 4, ...stubOf(template),
    depositInputs: [{ ...deposit, ergoTreeHex: depositScript(params.vaultNftHex, template.stubErgoTreeHex, fixture.merkleRootHex) }] };
  for (const build of [partial, merging]) {
    if (params.tierName !== "L5-256") { refuse(build, stubVault, notThisVault("hash")); continue; }
    for (const verifierAstHex of [template.verifierAstHex, template.verifierAstHex.toUpperCase()]) {
      assert.equal(sign(build, { ...stubVault, verifierAstHex }).inputs[0].spendingProof.extension["7"], coll(template.verifierAstHex));
    }
    refuse(build, { ...stubVault, verifierAstHex: undefined }, /requires params\.verifierAstHex/);
    refuse(build, { ...stubVault, verifierAstHex: stubFor("STUB_HASH_L5_D4", other).verifierAstHex }, /Stub verifierAstHex hash mismatch/);
  }

  // The recipient is a public key, a box which a script of this library can spend, or a script the caller answers for.
  const retired = /this terminal spend retires/;
  const incomplete = /The recipient is a vault script: it needs its NFT/;
  const unknown = /recipientErgoTreeHex is neither a public key nor a script of this library/;
  const checked = { allowUncheckedRecipientScript: true };
  for (const [build, changes, reason] of [
    [closing, { recipientErgoTreeHex: params.vaultErgoTreeHex }, retired],
    [closing, { recipientErgoTreeHex: `00${params.vaultNftHex}`, ...checked }, retired],
    [escape, { recipientErgoTreeHex: `00${root.toUpperCase()}`, carryNftToRecipient: true, ...checked }, retired],
    [partial, { recipientErgoTreeHex: params.vaultErgoTreeHex.toUpperCase() }, incomplete],
    [partial, { recipientErgoTreeHex: params.vaultErgoTreeHex, ...checked }, incomplete],
    [partial, { recipientErgoTreeHex: template.stubErgoTreeHex }, incomplete],
    [partial, { recipientErgoTreeHex: own.toUpperCase() }, incomplete],
    [partial, { recipientErgoTreeHex: own, vaultErgoTreeHex: own.toUpperCase() }, incomplete],
    [rotating, { recipientErgoTreeHex: params.vaultErgoTreeHex }, incomplete],
    [rotating, { recipientErgoTreeHex: own }, incomplete],
    [partial, { recipientErgoTreeHex: historical(other) }, /vault script of an earlier version/],
    [partial, { recipientErgoTreeHex: sdk.VAULT_TEMPLATES.DEPOSIT_BOX_L5.ergoTreeHex }, /The recipient is a deposit box for another NFT/],
    [partial, { recipientErgoTreeHex: `00${params.vaultNftHex}${root}` }, unknown],
    [escape, { recipientErgoTreeHex: `00${params.vaultNftHex}`, carryNftToRecipient: true }, unknown],
    [partial, { recipientErgoTreeHex: "00bb", allowUncheckedRecipientScript: "true" }, /allowUncheckedRecipientScript must be a boolean/],
    [rotating, { recipientErgoTreeHex: "00bb", allowUncheckedRecipientScript: 1 }, /allowUncheckedRecipientScript must be a boolean/],
  ]) refuse(build, changes, reason);
  for (const build of [partial, closing, escape]) {
    for (const recipientErgoTreeHex of [undefined, ""]) refuse(build, { recipientErgoTreeHex }, /recipientErgoTreeHex is not a valid script: it is missing/);
    // a public key, in a script without and with a size
    for (const [recipientErgoTreeHex, reason] of [[`0008cd${point}`, /recipientErgoTreeHex is not a valid script: it does not hold/], [`0b2308cd${point}`, /recipientErgoTreeHex is not a valid script: its size/]]) {
      accept(build, { recipientErgoTreeHex });
      refuse(build, { recipientErgoTreeHex: `${recipientErgoTreeHex}00` }, reason);
    }
  }
  refuse(rotating, { recipientErgoTreeHex: undefined }, /recipientErgoTreeHex is required when sendAmount > 0/);
  accept(partial, { recipientErgoTreeHex: `00${params.vaultNftHex}${root}`, ...checked });
  accept(escape, { recipientErgoTreeHex: `00${params.vaultNftHex}`, carryNftToRecipient: true, ...checked });
  assert.equal(accept(rotating, { sendAmount: 0, recipientErgoTreeHex: undefined }).length, 1); // no recipient

  // A deposit box takes only ERG. One for this NFT is one which this vault can merge.
  const notMergeable = /The recipient is a deposit box for this NFT, but not one which this vault can merge/;
  const depositFor = { recipientErgoTreeHex: customDeposit.ergoTreeHex };
  for (const flag of [{}, checked]) {
    refuse(partial, { recipientErgoTreeHex: deposit.ergoTreeHex, ...flag }, notMergeable);
    refuse(rotating, { ...depositFor, ...flag }, notMergeable);
    refuse(closing, { ...depositFor, ...flag }, retired);
  }
  // The merge signs with the next leaf, which must not be the last one.
  const fourLeaves = { treeDepth: 2, recipientErgoTreeHex: depositScript(params.vaultNftHex, own, rootOf(2)) };
  const mergeAfter = (leafIndex) => ({ treeDepth: 2, leafIndex: leafIndex + 1, depositInputs: [{ ...deposit, ergoTreeHex: fourLeaves.recipientErgoTreeHex }] });
  for (const leafIndex of [0, 1]) {
    accept(partial, { ...fourLeaves, leafIndex });
    accept(merging, mergeAfter(leafIndex));
  }
  const noLeafLeft = /The recipient is a deposit box of this vault, which has no leaf left to merge it after this spend/;
  for (const flag of [{}, checked]) refuse(partial, { ...fourLeaves, leafIndex: 2, ...flag }, noLeafLeft);
  refuse(merging, mergeAfter(2), /Cannot merge deposits on final leaf #3/);
  // One for another NFT is a script the caller answers for.
  for (const rootLength of [16, 24, 32]) {
    const elsewhere = { recipientErgoTreeHex: depositScript(other, own, "ab".repeat(rootLength)), ...checked };
    accept(partial, elsewhere);
    accept(escape, { ...elsewhere, extraTokens: [] });
    for (const [build, changes] of [[partial, {}], [closing, { extraTokens: [] }], [escape, { extraTokens: [] }], [rotating, {}]]) {
      refuse(build, { ...elsewhere, ...changes, allowUncheckedRecipientScript: false }, /The recipient is a deposit box for another NFT/);
    }
    for (const changes of [{ extraTokens }, { extraTokens: [], carryNftToRecipient: true }]) {
      refuse(escape, { ...elsewhere, ...changes }, /The recipient is a deposit box, which takes only ERG/);
    }
  }

  // A vault of this NFT is a valid recipient with the NFT and the registers of a resting vault under another root.
  const freshRoot = coll("ab".repeat(root.length / 2));
  const hashRegisters = { R4: int(leafCount - 1), R5: freshRoot };
  const hybridRegisters = { R4: `07${point}`, R5: int(0), R6: int(leafCount - 1), R7: freshRoot, R8: int(0), R9: coll("") };
  const notRoot = [coll("ab"), `10${coll("00".repeat(root.length / 2)).slice(2)}`];
  for (const [recipientErgoTreeHex, fresh, wrong] of [
    [params.vaultErgoTreeHex, hashRegisters, { R4: [int(-1), int(leafCount)], R5: notRoot, R6: [int(0)] }],
    [hybridClosing.vaultErgoTreeHex, hybridRegisters, { R4: [int(0)], R5: [int(1)], R6: [int(-1), int(leafCount)], R7: notRoot, R8: [int(1)], R9: [coll("00")] }],
  ]) {
    const moveTo = (recipientRegisters) => ({ carryNftToRecipient: true, recipientErgoTreeHex, recipientRegisters });
    refuse(escape, moveTo(undefined), incomplete);
    refuse(escape, moveTo(Object.fromEntries(Object.entries(fresh).slice(0, -1))), incomplete);
    for (const [name, values] of Object.entries(wrong)) {
      for (const value of values) refuse(escape, moveTo({ ...fresh, [name]: value }), incomplete);
    }
    const upperCase = Object.fromEntries(Object.entries(fresh).map(([name, hex]) => [name, hex.toUpperCase()]));
    for (const registers of [fresh, upperCase]) assert.deepEqual(accept(escape, moveTo(registers))[0].additionalRegisters, registers);
  }
  // The script of a 64-byte stub does not name the NFT, so that only its registers and the NFT itself can be checked.
  const toStub = { recipientErgoTreeHex: template.stubErgoTreeHex, recipientRegisters: { R4: int(15), R5: coll("ab".repeat(32)) } };
  refuse(escape, toStub, incomplete);
  accept(escape, { ...toStub, carryNftToRecipient: true });
  refuse(escape, { ...toStub, carryNftToRecipient: true, recipientRegisters: { ...toStub.recipientRegisters, R4: int(16) } }, incomplete);
  const toOtherStub = { ...toStub, recipientErgoTreeHex: sdk.deriveStubVault("STUB_HASH_L5_D4", other).stubErgoTreeHex, extraTokens: [{ tokenId: other, amount: 1 }] };
  accept(escape, toOtherStub);
  refuse(escape, { ...toOtherStub, recipientRegisters: {} }, incomplete);
  refuse(escape, { ...toOtherStub, extraTokens: [] }, unknown);
  // A vault of another NFT needs one unit of this NFT as its first token.
  const toOther = (amount, changes = {}) => ({ recipientErgoTreeHex: templateFor(`HASH_${level}_D4`, other), recipientRegisters: hashRegisters,
    extraTokens: [{ tokenId: other, amount }], ...changes });
  accept(escape, toOther(1));
  for (const changes of [toOther(7), toOther(1, { extraTokens: [] }), toOther(1, { carryNftToRecipient: true })]) refuse(escape, changes, incomplete);

  // Registers and the vault NFT go to the recipient of a terminal escape only.
  for (const build of [partial, closing, rotating]) {
    for (const changes of [{ carryNftToRecipient: true }, { recipientRegisters: { R4: int(1) } }]) refuse(build, changes, /apply only to a terminal buildAndSignHybridEscapeTx/);
    for (const recipientRegisters of [undefined, null, {}]) accept(build, { recipientRegisters });
  }
  for (const build of [partial, closing, rotating, escape]) {
    for (const recipientRegisters of [[], true, 123, "0400"]) refuse(build, { recipientRegisters }, /recipientRegisters must be an object with the constants of R4 to R9/);
  }

  // The fee is stated, and paid to the miners.
  const minerFee = sdk.MINER_FEE_ERGO_TREE_HEX;
  const withFee = { sendAmount: BigInt(params.inputValue) - 1000000n };
  for (const [build, changes] of [[partial, {}], [rotating, {}], [merging, {}], [closing, withFee], [escape, withFee]]) {
    for (const feeAmount of [undefined, null, ""]) refuse(build, { feeAmount }, /feeAmount is required \(0 for a transaction without a fee\)/);
    for (const feeErgoTreeHex of [params.recipientErgoTreeHex, `${minerFee}00`]) {
      refuse(build, { ...changes, feeAmount: 1000000, feeErgoTreeHex }, /feeErgoTreeHex must be Ergo's canonical miner fee proposition/);
    }
    const paid = accept(build, { ...changes, feeAmount: 1000000, feeErgoTreeHex: minerFee.toUpperCase() }).at(-1);
    assert.deepEqual([paid.value, paid.ergoTree], [1000000, minerFee]);
    if (build !== merging) refuse(build, { ...changes, feeAmount: 1000000 }, /feeErgoTreeHex is required whenever feeAmount > 0/);
  }
  assert.equal(accept(merging, { feeAmount: 2000000 }).at(-1).ergoTree, minerFee);
  refuse(merging, { feeAmount: 2000001 }, /Deposit merge fee cannot exceed 2,000,000 nanoERG/);

  // Amounts are whole numbers of nanoERG.
  const notAnAmount = /must be a non-negative integer nanoERG value/;
  for (const amount of [true, [], ["2000000"], {}, "0x10", " 5", "5 ", "01", "1e3", "1.5", "-1", 1.5, -1, -1n, 2 ** 53, NaN]) {
    for (const build of everyBuilder) for (const name of ["inputValue", "feeAmount"]) refuse(build, { [name]: amount }, notAnAmount);
    for (const build of [partial, closing, escape, rotating]) refuse(build, { sendAmount: amount }, notAnAmount);
    refuse(merging, { depositInputs: [{ ...customDeposit, value: amount }] }, notAnAmount);
    for (const name of ["inputValue", "feeAmount", "topUpAmount"]) assert.throws(() => sdk.buildSoloRentRefreshTx({ ...refresh, [name]: amount }), notAnAmount);
    for (const build of everyBuilder) refuse(build, { extraTokens: [{ tokenId: "0d".repeat(32), amount }] }, notAnAmount);
  }
  for (const amount of ["2000000", 2000000n]) assert.equal(accept(partial, { sendAmount: amount })[1].value, 2000000);

  // A merge spends each box once, only deposit boxes of this vault, and no box a miner could take for its storage rent.
  const depositAt = (i, changes = {}) => ({ ...customDeposit, boxIdHex: i.toString(16).padStart(64, "0"), ...changes });
  const merged = (depositInputs, changes = {}) => ({ depositInputs, ...changes });
  const many = (count) => Array.from({ length: count }, (_, i) => depositAt(i));
  assert.equal(accept(merging, merged(many(100)))[0].value, params.inputValue + 100 * customDeposit.value);
  for (const depositInputs of [many(101), [], undefined, { 0: customDeposit, length: 1 }]) refuse(merging, { depositInputs }, /depositInputs must list 1 to 100/);
  for (const boxIdHex of [depositAt(0).boxIdHex, params.inputBoxIdHex.toUpperCase()]) refuse(merging, merged([depositAt(0), depositAt(1, { boxIdHex })]), /is listed twice/);
  for (const ergoTreeHex of [undefined, deposit.ergoTreeHex, depositScript(other, own, root), depositScript(params.vaultNftHex, `${own}00`, root), params.recipientErgoTreeHex]) {
    refuse(merging, merged([depositAt(0), depositAt(1, { ergoTreeHex })]), /depositInputs\[\]\.ergoTreeHex must be the deposit box script of this vault/);
  }
  accept(merging, merged([depositAt(0, { ergoTreeHex: customDeposit.ergoTreeHex.toUpperCase(), assets: [], tokens: null })]));
  for (const list of [extraTokens, {}, "", 0, { length: 0 }]) for (const name of ["assets", "tokens"]) {
    refuse(merging, merged([depositAt(0, { [name]: list })]), /DEPOSIT_BOX_L5 is ERG-only/);
  }
  refuse(merging, merged([depositAt(0, { value: 0 })]), /Deposit input value must be positive/);
  const oldest = 1051200 - 1000 - 1; // the last age, in blocks, at which the library uses a box
  const old = (age) => ({ height: params.inputCreationHeight + age, inputCreationHeight: params.inputCreationHeight });
  const young = { height: params.inputCreationHeight + oldest + 1, inputCreationHeight: params.inputCreationHeight + oldest };
  const depositOf = (age) => [depositAt(0, { creationHeight: young.height - age })];
  accept(merging, merged([customDeposit], { ...old(oldest), allowMatureBoxSign: true }));
  refuse(merging, merged([customDeposit], { ...old(oldest + 1), allowMatureBoxSign: true }), /The vault box is too old to merge deposits/);
  accept(merging, merged(depositOf(oldest), young));
  refuse(merging, merged(depositOf(oldest + 1), young), /A deposit box approaches the storage-rent period/);
  accept(merging, merged(depositOf(oldest + 1), { ...young, allowMatureBoxSign: true }));

  // Consensus rules of the outputs: a script, at most 4,096 B, 360 nanoERG for each byte, and registers which a node keeps.
  const manyTokens = tokens(125);
  const tooBig = /outputs\[0\] is \d+ B, above the consensus maximum of 4096 B/;
  for (const build of [partial, escape, merging]) refuse(build, { extraTokens: manyTokens }, tooBig);
  assert.throws(() => sdk.buildSoloRentRefreshTx({ ...refresh, extraTokens: manyTokens }), tooBig);
  const pay = (value, recipientRegisters) => ({ extraTokens: [], inputValue: value, sendAmount: value, feeAmount: 0, recipientRegisters });
  const filled = (length) => ({ R4: coll("00".repeat(length)) });
  const [sample] = accept(escape, pay(2000000, filled(3000)));
  const fullLength = 3000 + 4096 - 33 - sdk.serializeBoxCandidateBytesWithoutRef({ ...sample, ergoTreeHex: sample.ergoTree }).length;
  refuse(escape, pay(2000000, filled(fullLength + 1)), /outputs\[0\] is 4097 B, above/);
  refuse(escape, pay(4096 * 360 - 1, filled(fullLength)), /below the consensus minimum of 1474560 nanoERG for 4096 B/);
  accept(escape, pay(4096 * 360, filled(fullLength)));
  const avlTree = (end) => `64${"05".repeat(33)}${end}`;
  for (const value of ["", "01", "0102", "010100", "02", "020000", "03", "0380", "03808004", "0480", "048000", "110180", "100204", "0e", "0e01", "0e02ab",
    "0e01abcd", "1a01", "1a0101", "1a020100", "08ce00", `08ce${point}`, `07${"00".repeat(33)}`, `08cd${"00".repeat(33)}`, avlTree(""), avlTree("0720"),
    avlTree("0820" + "00"), avlTree("0720" + "02"), avlTree("0720" + "0120" + "00"), avlTree("0780808080" + "0800"), "0500ff", "6101", "ff"]) {
    refuse(escape, pay(2000000, { R4: value }), /outputs\[0\]\.R4 must be one canonical constant/);
  }
  for (const registers of [
    { R4: "02ff", R5: int(-5), R6: long(-7), R7: `07${point}`, R8: `08cd${point}`, R9: coll("00FF") },
    { R4: pq.toHex(sdk.encodeIntArrayConst([1, -2])), R5: pq.toHex(sdk.encodeLongArrayConst([5, -6])).toUpperCase() },
    { R4: "0100", R5: "0101", R6: "0300", R7: "03ffff03", R8: "0301", R9: "03feff03" }, // Boolean and Short
    { R4: "1a00", R5: "1a03000201020103", R6: avlTree("072000"), R7: avlTree("00200120"), R8: avlTree("0520018001") }, // Coll[Coll[Byte]] and AvlTree
  ]) assert.deepEqual(accept(escape, pay(2000000, registers))[0].additionalRegisters, registers);

  // No input can be newer than the outputs, also when the age limit is lifted.
  for (const build of everyBuilder) {
    refuse(build, { allowMatureBoxSign: true, inputCreationHeight: undefined }, /inputCreationHeight is required/);
    refuse(build, { allowMatureBoxSign: true, inputCreationHeight: params.height + 1 }, /Invalid inputCreationHeight/);
    accept(build, { inputCreationHeight: params.height });
  }
  refuse(merging, merged([depositAt(0, { creationHeight: undefined })]), /depositInputs\[\]\.creationHeight must be/);
  refuse(merging, merged([depositAt(0), depositAt(1, { creationHeight: params.height + 1 })]), /Invalid depositInputs\[\]\.creationHeight/);
  // A node reads a height as an Int32.
  for (const build of everyBuilder) {
    accept(build, { height: maxHeight, inputCreationHeight: maxHeight, ...merged([depositAt(0, { creationHeight: maxHeight })]) });
    refuse(build, { height: maxHeight + 1, inputCreationHeight: maxHeight }, /^Error: height must be at most 2147483647/);
    refuse(build, { inputCreationHeight: maxHeight + 1 }, /inputCreationHeight must be at most 2147483647/);
    for (const height of [undefined, null, "", "0x10", 1.5, -1, [params.height]]) refuse(build, { height }, /height must be a non-negative/);
  }
  refuse(merging, merged([depositAt(0, { creationHeight: maxHeight + 1 })]), /depositInputs\[\]\.creationHeight must be at most 2147483647/);
  const lastRefresh = { ...refresh, height: maxHeight, inputCreationHeight: maxHeight - 800000 };
  assert.equal(sdk.buildSoloRentRefreshTx(lastRefresh).tx.outputs[0].creationHeight, maxHeight);
  for (const [name, changes] of Object.entries({ height: {}, creationHeight: {}, inputCreationHeight: {} })) {
    assert.throws(() => sdk.buildSoloRentRefreshTx({ ...lastRefresh, ...changes, [name]: maxHeight + 1 }), new RegExp(`^Error: ${name} must be at most 2147483647`));
  }
  const mature = { height: params.inputCreationHeight + 800000 };
  refuse(partial, mature, /approaching\/past 3-year/);
  accept(partial, { ...mature, allowMatureBoxSign: true });

  // Another process reserves the leaf between the look for its file and the creation of this file.
  const race = (intent, changes = {}) => {
    const { tx } = partial({});
    const [leafFile] = fs.readdirSync(dir).filter((name) => !name.startsWith("xmss-hwm-")).map((name) => path.join(dir, name));
    if (intent !== undefined) fs.writeFileSync(leafFile, intent);
    for (const name of fs.readdirSync(dir)) if (name.startsWith("xmss-hwm-")) fs.unlinkSync(path.join(dir, name));
    const { existsSync } = fs;
    fs.existsSync = (file) => file !== leafFile && existsSync(file);
    try {
      return [tx, partial(changes).tx];
    } finally {
      fs.existsSync = existsSync;
      for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
    }
  };
  assert.deepEqual(...race()); // for the same transaction
  assert.throws(() => race("ab".repeat(32)), /^Error: Leaf reserved for another digest$/);
  assert.throws(() => race(undefined, { height: params.height + 1 }), /^Error: Leaf reserved for another digest$/);
  const { openSync } = fs;
  fs.openSync = (file, flags, ...rest) => {
    if (flags === "wx") throw Object.assign(new Error("no space left"), { code: "ENOSPC" });
    return openSync(file, flags, ...rest);
  };
  try { assert.throws(() => race(), /^Error: no space left$/); } finally { fs.openSync = openSync; }
  process.env.ERGO_XMSS_RESERVATIONS = "reservations";
  try { refuse(partial, {}, /^Error: Reservation directory must be absolute$/); } finally { process.env.ERGO_XMSS_RESERVATIONS = dir; }

  const closed = sdk.buildAndSignHashVaultTx(closeAt(1));
  assert.equal(fs.readFileSync(hwmPath, "utf8"), String(leafCount));
  assert.throws(() => sdk.buildAndSignHashVaultTx({ ...params, leafIndex: 2 }), /STOP-on-rollback/);
  // The browser build keeps the same reservations in IndexedDB.
  const records = new Map();
  const browser = vm.createContext({ indexedDB: fakeIndexedDb(records), TextEncoder });
  for (const name of ["ergo-pq-blake2b.js", "ergo-pq-tx-sdk.js"]) {
    vm.runInContext(fs.readFileSync(path.join(repoRoot, "docs", name), "utf8"), browser);
  }
  const browserHwm = () => [...records].filter(([key]) => key.startsWith("xmss-hwm-")).map(([, value]) => value);
  const inBrowser = async (request) => JSON.stringify((await browser.ErgoPqTxSdk.buildAndSignHashVaultTx(request)).tx);
  assert.equal(await inBrowser(params), JSON.stringify(built.tx));
  assert.deepEqual(browserHwm(), [1]);
  await assert.rejects(inBrowser({ ...params, height: params.height + 1 }), /reserved/);
  assert.equal(await inBrowser(closeAt(1)), JSON.stringify(closed.tx));
  assert.deepEqual(browserHwm(), [leafCount]);
  assert.equal(await inBrowser(closeAt(1)), JSON.stringify(closed.tx));
  for (const request of [{ ...params, leafIndex: 2 }, closeAt(leafCount - 1)]) await assert.rejects(inBrowser(request), /STOP-on-rollback/);
  const [hwmKey] = [...records.keys()].filter((key) => key.startsWith("xmss-hwm-"));
  for (const badHwm of ["16", 1.5, -1, null]) {
    records.set(hwmKey, badHwm);
    await assert.rejects(inBrowser({ ...params, leafIndex: 3 }), /durable high-water mark is unreadable/);
  }
  assert.equal(built.merkleRootHex, fixture.merkleRootHex, "JS merkleRoot mismatch with Scala fixture!");
  if (outPath) fs.writeFileSync(outPath, JSON.stringify(built, null, 2), "utf8");
  console.log(`JS_TX_BUILT tier=${fixture.tierName} outsDigest=${built.outsDigestHex.slice(0, 16)}... outputs=${built.tx.outputs.length}`);
} finally {
  for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
  fs.rmdirSync(dir);
}
