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
const box = { value: 1000000, ergoTreeHex: "00", creationHeight: 1 };
for (const invalid of [{ value: 999999 }, { additionalRegisters: { R5: "0400" } },
    { assets: Array(256).fill({}) }, { assets: [{ tokenId: fixture.vaultNftHex, amount: 0 }] }])
  assert.throws(() => sdk.serializeBoxCandidateBytesWithoutRef({ ...box, ...invalid }));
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
const documentStub = {
  getElementById(id) {
    if (!fields.has(id)) fields.set(id, { value: "", style: {} });
    return fields.get(id);
  },
  createElement: () => ({})
};
const demoCalls = [];
const ui = vm.createContext({
  document: documentStub, performance, PQ: pq, TN_KIT: {}, TX_FIXTURES: { [fixture.tierName]: fixture },
  window: { crypto: globalThis.crypto, ErgoPqTxSdk: { buildAndSignHashVaultTx(input) {
    demoCalls.push(input);
    return { outsDigestHex: "00", tx: {} };
  } } },
  updatePersonalSummary() {}, buildBrowserTx() {}, renderLiveInspector() {},
  getSelectedProfile: () => ({ id: "hash", kind: "hash", tierName: fixture.tierName, treeDepth: fixture.treeDepth }),
  patchL1ErgoTreeForNft: () => fixture.vaultErgoTreeHex, buildPersonalRegisters: () => ({}),
  formRevision: 0, lastPersonalSignedTx: {}, importedVaultErgoTreeHex: "tree", importedVerifierAstHex: "ast"
});
for (const name of ["explorerLink", "randomHex32", "buildFixtureTx", "invalidatePersonalTx", "connectQvNautilus",
    "mintPersonalPqVault", "nanoErg", "syncQvTestnet"]) {
  const source = inline.match(new RegExp("^    (?:async )?function " + name + "\\([^]*?^    }", "m"));
  assert.ok(source, name);
  vm.runInContext(source[0], ui);
}
for (const [kind, id] of [["transactions", txId], ["addresses", "abc"]]) {
  assert.ok(ui.explorerLink(kind, id, false, "link").href.endsWith("/" + kind + "/" + id));
}
assert.throws(() => ui.explorerLink("blocks", txId, false, "link"), /link kind/);
documentStub.getElementById("txTier").value = fixture.tierName;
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
await ui.mintPersonalPqVault(false);
assert.equal(documentStub.getElementById("qvPersonalNft").value, mintId);
assert.equal(ui.formRevision, mintRevision + 2);
assert.equal(ui.lastPersonalSignedTx, null);
assert.equal(ui.importedVerifierAstHex, null);
const template = sdk.deriveStubVault("STUB_HASH_L5_D4", fixture.vaultNftHex);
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
const ks = await sdk.encryptKeystoreV1({ ...params, templateId: "HASH_L5_D4", treeDepth: 4, tierName: "L5-256" }, "fixture-passphrase");
assert.equal(ks.kdf.iterations, 310000, "default browser keystore PBKDF2 iterations must match 310,000");
await assert.rejects(
  sdk.encryptKeystoreV1({ ...params, templateId: "HASH_L5_D4", treeDepth: 4, tierName: "L5-256", nextLeafIndex: 999 }, "fixture-passphrase"),
  /exceeds maxLeaves/
);
for (const badNet of ["devnet", "regtest", "invalid"]) {
  assert.throws(() => sdk.encodeP2SAddress("00", badNet), /Unsupported Ergo network/);
  assert.throws(() => kit.encodeP2S("00", badNet), /Unsupported Ergo network/);
}
for (const kdf of [{ ...ks.kdf, iterations: 99999 }, { ...ks.kdf, iterations: 2000001 }, { ...ks.kdf, saltHex: "00" }])
  await assert.rejects(sdk.decryptKeystoreV1({ ...ks, kdf }, "fixture-passphrase"));
await assert.rejects(sdk.decryptKeystoreV1({ ...ks, cipher: { ...ks.cipher, ivHex: "00" } }, "fixture-passphrase"));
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
  // Corrupted/unreadable HWM file MUST also fail closed without signing or overwriting the HWM file.
  const hwmFiles = fs.readdirSync(dir).filter((name) => name.startsWith("xmss-hwm-"));
  assert.equal(hwmFiles.length, 1);
  const hwmPath = path.join(dir, hwmFiles[0]);
  const savedHwmText = fs.readFileSync(hwmPath, "utf8");
  for (const badHwm of ["corrupt", "", "-1", "2x"]) {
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
  const deposit = { value: 1000000, boxIdHex: "bc".repeat(32), creationHeight: params.height };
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
  // is reserved. A tree of two leaves keeps these tests fast.
  const treeDepth = 1;
  const root = pq.toHex(pq.buildXmssTree(pq.TIERS[params.tierName], treeDepth, pq.fromHex(params.masterSeedHex), pq.fromHex(params.vaultNftHex), 0).root);
  const partial = (changes) => sdk.buildAndSignHashVaultTx({ ...params, treeDepth, ...changes });
  const closing = (changes) => sdk.buildAndSignHashVaultTx({ ...closeAt(1), treeDepth, ...changes });
  const escape = (changes) => sdk.buildAndSignHybridEscapeTx({ ...hybridClosing, treeDepth, leafIndex: 1, ...changes });
  const merging = (changes) => sdk.buildDepositMergeTx({ ...params, treeDepth, depositInputs: [deposit], ...changes });
  const refuse = (build, changes, reason) => {
    assert.throws(() => build(changes), reason);
    assert.deepEqual(fs.readdirSync(dir), []);
  };
  const accept = (build, changes) => {
    const output = build(changes).tx.outputs;
    for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
    return output;
  };
  const int = (n) => pq.toHex(sdk.encodeIntConst(n));
  const coll = (hex) => pq.toHex(sdk.encodeByteArrayConst(pq.fromHex(hex)));
  const point = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

  const retired = /this terminal spend retires/;
  const incomplete = /vault script of this NFT/;
  for (const [build, changes, reason] of [
    [closing, { recipientErgoTreeHex: params.vaultErgoTreeHex }, retired],
    [closing, { recipientErgoTreeHex: `00${params.vaultNftHex}` }, retired],
    [escape, { recipientErgoTreeHex: `00${root.toUpperCase()}`, carryNftToRecipient: true }, retired],
    [partial, { recipientErgoTreeHex: params.vaultErgoTreeHex.toUpperCase() }, incomplete],
    [partial, { recipientErgoTreeHex: template.stubErgoTreeHex }, incomplete],
    [partial, { recipientErgoTreeHex: "00AA", vaultErgoTreeHex: "00aa" }, incomplete],
    [partial, { recipientErgoTreeHex: "00aa", vaultErgoTreeHex: "00AA" }, incomplete],
    [partial, { recipientErgoTreeHex: undefined, vaultErgoTreeHex: undefined }, /outputs\[0\] has no script/],
  ]) refuse(build, changes, reason);
  accept(partial, { recipientErgoTreeHex: `00${params.vaultNftHex}${root}` });
  accept(escape, { recipientErgoTreeHex: `00${params.vaultNftHex}`, carryNftToRecipient: true });
  assert.equal(accept(escape, { isTerminal: false, leafIndex: 0, sendAmount: 0, newHotOwnerPkHex: point }).length, 1); // no recipient

  // A vault of this NFT is a valid recipient with the NFT and the registers of a resting vault under another root.
  const freshRoot = coll("ab".repeat(root.length / 2));
  const hashRegisters = { R4: int(leafCount - 1), R5: freshRoot };
  const hybridRegisters = { R4: `07${point}`, R5: int(0), R6: int(1), R7: freshRoot, R8: int(0), R9: coll("") };
  const notRoot = [coll("ab"), `10${coll("00".repeat(root.length / 2)).slice(2)}`];
  for (const [recipientErgoTreeHex, fresh, wrong] of [
    [params.vaultErgoTreeHex, hashRegisters, { R4: [int(-1), int(leafCount)], R5: notRoot, R6: [int(0)] }],
    [hybridClosing.vaultErgoTreeHex, hybridRegisters, { R4: [int(0)], R5: [int(1)], R6: [int(-1), int(2)], R7: notRoot, R8: [int(1)], R9: [coll("00")] }],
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

  // Consensus rules of the outputs: a script, at most 4,096 B, 360 nanoERG for each byte, and registers which a node keeps.
  const manyTokens = Array.from({ length: 125 }, (_, i) => ({ tokenId: pq.toHex(pq.blake2b256(`token ${i}`)), amount: 1 }));
  const tooBig = /outputs\[0\] is \d+ B, above the consensus maximum of 4096 B/;
  for (const build of [partial, escape, merging]) refuse(build, { extraTokens: manyTokens }, tooBig);
  assert.throws(() => sdk.buildSoloRentRefreshTx({ ...refresh, extraTokens: manyTokens }), tooBig);
  refuse(partial, { recipientErgoTreeHex: "" }, /outputs\[1\] has no script/);
  const pay = (value, recipientRegisters) => ({ extraTokens: [], inputValue: value, sendAmount: value, feeAmount: 0, recipientRegisters });
  const filled = (length) => ({ R4: coll("00".repeat(length)) });
  const [sample] = accept(escape, pay(2000000, filled(3000)));
  const fullLength = 3000 + 4096 - 33 - sdk.serializeBoxCandidateBytesWithoutRef({ ...sample, ergoTreeHex: sample.ergoTree }).length;
  refuse(escape, pay(2000000, filled(fullLength + 1)), /outputs\[0\] is 4097 B, above/);
  refuse(escape, pay(4096 * 360 - 1, filled(fullLength)), /below the consensus minimum of 1474560 nanoERG for 4096 B/);
  accept(escape, pay(4096 * 360, filled(fullLength)));
  for (const value of ["", "0101", "02", "020000", "0480", "048000", "110180", "100204", "0e02ab", "0e01abcd", "08ce00",
    `07${"00".repeat(33)}`, `08cd${"00".repeat(33)}`]) {
    refuse(escape, pay(2000000, { R4: value }), /outputs\[0\]\.R4 must be one canonical constant/);
  }
  for (const registers of [
    { R4: "02ff", R5: int(-5), R6: pq.toHex(sdk.encodeLongConst(-7)), R7: `07${point}`, R8: `08cd${point}`, R9: coll("00FF") },
    { R4: pq.toHex(sdk.encodeIntArrayConst([1, -2])), R5: pq.toHex(sdk.encodeLongArrayConst([5, -6])).toUpperCase() },
  ]) assert.deepEqual(accept(escape, pay(2000000, registers))[0].additionalRegisters, registers);

  // No input can be newer than the outputs, also when the age limit is lifted.
  for (const build of [partial, escape, merging]) {
    refuse(build, { allowMatureBoxSign: true, inputCreationHeight: undefined }, /inputCreationHeight is required/);
    refuse(build, { allowMatureBoxSign: true, inputCreationHeight: params.height + 1 }, /Invalid inputCreationHeight/);
  }
  refuse(merging, { depositInputs: [{ ...deposit, creationHeight: undefined }] }, /depositInputs\[\]\.creationHeight must be/);
  refuse(merging, { depositInputs: [deposit, { ...deposit, creationHeight: params.height + 1 }] }, /Invalid depositInputs\[\]\.creationHeight/);
  const mature = { height: params.inputCreationHeight + 800000 };
  refuse(partial, mature, /approaching\/past 3-year/);
  accept(partial, { ...mature, allowMatureBoxSign: true });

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
  await assert.rejects(inBrowser({ ...params, leafIndex: 2 }), /STOP-on-rollback/);
  assert.equal(built.merkleRootHex, fixture.merkleRootHex, "JS merkleRoot mismatch with Scala fixture!");
  if (outPath) fs.writeFileSync(outPath, JSON.stringify(built, null, 2), "utf8");
  console.log(`JS_TX_BUILT tier=${fixture.tierName} outsDigest=${built.outsDigestHex.slice(0, 16)}... outputs=${built.tx.outputs.length}`);
} finally {
  for (const name of fs.readdirSync(dir)) fs.unlinkSync(path.join(dir, name));
  fs.rmdirSync(dir);
}
