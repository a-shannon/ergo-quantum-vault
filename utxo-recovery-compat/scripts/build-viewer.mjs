#!/usr/bin/env node
'use strict';

/**
 * Deterministic static viewer builder (zero external dependencies).
 * Fails closed if vectors/receipt.json is missing, incomplete, or if any of
 * the 5 tracked vector/TSV files disagrees with vectors/receipt.json.
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const suiteRoot = resolve(__dirname, '..');
const vectorsDir = resolve(suiteRoot, 'vectors');

const EXPECTED_FILES = [
  'bitcoin-controls.tsv',
  'bitcoin-inventory.tsv',
  'capacity-defaults.json',
  'derivation-dialects.json',
  'hardened-boundary.json',
];

const EXPECTED_VERIFICATION_SCOPE =
  'Single-input SegWit v0 script evaluation via libbitcoinconsensus (pre-Taproot flags); not full transaction or block validation.';

const sha256 = buf => createHash('sha256').update(buf).digest('hex');

const receipt = JSON.parse(readFileSync(resolve(vectorsDir, 'receipt.json'), 'utf8'));
assert.equal(receipt.schema, 'utxo-seed-proof-compat.receipt.v1');
assert.equal(receipt.bitcoinCoreVersion, '26.0');
assert.equal(receipt.verificationScope, EXPECTED_VERIFICATION_SCOPE);
assert.deepEqual(Object.keys(receipt.fileSha256).sort(), EXPECTED_FILES, 'Receipt must pin exact 5 tracked files');

for (const fileName of EXPECTED_FILES) {
  const actualSha = sha256(readFileSync(resolve(vectorsDir, fileName)));
  assert.equal(actualSha, receipt.fileSha256[fileName], `Fail-closed: ${fileName} SHA-256 disagrees with vectors/receipt.json`);
}

const dialects = JSON.parse(readFileSync(resolve(vectorsDir, 'derivation-dialects.json'), 'utf8'));
const boundary = JSON.parse(readFileSync(resolve(vectorsDir, 'hardened-boundary.json'), 'utf8'));
const capacity = JSON.parse(readFileSync(resolve(vectorsDir, 'capacity-defaults.json'), 'utf8'));

const payload = JSON.stringify({ dialects, boundary, capacity, receipt });
assert(!payload.includes('</script'), 'Unsafe script closing sequence in embedded JSON');
assert(!payload.includes('<'), 'Unexpected HTML tag character in embedded JSON');

const template = readFileSync(resolve(suiteRoot, 'viewer', 'template.html'), 'utf8').replace(/\r\n/g, '\n');
assert.equal(template.split('__SUITE_DATA__').length, 2, 'Expected single __SUITE_DATA__ placeholder');

const html = template.replace('__SUITE_DATA__', payload);
const outPath = resolve(suiteRoot, 'viewer', 'index.html');
writeFileSync(outPath, html, 'utf8');

const htmlSha = sha256(Buffer.from(html, 'utf8'));
console.log(`Built viewer/index.html (${Buffer.byteLength(html, 'utf8')} bytes, SHA-256 ${htmlSha})`);

if (process.argv.includes('--sync-docs')) {
  const docsDir = resolve(suiteRoot, '..', 'docs', 'utxo-recovery-compat');
  mkdirSync(docsDir, { recursive: true });
  const docsOut = resolve(docsDir, 'index.html');
  writeFileSync(docsOut, html, 'utf8');
  assert.equal(sha256(readFileSync(docsOut)), htmlSha);
  console.log('Synced byte-identical copy to docs/utxo-recovery-compat/index.html');
}
