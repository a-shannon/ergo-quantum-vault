#!/usr/bin/env node
'use strict';

/**
 * Offline Playwright regression test for viewer/index.html.
 * Verifies zero network requests, zero horizontal overflow across 320/390/1080px,
 * interactive controls across all 3 exhibits, per-case serialized tx lengths,
 * and exact download bytes.
 */

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { resolve } = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

const suiteRoot = resolve(__dirname, '..');
const htmlPath = resolve(suiteRoot, 'viewer', 'index.html');
const receipt = JSON.parse(readFileSync(resolve(suiteRoot, 'vectors', 'receipt.json'), 'utf8'));
const boundary = JSON.parse(readFileSync(resolve(suiteRoot, 'vectors', 'hardened-boundary.json'), 'utf8'));

(async () => {
  const browser = await chromium.launch({ headless: true });
  try {
    for (const width of [320, 390, 1080]) {
      const context = await browser.newContext({ viewport: { width, height: 900 }, acceptDownloads: true });
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', err => errors.push(err.message));
      page.on('request', req => {
        const url = req.url();
        if (!url.startsWith('file://') && !url.startsWith('blob:') && !url.startsWith('data:')) {
          errors.push(`Unexpected network request: ${url}`);
        }
      });

      await page.goto(pathToFileURL(htmlPath).href);
      const checkFits = async label => {
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
        assert.equal(overflow, false, `Horizontal overflow at ${width}px on ${label}`);
      };

      await checkFits('Exhibit 1');
      const keys = await page.locator('#threeKeys code').allTextContents();
      assert.deepEqual(keys.map(key => key.slice(0, 10)), ['032edaf9e5', '0209bbe588', '030c57e5dd']);
      assert.equal(await page.locator('#histPreserved').textContent(), '4');
      assert.equal(await page.locator('#histStranded').textContent(), '7');
      await page.locator('input[data-dialect="btcutil-issue172"]').check();
      assert.equal(await page.locator('#histPreserved').textContent(), '6');
      assert.equal(await page.locator('#histStranded').textContent(), '5');

      await page.locator('input[data-dialect="bitcore-noncompliant-bip32"]').check();
      assert.equal(await page.locator('#histPreserved').textContent(), '8');
      assert.equal(await page.locator('#histStranded').textContent(), '3');

      await page.locator('input[data-dialect="ergo-pre1627-compact"]').check();
      assert.equal(await page.locator('#histPreserved').textContent(), '10');
      assert.equal(await page.locator('#histStranded').textContent(), '1');

      await page.locator('input[data-dialect="ergo-pre-eip3-path"]').check();
      assert.equal(await page.locator('#histPreserved').textContent(), '11');
      assert.equal(await page.locator('#histStranded').textContent(), '0');

      // Exhibit 2: Below the hardened line
      await page.locator('[aria-controls="tab-hardened"]').click();
      await checkFits('Exhibit 2');
      for (const [sel, expectedSeed] of [
        ['[data-code="60"]', 'PASS'],
        ['[data-code="52"]', 'FAIL'],
        ['[data-code="56"]', 'FAIL'],
        ['[data-mode="adversary"]', 'FAIL (Blocked)'],
      ]) {
        await page.locator(sel).click();
        assert.equal(await page.locator('#wtxidValue').textContent(), receipt.adversaryForgedWtxid);
        assert.equal(await page.locator('#seedVerdict').textContent(), expectedSeed);
        assert.equal(await page.locator('#txSizeLabel').textContent(), 'Serialized transaction: 349 bytes');
      }

      // Verify a non-349-byte case displays its exact per-case serialized length
      const non349 = boundary.inventory.find(r => r.txBytes !== 349);
      assert(non349, 'Expected at least one non-349-byte case');
      await page.locator('#invGrid button').nth(non349.code).click();
      assert.equal(
        await page.locator('#txSizeLabel').textContent(),
        `Serialized transaction: ${non349.txBytes} bytes`
      );

      assert.equal(await page.locator('#invGrid button').count(), 64);
      const csvWait = page.waitForEvent('download');
      await page.locator('#csvDownload').click();
      const csvPath = await (await csvWait).path();
      const csvLines = readFileSync(csvPath, 'utf8').trimEnd().split('\n');
      assert.equal(csvLines.length, 65);
      assert(csvLines[0].includes('tx_bytes'));

      // Exhibit 3: Migration capacity
      await page.locator('[aria-controls="tab-capacity"]').click();
      await checkFits('Exhibit 3');
      assert.equal(await page.locator('#outProofsBlock').textContent(), '7');
      assert.equal(await page.locator('#outUtxosBlock').textContent(), '7');
      await page.locator('#capPresets button').nth(1).click();
      assert.equal(await page.locator('#outProofsBlock').textContent(), '7');
      assert.equal(await page.locator('#outUtxosBlock').textContent(), '112');

      const dlWait = page.waitForEvent('download');
      await page.locator('#dlReceipt').click();
      const dlPath = await (await dlWait).path();
      assert.deepEqual(JSON.parse(readFileSync(dlPath, 'utf8')), receipt);

      assert.deepEqual(errors, [], `Browser errors at ${width}px: ${errors.join('; ')}`);
      await context.close();
      console.log(`Browser regression OK at ${width}px (zero network, zero overflow, all 3 exhibits + exact per-case bytes + downloads verified)`);
    }
  } finally {
    await browser.close();
  }
})().catch(err => {
  console.error(err);
  process.exit(1);
});
