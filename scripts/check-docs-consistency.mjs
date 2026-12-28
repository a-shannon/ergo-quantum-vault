#!/usr/bin/env node
/**
 * Documentation, link, count, explorer-txId, typography, and generic hygiene consistency guard.
 *
 * Verifies:
 *  1. Zero em dashes (U+2014) or en dashes (U+2013) and zero leaked local filesystem paths
 *     across ALL tracked text files (docs, HTML, JS/TS, Scala, Lean, workflows, JSON),
 *     allowing only the explicit path-sanitizer unit test fixtures in `SlhDsaNodeBenchmarkSpec.scala`.
 *  2. Every relative Markdown link (and fragment anchor when targeting a local .md file) resolves on disk.
 *  3. Every Ergo explorer `/transactions/<hex>` URL uses an exact 64-character hexadecimal transaction ID.
 *  4. Cross-document count and constant parity (live ScalaTest suite count, Scala test count via
 *     `--scala-tests <N>`, Rule B negative-case count via `--rule-b-negatives <M>`, Canary #0
 *     rent window `#2,982,872`/`#2,982,873`, Hybrid block `#1,937,559`, README conciseness).
 *  5. `docs/slhdsa-spend-vectors-v1.json` pure-ASCII hygiene, `8` positive cases (`6` sig-bearing),
 *     `6` replayable negative/behavioral controls, exact `64 B` stub formula match, and zero secret fields,
 *     plus `docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json` pinned commit and secret hygiene.
 *  6. `docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json` pure-ASCII hygiene, strict recursive schema key allowlist,
 *     11-block contiguous anchor heights (`#1,940,080..#1,940,090`), recomputed class/template nanoERG,
 *     per-class sums, and `cohortCoveragePct`, plus zero P2PK/hex/Base58 disclosure in notes.
 *  7. `docs/claims.json` hardcoded evidence-tier allowlist, exactly `33` claims with the hardcoded required IDs, non-circular source checks,
 *     and `anchorTokens` consistency binding each claim `value` to its document `checks[].substring`;
 *     every `externalEvidenceSha256` must be pinned in hardcoded `REQUIRED_CLAIM_SHA256` (an unpinned digest fails).
 *  8. `formal/Audit.lean` live `#print axioms` count (exactly `202` distinct entries = `194` named theorems + `8`
 *     projections) and its README/REVIEW/architecture mirrors.
 *  9. Wave 4 anchors: SHRINCS Section 8.3 `1,365 B` / `343` vs `344` parity boundary and Lean scope,
 *     Layer 3 Section 3.1 Mode J1 `k_max = 58` and Mode J2 non-unlinkability, and "unaudited" qualifiers
 *     in `README.md` and `docs/MAINTAINER-DECISION-BRIEF.md`.
 * 10. Wave 5 anchors: Zero-Copy `367`/`399` tx/blk and `1,304 B`, `W_v2-C` `2,520`/`2,808` vs `2,360`,
 *     Mode J3 `k_max = 125`, Lean `116/366` cutoff with both parity assumptions, `Split-R*` `2^17` / `23.9x`,
 *     "offline-tested, unaudited" qualifiers, and repository-wide bans on the false `2^70.18` / `115.63`
 *     figures and on any unqualified 128-bit quantum security claim.
 *
 * Usage:
 *   node scripts/check-docs-consistency.mjs [--scala-tests <N>] [--rule-b-negatives <M>]
 */
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const args = process.argv.slice(2);
function getIntArg(flag) {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return null;
  const val = Number.parseInt(args[idx + 1], 10);
  if (!Number.isInteger(val) || val <= 0) {
    throw new Error(`Invalid value for ${flag}: ${args[idx + 1]}`);
  }
  return val;
}

const cliScalaTests = getIntArg("--scala-tests");
const cliRuleBNegatives = getIntArg("--rule-b-negatives");

const errors = [];

function rel(p) {
  return path.relative(repoRoot, p).replace(/\\/g, "/");
}

const SKIP_DIRS = new Set([".git", "target", "node_modules", ".lake"]);

function collectFiles(dir, predicate, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

function githubSlug(heading) {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[`*_~]/g, "")
    .replace(/[^\p{L}\p{N}\s-]/gu, "")
    .replace(/\s/g, "-");
}

function extractHeadings(mdText) {
  const slugs = new Set();
  const counts = new Map();
  let inFence = false;
  for (const rawLine of mdText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (line.startsWith("```")) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const m = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (!m) continue;
    const base = githubSlug(m[1]);
    const prev = counts.get(base) || 0;
    counts.set(base, prev + 1);
    slugs.add(prev === 0 ? base : `${base}-${prev}`);
  }
  return slugs;
}

// 1. Collect ALL tracked text files via git ls-files (falls back to directory walk if .git absent)
const TEXT_EXTS = new Set([
  ".md",
  ".html",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".scala",
  ".sbt",
  ".yml",
  ".yaml",
  ".json",
  ".lean",
  ".txt",
  ".py",
  ".rs",
  ".toml",
]);

function listTrackedTextFiles() {
  try {
    const raw = execFileSync("git", ["ls-files", "-z"], { cwd: repoRoot, encoding: "utf8" });
    return raw
      .split("\0")
      .filter(Boolean)
      .filter((r) => TEXT_EXTS.has(path.extname(r).toLowerCase()))
      .map((r) => path.join(repoRoot, r))
      .filter((p) => fs.existsSync(p));
  } catch {
    const out = [];
    function walk(d) {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(d, e.name);
        if (e.isDirectory()) walk(full);
        else if (TEXT_EXTS.has(path.extname(e.name).toLowerCase())) out.push(full);
      }
    }
    walk(repoRoot);
    return out;
  }
}

const trackedTextFiles = listTrackedTextFiles();
// Include untracked docs/scripts/src newly created in a clean working tree before staging
const extraDirs = ["docs", "scripts", "formal", ".github", "src"];
const seenPaths = new Set(trackedTextFiles.map((p) => path.resolve(p)));
for (const top of ["README.md", "DESIGN.md", "SECURITY_AUDIT_PACK.md"]) {
  const full = path.resolve(repoRoot, top);
  if (fs.existsSync(full) && !seenPaths.has(full)) {
    trackedTextFiles.push(full);
    seenPaths.add(full);
  }
}
for (const dirName of extraDirs) {
  const dirPath = path.join(repoRoot, dirName);
  if (!fs.existsSync(dirPath)) continue;
  for (const p of collectFiles(dirPath, (f) => TEXT_EXTS.has(path.extname(f).toLowerCase()))) {
    const abs = path.resolve(p);
    if (!seenPaths.has(abs)) {
      trackedTextFiles.push(abs);
      seenPaths.add(abs);
    }
  }
}

// Generic public hygiene patterns only (zero hardcoded private identifiers; zero self-exemption!)
const forbiddenPatterns = [
  { name: "em-dash (U+2014)", re: /\u2014/ },
  { name: "en-dash (U+2013)", re: /\u2013/ },
  { name: "Windows local user path", re: /\b[A-Za-z]:(?:[/\\]|\\\\)(?:Users|Documents and Settings)(?:[/\\]|\\\\)/i },
  { name: "Windows local drive path", re: /(?:^|[\s(`"'=]|file:\/\/)[A-Za-z]:(?:[/\\]|\\\\)[A-Za-z0-9_.-]+(?:[/\\]|\\\\)/ },
  { name: "POSIX local home path", re: /(?:^|[\s(`"'=]|file:\/\/)\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/|$|[\s)`"',;:])/ },
];

for (const filePath of trackedTextFiles) {
  const relPath = rel(filePath);
  const text = fs.readFileSync(filePath, "utf8");
  const lines = text.split(/\r?\n/);
  let inSanitizerFixtureBlock = false;
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    // Allow explicit path-sanitizer unit test fixtures in SlhDsaNodeBenchmarkSpec.scala via explicit markers
    if (relPath === "src/test/scala/ergo/quantum/SlhDsaNodeBenchmarkSpec.scala") {
      if (line.includes("PATH-SANITIZER-FIXTURE-BEGIN")) {
        inSanitizerFixtureBlock = true;
        return;
      }
      if (line.includes("PATH-SANITIZER-FIXTURE-END")) {
        inSanitizerFixtureBlock = false;
        return;
      }
      if (inSanitizerFixtureBlock) {
        return;
      }
    }
    for (const pat of forbiddenPatterns) {
      if (pat.re.test(line)) {
        errors.push(`${relPath}:${lineNo}: forbidden ${pat.name}`);
      }
    }
  });
}

// 2. Verify all relative markdown links, anchors, and exact 64-hex explorer transaction IDs
const allMd = trackedTextFiles.filter((p) => {
  const r = rel(p);
  return r.endsWith(".md") && !r.startsWith("utxo-recovery-compat/");
});
const headingCache = new Map();
function getHeadings(p) {
  const key = path.resolve(p);
  if (!headingCache.has(key)) {
    headingCache.set(key, extractHeadings(fs.readFileSync(key, "utf8")));
  }
  return headingCache.get(key);
}

const mdLinkRe = /\[[^\]]*\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g;
const explorerTxRe = /https?:\/\/[^\s)"']*\/transactions\/([^\s/#?)"']+)/g;
let linksChecked = 0;
let explorerTxChecked = 0;

// Validate exact 64-hex explorer transaction IDs across both Markdown and HTML files
const txScanFiles = trackedTextFiles.filter((p) => {
  const r = rel(p);
  return (r.endsWith(".md") || r.endsWith(".html")) && !r.startsWith("utxo-recovery-compat/");
});
for (const scanPath of txScanFiles) {
  const lines = fs.readFileSync(scanPath, "utf8").split(/\r?\n/);
  let inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (scanPath.endsWith(".md") && line.trim().startsWith("```")) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    explorerTxRe.lastIndex = 0;
    let txMatch;
    while ((txMatch = explorerTxRe.exec(line)) !== null) {
      const txId = txMatch[1];
      // Skip template placeholders in JS/HTML strings such as `${txId}`
      if (txId.startsWith("${") || txId.startsWith("<")) continue;
      explorerTxChecked += 1;
      if (!/^[0-9a-fA-F]{64}$/.test(txId)) {
        errors.push(
          `${rel(scanPath)}:${i + 1}: invalid explorer transaction ID (expected 64 hex): ${txId}`
        );
      }
    }
  }
}

for (const mdPath of allMd) {
  const text = fs.readFileSync(mdPath, "utf8");
  let inFence = false;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim().startsWith("```")) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;

    // Strip inline code spans (`...`) so ErgoScript expressions like `executeFromVar[SigmaProp](7)` are not mistaken for links
    const strippedLine = line.replace(/`[^`]*`/g, "");
    mdLinkRe.lastIndex = 0;
    let m;
    while ((m = mdLinkRe.exec(strippedLine)) !== null) {
      const rawTarget = m[1];
      if (
        rawTarget.startsWith("http://") ||
        rawTarget.startsWith("https://") ||
        rawTarget.startsWith("mailto:")
      ) {
        continue;
      }
      linksChecked += 1;
      const hashIdx = rawTarget.indexOf("#");
      const filePart = hashIdx >= 0 ? rawTarget.slice(0, hashIdx) : rawTarget;
      const anchor = hashIdx >= 0 ? rawTarget.slice(hashIdx + 1) : "";
      const targetPath = filePart ? path.resolve(path.dirname(mdPath), filePart) : mdPath;
      if (!fs.existsSync(targetPath)) {
        errors.push(`${rel(mdPath)}:${i + 1}: broken relative link '${rawTarget}'`);
        continue;
      }
      if (anchor && fs.statSync(targetPath).isFile() && targetPath.endsWith(".md")) {
        const slugs = getHeadings(targetPath);
        if (!slugs.has(anchor.toLowerCase())) {
          errors.push(
            `${rel(mdPath)}:${i + 1}: missing anchor '#${anchor}' in ${rel(targetPath)}`
          );
        }
      }
    }
  }
}

// 3. Cross-document count and key constant parity
const specFiles = collectFiles(path.join(repoRoot, "src", "test", "scala"), (p) => p.endsWith("Spec.scala"));
const suiteCount = specFiles.length;

function readDoc(relPath) {
  return fs.readFileSync(path.join(repoRoot, relPath), "utf8");
}

const readmeText = readDoc("README.md");
const auditPackText = readDoc("SECURITY_AUDIT_PACK.md");
const archText = readDoc("docs/PQ-MIGRATION-ARCHITECTURE.md");
const walletSpecText = readDoc("docs/WALLET-INTEGRATION-SLHDSA.md");
const ruleBSpecText = readDoc("docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md");
const evidenceLogText = readDoc("docs/EVIDENCE-LOG.md");
const releaseNotesText = readDoc("docs/RELEASE-NOTES-v2.0.0-hardened.md");
const maintainerBriefText = readDoc("docs/MAINTAINER-DECISION-BRIEF.md");
const walletQuickstartText = readDoc("docs/WALLET-QUICKSTART-CHECKLIST.md");

const readmeLines = readmeText.split(/\r?\n/).length;
const README_MAX_LINES = 86;
if (readmeLines > README_MAX_LINES) {
  errors.push(`README.md exceeds concise front-door budget (${readmeLines} > ${README_MAX_LINES} lines)`);
}
for (const reqLink of [
  "docs/PQ-MIGRATION-ARCHITECTURE.md",
  "docs/WALLET-INTEGRATION-SLHDSA.md",
  "docs/MAINTAINER-DECISION-BRIEF.md",
  "docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md",
  "docs/WALLET-QUICKSTART-CHECKLIST.md",
  "docs/migration-simulator.html",
  "docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json",
  "docs/claims.json",
  "scripts/ergo-pq-readiness-scorecard.mjs",
]) {
  if (!readmeText.includes(reqLink)) {
    errors.push(`README.md must link ${reqLink}`);
  }
}

// Extract and cross-check Scala test total across docs (and against --scala-tests if supplied by CI)
const scalaTestMatches = [
  { file: "README.md (code block)", m: /Run all (\d+) Scala tests across (\d+) suites/.exec(readmeText) },
  { file: "README.md (highlights)", m: /`(\d+)\/\1` Scala tests across `(\d+)` suites/.exec(readmeText) },
  { file: "SECURITY_AUDIT_PACK.md", m: /\*\*(\d+) \/ \1\*\* ScalaTest cases passed across (\d+) suites/.exec(auditPackText) },
  { file: "docs/RELEASE-NOTES-v2.0.0-hardened.md", m: /`(\d+)\/\1` tests across `(\d+)` suites/.exec(releaseNotesText) },
  { file: "docs/MAINTAINER-DECISION-BRIEF.md (spot check)", m: /Runs all (\d+) Scala tests across (\d+) suites/.exec(maintainerBriefText) },
];
const scalaTestCountOnlyMatches = [
  { file: "docs/MAINTAINER-DECISION-BRIEF.md (TL;DR)", m: /`sbt test` \((\d+) tests/.exec(maintainerBriefText) },
  { file: "docs/WALLET-QUICKSTART-CHECKLIST.md", m: /`sbt test` \(`(\d+)` tests\)/.exec(walletQuickstartText) },
];
const foundScalaCounts = new Set();
for (const entry of scalaTestMatches) {
  if (!entry.m) {
    errors.push(`${entry.file}: missing expected Scala test/suite count pattern`);
    continue;
  }
  const testsN = Number.parseInt(entry.m[1], 10);
  const suitesN = Number.parseInt(entry.m[2], 10);
  foundScalaCounts.add(testsN);
  if (suitesN !== suiteCount) {
    errors.push(`${entry.file}: cites ${suitesN} Scala suites, actual Spec.scala count is ${suiteCount}`);
  }
  if (cliScalaTests !== null && testsN !== cliScalaTests) {
    errors.push(`${entry.file}: cites ${testsN} Scala tests, live CI run executed ${cliScalaTests}`);
  }
}
for (const entry of scalaTestCountOnlyMatches) {
  if (!entry.m) {
    errors.push(`${entry.file}: missing expected Scala test count pattern`);
    continue;
  }
  const testsN = Number.parseInt(entry.m[1], 10);
  foundScalaCounts.add(testsN);
  if (cliScalaTests !== null && testsN !== cliScalaTests) {
    errors.push(`${entry.file}: cites ${testsN} Scala tests, live CI run executed ${cliScalaTests}`);
  }
}
if (foundScalaCounts.size > 1) {
  errors.push(`Disagreeing Scala test totals across docs: ${[...foundScalaCounts].join(", ")}`);
}

// Extract and cross-check Rule B negative-case count across docs (and against --rule-b-negatives if supplied)
const ruleBMatches = [
  { file: "README.md", m: /\((\d+) negative cases\)/.exec(readmeText) },
  { file: "SECURITY_AUDIT_PACK.md (Section 1)", m: /`(\d+)` programmatically counted negative cases/.exec(auditPackText) },
  { file: "SECURITY_AUDIT_PACK.md (Section 2.4)", m: /and `(\d+)` programmatically counted negative cases; Section 2\.7/.exec(auditPackText) },
  { file: "docs/PQ-MIGRATION-ARCHITECTURE.md (Section 7)", m: /`(\d+)` automated negative import\/guard cases/.exec(archText) },
  { file: "docs/PQ-MIGRATION-ARCHITECTURE.md (Section 8)", m: /\(`(\d+)` negative checks\)/.exec(archText) },
  { file: "docs/WALLET-INTEGRATION-SLHDSA.md", m: /passes all `(\d+)` negative checks/.exec(walletSpecText) },
  { file: "docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md", m: /exercises it across `(\d+)` negative cases/.exec(ruleBSpecText) },
];
const foundRuleBCounts = new Set();
for (const entry of ruleBMatches) {
  if (!entry.m) {
    errors.push(`${entry.file}: missing expected Rule B negative-case count pattern`);
    continue;
  }
  const n = Number.parseInt(entry.m[1], 10);
  foundRuleBCounts.add(n);
  if (cliRuleBNegatives !== null && n !== cliRuleBNegatives) {
    errors.push(`${entry.file}: cites ${n} Rule B negative cases, live run reported ${cliRuleBNegatives}`);
  }
}
if (foundRuleBCounts.size > 1) {
  errors.push(`Disagreeing Rule B negative-case totals across docs: ${[...foundRuleBCounts].join(", ")}`);
}

// Cross-check Canary #0 rent window (#2,982,872 / #2,982,873) and Hybrid mainnet block (#1,937,559)
for (const [name, txt] of [
  ["README.md", readmeText],
  ["SECURITY_AUDIT_PACK.md", auditPackText],
  ["docs/PQ-MIGRATION-ARCHITECTURE.md", archText],
  ["docs/EVIDENCE-LOG.md", evidenceLogText],
  ["docs/RELEASE-NOTES-v2.0.0-hardened.md", releaseNotesText],
]) {
  if (!txt.includes("#2,982,872") || !txt.includes("#2,982,873")) {
    errors.push(`${name}: missing consistent Canary #0 rent boundary (#2,982,872 / #2,982,873)`);
  }
}
for (const [name, txt] of [
  ["README.md", readmeText],
  ["docs/PQ-MIGRATION-ARCHITECTURE.md", archText],
  ["docs/WALLET-INTEGRATION-SLHDSA.md", walletSpecText],
  ["docs/EVIDENCE-LOG.md", evidenceLogText],
]) {
  if (!txt.includes("#1,937,559")) {
    errors.push(`${name}: missing consistent Hybrid Mainnet block reference #1,937,559`);
  }
}

// 4. Validate docs/slhdsa-spend-vectors-v1.json pure-ASCII & schema hygiene
const spendVecPath = path.join(repoRoot, "docs", "slhdsa-spend-vectors-v1.json");
if (!fs.existsSync(spendVecPath)) {
  errors.push("Missing docs/slhdsa-spend-vectors-v1.json");
} else {
  const raw = fs.readFileSync(spendVecPath, "utf8");
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) > 0x7f) {
      errors.push(`docs/slhdsa-spend-vectors-v1.json contains non-ASCII char at offset ${i}`);
      break;
    }
  }
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.positiveCases) || parsed.positiveCases.length !== 8) {
    errors.push(`docs/slhdsa-spend-vectors-v1.json expected 8 positiveCases, got ${parsed.positiveCases?.length}`);
  }
  const sigCount = (parsed.positiveCases || []).filter((c) => c.sigB64 !== null).length;
  if (sigCount !== 6) {
    errors.push(`docs/slhdsa-spend-vectors-v1.json expected 6 signature-bearing positiveCases, got ${sigCount}`);
  }
  if (!Array.isArray(parsed.negativeAndBehavioralControls) || parsed.negativeAndBehavioralControls.length !== 6) {
    errors.push(
      `docs/slhdsa-spend-vectors-v1.json expected 6 negativeAndBehavioralControls, got ${parsed.negativeAndBehavioralControls?.length}`
    );
  }
  const stubHex = parsed.fixtures?.pureScheme2?.mainnetStubHex || "";
  const expectedStubPrefixSpaced = stubHex.slice(0, 10).match(/../g).join(" ");
  const expectedStubSuffixSpaced = stubHex.slice(74).match(/../g).join(" ");
  if (!walletSpecText.includes(`${expectedStubPrefixSpaced} <blake2b256(ast)[32]> ${expectedStubSuffixSpaced}`)) {
    errors.push("docs/WALLET-INTEGRATION-SLHDSA.md 64 B stub hex formula drifted from docs/slhdsa-spend-vectors-v1.json");
  }
  for (const leakKey of ["seed48Hex", "skSeedHex", "skPrfHex", "bip39SeedHex", "leafHex", "leafHexes", "leaf", "secretHex", "vaultSeedHex"]) {
    if (raw.includes(`"${leakKey}"`)) {
      errors.push(`docs/slhdsa-spend-vectors-v1.json must not embed secret key '${leakKey}'`);
    }
  }
}

// 5. Validate committed upstream sigma-rust Hybrid Mode 0 co-signing bundle (pure-ASCII & zero secrets)
const rustBundlePath = path.join(repoRoot, "docs", "upstream-sigma-rust-hybrid-cosign-bundle-v1.json");
if (!fs.existsSync(rustBundlePath)) {
  errors.push("Missing docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json");
} else {
  const raw = fs.readFileSync(rustBundlePath, "utf8");
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) > 0x7f) {
      errors.push(`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json contains non-ASCII char at offset ${i}`);
      break;
    }
  }
  const parsed = JSON.parse(raw);
  if (!Array.isArray(parsed.cases) || parsed.cases.length !== 2) {
    errors.push(`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json expected 2 cases, got ${parsed.cases?.length}`);
  }
  if (parsed.upstreamSigmaRustCommit !== "e8689340518030c023ab8ba0bfd831ab6682512e") {
    errors.push("docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json missing exact pinned upstreamSigmaRustCommit");
  }
  for (const leakKey of ["seed48Hex", "skSeedHex", "skPrfHex", "bip39SeedHex", "leafHex", "leafHexes", "leaf", "secretHex", "vaultSeedHex"]) {
    if (raw.includes(`"${leakKey}"`)) {
      errors.push(`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json must not embed secret key '${leakKey}'`);
    }
  }
}

// 6. Validate sanitized Mainnet P2S Census v2 snapshot (pure-ASCII, recursive key allowlist, exact sums & zero P2PK/hex/Base58 disclosure)
const censusV2Path = path.join(repoRoot, "docs", "MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json");
let censusV2Contracts = 0;
function checkAllowedKeys(obj, allowedSet, label) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    errors.push(`${label}: expected plain object`);
    return;
  }
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      errors.push(`${label}: unexpected or disallowed key '${key}'`);
    }
  }
}
function checkNoHexOrAddressLeak(val, label) {
  if (typeof val === "string") {
    if (/\b9[1-9A-HJ-NP-Za-km-z]{30,}\b/.test(val)) {
      errors.push(`${label}: suspicious Base58 Mainnet address fragment in free text`);
    }
    if (/(?<![0-9a-fA-F])(?:0x)?[0-9a-fA-F]{8,}(?![0-9a-fA-F])/.test(val)) {
      errors.push(`${label}: unexpected hex identifier in free text`);
    }
  } else if (Array.isArray(val)) {
    val.forEach((item, idx) => checkNoHexOrAddressLeak(item, `${label}[${idx}]`));
  } else if (val && typeof val === "object") {
    errors.push(`${label}: unexpected nested object in free-text/scalar field`);
  } else {
    errors.push(`${label}: expected string or string array, got ${typeof val}`);
  }
}
function checkCleanString(val, label) {
  if (typeof val !== "string" || val.length === 0) {
    errors.push(`${label}: expected non-empty string`);
    return;
  }
  checkNoHexOrAddressLeak(val, label);
}
if (!fs.existsSync(censusV2Path)) {
  errors.push("Missing docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json");
} else {
  const raw = fs.readFileSync(censusV2Path, "utf8");
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) > 0x7f) {
      errors.push(`docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json contains non-ASCII char at offset ${i}`);
      break;
    }
  }
  if (/\b9[1-9A-HJ-NP-Za-km-z]{50}\b/.test(raw)) {
    errors.push("docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json must not embed any Ergo Mainnet P2PK address");
  }
  const parsed = JSON.parse(raw);
  checkAllowedKeys(
    parsed,
    new Set([
      "schema",
      "schemaVersion",
      "title",
      "generatedAtUtc",
      "consensusAnchor",
      "cohort",
      "method",
      "classSummary",
      "templateSummary",
      "architecturalNotes",
      "evidence",
    ]),
    "censusV2"
  );
  if (
    parsed.schema !== "ergo-pq-p2s-census-v2" ||
    parsed.schemaVersion !== 1 ||
    parsed.consensusAnchor?.network !== "mainnet" ||
    parsed.consensusAnchor?.headerChainContiguous !== true
  ) {
    errors.push("docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json invalid schema, version, network, or non-contiguous anchor headers");
  }
  if (parsed.consensusAnchor) {
    checkAllowedKeys(
      parsed.consensusAnchor,
      new Set([
        "network",
        "height",
        "headerId",
        "stateRoot",
        "timestampUtc",
        "role",
        "cohortPinHeight",
        "cohortPinHeaderId",
        "cohortPinStateRoot",
        "cohortPinRole",
        "fetchEndHeight",
        "fetchEndHeaderId",
        "reconfirmedHeight",
        "reconfirmedHeaderId",
        "reconfirmedStateRoot",
        "reconfirmedRole",
        "headerChainContiguous",
        "windowHeaders",
      ]),
      "censusV2.consensusAnchor"
    );
    if (typeof parsed.generatedAtUtc !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(parsed.generatedAtUtc)) {
      errors.push("censusV2.generatedAtUtc must be exact ISO-8601 UTC timestamp");
    }
    checkCleanString(parsed.consensusAnchor.role, "censusV2.consensusAnchor.role");
    checkCleanString(parsed.consensusAnchor.cohortPinRole, "censusV2.consensusAnchor.cohortPinRole");
    checkCleanString(parsed.consensusAnchor.reconfirmedRole, "censusV2.consensusAnchor.reconfirmedRole");
    if (typeof parsed.consensusAnchor.timestampUtc !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(parsed.consensusAnchor.timestampUtc)) {
      errors.push("censusV2.consensusAnchor.timestampUtc must be exact ISO-8601 UTC timestamp");
    }
    const wh = parsed.consensusAnchor.windowHeaders;
    if (!Array.isArray(wh) || wh.length !== 11) {
      errors.push(`docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json expected 11 windowHeaders, got ${wh?.length}`);
    } else {
      wh.forEach((hdr, idx) => {
        checkAllowedKeys(hdr, new Set(["height", "headerId", "stateRoot", "timestampUtc"]), `censusV2.windowHeaders[${idx}]`);
        const expectedHeight = 1940080 + idx;
        if (hdr.height !== expectedHeight) {
          errors.push(`censusV2.windowHeaders[${idx}]: expected height ${expectedHeight}, got ${hdr.height}`);
        }
        if (typeof hdr.headerId !== "string" || !/^[0-9a-f]{64}$/.test(hdr.headerId)) {
          errors.push(`censusV2.windowHeaders[${idx}]: invalid 64-hex headerId`);
        }
        if (typeof hdr.stateRoot !== "string" || !/^[0-9a-f]{66}$/.test(hdr.stateRoot)) {
          errors.push(`censusV2.windowHeaders[${idx}]: invalid 66-hex stateRoot`);
        }
        if (typeof hdr.timestampUtc !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(hdr.timestampUtc)) {
          errors.push(`censusV2.windowHeaders[${idx}]: invalid ISO-8601 UTC timestampUtc`);
        }
      });
      if (
        parsed.consensusAnchor.height !== wh[0].height ||
        parsed.consensusAnchor.headerId !== wh[0].headerId ||
        parsed.consensusAnchor.stateRoot !== wh[0].stateRoot ||
        parsed.consensusAnchor.cohortPinHeight !== wh[7].height ||
        parsed.consensusAnchor.cohortPinHeaderId !== wh[7].headerId ||
        parsed.consensusAnchor.cohortPinStateRoot !== wh[7].stateRoot ||
        parsed.consensusAnchor.fetchEndHeight !== wh[9].height ||
        parsed.consensusAnchor.fetchEndHeaderId !== wh[9].headerId ||
        parsed.consensusAnchor.reconfirmedHeight !== wh[10].height ||
        parsed.consensusAnchor.reconfirmedHeaderId !== wh[10].headerId ||
        parsed.consensusAnchor.reconfirmedStateRoot !== wh[10].stateRoot
      ) {
        errors.push("docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json anchor pins disagree with windowHeaders");
      }
    }
  }
  if (!parsed.cohort || typeof parsed.cohort !== "object" || Array.isArray(parsed.cohort)) {
    errors.push("censusV2.cohort is required");
  } else {
    checkAllowedKeys(
      parsed.cohort,
      new Set([
        "definition",
        "cohortThresholdErg",
        "cohortThresholdBasis",
        "cohortNominalThresholdErg",
        "contractsAtOrAboveNominalThreshold",
        "smallestCohortContractErg",
        "contractsDecoded",
        "contractsInCohort",
        "distinctTemplates",
        "treeSizeRangeBytes",
        "cohortErg",
        "cohortNanoErg",
        "totalNonProtocolContractSupplyErg",
        "totalNonProtocolContractSupplyBasis",
        "cohortCoveragePct",
        "addressesWithOneTree",
        "balanceCrossChecked",
      ]),
      "censusV2.cohort"
    );
    for (const numField of ["cohortThresholdErg", "cohortNominalThresholdErg", "smallestCohortContractErg", "totalNonProtocolContractSupplyErg"]) {
      if (typeof parsed.cohort[numField] !== "number" || !Number.isFinite(parsed.cohort[numField]) || parsed.cohort[numField] <= 0) {
        errors.push(`censusV2.cohort.${numField} must be a finite positive number`);
      }
    }
    if (!Number.isInteger(parsed.cohort.contractsAtOrAboveNominalThreshold) || parsed.cohort.contractsAtOrAboveNominalThreshold <= 0) {
      errors.push("censusV2.cohort.contractsAtOrAboveNominalThreshold must be a positive integer");
    }
    const tsr = parsed.cohort.treeSizeRangeBytes;
    if (!Array.isArray(tsr) || tsr.length !== 2 || !Number.isInteger(tsr[0]) || !Number.isInteger(tsr[1]) || tsr[0] <= 0 || tsr[1] < tsr[0]) {
      errors.push("censusV2.cohort.treeSizeRangeBytes must be a 2-element array of positive integers [min, max]");
    }
    if (!parsed.cohort.balanceCrossChecked || typeof parsed.cohort.balanceCrossChecked !== "object" || Array.isArray(parsed.cohort.balanceCrossChecked)) {
      errors.push("censusV2.cohort.balanceCrossChecked is required");
    } else {
      checkAllowedKeys(
        parsed.cohort.balanceCrossChecked,
        new Set(["addressesMatchingNodeBoxSum", "addressesWithCappedBoxFetch", "note"]),
        "censusV2.cohort.balanceCrossChecked"
      );
      if (
        !Number.isInteger(parsed.cohort.balanceCrossChecked.addressesMatchingNodeBoxSum) ||
        !Number.isInteger(parsed.cohort.balanceCrossChecked.addressesWithCappedBoxFetch)
      ) {
        errors.push("censusV2.cohort.balanceCrossChecked counts must be integers");
      }
      const checkedTotal =
        (parsed.cohort.balanceCrossChecked.addressesMatchingNodeBoxSum || 0) +
        (parsed.cohort.balanceCrossChecked.addressesWithCappedBoxFetch || 0);
      if (checkedTotal !== parsed.cohort.contractsDecoded) {
        errors.push(`censusV2.cohort.balanceCrossChecked sum (${checkedTotal}) != contractsDecoded (${parsed.cohort.contractsDecoded})`);
      }
    }
  }
  if (!parsed.method || typeof parsed.method !== "object" || Array.isArray(parsed.method)) {
    errors.push("censusV2.method is required");
  } else {
    checkAllowedKeys(parsed.method, new Set(["decoder", "templateHash", "classification", "limits"]), "censusV2.method");
    checkCleanString(parsed.method.decoder, "censusV2.method.decoder");
    checkCleanString(parsed.method.templateHash, "censusV2.method.templateHash");
    checkCleanString(parsed.method.classification, "censusV2.method.classification");
    if (!Array.isArray(parsed.method.limits) || parsed.method.limits.length === 0) {
      errors.push("censusV2.method.limits must be a non-empty string array");
    } else {
      parsed.method.limits.forEach((lim, idx) => checkCleanString(lim, `censusV2.method.limits[${idx}]`));
    }
  }
  if (!parsed.evidence || typeof parsed.evidence !== "object" || Array.isArray(parsed.evidence)) {
    errors.push("censusV2.evidence is required");
  } else {
    checkAllowedKeys(parsed.evidence, new Set(["privateArchiveFiles", "privateArchiveManifestSha256", "note"]), "censusV2.evidence");
    if (!Number.isInteger(parsed.evidence.privateArchiveFiles) || parsed.evidence.privateArchiveFiles <= 0) {
      errors.push("censusV2.evidence.privateArchiveFiles must be a positive integer");
    }
    if (typeof parsed.evidence.privateArchiveManifestSha256 !== "string" || !/^[0-9a-f]{64}$/.test(parsed.evidence.privateArchiveManifestSha256)) {
      errors.push("censusV2.evidence.privateArchiveManifestSha256 must be exact 64-hex");
    }
    checkCleanString(parsed.evidence.note, "censusV2.evidence.note");
  }
  checkCleanString(parsed.title, "censusV2.title");
  if (parsed.cohort) {
    checkCleanString(parsed.cohort.definition, "censusV2.cohort.definition");
    checkCleanString(parsed.cohort.cohortThresholdBasis, "censusV2.cohort.cohortThresholdBasis");
    checkCleanString(parsed.cohort.totalNonProtocolContractSupplyBasis, "censusV2.cohort.totalNonProtocolContractSupplyBasis");
    checkCleanString(parsed.cohort.balanceCrossChecked?.note, "censusV2.cohort.balanceCrossChecked.note");
  }
  if (Array.isArray(parsed.architecturalNotes)) {
    parsed.architecturalNotes.forEach((n, idx) => {
      checkAllowedKeys(n, new Set(["id", "basis", "note", "migrationRelevance"]), `censusV2.architecturalNotes[${idx}]`);
      checkCleanString(n.id, `censusV2.architecturalNotes[${idx}].id`);
      checkCleanString(n.basis, `censusV2.architecturalNotes[${idx}].basis`);
      checkCleanString(n.note, `censusV2.architecturalNotes[${idx}].note`);
      checkCleanString(n.migrationRelevance, `censusV2.architecturalNotes[${idx}].migrationRelevance`);
    });
  } else {
    errors.push("censusV2.architecturalNotes must be an array");
  }

  const decodedCount = parsed.cohort?.contractsDecoded;
  censusV2Contracts = decodedCount || 0;
  if (
    decodedCount !== 75 ||
    parsed.cohort?.contractsInCohort !== 75 ||
    parsed.cohort?.distinctTemplates !== 35 ||
    parsed.cohort?.addressesWithOneTree !== 75
  ) {
    errors.push(`docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json expected 75/75 contracts and 35 templates, got ${decodedCount}/${parsed.cohort?.contractsInCohort}/${parsed.cohort?.distinctTemplates}`);
  }
  const cohortNanoStr = parsed.cohort?.cohortNanoErg;
  if (typeof cohortNanoStr !== "string" || !/^\d+$/.test(cohortNanoStr)) {
    errors.push("censusV2.cohort.cohortNanoErg must be a decimal integer string");
  } else {
    const cohortNano = BigInt(cohortNanoStr);
    const cohortErgExact = Number(cohortNano) / 1e9;
    if (Math.abs((parsed.cohort?.cohortErg ?? -1) - cohortErgExact) > 1e-9) {
      errors.push(`censusV2.cohort.cohortErg (${parsed.cohort?.cohortErg}) disagrees with cohortNanoErg (${cohortNanoStr})`);
    }
    const recomputedCovPct = Number(((cohortErgExact / parsed.cohort.totalNonProtocolContractSupplyErg) * 100).toFixed(3));
    if (Math.abs((parsed.cohort?.cohortCoveragePct ?? -1) - recomputedCovPct) > 0.001) {
      errors.push(`censusV2.cohort.cohortCoveragePct (${parsed.cohort?.cohortCoveragePct}) disagrees with recomputed ${recomputedCovPct}`);
    }

    const expectedClasses = new Set(["A", "B", "C", "D", "E", "F", "G"]);
    const classMap = new Map();
    const classSummary = Array.isArray(parsed.classSummary) ? parsed.classSummary : [];
    if (classSummary.length !== 7) {
      errors.push(`censusV2.classSummary expected 7 rows, got ${classSummary.length}`);
    }
    let classCountSum = 0;
    let classNanoSum = 0n;
    classSummary.forEach((row, idx) => {
      checkAllowedKeys(
        row,
        new Set(["classId", "rule", "contractCount", "erg", "nanoErg", "sharePct", "exposureInterpretation"]),
        `censusV2.classSummary[${idx}]`
      );
      checkNoHexOrAddressLeak(row.rule, `censusV2.classSummary[${idx}].rule`);
      checkNoHexOrAddressLeak(row.exposureInterpretation, `censusV2.classSummary[${idx}].exposureInterpretation`);
      if (!expectedClasses.has(row.classId) || classMap.has(row.classId)) {
        errors.push(`censusV2.classSummary[${idx}]: invalid or duplicate classId '${row.classId}'`);
      }
      if (!Number.isInteger(row.contractCount) || row.contractCount <= 0 || typeof row.nanoErg !== "string" || !/^\d+$/.test(row.nanoErg)) {
        errors.push(`censusV2.classSummary[${idx}]: invalid contractCount or nanoErg`);
        return;
      }
      const n = BigInt(row.nanoErg);
      classCountSum += row.contractCount;
      classNanoSum += n;
      classMap.set(row.classId, { contractCount: row.contractCount, nanoErg: n });
      if (Math.abs(row.erg - Number(n) / 1e9) > 1e-9) {
        errors.push(`censusV2.classSummary[${idx}]: erg disagrees with nanoErg`);
      }
      const expShare = Number(((Number(n) / Number(cohortNano)) * 100).toFixed(2));
      if (Math.abs(row.sharePct - expShare) > 0.01) {
        errors.push(`censusV2.classSummary[${idx}]: sharePct (${row.sharePct}) disagrees with recomputed ${expShare}`);
      }
    });
    if (classCountSum !== decodedCount || classNanoSum !== cohortNano) {
      errors.push(`censusV2.classSummary totals mismatch (count=${classCountSum}/${decodedCount}, nanoErg=${classNanoSum}/${cohortNano})`);
    }

    const templateSummary = Array.isArray(parsed.templateSummary) ? parsed.templateSummary : [];
    if (templateSummary.length !== 35) {
      errors.push(`censusV2.templateSummary expected 35 rows, got ${templateSummary.length}`);
    }
    const seenTplHashes = new Set();
    const tplByClass = new Map();
    let tplCountSum = 0;
    let tplNanoSum = 0n;
    const [minTreeB, maxTreeB] = parsed.cohort?.treeSizeRangeBytes || [0, 0];
    let observedMinTree = Infinity;
    let observedMaxTree = -Infinity;
    templateSummary.forEach((row, idx) => {
      checkAllowedKeys(
        row,
        new Set(["templateHash", "treeSizeBytes", "classId", "contractCount", "erg", "nanoErg", "sharePct", "threshold"]),
        `censusV2.templateSummary[${idx}]`
      );
      if (typeof row.templateHash !== "string" || !/^[0-9a-f]{64}$/.test(row.templateHash) || seenTplHashes.has(row.templateHash)) {
        errors.push(`censusV2.templateSummary[${idx}]: invalid or duplicate 64-hex templateHash`);
      }
      seenTplHashes.add(row.templateHash);
      if (!expectedClasses.has(row.classId)) {
        errors.push(`censusV2.templateSummary[${idx}]: invalid classId '${row.classId}'`);
      }
      if (!Number.isInteger(row.treeSizeBytes) || row.treeSizeBytes <= 0) {
        errors.push(`censusV2.templateSummary[${idx}]: invalid treeSizeBytes`);
      } else {
        observedMinTree = Math.min(observedMinTree, row.treeSizeBytes);
        observedMaxTree = Math.max(observedMaxTree, row.treeSizeBytes);
      }
      if (row.threshold !== undefined) {
        checkCleanString(row.threshold, `censusV2.templateSummary[${idx}].threshold`);
      }
      if (!Number.isInteger(row.contractCount) || row.contractCount <= 0 || typeof row.nanoErg !== "string" || !/^\d+$/.test(row.nanoErg)) {
        errors.push(`censusV2.templateSummary[${idx}]: invalid contractCount or nanoErg`);
        return;
      }
      const n = BigInt(row.nanoErg);
      tplCountSum += row.contractCount;
      tplNanoSum += n;
      const prev = tplByClass.get(row.classId) || { contractCount: 0, nanoErg: 0n };
      tplByClass.set(row.classId, { contractCount: prev.contractCount + row.contractCount, nanoErg: prev.nanoErg + n });
      if (Math.abs(row.erg - Number(n) / 1e9) > 1e-9) {
        errors.push(`censusV2.templateSummary[${idx}]: erg disagrees with nanoErg`);
      }
      const expShare = Number(((Number(n) / Number(cohortNano)) * 100).toFixed(2));
      if (Math.abs(row.sharePct - expShare) > 0.01) {
        errors.push(`censusV2.templateSummary[${idx}]: sharePct (${row.sharePct}) disagrees with recomputed ${expShare}`);
      }
    });
    if (observedMinTree !== minTreeB || observedMaxTree !== maxTreeB) {
      errors.push(`censusV2.cohort.treeSizeRangeBytes [${minTreeB},${maxTreeB}] disagrees with observed [${observedMinTree},${observedMaxTree}]`);
    }
    if (tplCountSum !== decodedCount || tplNanoSum !== cohortNano) {
      errors.push(`censusV2.templateSummary totals mismatch (count=${tplCountSum}/${decodedCount}, nanoErg=${tplNanoSum}/${cohortNano})`);
    }
    for (const cid of expectedClasses) {
      const cls = classMap.get(cid);
      const agg = tplByClass.get(cid) || { contractCount: 0, nanoErg: 0n };
      if (!cls || cls.contractCount !== agg.contractCount || cls.nanoErg !== agg.nanoErg) {
        errors.push(`censusV2 class '${cid}' mismatch between classSummary and templateSummary`);
      }
    }
  }
}

// 7. Validate mechanical claim ledger (docs/claims.json) against target documents (hardcoded tiers/IDs, non-circular sources, anchorTokens)
const claimsPath = path.join(repoRoot, "docs", "claims.json");
const HARDCODED_ALLOWED_TIERS = new Set([
  "mainnet",
  "offline-6.0.8",
  "lean-formal",
  "scala-test",
  "node-test",
  "cross-impl-parity",
  "modeled",
  "proposed",
]);
const NON_MD_REQUIRED_TIERS = new Set(["mainnet", "lean-formal", "scala-test", "node-test", "modeled"]);
const REQUIRED_CLAIM_TIERS = {
  "p2pk-exposure-census-1931740": "mainnet",
  "p2s-census-v2-sanitized-1940080": "mainnet",
  "candidate-generator-p2pk-real-cap": "offline-6.0.8",
  "candidate-generator-l0-pure-real-cap": "offline-6.0.8",
  "candidate-generator-modeled-shortcut-rates": "modeled",
  "variant-b-hoisted-slhdsa-cost": "offline-6.0.8",
  "wv2-cross-address-batching-portable": "offline-6.0.8",
  "quantum-airlock-solo-hardened": "offline-6.0.8",
  "arm-then-finalize-hardened": "offline-6.0.8",
  "variant-c-folded-slhdsa-cost": "offline-6.0.8",
  "direct-value-wots-oracle-48-64": "offline-6.0.8",
  "reg01-145k-avl-saturation": "offline-6.0.8",
  "param-voting-doubling-envelope": "modeled",
  "l1-arm-disarm-cadence": "scala-test",
  "l1-p6-option-c2-governance": "scala-test",
  "l1-cor-trueprop-carrier-a-closed": "offline-6.0.8",
  "l2-0xba-cross-impl-parity-11130": "cross-impl-parity",
  "l2-277b-batch-custody-softfork": "proposed",
  "l1-p6-option-c3-cooldown-lease": "scala-test",
  "ergo2251-hardfork-and-var126-softfork": "offline-6.0.8",
  "m1-three-vectors-608": "offline-6.0.8",
  "l2-0xbb-proveslhdsa-softfork": "proposed",
  "lean4-formal-theorems-194-202": "lean-formal",
  "scala-suite-totals-180-28": "scala-test",
  "wallet-sdk-guards-and-scorecard": "node-test",
  "fips205-compression-counts": "node-test",
  "wallet-eip19-qr-and-p2sh-guard": "modeled",
  "wave4-zerofork-shrincs-608": "offline-6.0.8",
  "wave4-per-guard-6of10-multisig-608": "offline-6.0.8",
  "wave4-burn-and-zerojoin-608": "offline-6.0.8",
  "wave5-zerojoin-j3-608": "offline-6.0.8",
  "wave5-wv2c-and-pareto-608": "offline-6.0.8",
  "wave5-lean4-and-splitr-hardware": "lean-formal",
};
const REQUIRED_CLAIM_SHA256 = {
  "candidate-generator-p2pk-real-cap": "267727ad036898ba2cf15d05452a9c400b8c38b3b6595304d3dfde12a855e850",
  "candidate-generator-l0-pure-real-cap": "267727ad036898ba2cf15d05452a9c400b8c38b3b6595304d3dfde12a855e850",
  "arm-then-finalize-hardened": "c47b41a52e0c076524f04cda6febe5f5a186dae387068075d330c2ed1e4ffc4b",
  "variant-c-folded-slhdsa-cost": "c47b41a52e0c076524f04cda6febe5f5a186dae387068075d330c2ed1e4ffc4b",
  "direct-value-wots-oracle-48-64": "c47b41a52e0c076524f04cda6febe5f5a186dae387068075d330c2ed1e4ffc4b",
  "reg01-145k-avl-saturation": "e4284a74bf339758b1008e8d523924698cc538753397d946113cd0d1e3d9a995",
  "l2-0xba-cross-impl-parity-11130": "9de70215b61830997de999c115050202b6ca9faf847e231be8f0081c0ebe466e",
  // 277 B ErgoTree SHA-256 (the template itself, not a log); its carriage replay.log digest is pinned separately below
  "l2-277b-batch-custody-softfork": "1dedab78a3d5b15893fd6e3af47975729c841f63fb46743a9c600414467dcd84",
  "ergo2251-hardfork-and-var126-softfork": "30d62124435b0ebd1233504ec8f85c55d77ed61915ddf84a8e9d32cf7c615677",
  "m1-three-vectors-608": "1541ed53885ee9c0bc7ec2fb7e21e06a18e4f5e592066cf9c7f2303c357ea3cc",
  "l2-0xbb-proveslhdsa-softfork": "4318b7b4b997f09a874e7d53a62a06bad38d278cc6a9a94bb9befd7ac895760f",
  "wave4-zerofork-shrincs-608": "fe9288685753e37c71c1030d513c661cdd50ab679de4a467a40bb02bda0e837b",
  "wave4-per-guard-6of10-multisig-608": "fe9288685753e37c71c1030d513c661cdd50ab679de4a467a40bb02bda0e837b",
  "wave4-burn-and-zerojoin-608": "be27b3b66fcc0d24726be1b7b3a81187e50608bdc59c488c24f741944b408384",
  "wave5-zerojoin-j3-608": "ecb1c30334db24dc5c62e9c78c2429fdd323827b4d9986e0f1ec042a3565472b",
  "wave5-wv2c-and-pareto-608": "6512481a15544f5afd2ac516a87495c34d86254e15f7ad2d4e59fdacff01bdfa",
};
// Extra evidence labels a claim's externalEvidenceRef must carry (fail closed if a digest is mislabeled or dropped)
const REQUIRED_CLAIM_REF_SUBSTRINGS = {
  "l2-277b-batch-custody-softfork": [
    "SHA-256 of the 277 B ErgoTree itself (1dedab78)",
    "replay.log has SHA-256 0da2fb1d46288b727451f0be9730cfa479359ba8b3e77e5c1d69ea2e37b4b226",
  ],
};
const REQUIRED_CLAIM_IDS = Object.keys(REQUIRED_CLAIM_TIERS);
const EXPECTED_CLAIM_COUNT = 33;
if (REQUIRED_CLAIM_IDS.length !== EXPECTED_CLAIM_COUNT) {
  errors.push(`hardcoded REQUIRED_CLAIM_TIERS registers ${REQUIRED_CLAIM_IDS.length} claim IDs, expected ${EXPECTED_CLAIM_COUNT}`);
}
const stripMdTicks = (s) => s.replace(/`/g, "");
let claimsChecked = 0;
let claimChecksPassed = 0;
if (!fs.existsSync(claimsPath)) {
  errors.push("Missing docs/claims.json");
} else {
  const raw = fs.readFileSync(claimsPath, "utf8");
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) > 0x7f) {
      errors.push(`docs/claims.json contains non-ASCII char at offset ${i}`);
      break;
    }
  }
  const parsed = JSON.parse(raw);
  checkAllowedKeys(parsed, new Set(["schema", "schemaVersion", "description", "allowedTiers", "claims"]), "claims.json");
  const declaredTiers = Array.isArray(parsed.allowedTiers) ? parsed.allowedTiers : [];
  if (
    declaredTiers.length !== HARDCODED_ALLOWED_TIERS.size ||
    new Set(declaredTiers).size !== HARDCODED_ALLOWED_TIERS.size ||
    declaredTiers.some((t) => !HARDCODED_ALLOWED_TIERS.has(t))
  ) {
    errors.push(`docs/claims.json allowedTiers must exactly match hardcoded tier set (${[...HARDCODED_ALLOWED_TIERS].join(", ")})`);
  }
  const docCache = new Map();
  if (parsed.schema !== "ergo-pq-claims-ledger" || parsed.schemaVersion !== 1 || !Array.isArray(parsed.claims)) {
    errors.push("docs/claims.json invalid schema or claims array");
  } else {
    const seenIds = new Set();
    for (const claim of parsed.claims) {
      claimsChecked += 1;
      checkAllowedKeys(
        claim,
        new Set(["id", "value", "anchorTokens", "tier", "sourceArtifact", "externalEvidenceRef", "externalEvidenceSha256", "checks"]),
        `claims.json[${claim?.id || claimsChecked}]`
      );
      if (!claim.id || typeof claim.id !== "string" || seenIds.has(claim.id)) {
        errors.push(`docs/claims.json duplicate or missing claim id '${claim.id}'`);
      }
      seenIds.add(claim.id);
      if (!HARDCODED_ALLOWED_TIERS.has(claim.tier)) {
        errors.push(`docs/claims.json claim '${claim.id}' uses disallowed tier '${claim.tier}'`);
      } else if (!Object.prototype.hasOwnProperty.call(REQUIRED_CLAIM_TIERS, claim.id)) {
        errors.push(`docs/claims.json claim '${claim.id}' is not registered in hardcoded REQUIRED_CLAIM_TIERS`);
      } else if (claim.tier !== REQUIRED_CLAIM_TIERS[claim.id]) {
        errors.push(`docs/claims.json claim '${claim.id}' tier '${claim.tier}' disagrees with pinned tier '${REQUIRED_CLAIM_TIERS[claim.id]}'`);
      }
      if (typeof claim.value !== "string" || claim.value.trim().length < 10) {
        errors.push(`docs/claims.json claim '${claim.id}' must have a non-trivial value string`);
      }
      const src = claim.sourceArtifact;
      const srcLower = typeof src === "string" ? src.toLowerCase() : "";
      if (
        typeof src !== "string" ||
        !src ||
        srcLower === "license" ||
        srcLower === "readme.md" ||
        !fs.existsSync(path.join(repoRoot, src))
      ) {
        errors.push(`docs/claims.json claim '${claim.id}' invalid or missing sourceArtifact: '${src}'`);
      } else if (NON_MD_REQUIRED_TIERS.has(claim.tier) && srcLower.endsWith(".md")) {
        errors.push(`docs/claims.json claim '${claim.id}' (tier=${claim.tier}) must cite a code/data sourceArtifact, not Markdown '${src}'`);
      } else if (srcLower.endsWith(".md") && (typeof claim.externalEvidenceRef !== "string" || claim.externalEvidenceRef.trim().length < 8)) {
        errors.push(`docs/claims.json claim '${claim.id}' uses Markdown sourceArtifact without externalEvidenceRef`);
      }
      if (Object.prototype.hasOwnProperty.call(REQUIRED_CLAIM_SHA256, claim.id)) {
        if (claim.externalEvidenceSha256 !== REQUIRED_CLAIM_SHA256[claim.id]) {
          errors.push(
            `docs/claims.json claim '${claim.id}' externalEvidenceSha256 '${claim.externalEvidenceSha256}' disagrees with pinned digest '${REQUIRED_CLAIM_SHA256[claim.id]}'`
          );
        }
      } else if (claim.externalEvidenceSha256 !== undefined) {
        // Fail closed: a digest without a hardcoded pin (for example after deleting the pin) is unverifiable
        errors.push(
          `docs/claims.json claim '${claim.id}' declares externalEvidenceSha256 '${claim.externalEvidenceSha256}' but has no hardcoded REQUIRED_CLAIM_SHA256 pin`
        );
      }
      for (const refSub of REQUIRED_CLAIM_REF_SUBSTRINGS[claim.id] || []) {
        if (typeof claim.externalEvidenceRef !== "string" || !claim.externalEvidenceRef.includes(refSub)) {
          errors.push(`docs/claims.json claim '${claim.id}' externalEvidenceRef missing required evidence label '${refSub}'`);
        }
      }
      if (!Array.isArray(claim.anchorTokens) || claim.anchorTokens.length === 0) {
        errors.push(`docs/claims.json claim '${claim.id}' must define non-empty anchorTokens`);
      } else {
        for (const tok of claim.anchorTokens) {
          if (typeof tok !== "string" || tok.trim().length < 2 || !/[0-9]/.test(tok)) {
            errors.push(`docs/claims.json claim '${claim.id}' invalid anchorToken '${tok}' (must be >=2 chars and contain a digit)`);
          } else if (typeof claim.value === "string" && !claim.value.includes(tok)) {
            errors.push(`docs/claims.json claim '${claim.id}' anchorToken '${tok}' not present in claim.value`);
          }
        }
      }
      if (!Array.isArray(claim.checks) || claim.checks.length === 0) {
        errors.push(`docs/claims.json claim '${claim.id}' must define at least one document check`);
        continue;
      }
      const coveredTokens = new Set();
      for (const chk of claim.checks) {
        checkAllowedKeys(chk, new Set(["file", "substring"]), `claims.json[${claim.id}].check`);
        if (chk.file === src) {
          errors.push(`docs/claims.json claim '${claim.id}' circular self-source: check target equals sourceArtifact '${src}'`);
        }
        if (typeof chk.substring !== "string" || chk.substring.trim().length < 4) {
          errors.push(`docs/claims.json claim '${claim.id}' check substring too short or empty: '${chk.substring}'`);
          continue;
        }
        const normalizedSub = stripMdTicks(chk.substring);
        let matchedAnyToken = false;
        for (const tok of claim.anchorTokens || []) {
          if (normalizedSub.includes(tok)) {
            matchedAnyToken = true;
            coveredTokens.add(tok);
          }
        }
        if (!matchedAnyToken) {
          errors.push(`docs/claims.json claim '${claim.id}' check substring '${chk.substring}' contains none of anchorTokens [${(claim.anchorTokens || []).join(", ")}]`);
        }
        const targetAbs = path.join(repoRoot, chk.file);
        if (!fs.existsSync(targetAbs)) {
          errors.push(`docs/claims.json claim '${claim.id}' check target missing: '${chk.file}'`);
          continue;
        }
        if (!docCache.has(chk.file)) {
          docCache.set(chk.file, fs.readFileSync(targetAbs, "utf8"));
        }
        if (!docCache.get(chk.file).includes(chk.substring)) {
          errors.push(`docs/claims.json claim '${claim.id}' drift: '${chk.substring}' not found in ${chk.file}`);
        } else {
          claimChecksPassed += 1;
        }
      }
      for (const tok of claim.anchorTokens || []) {
        if (!coveredTokens.has(tok)) {
          errors.push(`docs/claims.json claim '${claim.id}' anchorToken '${tok}' is not covered by any check substring`);
        }
      }
    }
    for (const reqId of REQUIRED_CLAIM_IDS) {
      if (!seenIds.has(reqId)) {
        errors.push(`docs/claims.json missing required claim id '${reqId}'`);
      }
    }
    if (parsed.claims.length !== EXPECTED_CLAIM_COUNT) {
      errors.push(`docs/claims.json expected exactly ${EXPECTED_CLAIM_COUNT} claims, found ${parsed.claims.length}`);
    }
  }
}

// 8. Live Lean 4 Audit.lean entry count parity (8 Bounds projections + named theorems)
const auditLeanPath = path.join(repoRoot, "formal", "Audit.lean");
if (!fs.existsSync(auditLeanPath)) {
  errors.push("Missing formal/Audit.lean");
} else {
  const auditLines = fs
    .readFileSync(auditLeanPath, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith("#print axioms "));
  const liveAuditEntries = auditLines.length;
  const liveNamedTheorems = liveAuditEntries - 8;
  const seenAuditEntries = new Set();
  for (const entry of auditLines) {
    if (seenAuditEntries.has(entry)) {
      errors.push(`formal/Audit.lean duplicate #print axioms entry '${entry}' (every audited entry must be distinct)`);
    }
    seenAuditEntries.add(entry);
  }
  const EXPECTED_AUDIT_ENTRIES = 202;
  const EXPECTED_NAMED_THEOREMS = 194;
  if (liveAuditEntries !== EXPECTED_AUDIT_ENTRIES || liveNamedTheorems !== EXPECTED_NAMED_THEOREMS) {
    errors.push(
      `formal/Audit.lean expected ${EXPECTED_AUDIT_ENTRIES} #print axioms entries (${EXPECTED_NAMED_THEOREMS} named theorems + 8 projections), found ${liveAuditEntries}`
    );
  }
  if (seenAuditEntries.size !== EXPECTED_AUDIT_ENTRIES) {
    errors.push(`formal/Audit.lean expected ${EXPECTED_AUDIT_ENTRIES} distinct #print axioms entries, found ${seenAuditEntries.size}`);
  }
  const formalReviewText = readDoc("formal/REVIEW.md");
  const formalReadmeText = readDoc("formal/README.md");
  for (const [label, txt] of [
    ["formal/REVIEW.md", formalReviewText],
    ["formal/README.md", formalReadmeText],
  ]) {
    if (!txt.includes(`${liveNamedTheorems} named theorems`)) {
      errors.push(`${label}: missing live Lean named-theorem count '${liveNamedTheorems} named theorems'`);
    }
  }
  if (!readmeText.includes(`\`${liveNamedTheorems}\` named Lean 4 theorems + \`8\` projections = \`${liveAuditEntries}\` audited entries`)) {
    errors.push(`README.md: Lean theorem count drifted from formal/Audit.lean (${liveNamedTheorems}/${liveAuditEntries})`);
  }
  if (!archText.includes(`(\`${liveNamedTheorems}\` named theorems + \`8\` projections = \`${liveAuditEntries}\` audited entries`)) {
    errors.push(`docs/PQ-MIGRATION-ARCHITECTURE.md: Lean count drifted from formal/Audit.lean (expected ${liveNamedTheorems} named theorems / ${liveAuditEntries} entries)`);
  }
}

// 9. Wave 4 anchors (SHRINCS Section 8.3 parity boundary + Lean scope, Layer 3 J1/J2, "unaudited" qualifiers)
function markdownSection(text, headingPrefix) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => l.startsWith(headingPrefix));
  if (start < 0) return null;
  const level = /^#+/.exec(lines[start])[0].length;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const h = /^(#+)\s/.exec(lines[i]);
    if (h && h[1].length <= level) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}
const wave4Anchors = [
  {
    wave: 4,
    file: "docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md",
    heading: "### 8.3 ",
    required: [
      "| **`W_1shot-C` (`528 B` Blake2b `S=320`, `138 B` P2MR L0)** | `181 B` | **`1,365 B`** | **`19,866`** |",
      "with `1,365 B` P2MR fast spends the first difference appears at `119` fallbacks (`343` vs `344` tx/blk)",
      "(a) equal per-tx verification cost (`18,036` block cost units, the projected `0xBA` cost; the `0xBA` opcode alone is `50,008` JIT units = `5,000` block cost units",
      "| Resting Box | Tx Wire | `6.0.8` Block Cost |",
      "the Wave 5 Zero-Copy verifiers for the same keys reach `350-407` tx/blk",
      "(b) the native `0xBA` soft-fork fallback, NOT the zero-fork Leaf 1 (`9,499 B`",
      "Lean does not prove any EU-CMA or QROM security bound",
      "prioritize finalized NIST FIPS 205 `0xBA`/`0xBB` alongside the zero-fork `W_1shot-C`/`W_Kshot-C` references once externally audited",
      "about 2.6 ZEC at activation",
    ],
    forbidden: ["**zero bits** of EU-CMA/QROM loss", "`342` vs `344`", "already delivering", "production-viable", "ship finalized NIST", "~2.64 ZEC", "`5,001` block cost units"],
  },
  {
    wave: 4,
    file: "docs/LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md",
    heading: "### 3.1 ",
    required: [
      "`k_max = 58` under `application.conf` (`1,000,000` cost",
      "each input publishes only `var(0)` (the `596 B` `W_16shot` witness) and binds the entire ordered `OUTPUTS` vector",
      "so J2 **DOES NOT provide input-output unlinkability**",
      "J2 signers **MUST supply exact-denomination, token-free inputs**",
      "offline-tested, unaudited zero-fork references",
    ],
    forbidden: ["work on unmodified `ergo-6.0.8.jar` today"],
  },
  {
    wave: 4,
    file: "README.md",
    heading: null,
    required: [
      "deployable-without-fork, **offline-tested, unaudited** **`ZeroForkPqShortcuts`**",
      "(`Burn-On-Expire` + `PQ-ZeroJoin`), also offline-tested, unaudited.",
      "- **Wave 4 Zero-Fork Contracts (offline-tested, unaudited, no live Mainnet tx yet):**",
    ],
    forbidden: [],
  },
  {
    wave: 4,
    file: "docs/MAINTAINER-DECISION-BRIEF.md",
    heading: null,
    required: [
      "Deployable-without-fork, **offline-tested, unaudited** shortcuts",
      "Wave 4 adds two more **offline-tested, unaudited** zero-fork contracts",
      "for offline-tested, unaudited contracts;",
    ],
    forbidden: [],
  },
];
const wave5Anchors = [
  {
    wave: 5,
    file: "docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md",
    heading: "### 8.4 ",
    required: [
      "All results in this section are **offline-tested, unaudited** zero-fork references",
      "`533 B` AST, `1,304 B` P2MR wire, `17,856` block cost -> **`367`/`391` P2MR tx/blk**",
      "`591 B` inline tree, `729 B` wire, `16,237` block cost -> **`399`/`425` Inline tx/blk**",
      "| P2MR wire / block cost | P2MR tx/blk | Inline wire / block cost | Inline tx/blk |",
      "`62` block cost units per HD script",
      "| **`w16_352`** | 16 | 32 | 352 | `528 B` | 128 | `1,005,639.90` | `1,304 B` / `17,431` | `375 / 400` | `729 B` / `15,837` | **`407 / 435`** |",
      "| **`w32_570`** | 32 | 26 | 570 | **`432 B`** | 236 | `76,557.76` |",
      "classical 40-in P2PK assembles `2,360` UTXOs/blk; `W_v2-C` assembles `2,520` (`M=40`, Zero-Copy anchor; plain `M=40` without the anchor ties classical at `2,360`)",
      "but only `+7.7%` vs a modeled `M=200` classical `2,600`",
      "a `2,520-2,808` band. At zero reserve the same rows reach `2,720-3,000` (`2,720` at `M=40`, `3,000` at `M=200`) against classical `2,520`",
      "`2,808` (`M=1,404`, requires the `4,900,000` cost policy)",
      "**`116/366 = 58/183 = 31.69%`**",
      "at `117` fallbacks the maxima first differ (`364` vs `366` tx/blk)",
      "(a) equal per-tx verification cost (`18,036` block cost units) for the `8,106 B`, `3,020 B` and `3,004 B` fallbacks",
      "(b) the native `0xBA` soft-fork fallback, excluding the zero-fork Leaf 1",
      "it does not prove any EUF-CMA or QROM bound",
    ],
    forbidden: ["`342` vs `366`", "production-viable", "already delivering", "The `2,520-3,000` PQ UTXOs/blk band"],
  },
  {
    wave: 5,
    file: "docs/PQ-MIGRATION-ARCHITECTURE.md",
    heading: null,
    required: [
      "`19` steady-state profiles",
      "Wave 5 Zero-Copy rates (`367`, `399`, `350`, `407`)",
    ],
    forbidden: ["`15` steady-state profiles"],
  },
  {
    wave: 5,
    file: "docs/LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md",
    heading: "### 3.1 ",
    required: [
      "**Mode J3 (Wave 5, `ZeroForkWave5Breakthroughs.scala`, offline-tested, unaudited on unmodified `ergo-6.0.8.jar` `103/103`",
      "| **J3** | **YES** | Full, via the `36 B` `R4` tail | **true `O(k)`** | `1,137 B` | `50,200 B` / **`467,957`** | **`138` / `125`** (size-bound at `125`) |",
      "enforces a defensive Leader-age guard `(HEIGHT - c0) < 1051200`",
      "`960-1,056` anonymous participants per block across separate joins (`k <= 125`",
      "Only J1 and J3 offer unlinkability.",
    ],
    forbidden: ["Only J1 offers unlinkability", "Only Mode J1 provides"],
  },
  {
    wave: 5,
    file: "docs/LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md",
    heading: "### 3.2 ",
    required: [
      "`ek 1,184 B`, `ct 1,088 B`, `dk 2,400 B`, `ss 32 B`",
      "planning band of `1,300-1,400 B`",
      "Its confidentiality is computational IND-CCA2, NOT unconditional",
      "so it suffers sender-spend and sender front-running",
      "hash-based public keys are non-homomorphic",
      "naive lattice additive blinding `t' = t + A*r` breaks the ML-DSA/Falcon trapdoor and norm bounds",
      "equal-denomination `PQ-ZeroJoin` Mode J3 (`k_max = 125`)",
      "`EIP-0045` Part II ZK-STARK membership proofs",
    ],
    forbidden: ["unconditionally hiding", "unconditional privacy"],
  },
  {
    wave: 5,
    file: "docs/WALLET-INTEGRATION-SLHDSA.md",
    heading: "### 8.1 ",
    required: [
      "(`ZeroForkWave5Breakthroughs.scala`, **offline-tested, unaudited**)",
      "`0 <= ctr < C_max = 2^17`",
      "a `23.9x` cut in hash calls, with a working set under `4 KB` RAM",
      "there is no physical Bolos wall-time measurement yet",
      "Failure per `R_dev` attempt `< 2^-24` at `C_max = 2^17` (`3.757e-8`); `< 2^-49` at `2^18`.",
      "Targeted online host advantage `<= 2^-111` per try at `2^17` (`<= 4 * 2^-111` across `R_max = 4`).",
      "`2^224` classical hashes",
      "leading term `2^70.45`, `50%` success at `2^70.69`",
      "This is **NIST Category 1**, not 128-bit quantum security.",
      "(`h=10`: `2^118` / `2^59`; `h=16`: `2^112` / `2^56`)",
      "1. Reject `ctr >= C_max` before hashing.",
      "6. Cap retries at `R_max <= 4`, then refuse.",
      "7. Use a device-side nonce only; never accept a host-chosen `R_dev`.",
      "burns the leaf with no signature released",
      "MUST atomically persist `(leafIdx, spendDigest, R_dev, ctr)` in non-volatile memory",
      "`rMax` is an in-memory DoS cap that resets on reboot",
    ],
    forbidden: ["Category 5", "Bolos measured"],
  },
  {
    wave: 5,
    file: "SECURITY_AUDIT_PACK.md",
    heading: "### 2.12 ",
    required: [
      "Every Wave 5 construction below is deployable without a fork, **offline-tested, unaudited**",
      "`ecb1c30334db24dc5c62e9c78c2429fdd323827b4d9986e0f1ec042a3565472b`",
      "`6512481a15544f5afd2ac516a87495c34d86254e15f7ad2d4e59fdacff01bdfa`",
      "`103/103` checks and `57/57` wire txs",
      "`186/186` checks and `85/85` wire txs",
      "relayable `k_max = 125` (size-capped under `98,304 B`; `138/125` on the J1/J2 cost/size convention",
      "`960-1,056` anonymous participants per block across separate joins (`k <= 125` per anonymity set;",
      "Of these, `23/23` are Pack 3/4 parity pins extracted directly from the exported `fixtures-608.json` wire bytes of unmodified `ergo-6.0.8.jar` (`sigma-state 6.0.7`)",
      "The other `3` are inline-only regression pins",
      "verified locally against `sigma-state 6.0.3` only",
      "it does not stop a direct `var(127)` storage-rent claim on an underfunded box",
      "- **Custody Edge Warnings:** (1) `Split-R*` crash window",
      "burns the leaf with no signature released",
      "MUST atomically persist `(leafIdx, spendDigest, R_dev, ctr)` in non-volatile memory",
      "`rMax` is an in-memory DoS cap that resets on reboot",
      "but they do not stop a direct `var(127)` storage-rent claim on any box aged `>= 1,051,200` blocks",
      "MUST hold `value >= F*s0 + F*s1 + m*s2` nanoERG",
      "`2,808` at `M=1,404`",
      "NOT QROM or EUF-CMA proofs",
      "`116/366 = 58/183 = 31.69%` assumes equal `18,036` block cost units per fallback and the native `0xBA` soft-fork fallback, not the zero-fork Leaf 1",
    ],
    forbidden: [
      "relayable `k_max = 125/125`",
      "All `26` Blake2b-256 digests match",
      "regenerated from Pack 4's compiled inline trees",
      "guard blocks the confirmed `var(127)` storage-rent drain",
    ],
  },
  {
    wave: 5,
    file: "README.md",
    heading: null,
    required: [
      "- **Wave 5 Zero-Fork Breakthroughs (offline-tested, unaudited, no live Mainnet tx yet; external human audit required):**",
      "`1,304 B` P2MR) `367` P2MR / `399` Inline tx/blk",
      "`W_v2-C` hardened HD consolidation `2,520-2,808` PQ UTXOs/blk vs classical 40-in P2PK `2,360` at `500k` reserve (`M=40` reaches `2,520` only with the Zero-Copy anchor, plain `M=40` ties at `2,360`",
      "and `2,720-3,000` vs `2,520` at `0` reserve",
      "(size-capped `k_max = 125`, `138/125` on the J1/J2 cost/size convention, `467,957` block cost at `k=64`",
      "across separate joins of `k <= 125`, `1,056` at `k=32` and `0` reserve",
      "hardware `Split-R*` (`23.9x` fewer device hashes, `< 4 KB` RAM",
      "`48-bit` `448 B` sig `2,514 B` / `17,180`, `64-bit` `576 B` sig `2,633 B` / `17,902`",
      "designed to close `M1` for spends adopting its proposed digest, context and canonical-proof rules",
      "--quick ~40-70s",
    ],
    forbidden: ["`2,520-3,000` PQ UTXOs/blk", "`k_max = 125/125`", "closes `M1`", "--quick ~40s", "48/64-bit WOTS+ oracle `2,514 B` / `17,180` cost"],
  },
  {
    wave: 5,
    file: "docs/MAINTAINER-DECISION-BRIEF.md",
    heading: null,
    required: [
      "Wave 5 adds further **offline-tested, unaudited** zero-fork references",
      "`116/366 = 31.69%`, assuming equal `18,036` block cost units per fallback transaction and the native `0xBA` soft-fork fallback",
      "no upstream PR for `0xBA`, `0xBB`, or Layer 1 has been opened",
      "(Wave 5 Zero-Copy P2MR: `116/366 = 31.69%`, first difference `364` vs `366` at `117`)",
      "lowers the Wave 5 Zero-Copy P2MR cutoff to `116/366 = 31.69%`",
      "**`367` real CandGen** P2MR (`1,304 B`, `17,856` cost)",
      "**`399` real CandGen**",
      "**`350` real CandGen** `W_Kshot-C` (`1,674 B`, `18,823` cost)",
      "**`166` real CandGen** Per-Guard Leaf 0 (`7,012 B`, `42,408` cost)",
      "where `M=40` needs the Zero-Copy anchor to reach `2,520` while plain `M=40` ties at `2,360`",
      "`2,720-3,000` vs `2,520` at zero reserve",
      "size-capped `k_max = 125` (`138/125` on the J1/J2 cost/size convention)",
      "draft PR `#2438` at `08dccb48` predates v6.0.8's `StorageRentClaimBuilder`",
      "designed to close the `3` demonstrated Pure Mode `0` `M1` `tx.id` vectors (`28/28`) for spends adopting its proposed digest, context and canonical-proof rules",
      "the native `0xBA` opcode alone is `50,008` JIT units = `5,000` block cost units",
      "`48-bit` d14 `448 B` sig: `2,514 B` / `17,180` cost; `64-bit` d14 `576 B` sig: `2,633 B` / `17,902`",
      "(`~40-70s`, prints pasteable",
    ],
    forbidden: ["custody closing `M1`", "also misses `StorageRentClaimBuilder.scala:141`", "`k_max = 125/125`", "zero upstream node/interpreter PRs opened", "(`~40s`", "Under 1 Minute Node Check", "`5,001` block cost units"],
  },
  {
    wave: 5,
    file: "docs/PQ-MIGRATION-ARCHITECTURE.md",
    heading: null,
    required: [
      "`5/5` parity tests, including the real-signed `2`-input `277 B` batch",
      "Scala `1`, `2`, `10` and `40`-input measurements (and a separate co-spend)",
      "upstream draft PR `#2438` (`08dccb48`) predates v6.0.8's `StorageRentClaimBuilder`, so rebasing it onto `v6.0.8` (`c1a69f65`) or later must also cover `StorageRentClaimBuilder.scala:141` and `CandidateGenerator.scala:719-732` (`745-758` in `v6.0.9`)",
      "`sigma-rust` `storage_rent.rs:52-53` already uses ungated `u64`",
      "designed to close the `3` demonstrated `M1` `tx.id` vectors for spends adopting its proposed digest, context and canonical-proof rules",
      "(`M=40` needs the Zero-Copy anchor for `2,520`, plain `M=40` ties at `2,360`; `2,720-3,000` vs `2,520` at zero reserve)",
      "and `31.69%` (Wave 5 Zero-Copy, `116/366`) mixed-cost fallback parity notes",
      "lowers the cutoff to `116/366 = 31.69%`, first difference `364` vs `366` at `117`",
      "and docs guard in ~40-70s;",
    ],
    forbidden: ["`1..40`-in", "custody closing `M1`", "also misses `StorageRentClaimBuilder.scala:141`", "`k_max = 125/125`", "batch-custody parity", "~35-45s"],
  },
  {
    wave: 5,
    file: "docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md",
    heading: "### 2.4 ",
    required: [
      "Scala `1d584fb9` JVM at `1`, `2`, `10` and `40` inputs plus a separate co-spend",
      "A canonical miner-fee output adds `102 B` per transaction",
      "`8,236 B` vs `15,917 B` for `2` inputs (`-48.26%`",
      "`9,643 B` vs `315,890 B` for `40` inputs (`-96.95%`",
      "| **`-48.26%`** (vs `15,917 B` matched placeholder-fee `2`-in `104 B`) |",
      "| **`-96.95%`** (vs `315,890 B` matched placeholder-fee `40`-in `104 B`; `315,992 B` canonical fee) |",
    ],
    forbidden: ["`1..40`-in", "| **`-48.5%`** |"],
  },
  {
    wave: 5,
    file: "docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md",
    heading: "### 2.5 ",
    required: [
      "(Designed to Close `M1`)",
      "`0xBB` is **designed** to close the three demonstrated Pure Mode `0` `M1` `tx.id` vectors (`28/28`) for spends that adopt it",
      "existing non-Schnorr outputs do not automatically inherit this protection",
      "(modeled `-326 B` smaller wire tx vs the canonical-fee `0xBA` batch at `9,745 B`;",
    ],
    forbidden: ["(Closes `M1`)", "closes all `3` `M1` vectors", "(`-224 B` smaller wire tx)"],
  },
  {
    wave: 5,
    file: "docs/WALLET-INTEGRATION-SLHDSA.md",
    heading: "## 7. ",
    required: [
      "is designed to close the three demonstrated `tx.id` vectors and the `proofBytes` vector for spends that adopt those rules",
      "Existing non-Schnorr outputs do not automatically inherit this protection",
      "it does not stop a direct `var(127)` storage-rent claim on any box aged `>= 1,051,200` blocks",
      "MUST hold `value >= F*s0 + F*s1 + m*s2` nanoERG",
    ],
    forbidden: ["closes all four vectors at the consensus layer"],
  },
  {
    wave: 5,
    file: "formal/README.md",
    heading: null,
    required: [
      "18,036 block cost units = 13,003 base + 5,033 for the full custody script",
      "For a 32 B digest, the `0xBA` opcode alone costs 50,008 JIT units",
    ],
    forbidden: [],
  },
  {
    wave: 5,
    file: "formal/REVIEW.md",
    heading: null,
    required: [
      "18,036 block cost units = 13,003 base + 5,033 for the full custody script",
      "plain W_v2-C at `M=40` ties classical 40-input P2PK",
    ],
    forbidden: [],
  },
  {
    wave: 5,
    file: "docs/migration-simulator.html",
    heading: null,
    required: [
      "<code>116/366 = 31.69%</code>, and <code>nativeFallbackParity</code>",
      "verification cost (<code>18,036</code> block cost units, the projected <code>0xBA</code> cost)",
      "<code>M=40</code> ties classical <code>2,360</code>, while <code>M=40</code> Zero-Copy anchor reaches",
    ],
    forbidden: [],
  },
  {
    wave: 5,
    file: "scripts/ergo-pq-migration-simulator.mjs",
    heading: null,
    required: [
      "Wave 5 Zero-Copy P2MR at `116/366 = 31.69%`",
      "(`18,036` block cost units, the projected `0xBA` cost)",
      "plain baseline `M=40` ties classical `2,360`",
    ],
    forbidden: [],
  },
];
// Live source pins: SECURITY_AUDIT_PACK.md Section 2.12 must cite the current LF-normalized SHA-256 of the Wave 5 sources
{
  const pack = readDoc("SECURITY_AUDIT_PACK.md");
  const lfSha = (rp) => crypto.createHash("sha256").update(fs.readFileSync(path.join(repoRoot, rp), "utf8").replace(/\r\n/g, "\n"), "utf8").digest("hex");
  for (const [rp, shortForm] of [
    ["src/main/scala/ergo/quantum/ZeroForkWave5Breakthroughs.scala", false],
    ["src/test/scala/ergo/quantum/ZeroForkWave5BreakthroughsSpec.scala", false],
    ["formal/Wave5Theorems.lean", true],
  ]) {
    const sha = lfSha(rp);
    const cite = shortForm ? `(\`${sha.slice(0, 8)}...\`)` : `(\`${sha}\``;
    if (!pack.includes(cite)) {
      errors.push(`SECURITY_AUDIT_PACK.md: stale SHA-256 pin for ${rp} (live LF-normalized digest ${sha})`);
    }
  }
}
let wave4AnchorsChecked = 0;
let wave5AnchorsChecked = 0;
for (const spec of [...wave4Anchors, ...wave5Anchors]) {
  const full = readDoc(spec.file);
  const scope = spec.heading ? markdownSection(full, spec.heading) : full;
  if (scope === null) {
    errors.push(`${spec.file}: missing section heading '${spec.heading}'`);
    continue;
  }
  for (const req of spec.required) {
    if (spec.wave === 5) wave5AnchorsChecked += 1;
    else wave4AnchorsChecked += 1;
    if (!scope.includes(req)) {
      errors.push(`${spec.file}${spec.heading ? ` (${spec.heading.trim()})` : ""}: missing required Wave ${spec.wave} anchor '${req}'`);
    }
  }
  for (const bad of spec.forbidden) {
    if (spec.wave === 5) wave5AnchorsChecked += 1;
    else wave4AnchorsChecked += 1;
    if (scope.includes(bad)) {
      errors.push(`${spec.file}${spec.heading ? ` (${spec.heading.trim()})` : ""}: forbidden stale Wave ${spec.wave} wording '${bad}'`);
    }
  }
}

// 10. Repository-wide Wave 5 overclaim bans (false collision/count figures, unqualified 128-bit quantum claims)
const wave5ForbiddenOverclaims = [
  { name: "false 2^70.18 collision figure (true leading term is 2^70.45)", re: /2\^70\.18/ },
  { name: "false 115.63-bit log2(N_320) figure (true value is 115.096)", re: /115\.63/ },
  { name: "unqualified 128-bit quantum security claim (n = 16 is NIST Category 1)", re: /(?<!\bnot |\bno |\bNOT |\bNO )\b128-bit (?:post-)?quantum\b/ },
  {
    name: "whole-transaction CandidateGenerator figure labeled as JIT (these are block cost units; 1 block cost unit = 10 JIT units)",
    re: /\b(?:18,036|17,856|16,237|17,431|15,837|17,227|19,187|18,823|42,408|18,187|18,188|19,866|62|~81k-82k|81,000-82,000)`?(?:<\/code>)?\s+JIT\b/,
  },
  {
    name: "unqualified 'closing M1 malleability' overclaim (Option C is designed to close M1 for Option C spends)",
    re: /closing `M1` malleability/,
  },
  {
    name: "stale '26/26 byte-exact 6.0.3 == 6.0.7 template parity' wording (23 Pack 3/4 parity + 3 local 6.0.3 inline pins)",
    re: /`26\/26` byte-exact `6\.0\.3 == 6\.0\.7` template parity/,
  },
];
const selfRel = rel(fileURLToPath(import.meta.url));
for (const filePath of trackedTextFiles) {
  const relPath = rel(filePath);
  if (relPath === selfRel) continue;
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const pat of wave5ForbiddenOverclaims) {
      if (pat.re.test(line)) {
        errors.push(`${relPath}:${idx + 1}: forbidden Wave 5 overclaim: ${pat.name}`);
      }
    }
  });
}

// Scheme 2 frozen template printed in the EIP text must equal the SDK template byte for byte.
{
  const { buildStatelessSlhDsaPureAstHex } = await import("./ergo-pq-rule-b.mjs");
  const doc = fs.readFileSync(path.join(repoRoot, "docs/EIP-DRAFT-ERGO-PQ-RULE-B-SUBMISSION.md"), "utf8");
  const parts = /^\s*(d805d601[0-9a-f]+)\r?\n[^\n]*\n\s*([0-9a-f]+)\r?\n[^\n]*\n\s*([0-9a-f]+)\s*$/m.exec(doc);
  const domainHex = Buffer.from("ergo-slhdsa-pure-vault/v1/mainnet", "ascii").toString("hex");
  const printed = parts ? parts[1] + "00".repeat(32) + parts[2] + domainHex + parts[3] : null;
  if (printed !== buildStatelessSlhDsaPureAstHex("00".repeat(32), "mainnet")) {
    errors.push("docs/EIP-DRAFT-ERGO-PQ-RULE-B-SUBMISSION.md: printed Scheme 2 template differs from the SDK frozen template");
  }
}

if (errors.length > 0) {
  console.error("DOCS_CONSISTENCY_CHECK=FAIL");
  for (const e of errors) console.error("  -", e);
  process.exit(1);
}

console.log(
  `DOCS_CONSISTENCY_CHECK=PASS (trackedTextFiles=${trackedTextFiles.length} mdFiles=${allMd.length} linksChecked=${linksChecked} explorerTxChecked=${explorerTxChecked} scalaSuites=${suiteCount} scalaTests=${[...foundScalaCounts][0]} ruleBNegatives=${[...foundRuleBCounts][0]} readmeLines=${readmeLines} censusV2Contracts=${censusV2Contracts} claims=${claimsChecked} claimChecks=${claimChecksPassed} wave4Anchors=${wave4AnchorsChecked} wave5Anchors=${wave5AnchorsChecked})`
);
