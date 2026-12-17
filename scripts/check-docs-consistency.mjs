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
 *     `6` replayable negative/behavioral controls, exact `64 B` stub formula match, and zero secret fields.
 *
 * Usage:
 *   node scripts/check-docs-consistency.mjs [--scala-tests <N>] [--rule-b-negatives <M>]
 */
import { execFileSync } from "node:child_process";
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
// Include untracked docs/scripts newly created in a clean working tree before staging
const extraDirs = ["docs", "scripts", "formal", ".github"];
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
  { name: "POSIX local home path", re: /(?:^|[\s(`"'=]|file:\/\/)\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/|$|[\s)`"',;:])/ },
];

for (const filePath of trackedTextFiles) {
  const relPath = rel(filePath);
  const text = fs.readFileSync(filePath, "utf8");
  const lines = text.split(/\r?\n/);
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    // Allow explicit path-sanitizer unit test fixtures in SlhDsaNodeBenchmarkSpec.scala (lines 505-526)
    if (
      relPath === "src/test/scala/ergo/quantum/SlhDsaNodeBenchmarkSpec.scala" &&
      lineNo >= 505 &&
      lineNo <= 526
    ) {
      return;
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
if (readmeLines > 130) {
  errors.push(`README.md exceeds concise front-door budget (${readmeLines} > 130 lines)`);
}
for (const reqLink of [
  "docs/PQ-MIGRATION-ARCHITECTURE.md",
  "docs/WALLET-INTEGRATION-SLHDSA.md",
  "docs/MAINTAINER-DECISION-BRIEF.md",
  "docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md",
  "docs/WALLET-QUICKSTART-CHECKLIST.md",
  "docs/migration-simulator.html",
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

if (errors.length > 0) {
  console.error("DOCS_CONSISTENCY_CHECK=FAIL");
  for (const e of errors) console.error("  -", e);
  process.exit(1);
}

console.log(
  `DOCS_CONSISTENCY_CHECK=PASS (trackedTextFiles=${trackedTextFiles.length} mdFiles=${allMd.length} linksChecked=${linksChecked} explorerTxChecked=${explorerTxChecked} scalaSuites=${suiteCount} scalaTests=${[...foundScalaCounts][0]} ruleBNegatives=${[...foundRuleBCounts][0]} readmeLines=${readmeLines})`
);
