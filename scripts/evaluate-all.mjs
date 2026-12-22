#!/usr/bin/env node
/**
 * One-command evaluation runner for Ergo protocol and wallet reviewers.
 *
 * Cross-platform (Linux, macOS, Windows PowerShell/Git Bash, zero external dependencies).
 * Prints a single PASS/FAIL scorecard without requiring reviewers to copy-paste
 * a dozen shell commands or manage UTF-16 redirection quirks on Windows.
 *
 * Modes:
 *   --quick   (default) Pure Node.js checks (~40-70s, requires only Node 22+):
 *             Rule B SDK (126 negatives, 9/9 classical Ergo derivation vectors, Scheme 101 recovery),
 *             10-address HD parity, Pure-JS SLH-DSA SDK (4/4 ACVP, 8/8 spend vectors,
 *             31 builder guards, FIPS 205 `mod 15` workload oracle (10/10 fixtures),
 *             live quickstart snippet, OpenSSL 3.5+ diff if available),
 *             Global Migration Simulator tests (incl. 1,440-case HTML parity),
 *             Wallet-mode PQ Readiness Scorecard (21 tests), and Docs guard.
 *   --wallet  Wallet & SDK focused subset (Rule B SDK, HD parity, SLH-DSA SDK,
 *             Wallet-mode PQ Readiness Scorecard (21 tests), docs guard).
 *   --full    All `--quick` checks PLUS full `sbt test` (175 Scala tests across 28 suites, ~3-4 min),
 *             live Scala <-> JS Rule B vector parity, and JS -> Scala `SigmaPropVerifier` (6/6).
 *
 * After the scorecard the runner prints one pasteable `REPLICATION_LINE:` (commit, OS, Node.js
 * version, mode, pass count and a 16-hex digest of the step outcomes). Two reviewers who run the
 * same commit in the same mode get the same digest on Linux, macOS and Windows. The line carries
 * no user name, host name or local path.
 *
 * Usage:
 *   node scripts/evaluate-all.mjs [--quick | --wallet | --full]
 */
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const rawArgs = process.argv.slice(2);
const allowedFlags = new Set(["--quick", "--wallet", "--full", "--help", "-h"]);
for (const a of rawArgs) {
  if (!allowedFlags.has(a)) {
    console.error(`Unknown option: ${a}. Usage: node scripts/evaluate-all.mjs [--quick | --wallet | --full]`);
    process.exit(1);
  }
}
if (rawArgs.includes("--help") || rawArgs.includes("-h")) {
  console.log("Usage: node scripts/evaluate-all.mjs [--quick | --wallet | --full]");
  process.exit(0);
}
const modeFlags = rawArgs.filter((a) => a === "--quick" || a === "--wallet" || a === "--full");
if (modeFlags.length > 1) {
  console.error(`Conflicting mode flags: ${modeFlags.join(", ")}. Choose at most one of --quick, --wallet, --full.`);
  process.exit(1);
}
const mode = modeFlags.length === 1 ? modeFlags[0].slice(2) : "quick";

const targetDir = path.join(repoRoot, "target");
if (mode === "full") {
  fs.mkdirSync(targetDir, { recursive: true });
}

const results = [];

// Commit under evaluation, read before any step runs: 12-hex short hash, `-dirty` when the
// working tree differs from it, `nogit` when this is not a Git checkout or Git is unavailable.
function readCommitLabel() {
  if (!fs.existsSync(path.join(repoRoot, ".git"))) return "nogit";
  const git = (gitArgs) => spawnSync("git", gitArgs, { cwd: repoRoot, encoding: "utf8", shell: false });
  const head = git(["rev-parse", "--short=12", "HEAD"]);
  const hash = (head.stdout || "").trim();
  if (head.status !== 0 || !/^[0-9a-f]{12,40}$/.test(hash)) return "nogit";
  const status = git(["status", "--porcelain"]);
  const dirty = status.status !== 0 || (status.stdout || "").trim() !== "";
  return dirty ? `${hash}-dirty` : hash;
}
const commitLabel = readCommitLabel();

// Platform-neutral form of a step summary for the replication digest. The optional OpenSSL
// differential (`PASS`, or `skipped-...` when the local OpenSSL has no SLH-DSA) collapses to one
// token; durations, the Node.js crash footer, the checkout location and the path separator style
// are dropped. Identifiers such as `SLH-DSA-SHA2-128s` are kept (a duration is a free-standing
// number followed by a time unit).
function normalizeSummary(detail) {
  let s = stripAnsi(String(detail ?? ""));
  const rootForms = new Set([repoRoot, repoRoot.replace(/\\/g, "/")]);
  for (const root of rootForms) s = s.split(root).join("<repo>");
  return s
    .replace(/file:\/+<repo>/g, "<repo>")
    .replace(/opensslDiff=(?:PASS|skipped[\w-]*(?:\([^)]*\))?)/gi, "opensslDiff=OPT")
    .replace(/\(?(?<![\w.\-\/])\d+(?:\.\d+)?\s?(?:ms|s|sec|secs|seconds?|min|mins|minutes?)(?![\w-])\)?/g, "")
    .replace(/Node\.js v\d+(?:\.\d+)*/g, "")
    .replace(/\\/g, "/")
    .replace(/\s+/g, " ")
    .trim();
}

function replicationDigest(rows) {
  const canonical = JSON.stringify(rows.map((r) => ({ id: r.id, ok: r.ok, summary: normalizeSummary(r.detail) })));
  return createHash("sha256").update(canonical, "utf8").digest("hex").slice(0, 16);
}

function runStep(id, label, command, cmdArgs, options = {}) {
  const start = Date.now();
  const useWinShell = process.platform === "win32" && command === "sbt";
  const proc = useWinShell
    ? spawnSync(
        [command, ...cmdArgs.map((a) => (/[\s"]/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))].join(" "),
        {
          cwd: repoRoot,
          encoding: "utf8",
          shell: true,
          maxBuffer: 32 * 1024 * 1024,
        }
      )
    : spawnSync(command, cmdArgs, {
        cwd: repoRoot,
        encoding: "utf8",
        shell: false,
        maxBuffer: 32 * 1024 * 1024,
      });
  const ms = Date.now() - start;
  const stdout = proc.stdout || "";
  const stderr = proc.stderr || "";
  let ok = proc.status === 0;

  if (ok && options.requiredPattern && !options.requiredPattern.test(stripAnsi(stdout))) {
    ok = false;
  }

  if (ok && options.writeCleanJsonTo) {
    const first = stdout.indexOf("{");
    const last = stdout.lastIndexOf("}");
    if (first < 0 || last < first) {
      results.push({ id, label, ok: false, ms, detail: "Missing JSON object in command stdout" });
      return { ok: false, stdout, stderr };
    }
    fs.writeFileSync(options.writeCleanJsonTo, stdout.slice(first, last + 1) + "\n", "utf8");
  }

  let detail = "";
  if (ok) {
    const nonEmpty = stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    detail = options.summaryPicker ? options.summaryPicker(stdout) : nonEmpty[nonEmpty.length - 1] || "OK";
  } else {
    const errLines = (stderr + "\n" + stdout)
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    detail = errLines.slice(-4).join(" | ") || `exit ${proc.status}`;
  }
  results.push({ id, label, ok, ms, detail });
  return { ok, stdout, stderr };
}

function stripAnsi(s) {
  return s.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "");
}

console.log(`=== Ergo PQ Migration Architecture Evaluator (mode=${mode}, node=${process.version}) ===`);

// 1. Rule B SDK & 126 negative cases
const ruleBRes = runStep(
  "rule-b-sdk",
  "EIP-0055 Rule B SDK, authenticated descriptor import & Scheme 101 recovery (126 negatives)",
  process.execPath,
  ["scripts/test-rule-b-sdk.mjs"]
);
const ruleBNegMatch = /negativeCases=(\d+)/.exec(ruleBRes.stdout || "");
const ruleBNeg = ruleBNegMatch ? ruleBNegMatch[1] : null;

// 2. 10-address stateless SLH-DSA HD cross-process & browser parity
runStep(
  "rule-b-hd-demo",
  "Rule B 10-address stateless SLH-DSA HD cross-process & browser parity",
  process.execPath,
  ["scripts/demo-rule-b-hd-slhdsa.mjs"],
  {
    summaryPicker: (out) => {
      const m = /Blake2b-256 batch digest verified: ([0-9a-f]+)/.exec(out);
      return m ? `10/10 parity | digest=${m[1].slice(0, 16)}...` : "10/10 parity";
    },
  }
);

// 3. Pure-JS SLH-DSA-SHA2-128s wallet SDK (ACVP, 8/8 spend vectors, OpenSSL 3.5+ diff, 31 guards,
//    FIPS 205 `mod 15` workload oracle)
const bundlePath = path.join(targetDir, "eval-js-slhdsa-bundle.json");
if (mode === "full" && fs.existsSync(bundlePath)) {
  fs.unlinkSync(bundlePath);
}
runStep(
  "slhdsa-wallet-sdk",
  "Pure-JS SLH-DSA-SHA2-128s wallet SDK (ACVP + spend vectors + guards)",
  process.execPath,
  ["scripts/verify-slhdsa-wallet-sdk.mjs", ...(mode === "full" ? ["--emit-bundle", bundlePath] : [])]
);

// 4. Global Ergo Mainnet Migration Simulator tests (skip only in --wallet mode)
if (mode !== "wallet") {
  runStep(
    "migration-sim",
    "Global Ergo Mainnet PQ Migration Simulator (census #1,931,740 + HTML parity)",
    process.execPath,
    ["scripts/test-migration-simulator.mjs"]
  );
}

// 5. Wallet-mode PQ Readiness Scorecard CLI (all modes; offline, live mode runs against a fetch stub)
runStep(
  "pq-readiness-scorecard",
  "Wallet-mode PQ Readiness Scorecard CLI (21 offline tests)",
  process.execPath,
  ["scripts/test-pq-readiness-scorecard.mjs"],
  {
    requiredPattern: /PQ_READINESS_SCORECARD_TESTS=PASS \((\d+)\/\1 passed, 0 failed\)/,
  }
);

// 6. Optional full JVM/Scala verification (`--full`)
let scalaTests = null;
if (mode === "full") {
  const sbtRes = runStep("sbt-test", "Full ScalaTest suite (Layer 0, Wave 4/5 zero-fork, Layer 1 model, Turnstile, SHRINCS, Rule B)", "sbt", ["test"], {
    summaryPicker: (out) => {
      const clean = stripAnsi(out);
      const m = /Total number of tests run: (\d+)/g;
      let last = null;
      let cur;
      while ((cur = m.exec(clean)) !== null) last = cur[1];
      return last ? `Total number of tests run: ${last}` : "sbt test PASS";
    },
  });
  {
    const clean = stripAnsi(sbtRes.stdout || "");
    const m = /Total number of tests run: (\d+)/g;
    let last = null;
    let cur;
    while ((cur = m.exec(clean)) !== null) last = cur[1];
    if (last) scalaTests = last;
  }

  const liveRuleBPath = path.join(targetDir, "eval-rule-b-live.json");
  if (fs.existsSync(liveRuleBPath)) {
    fs.unlinkSync(liveRuleBPath);
  }
  const expRuleB = runStep(
    "export-rule-b",
    "Export live Scala EIP-0055 Rule B vectors",
    "sbt",
    ["--error", "run export-rule-b-vectors"],
    {
      writeCleanJsonTo: liveRuleBPath,
      summaryPicker: () => `exported ${path.relative(repoRoot, liveRuleBPath).replace(/\\/g, "/")}`,
    }
  );
  if (expRuleB.ok) {
    runStep(
      "verify-rule-b-parity",
      "Cross-check JS <-> live Scala Rule B vectors",
      process.execPath,
      ["scripts/verify-rule-b-vectors.mjs", "docs/rule-b-test-vectors.json", liveRuleBPath]
    );
  }

  if (!fs.existsSync(bundlePath)) {
    results.push({
      id: "js-to-scala-slhdsa",
      label: "Verify Pure-JS SLH-DSA transactions in Scala SigmaPropVerifier (6/6)",
      ok: false,
      ms: 0,
      detail: `Missing emitted bundle at ${path.relative(repoRoot, bundlePath).replace(/\\/g, "/")}`,
    });
  } else {
    const relBundle = path.relative(repoRoot, bundlePath).replace(/\\/g, "/");
    runStep(
      "js-to-scala-slhdsa",
      "Verify Pure-JS SLH-DSA transactions in Scala SigmaPropVerifier (6/6)",
      "sbt",
      ["--error", `run verify-js-slhdsa-tx ${relBundle}`],
      {
        requiredPattern: /JS_SLHDSA_BUNDLE_VERIFIED=true \| cases=6\/6/,
      }
    );
  }

  runStep(
    "rust-to-scala-cosign",
    "Verify unmodified upstream sigma-rust@e8689340 Hybrid Mode 0 bundle in Scala (2/2)",
    "sbt",
    ["--error", "run verify-js-slhdsa-tx docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json"],
    {
      requiredPattern: /JS_SLHDSA_BUNDLE_VERIFIED=true \| cases=2\/2/,
    }
  );
}

// 7. Documentation links, explorer txIds, live counts, and hygiene consistency guard
const guardArgs = ["scripts/check-docs-consistency.mjs"];
if (scalaTests) guardArgs.push("--scala-tests", scalaTests);
if (ruleBNeg) guardArgs.push("--rule-b-negatives", ruleBNeg);
runStep(
  "docs-consistency",
  "Documentation links, explorer txIds, live counts & hygiene guard",
  process.execPath,
  guardArgs
);

console.log("\n--- Evaluation Scorecard ---");
let failed = 0;
for (const r of results) {
  const tag = r.ok ? "[PASS]" : "[FAIL]";
  if (!r.ok) failed += 1;
  console.log(`${tag} ${r.id.padEnd(22)} (${(r.ms / 1000).toFixed(1)}s) | ${r.detail}`);
}

console.log(
  `\nEVALUATE_ALL_RESULT=${failed === 0 ? "PASS" : "FAIL"} (mode=${mode} passed=${results.length - failed}/${results.length})`
);
// Pasteable community replication line: no user name, host name or local path.
console.log(
  `REPLICATION_LINE: commit=${commitLabel} os=${process.platform}/${process.arch} node=${process.version} mode=${mode} ` +
    `pass=${results.length - failed}/${results.length} digest=${replicationDigest(results)}`
);
process.exit(failed === 0 ? 0 : 1);
