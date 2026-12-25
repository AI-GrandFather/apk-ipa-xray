#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import fs from "node:fs";
import path from "node:path";
import { inspectBundle, diffBundles, SEVERITY_ORDER } from "../src/index.mjs";
import { toSarif } from "../src/sarif.mjs";
import { generateHtmlReport } from "../src/report-html.mjs";

const VERSION = "1.1.1";

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const sign = bytes < 0 ? "-" : "";
  const abs = Math.abs(bytes);
  const units = ["B", "KB", "MB", "GB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(abs) / Math.log(1024)));
  return `${sign}${(abs / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function printHelp() {
  console.log(`apk-ipa-xray v${VERSION} — Zero-dependency iOS .ipa & Android .apk inspector

Usage:
  apk-ipa-xray scan <file.apk|file.ipa> [options]
  apk-ipa-xray diff <old-build> <new-build> [--json]

Scan Options:
  --json                 Print full JSON report to stdout
  --sarif <path>         Write SARIF 2.1.0 report for GitHub Code Scanning
  --html <path>          Write self-contained interactive HTML report
  --fail-on <severity>   Exit code 2 if any finding >= severity (low|medium|high|critical)
  -v, --version          Print version
  -h, --help             Show this help
`);
}

function printScanSummary(report) {
  console.log(`\n=== apk-ipa-xray :: ${report.fileName} (${report.platform.toUpperCase()}) ===`);
  console.log(`App:      ${report.app.name} (${report.app.id}) v${report.app.version} (${report.app.build})`);
  console.log(`OS:       min ${report.app.minOs} | target ${report.app.targetOs}`);
  console.log(`Size:     ${formatBytes(report.archiveSize)} archive (${formatBytes(report.size.totalUncompressed)} uncompressed, ${report.size.fileCount} files)`);
  console.log(`Score:    ${report.security.score}/100 (Grade ${report.security.grade}) — ${report.security.counts.critical} critical, ${report.security.counts.high} high, ${report.security.counts.medium} medium, ${report.security.counts.low} low`);

  if (report.platform === "ios" && report.ios?.macho) {
    const m = report.ios.macho;
    console.log(`Mach-O:   ${m.architectures.join(", ")} | PIE: ${m.slices.every((s) => s.flags.pie) ? "yes" : "NO"} | CodeSig: ${m.slices.every((s) => s.hasCodeSignature) ? "yes" : "NO"}`);
  }

  if (report.sdks.length > 0) {
    console.log(`SDKs (${report.sdks.length}): ${report.sdks.map((s) => s.name).join(", ")}`);
  }

  if (report.findings.length > 0) {
    console.log(`\nFindings (${report.findings.length}):`);
    for (const f of report.findings) {
      console.log(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId}: ${f.title} (${f.file})`);
    }
  } else {
    console.log("\nNo security findings.");
  }
  console.log("");
}

function printDiffSummary(diff) {
  console.log(`\n=== apk-ipa-xray diff :: ${diff.oldFile} -> ${diff.newFile} ===`);
  console.log(`Version:     ${diff.versionChange.from} -> ${diff.versionChange.to}`);
  console.log(`Archive:     ${diff.sizeDelta.archiveBytes >= 0 ? "+" : ""}${formatBytes(diff.sizeDelta.archiveBytes)} (${diff.sizeDelta.archivePercent >= 0 ? "+" : ""}${diff.sizeDelta.archivePercent}%)`);
  console.log(`Score:       ${diff.scoreDelta.from} -> ${diff.scoreDelta.to} (${diff.scoreDelta.delta >= 0 ? "+" : ""}${diff.scoreDelta.delta})`);
  console.log(`New SDKs:    ${diff.sdks.added.length ? diff.sdks.added.map((s) => s.name).join(", ") : "none"}`);
  console.log(`Removed SDKs:${diff.sdks.removed.length ? " " + diff.sdks.removed.map((s) => s.name).join(", ") : " none"}`);
  console.log(`New Perms:   ${diff.permissions.added.length ? diff.permissions.added.join(", ") : "none"}`);
  console.log(`New Findings:${diff.findings.added.length}`);
  for (const f of diff.findings.added) {
    console.log(`  + [${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}`);
  }
  console.log(`Resolved:    ${diff.findings.resolved.length}\n`);
}

function parseFlags(args) {
  const opts = { positional: [] };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--json") opts.json = true;
    else if (a === "--sarif" && args[i + 1]) opts.sarif = args[++i];
    else if (a === "--html" && args[i + 1]) opts.html = args[++i];
    else if (a === "--fail-on" && args[i + 1]) opts.failOn = args[++i].toLowerCase();
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else opts.positional.push(a);
  }
  return opts;
}

export function runCli(argv = process.argv.slice(2)) {
  const opts = parseFlags(argv);
  if (opts.version) {
    console.log(VERSION);
    return 0;
  }
  if (opts.help || opts.positional.length === 0) {
    printHelp();
    return 0;
  }

  const cmd = opts.positional[0];
  if (cmd === "scan") {
    const target = opts.positional[1];
    if (!target) {
      console.error("Error: scan requires a path to an .apk or .ipa file.");
      return 1;
    }
    const report = inspectBundle(path.resolve(target));

    if (opts.sarif) {
      const sarifOut = toSarif(report);
      fs.mkdirSync(path.dirname(path.resolve(opts.sarif)), { recursive: true });
      fs.writeFileSync(opts.sarif, JSON.stringify(sarifOut, null, 2), "utf8");
    }
    if (opts.html) {
      const htmlOut = generateHtmlReport(report);
      fs.mkdirSync(path.dirname(path.resolve(opts.html)), { recursive: true });
      fs.writeFileSync(opts.html, htmlOut, "utf8");
    }

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      printScanSummary(report);
      if (opts.sarif) console.log(`SARIF written to ${opts.sarif}`);
      if (opts.html) console.log(`HTML report written to ${opts.html}`);
    }

    if (opts.failOn) {
      const threshold = SEVERITY_ORDER[opts.failOn];
      if (threshold === undefined) {
        console.error(`Error: invalid --fail-on value "${opts.failOn}" (use low|medium|high|critical)`);
        return 1;
      }
      const breached = report.findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= threshold);
      if (breached) return 2;
    }
    return 0;
  }

  if (cmd === "diff") {
    const oldPath = opts.positional[1];
    const newPath = opts.positional[2];
    if (!oldPath || !newPath) {
      console.error("Error: diff requires <old-build> <new-build>.");
      return 1;
    }
    const oldRep = inspectBundle(path.resolve(oldPath));
    const newRep = inspectBundle(path.resolve(newPath));
    const diff = diffBundles(oldRep, newRep);
    if (opts.json) {
      console.log(JSON.stringify(diff, null, 2));
    } else {
      printDiffSummary(diff);
    }
    return 0;
  }

  console.error(`Unknown command: ${cmd}. Run with --help for usage.`);
  return 1;
}

// npm runs this file through a symlink with another name, so compare real paths.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const code = runCli();
  process.exit(code);
}
