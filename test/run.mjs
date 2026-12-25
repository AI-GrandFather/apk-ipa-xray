import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ZipArchive, createZip } from "../src/zip.mjs";
import { decodeAxml, analyzeAndroidManifest } from "../src/axml.mjs";
import { inspectMachO, isMachO } from "../src/macho.mjs";
import { parsePlist, parseBinaryPlist, analyzePrivacyManifest } from "../src/plist.mjs";
import { SDK_DATABASE, detectSdks } from "../src/sdks.mjs";
import { shannonEntropy, scanArchive } from "../src/scanner.mjs";
import { inspectBundle, diffBundles } from "../src/index.mjs";
import { toSarif } from "../src/sarif.mjs";
import { generateHtmlReport } from "../src/report-html.mjs";
import { runCli } from "../bin/apk-ipa-xray.mjs";
import {
  buildBinaryAxml,
  buildMachO64,
  buildFatMachO,
  buildBinaryPlist,
  buildSyntheticApk,
  buildSyntheticIpa,
} from "./fixtures.mjs";

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}\n        ${err.stack || err}`);
  }
}

console.log("\nRunning apk-ipa-xray test suite...\n");

test("1. Pure-Node ZIP create + parse (STORE & DEFLATE)", () => {
  const buf = createZip([
    { name: "hello.txt", data: "Hello apk-ipa-xray!", compress: true },
    { name: "raw.bin", data: Buffer.from([1, 2, 3, 4, 5]), compress: false },
  ]);
  const zip = new ZipArchive(buf);
  assert.equal(zip.entries.length, 2);
  assert.equal(zip.readText("hello.txt"), "Hello apk-ipa-xray!");
  assert.deepEqual(zip.readEntry("raw.bin"), Buffer.from([1, 2, 3, 4, 5]));
});

test("2. Android Binary XML (AXML) UTF-8 string pool & manifest audit", () => {
  const axml = buildBinaryAxml({
    utf8: true,
    packageName: "com.atharbuilds.fairslice",
    versionCode: 108,
    versionName: "3.1.0",
    minSdk: 24,
    targetSdk: 35,
    debuggable: true,
    usesCleartextTraffic: true,
    allowBackup: true,
    permissions: [
      "android.permission.INTERNET",
      "android.permission.CAMERA",
      "android.permission.ACCESS_FINE_LOCATION",
      "android.permission.READ_CONTACTS",
      "android.permission.RECORD_AUDIO",
    ],
  });
  const ast = decodeAxml(axml);
  assert.equal(ast.root.tag, "manifest");

  const report = analyzeAndroidManifest(axml);
  assert.equal(report.packageName, "com.atharbuilds.fairslice");
  assert.equal(report.versionCode, 108);
  assert.equal(report.versionName, "3.1.0");
  assert.equal(report.minSdkVersion, 24);
  assert.equal(report.targetSdkVersion, 35);
  assert.equal(report.flags.debuggable, true);
  assert.equal(report.flags.usesCleartextTraffic, true);
  assert.equal(report.dangerousPermissions.length, 4);

  const ruleIds = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("ANDROID_DEBUGGABLE"));
  assert.ok(ruleIds.has("ANDROID_CLEARTEXT_TRAFFIC"));
  assert.ok(ruleIds.has("ANDROID_ALLOW_BACKUP"));
  assert.ok(ruleIds.has("ANDROID_EXPORTED_COMPONENT"));
  assert.ok(ruleIds.has("ANDROID_EXCESSIVE_DANGEROUS_PERMISSIONS"));
});

test("3. Android Binary XML (AXML) UTF-16LE string pool support", () => {
  const axml = buildBinaryAxml({ utf8: false, packageName: "com.atharbuilds.utf16app" });
  const report = analyzeAndroidManifest(axml);
  assert.equal(report.packageName, "com.atharbuilds.utf16app");
});

test("4. Mach-O 64-bit header & load command parser", () => {
  const bin = buildMachO64({ flags: 0x00200000, cryptid: 0, includeCodeSig: true });
  assert.equal(isMachO(bin), true);
  const info = inspectMachO(bin, "Payload/App.app/App");
  assert.equal(info.isFat, false);
  assert.deepEqual(info.architectures, ["arm64"]);
  assert.equal(info.slices[0].flags.pie, true);
  assert.equal(info.slices[0].hasCodeSignature, true);
  assert.equal(info.slices[0].encryption.cryptid, 0);
  assert.ok(info.frameworks.includes("FirebaseAnalytics"));
  assert.ok(info.frameworks.includes("RevenueCat"));
  assert.equal(info.slices[0].buildVersion.platform, "iOS");
});

test("5. Mach-O Fat/Universal binary & missing PIE/CodeSig findings", () => {
  const arm64 = buildMachO64({ cputype: 0x0100000c, flags: 0, includeCodeSig: false });
  const x64 = buildMachO64({ cputype: 0x01000007, flags: 0x00220000, includeCodeSig: true }); // PIE + EXEC_STACK
  const fat = buildFatMachO([
    { cputype: 0x0100000c, buf: arm64 },
    { cputype: 0x01000007, buf: x64 },
  ]);
  const info = inspectMachO(fat, "UniversalBin");
  assert.equal(info.isFat, true);
  assert.deepEqual(info.architectures, ["arm64", "x86_64"]);
  const rules = new Set(info.findings.map((f) => f.ruleId));
  assert.ok(rules.has("IOS_NO_PIE"));
  assert.ok(rules.has("IOS_NO_CODE_SIGNATURE"));
  assert.ok(rules.has("IOS_EXEC_STACK"));
});

test("6. XML plist & Binary plist (bplist00) parsers", () => {
  const xmlObj = parsePlist(`<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.test.app</string><key>Enabled</key><true/></dict></plist>`);
  assert.equal(xmlObj.CFBundleIdentifier, "com.test.app");
  assert.equal(xmlObj.Enabled, true);

  const bplistBuf = buildBinaryPlist({ CFBundleIdentifier: "com.test.binary", UIFileSharingEnabled: true });
  const binObj = parseBinaryPlist(bplistBuf);
  assert.equal(binObj.CFBundleIdentifier, "com.test.binary");
  assert.equal(binObj.UIFileSharingEnabled, true);
});

test("7. Apple PrivacyInfo.xcprivacy Required-Reason API validator", () => {
  const missing = analyzePrivacyManifest(null);
  assert.equal(missing.present, false);
  assert.equal(missing.compliant, false);
  assert.equal(missing.findings[0].ruleId, "IOS_MISSING_PRIVACY_MANIFEST");

  const invalid = analyzePrivacyManifest({
    NSPrivacyTracking: false,
    NSPrivacyAccessedAPITypes: [
      { NSPrivacyAccessedAPIType: "NSPrivacyAccessedAPICategoryUserDefaults", NSPrivacyAccessedAPITypeReasons: ["BAD.9"] },
    ],
  });
  assert.equal(invalid.compliant, false);
  assert.equal(invalid.findings[0].ruleId, "IOS_INVALID_PRIVACY_API_REASON");

  const valid = analyzePrivacyManifest({
    NSPrivacyTracking: false,
    NSPrivacyAccessedAPITypes: [
      { NSPrivacyAccessedAPIType: "NSPrivacyAccessedAPICategoryUserDefaults", NSPrivacyAccessedAPITypeReasons: ["CA92.1"] },
    ],
  });
  assert.equal(valid.compliant, true);
  assert.equal(valid.findings.length, 0);
});

test("8. Mobile SDK fingerprint database (>= 60 SDKs) & multi-signal detection", () => {
  assert.ok(SDK_DATABASE.length >= 60, `Expected >= 60 SDKs, got ${SDK_DATABASE.length}`);
  const found = detectSdks({
    paths: ["lib/arm64-v8a/libunity.so", "Payload/App.app/Frameworks/Sentry.framework/Sentry"],
    dylibs: ["@rpath/RevenueCat.framework/RevenueCat"],
    manifestStrings: ["com.google.android.gms.ads.APPLICATION_ID"],
    plistKeys: ["AppLovinSdkKey"],
  });
  const ids = new Set(found.map((s) => s.id));
  assert.ok(ids.has("unity"));
  assert.ok(ids.has("sentry"));
  assert.ok(ids.has("revenuecat"));
  assert.ok(ids.has("admob"));
  assert.ok(ids.has("applovin"));
});

test("9. Secret & endpoint scanner with Shannon entropy & false-positive suppression", () => {
  assert.ok(shannonEntropy("aaaaaaaaaaaaaaaa") === 0);
  assert.ok(shannonEntropy("AKIAQ7X9M2K4L8P3R5T7") > 3.5);

  const syntheticAws = "AKIA" + "Q7X9M2K4L8P3R5T7";
  const syntheticStripe = "sk_" + "live_" + "99aBcDeFgHiJkLmNoPqRsTuVwXyZ01";
  const placeholderAws = "AKIA" + "YOUR_EXAMPLE_KEY1";
  const zip = new ZipArchive(
    createZip([
      {
        name: "assets/secrets.js",
        data: `const a = "${syntheticAws}";
const b = "${syntheticStripe}";
const fake = "${placeholderAws}";
const ep = "http://insecure-api.atharbuilds.com/v1";
const gql = "https://api.atharbuilds.com/graphql";
const local = "http://localhost:3000/dev";`,
      },
    ])
  );
  const res = scanArchive(zip);
  const rules = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(rules.has("SECRET_AWS_ACCESS_KEY"));
  assert.ok(rules.has("SECRET_STRIPE_LIVE"));
  assert.ok(rules.has("NETWORK_HARDCODED_HTTP"));
  // Ensure secret was redacted
  const awsFinding = res.findings.find((f) => f.ruleId === "SECRET_AWS_ACCESS_KEY");
  assert.ok(!awsFinding.match.includes(syntheticAws));
  assert.ok(awsFinding.match.includes("..."));
  // Ensure localhost was suppressed
  assert.ok(!res.endpoints.some((e) => e.host === "localhost"));
  assert.ok(res.endpoints.some((e) => e.kind === "graphql"));
});

test("10. End-to-end APK & IPA inspection + diffBundles regression detection", () => {
  const apkV1 = buildSyntheticApk({ manifest: { versionCode: 1, versionName: "1.0.0" } });
  const syntheticAws = "AKIA" + "Z8M4K2N9P5R7T3V6";
  const apkV2 = buildSyntheticApk({
    manifest: {
      versionCode: 2,
      versionName: "1.1.0",
      debuggable: true,
      permissions: ["android.permission.INTERNET", "android.permission.ACCESS_FINE_LOCATION"],
    },
    extraFiles: [
      { name: "assets/leaked.json", data: JSON.stringify({ key: syntheticAws }) },
      { name: "META-INF/io.sentry.version", data: "7.0.0" },
    ],
  });

  const rep1 = inspectBundle(apkV1, { fileName: "game-v1.apk" });
  const rep2 = inspectBundle(apkV2, { fileName: "game-v2.apk" });
  assert.equal(rep1.platform, "android");
  assert.ok(rep1.sdks.some((s) => s.id === "unity"));
  assert.ok(rep1.sdks.some((s) => s.id === "admob"));

  const diff = diffBundles(rep1, rep2);
  assert.ok(diff.permissions.added.includes("android.permission.ACCESS_FINE_LOCATION"));
  assert.ok(diff.findings.added.some((f) => f.ruleId === "ANDROID_DEBUGGABLE"));
  assert.ok(diff.findings.added.some((f) => f.ruleId === "SECRET_AWS_ACCESS_KEY"));
  assert.ok(diff.scoreDelta.delta < 0);

  const ipaBuf = buildSyntheticIpa({ allowsArbitraryLoads: true });
  const ipaRep = inspectBundle(ipaBuf, { fileName: "BlockCrush.ipa" });
  assert.equal(ipaRep.platform, "ios");
  assert.equal(ipaRep.app.id, "com.atharbuilds.blockcrush");
  assert.equal(ipaRep.ios.privacy.compliant, true);
  assert.ok(ipaRep.findings.some((f) => f.ruleId === "IOS_ATS_ARBITRARY_LOADS"));
});

test("11. SARIF 2.1.0 output validation", () => {
  const ipaRep = inspectBundle(buildSyntheticIpa({ allowsArbitraryLoads: true }), { fileName: "App.ipa" });
  const sarif = toSarif(ipaRep);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "apk-ipa-xray");
  assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
  assert.equal(sarif.runs[0].results.length, ipaRep.findings.length);
  assert.ok(sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri);
});

test("12. Self-contained HTML report generation & inline <script> syntax verification", () => {
  const apkRep = inspectBundle(buildSyntheticApk({ manifest: { debuggable: true } }), { fileName: "Sample.apk" });
  const html = generateHtmlReport(apkRep);
  assert.ok(html.startsWith("<!DOCTYPE html>"));
  assert.ok(!html.includes("https://cdn.") && !html.includes("unpkg.com"));
  assert.ok(html.includes("<svg"));
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, "HTML must contain inline <script>");
  // Syntax-check the inline script using new Function
  assert.doesNotThrow(() => new Function(scriptMatch[1]), "Inline HTML <script> must be syntactically valid JS");
});

test("13. CLI scan (--json, --sarif, --html, --fail-on) and diff commands", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "apk-ipa-xray-test-"));
  try {
    const apk1Path = path.join(tmpDir, "v1.apk");
    const apk2Path = path.join(tmpDir, "v2.apk");
    const sarifPath = path.join(tmpDir, "out.sarif");
    const htmlPath = path.join(tmpDir, "out.html");
    fs.writeFileSync(apk1Path, buildSyntheticApk({ manifest: { versionCode: 1, debuggable: false } }));
    fs.writeFileSync(apk2Path, buildSyntheticApk({ manifest: { versionCode: 2, debuggable: true } }));

    // Quietly capture console.log during CLI tests
    const origLog = console.log;
    let captured = "";
    console.log = (...args) => { captured += args.join(" ") + "\n"; };
    try {
      const code1 = runCli(["scan", apk2Path, "--sarif", sarifPath, "--html", htmlPath, "--fail-on", "critical"]);
      assert.equal(code1, 2, "Expected exit code 2 when --fail-on critical is breached");
      assert.ok(fs.existsSync(sarifPath));
      assert.ok(fs.existsSync(htmlPath));

      captured = "";
      const codeJson = runCli(["scan", apk1Path, "--json"]);
      assert.equal(codeJson, 0);
      const parsed = JSON.parse(captured);
      assert.equal(parsed.platform, "android");

      captured = "";
      const codeDiff = runCli(["diff", apk1Path, apk2Path, "--json"]);
      assert.equal(codeDiff, 0);
      const diffJson = JSON.parse(captured);
      assert.ok(diffJson.findings.added.some((f) => f.ruleId === "ANDROID_DEBUGGABLE"));
    } finally {
      console.log = origLog;
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("The command works through a symlink, the way npm installs it", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "apk-ipa-xray-link-"));
  try {
    const link = path.join(dir, "apk-ipa-xray");
    fs.symlinkSync(fileURLToPath(new URL("../bin/apk-ipa-xray.mjs", import.meta.url)), link);
    const { version } = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    assert.equal(execFileSync(process.execPath, [link, "--version"], { encoding: "utf8" }).trim(), version);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

console.log(`\nResults: ${passed} passed, ${failed} failed (total ${passed + failed})\n`);
if (failed > 0) process.exit(1);
