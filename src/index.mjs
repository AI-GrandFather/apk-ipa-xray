import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { ZipArchive } from "./zip.mjs";
import { analyzeAndroidManifest } from "./axml.mjs";
import { inspectMachO, isMachO } from "./macho.mjs";
import { parsePlist, analyzeInfoPlist, analyzePrivacyManifest } from "./plist.mjs";
import { detectSdks } from "./sdks.mjs";
import { scanArchive } from "./scanner.mjs";

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const SEVERITY_PENALTY = { critical: 25, high: 14, medium: 6, low: 2, info: 0 };

/**
 * Compute a 0–100 security score and letter grade from findings.
 * @param {Array<{ severity: string }>} findings
 */
export function computeSecurityScore(findings) {
  let penalty = 0;
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    const sev = f.severity in counts ? f.severity : "info";
    counts[sev]++;
    penalty += SEVERITY_PENALTY[sev] || 0;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  let grade = "A";
  if (score < 40) grade = "F";
  else if (score < 60) grade = "D";
  else if (score < 75) grade = "C";
  else if (score < 88) grade = "B";
  return { score, grade, counts };
}

function classifyAssetCategory(name, platform) {
  const lower = name.toLowerCase();
  if (platform === "android") {
    if (lower.endsWith(".dex")) return "DEX Bytecode";
    if (lower.startsWith("lib/") && lower.endsWith(".so")) return "Native Libraries (.so)";
    if (lower.startsWith("res/") || lower === "resources.arsc") return "Resources";
    if (lower.startsWith("assets/")) return "Assets";
    if (lower.startsWith("meta-inf/")) return "Signing & Metadata";
    return "Other";
  }
  if (lower.includes(".framework/")) return "Frameworks";
  if (lower.endsWith(".dylib")) return "Dynamic Libraries";
  if (/\.(png|jpg|jpeg|webp|car|xcassets|mp3|wav|mp4|json|atlas|pck)$/.test(lower)) return "Media & Assets";
  if (lower.endsWith(".plist") || lower.endsWith(".xcprivacy") || lower.includes("_codesignature/")) {
    return "Metadata & Signing";
  }
  if (lower.includes(".lproj/")) return "Localization";
  return "Executables & Other";
}

function buildSizeBreakdown(entries, platform) {
  const byCategory = new Map();
  let totalUncompressed = 0;
  let totalCompressed = 0;
  const topFiles = [];

  for (const e of entries) {
    if (e.isDirectory) continue;
    totalUncompressed += e.uncompressedSize;
    totalCompressed += e.compressedSize;
    const cat = classifyAssetCategory(e.name, platform);
    const prev = byCategory.get(cat) || { category: cat, files: 0, uncompressed: 0, compressed: 0 };
    prev.files++;
    prev.uncompressed += e.uncompressedSize;
    prev.compressed += e.compressedSize;
    byCategory.set(cat, prev);
    topFiles.push({
      name: e.name,
      category: cat,
      uncompressed: e.uncompressedSize,
      compressed: e.compressedSize,
    });
  }

  topFiles.sort((a, b) => b.uncompressed - a.uncompressed);
  const categories = [...byCategory.values()].sort((a, b) => b.uncompressed - a.uncompressed);

  return {
    fileCount: topFiles.length,
    totalUncompressed,
    totalCompressed,
    categories,
    largestFiles: topFiles.slice(0, 25),
  };
}

function detectPlatform(zip, fileName) {
  if (zip.getEntry("AndroidManifest.xml")) return "android";
  if (zip.entries.some((e) => /^Payload\/[^/]+\.app\/Info\.plist$/i.test(e.name))) return "ios";
  const ext = path.extname(fileName).toLowerCase();
  if (ext === ".apk" || ext === ".aab") return "android";
  if (ext === ".ipa") return "ios";
  throw new Error(`Unable to determine mobile bundle type for "${fileName}" (expected Android .apk or iOS .ipa)`);
}

/**
 * Inspect an .apk or .ipa file from disk path or Buffer.
 * @param {string | Buffer} input
 * @param {{ fileName?: string }} [options]
 */
export function inspectBundle(input, options = {}) {
  const startMs = Date.now();
  let buf;
  let fileName;

  if (Buffer.isBuffer(input)) {
    buf = input;
    fileName = options.fileName || "bundle";
  } else {
    fileName = path.basename(input);
    buf = fs.readFileSync(input);
  }

  const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
  const zip = new ZipArchive(buf);
  const platform = detectPlatform(zip, fileName);
  const paths = zip.entries.map((e) => e.name);

  let android = null;
  let ios = null;
  const allFindings = [];
  let manifestStrings = [];
  let dylibs = [];
  let plistKeys = [];

  if (platform === "android") {
    const manifestEntry = zip.getEntry("AndroidManifest.xml");
    if (manifestEntry) {
      const manifestBuf = zip.readEntry(manifestEntry);
      android = analyzeAndroidManifest(manifestBuf);
      allFindings.push(...android.findings);

      // Gather manifest strings for SDK fingerprinting
      manifestStrings = [
        ...Object.keys(android.metaData),
        ...Object.values(android.metaData).map(String),
        ...android.components.activities.map((c) => c.name),
        ...android.components.services.map((c) => c.name),
        ...android.components.receivers.map((c) => c.name),
        ...android.components.providers.map((c) => c.name),
      ];
    }
  } else if (platform === "ios") {
    const infoEntry = zip.entries.find((e) => /^Payload\/[^/]+\.app\/Info\.plist$/.test(e.name));
    const appDir = infoEntry ? infoEntry.name.replace(/Info\.plist$/, "") : null;

    let infoAnalysis = null;
    if (infoEntry) {
      const parsedInfo = parsePlist(zip.readEntry(infoEntry));
      infoAnalysis = analyzeInfoPlist(parsedInfo, infoEntry.name);
      plistKeys = infoAnalysis.rawKeys;
      allFindings.push(...infoAnalysis.findings);
    }

    // PrivacyInfo.xcprivacy (app-level)
    const privacyEntry = appDir
      ? zip.getEntry(`${appDir}PrivacyInfo.xcprivacy`)
      : zip.entries.find((e) => e.name.endsWith("PrivacyInfo.xcprivacy"));
    let privacyPlist = null;
    if (privacyEntry) {
      try {
        privacyPlist = parsePlist(zip.readEntry(privacyEntry));
      } catch {
        privacyPlist = null;
      }
    }
    const privacy = analyzePrivacyManifest(privacyPlist, privacyEntry?.name || "PrivacyInfo.xcprivacy");
    allFindings.push(...privacy.findings);

    // Main Mach-O binary inspection
    let macho = null;
    if (appDir && infoAnalysis?.executableName) {
      const binEntry = zip.getEntry(`${appDir}${infoAnalysis.executableName}`);
      if (binEntry) {
        const binBuf = zip.readEntry(binEntry);
        if (isMachO(binBuf)) {
          macho = inspectMachO(binBuf, binEntry.name);
          dylibs = macho.dylibs;
          allFindings.push(...macho.findings);
        }
      }
    }

    // Fallback: locate first Mach-O inside Payload/*.app/ if executableName wasn't matched
    if (!macho && appDir) {
      for (const e of zip.entries) {
        if (!e.name.startsWith(appDir) || e.isDirectory) continue;
        const rel = e.name.slice(appDir.length);
        if (rel.includes("/")) continue;
        if (e.uncompressedSize >= 32 && e.uncompressedSize < 150 * 1024 * 1024) {
          const candidate = zip.readEntry(e);
          if (isMachO(candidate)) {
            macho = inspectMachO(candidate, e.name);
            dylibs = macho.dylibs;
            allFindings.push(...macho.findings);
            break;
          }
        }
      }
    }

    ios = {
      infoPlist: infoAnalysis,
      privacy,
      macho,
    };
  }

  // SDK fingerprinting
  const sdks = detectSdks({ paths, dylibs, manifestStrings, plistKeys });

  // Secret & endpoint scan
  const scanResult = scanArchive(zip);
  allFindings.push(...scanResult.findings);

  // Sort findings by severity descending, then ruleId
  allFindings.sort(
    (a, b) =>
      (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0) ||
      a.ruleId.localeCompare(b.ruleId)
  );

  const security = computeSecurityScore(allFindings);
  const size = buildSizeBreakdown(zip.entries, platform);

  const appMeta =
    platform === "android"
      ? {
          id: android?.packageName || "unknown",
          name: android?.packageName || fileName,
          version: android?.versionName || "unknown",
          build: android?.versionCode != null ? String(android.versionCode) : "unknown",
          minOs: android?.minSdkVersion != null ? `API ${android.minSdkVersion}` : "unknown",
          targetOs: android?.targetSdkVersion != null ? `API ${android.targetSdkVersion}` : "unknown",
        }
      : {
          id: ios?.infoPlist?.bundleId || "unknown",
          name: ios?.infoPlist?.bundleName || fileName,
          version: ios?.infoPlist?.version || "unknown",
          build: ios?.infoPlist?.build || "unknown",
          minOs: ios?.infoPlist?.minOSVersion ? `iOS ${ios.infoPlist.minOSVersion}` : "unknown",
          targetOs: ios?.macho?.slices?.[0]?.buildVersion?.sdk
            ? `iOS SDK ${ios.macho.slices[0].buildVersion.sdk}`
            : "unknown",
        };

  return {
    tool: "apk-ipa-xray",
    toolVersion: "1.0.0",
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startMs,
    fileName,
    archiveSize: buf.length,
    sha256,
    platform,
    app: appMeta,
    security,
    size,
    sdks,
    endpoints: scanResult.endpoints,
    findings: allFindings,
    android,
    ios,
  };
}

/**
 * Compare two inspection reports (old build vs new build) for regressions.
 * @param {ReturnType<typeof inspectBundle>} oldReport
 * @param {ReturnType<typeof inspectBundle>} newReport
 */
export function diffBundles(oldReport, newReport) {
  const archiveDelta = newReport.archiveSize - oldReport.archiveSize;
  const uncompressedDelta = newReport.size.totalUncompressed - oldReport.size.totalUncompressed;

  const oldSdkIds = new Set(oldReport.sdks.map((s) => s.id));
  const newSdkIds = new Set(newReport.sdks.map((s) => s.id));
  const addedSdks = newReport.sdks.filter((s) => !oldSdkIds.has(s.id));
  const removedSdks = oldReport.sdks.filter((s) => !newSdkIds.has(s.id));

  const oldPerms = new Set(
    oldReport.platform === "android"
      ? oldReport.android?.permissions || []
      : Object.keys(oldReport.ios?.infoPlist?.permissionStrings || {})
  );
  const newPerms = new Set(
    newReport.platform === "android"
      ? newReport.android?.permissions || []
      : Object.keys(newReport.ios?.infoPlist?.permissionStrings || {})
  );
  const addedPermissions = [...newPerms].filter((p) => !oldPerms.has(p)).sort();
  const removedPermissions = [...oldPerms].filter((p) => !newPerms.has(p)).sort();

  const findingKey = (f) => `${f.ruleId}|${f.file}|${f.match || f.title}`;
  const oldFindingKeys = new Set(oldReport.findings.map(findingKey));
  const newFindingKeys = new Set(newReport.findings.map(findingKey));
  const addedFindings = newReport.findings.filter((f) => !oldFindingKeys.has(findingKey(f)));
  const resolvedFindings = oldReport.findings.filter((f) => !newFindingKeys.has(findingKey(f)));

  return {
    oldFile: oldReport.fileName,
    newFile: newReport.fileName,
    platform: newReport.platform,
    versionChange: {
      from: `${oldReport.app.version} (${oldReport.app.build})`,
      to: `${newReport.app.version} (${newReport.app.build})`,
    },
    sizeDelta: {
      archiveBytes: archiveDelta,
      archivePercent: oldReport.archiveSize > 0 ? Number(((archiveDelta / oldReport.archiveSize) * 100).toFixed(2)) : 0,
      uncompressedBytes: uncompressedDelta,
    },
    scoreDelta: {
      from: oldReport.security.score,
      to: newReport.security.score,
      delta: newReport.security.score - oldReport.security.score,
    },
    sdks: { added: addedSdks, removed: removedSdks },
    permissions: { added: addedPermissions, removed: removedPermissions },
    findings: { added: addedFindings, resolved: resolvedFindings },
  };
}

export { SEVERITY_ORDER };
