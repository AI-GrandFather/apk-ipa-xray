// XML Plist & Binary Plist (bplist00) parser + Info.plist & PrivacyInfo.xcprivacy auditor.

const APPLE_REQUIRED_REASON_APIS = {
  NSPrivacyAccessedAPICategoryFileTimestamp: {
    label: "File Timestamp APIs",
    validReasons: new Set(["DDA9.1", "C617.1", "3B52.1", "0A2A.1"]),
  },
  NSPrivacyAccessedAPICategorySystemBootTime: {
    label: "System Boot Time APIs",
    validReasons: new Set(["35F9.1", "8FFB.1", "3D61.1"]),
  },
  NSPrivacyAccessedAPICategoryDiskSpace: {
    label: "Disk Space APIs",
    validReasons: new Set(["85F4.1", "E174.1", "7D9E.1", "B728.1"]),
  },
  NSPrivacyAccessedAPICategoryActiveKeyboards: {
    label: "Active Keyboards APIs",
    validReasons: new Set(["3EC4.1", "54BD.1"]),
  },
  NSPrivacyAccessedAPICategoryUserDefaults: {
    label: "User Defaults APIs",
    validReasons: new Set(["CA92.1", "1C8F.1", "C56D.1", "AC6B.1"]),
  },
};

function unescapeXml(str) {
  return str
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, "&");
}

/**
 * Parse an XML plist string into JavaScript objects.
 * @param {string} xml
 */
export function parseXmlPlist(xml) {
  // Strip XML declaration, DOCTYPE, and comments
  const cleaned = xml
    .replace(/<\?[\s\S]*?\?>/g, "")
    .replace(/<![\s\S]*?>/g, "");

  const tokenRe = /<\s*(\/?)\s*([a-zA-Z0-9_-]+)[^>]*?(\/?)\s*>|([^<]+)/g;
  const tokens = [];
  let m;
  while ((m = tokenRe.exec(cleaned)) !== null) {
    if (m[2]) {
      tokens.push({
        type: m[1] === "/" ? "close" : m[3] === "/" ? "self" : "open",
        tag: m[2],
      });
    } else if (m[4]) {
      tokens.push({ type: "text", text: m[4] });
    }
  }

  let idx = 0;

  function skipWs() {
    while (idx < tokens.length && tokens[idx].type === "text" && tokens[idx].text.trim() === "") {
      idx++;
    }
  }

  function readTextUntilClose(tag) {
    let out = "";
    while (idx < tokens.length) {
      const t = tokens[idx++];
      if (t.type === "close" && t.tag === tag) break;
      if (t.type === "text") out += t.text;
    }
    return unescapeXml(out);
  }

  function parseValue() {
    skipWs();
    if (idx >= tokens.length) return null;
    const tok = tokens[idx++];

    if (tok.type === "self") {
      if (tok.tag === "true") return true;
      if (tok.tag === "false") return false;
      if (tok.tag === "dict") return {};
      if (tok.tag === "array") return [];
      if (tok.tag === "string") return "";
      return null;
    }

    if (tok.type !== "open") return null;

    switch (tok.tag) {
      case "plist": {
        const val = parseValue();
        skipWs();
        if (idx < tokens.length && tokens[idx].type === "close" && tokens[idx].tag === "plist") idx++;
        return val;
      }
      case "dict": {
        const obj = {};
        while (idx < tokens.length) {
          skipWs();
          if (idx >= tokens.length) break;
          if (tokens[idx].type === "close" && tokens[idx].tag === "dict") {
            idx++;
            break;
          }
          if (tokens[idx].type === "open" && tokens[idx].tag === "key") {
            idx++;
            const key = readTextUntilClose("key");
            obj[key] = parseValue();
          } else {
            idx++;
          }
        }
        return obj;
      }
      case "array": {
        const arr = [];
        while (idx < tokens.length) {
          skipWs();
          if (idx >= tokens.length) break;
          if (tokens[idx].type === "close" && tokens[idx].tag === "array") {
            idx++;
            break;
          }
          arr.push(parseValue());
        }
        return arr;
      }
      case "string":
        return readTextUntilClose("string");
      case "integer":
        return Number.parseInt(readTextUntilClose("integer").trim(), 10);
      case "real":
        return Number.parseFloat(readTextUntilClose("real").trim());
      case "date":
        return readTextUntilClose("date").trim();
      case "data":
        return readTextUntilClose("data").replace(/\s+/g, "");
      case "true":
        readTextUntilClose("true");
        return true;
      case "false":
        readTextUntilClose("false");
        return false;
      default:
        return readTextUntilClose(tok.tag);
    }
  }

  return parseValue();
}

function readUIntBE(buf, offset, byteLen) {
  let val = 0;
  for (let i = 0; i < byteLen; i++) {
    val = val * 256 + buf[offset + i];
  }
  return val;
}

/**
 * Parse an Apple Binary Plist (bplist00) buffer.
 * @param {Buffer} buf
 */
export function parseBinaryPlist(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 40 || buf.subarray(0, 6).toString("ascii") !== "bplist") {
    throw new Error("Invalid binary plist header");
  }

  const trailerOff = buf.length - 32;
  const offsetIntSize = buf.readUInt8(trailerOff + 6);
  const objectRefSize = buf.readUInt8(trailerOff + 7);
  const numObjects = Number(buf.readBigUInt64BE(trailerOff + 8));
  const topObject = Number(buf.readBigUInt64BE(trailerOff + 16));
  const offsetTableOffset = Number(buf.readBigUInt64BE(trailerOff + 24));

  if (offsetTableOffset + numObjects * offsetIntSize > trailerOff) {
    throw new Error("Corrupt binary plist offset table");
  }

  const offsets = new Array(numObjects);
  for (let i = 0; i < numObjects; i++) {
    offsets[i] = readUIntBE(buf, offsetTableOffset + i * offsetIntSize, offsetIntSize);
  }

  const visited = new Set();

  function parseLength(objInfo, cursor) {
    if (objInfo !== 0x0f) return { len: objInfo, next: cursor };
    const intMarker = buf.readUInt8(cursor);
    const byteCount = 1 << (intMarker & 0x0f);
    return {
      len: readUIntBE(buf, cursor + 1, byteCount),
      next: cursor + 1 + byteCount,
    };
  }

  function decodeObject(objIdx) {
    if (objIdx < 0 || objIdx >= numObjects || visited.has(objIdx)) return null;
    visited.add(objIdx);
    const off = offsets[objIdx];
    const marker = buf.readUInt8(off);
    const objType = (marker & 0xf0) >>> 4;
    const objInfo = marker & 0x0f;

    let result = null;
    if (objType === 0x0) {
      if (objInfo === 0x8) result = false;
      else if (objInfo === 0x9) result = true;
      else result = null;
    } else if (objType === 0x1) {
      const byteCount = 1 << objInfo;
      result = readUIntBE(buf, off + 1, byteCount);
    } else if (objType === 0x2) {
      const byteCount = 1 << objInfo;
      result = byteCount === 4 ? buf.readFloatBE(off + 1) : buf.readDoubleBE(off + 1);
    } else if (objType === 0x3) {
      // Apple epoch starts 2001-01-01T00:00:00Z
      const secs = buf.readDoubleBE(off + 1);
      result = new Date((secs + 978307200) * 1000).toISOString();
    } else if (objType === 0x4) {
      const { len, next } = parseLength(objInfo, off + 1);
      result = buf.subarray(next, next + len).toString("base64");
    } else if (objType === 0x5) {
      const { len, next } = parseLength(objInfo, off + 1);
      result = buf.subarray(next, next + len).toString("ascii");
    } else if (objType === 0x6) {
      const { len, next } = parseLength(objInfo, off + 1);
      const raw = buf.subarray(next, next + len * 2);
      // UTF-16BE to UTF-16LE swap
      const swapped = Buffer.allocUnsafe(raw.length);
      for (let i = 0; i + 1 < raw.length; i += 2) {
        swapped[i] = raw[i + 1];
        swapped[i + 1] = raw[i];
      }
      result = swapped.toString("utf16le");
    } else if (objType === 0xa) {
      const { len, next } = parseLength(objInfo, off + 1);
      const arr = [];
      for (let i = 0; i < len; i++) {
        const ref = readUIntBE(buf, next + i * objectRefSize, objectRefSize);
        arr.push(decodeObject(ref));
      }
      result = arr;
    } else if (objType === 0xd) {
      const { len, next } = parseLength(objInfo, off + 1);
      const dict = {};
      const valsStart = next + len * objectRefSize;
      for (let i = 0; i < len; i++) {
        const keyRef = readUIntBE(buf, next + i * objectRefSize, objectRefSize);
        const valRef = readUIntBE(buf, valsStart + i * objectRefSize, objectRefSize);
        const key = String(decodeObject(keyRef));
        dict[key] = decodeObject(valRef);
      }
      result = dict;
    }

    visited.delete(objIdx);
    return result;
  }

  return decodeObject(topObject);
}

/**
 * Parse either a binary (bplist00) or XML plist buffer.
 * @param {Buffer|string} input
 */
export function parsePlist(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, "utf8");
  if (buf.length >= 6 && buf.subarray(0, 6).toString("ascii") === "bplist") {
    return parseBinaryPlist(buf);
  }
  return parseXmlPlist(buf.toString("utf8"));
}

/**
 * Audit an iOS Info.plist object.
 * @param {Record<string, any>} plist
 * @param {string} [fileName]
 */
export function analyzeInfoPlist(plist, fileName = "Info.plist") {
  const safe = plist && typeof plist === "object" ? plist : {};
  const bundleId = safe.CFBundleIdentifier || "unknown";
  const bundleName = safe.CFBundleDisplayName || safe.CFBundleName || "unknown";
  const executableName = safe.CFBundleExecutable || null;
  const version = safe.CFBundleShortVersionString || null;
  const build = safe.CFBundleVersion || null;
  const minOSVersion = safe.MinimumOSVersion || null;

  const urlSchemes = [];
  if (Array.isArray(safe.CFBundleURLTypes)) {
    for (const item of safe.CFBundleURLTypes) {
      if (item && Array.isArray(item.CFBundleURLSchemes)) {
        urlSchemes.push(...item.CFBundleURLSchemes.map(String));
      }
    }
  }

  const permissionStrings = {};
  for (const [k, v] of Object.entries(safe)) {
    if (k.startsWith("NS") && k.endsWith("UsageDescription")) {
      permissionStrings[k] = String(v);
    }
  }

  const ats = safe.NSAppTransportSecurity || {};
  const allowsArbitraryLoads = Boolean(ats.NSAllowsArbitraryLoads);
  const allowsArbitraryLoadsInWebContent = Boolean(ats.NSAllowsArbitraryLoadsInWebContent);
  const exceptionDomains = ats.NSExceptionDomains && typeof ats.NSExceptionDomains === "object"
    ? Object.keys(ats.NSExceptionDomains)
    : [];

  const findings = [];
  if (allowsArbitraryLoads) {
    findings.push({
      ruleId: "IOS_ATS_ARBITRARY_LOADS",
      severity: "high",
      category: "network",
      title: "App Transport Security disabled (NSAllowsArbitraryLoads=true)",
      description:
        "NSAllowsArbitraryLoads permits arbitrary unencrypted HTTP connections across the iOS app.",
      file: fileName,
    });
  }
  if (allowsArbitraryLoadsInWebContent) {
    findings.push({
      ruleId: "IOS_ATS_WEB_ARBITRARY_LOADS",
      severity: "medium",
      category: "network",
      title: "ATS allows arbitrary loads in web content",
      description: "NSAllowsArbitraryLoadsInWebContent weakens TLS enforcement inside WKWebView.",
      file: fileName,
    });
  }
  for (const domain of exceptionDomains) {
    const cfg = ats.NSExceptionDomains[domain] || {};
    if (cfg.NSExceptionAllowsInsecureHTTPLoads || cfg.NSTemporaryExceptionAllowsInsecureHTTPLoads) {
      findings.push({
        ruleId: "IOS_ATS_INSECURE_DOMAIN",
        severity: "medium",
        category: "network",
        title: `ATS allows insecure HTTP for exception domain: ${domain}`,
        description: `NSExceptionDomains grants insecure HTTP loads to "${domain}".`,
        file: fileName,
      });
    }
  }
  if (safe.UIFileSharingEnabled) {
    findings.push({
      ruleId: "IOS_FILE_SHARING_ENABLED",
      severity: "low",
      category: "manifest",
      title: "iTunes/Finder File Sharing enabled (UIFileSharingEnabled=true)",
      description: "Exposes the app's Documents directory to connected desktop computers.",
      file: fileName,
    });
  }

  return {
    bundleId,
    bundleName,
    executableName,
    version,
    build,
    minOSVersion,
    urlSchemes,
    permissionStrings,
    ats: {
      allowsArbitraryLoads,
      allowsArbitraryLoadsInWebContent,
      exceptionDomains,
    },
    rawKeys: Object.keys(safe),
    findings,
  };
}

/**
 * Audit an iOS PrivacyInfo.xcprivacy manifest for Apple Required-Reason API compliance.
 * @param {Record<string, any> | null} privacyPlist
 * @param {string} [fileName]
 */
export function analyzePrivacyManifest(privacyPlist, fileName = "PrivacyInfo.xcprivacy") {
  const findings = [];

  if (!privacyPlist || typeof privacyPlist !== "object") {
    findings.push({
      ruleId: "IOS_MISSING_PRIVACY_MANIFEST",
      severity: "medium",
      category: "privacy",
      title: "Missing PrivacyInfo.xcprivacy manifest",
      description:
        "Apple requires PrivacyInfo.xcprivacy declaring Required-Reason APIs (UserDefaults, FileTimestamp, DiskSpace, SystemBootTime) for App Store submissions.",
      file: "Payload/*.app/",
    });
    return {
      present: false,
      tracking: false,
      trackingDomains: [],
      collectedDataTypes: [],
      accessedApiTypes: [],
      compliant: false,
      findings,
    };
  }

  const tracking = Boolean(privacyPlist.NSPrivacyTracking);
  const trackingDomains = Array.isArray(privacyPlist.NSPrivacyTrackingDomains)
    ? privacyPlist.NSPrivacyTrackingDomains.map(String)
    : [];
  const collectedDataTypes = Array.isArray(privacyPlist.NSPrivacyCollectedDataTypes)
    ? privacyPlist.NSPrivacyCollectedDataTypes.map((item) => ({
        type: item?.NSPrivacyCollectedDataType || "unknown",
        linked: Boolean(item?.NSPrivacyCollectedDataTypeLinked),
        tracking: Boolean(item?.NSPrivacyCollectedDataTypeTracking),
        purposes: Array.isArray(item?.NSPrivacyCollectedDataTypePurposes)
          ? item.NSPrivacyCollectedDataTypePurposes.map(String)
          : [],
      }))
    : [];

  const accessedApiTypes = [];
  const rawApis = Array.isArray(privacyPlist.NSPrivacyAccessedAPITypes)
    ? privacyPlist.NSPrivacyAccessedAPITypes
    : [];

  let compliant = true;

  for (const entry of rawApis) {
    const apiType = String(entry?.NSPrivacyAccessedAPIType || "unknown");
    const reasons = Array.isArray(entry?.NSPrivacyAccessedAPITypeReasons)
      ? entry.NSPrivacyAccessedAPITypeReasons.map(String)
      : [];
    const spec = APPLE_REQUIRED_REASON_APIS[apiType];
    const invalidReasons = spec
      ? reasons.filter((r) => !spec.validReasons.has(r))
      : [];
    const missingReasons = reasons.length === 0;

    if (missingReasons || invalidReasons.length > 0) {
      compliant = false;
      findings.push({
        ruleId: "IOS_INVALID_PRIVACY_API_REASON",
        severity: "high",
        category: "privacy",
        title: `Invalid or missing Required-Reason code for ${apiType}`,
        description: missingReasons
          ? `${apiType} is declared in PrivacyInfo.xcprivacy with no reason codes.`
          : `Unrecognized Apple reason code(s) for ${apiType}: ${invalidReasons.join(", ")}`,
        file: fileName,
      });
    }

    accessedApiTypes.push({
      apiType,
      label: spec ? spec.label : apiType,
      reasons,
      valid: !missingReasons && invalidReasons.length === 0,
    });
  }

  if (tracking && trackingDomains.length === 0) {
    findings.push({
      ruleId: "IOS_PRIVACY_TRACKING_NO_DOMAINS",
      severity: "low",
      category: "privacy",
      title: "NSPrivacyTracking is true but NSPrivacyTrackingDomains is empty",
      description: "Apps declaring NSPrivacyTracking=true should list their tracking domains in NSPrivacyTrackingDomains.",
      file: fileName,
    });
  }

  return {
    present: true,
    tracking,
    trackingDomains,
    collectedDataTypes,
    accessedApiTypes,
    compliant,
    findings,
  };
}
