// Android Binary XML (AXML) decoder & AndroidManifest.xml security analyzer.
// Reference: AOSP frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h

const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_TYPE = 0x0003;
const RES_XML_START_NAMESPACE_TYPE = 0x0100;
const RES_XML_END_NAMESPACE_TYPE = 0x0101;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const RES_XML_CDATA_TYPE = 0x0104;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;

const UTF8_FLAG = 1 << 8;

const TYPE_NULL = 0x00;
const TYPE_REFERENCE = 0x01;
const TYPE_ATTRIBUTE = 0x02;
const TYPE_STRING = 0x03;
const TYPE_FLOAT = 0x04;
const TYPE_DIMENSION = 0x05;
const TYPE_FRACTION = 0x06;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

const DANGEROUS_PERMISSIONS = new Set([
  "android.permission.READ_CONTACTS",
  "android.permission.WRITE_CONTACTS",
  "android.permission.GET_ACCOUNTS",
  "android.permission.ACCESS_FINE_LOCATION",
  "android.permission.ACCESS_COARSE_LOCATION",
  "android.permission.ACCESS_BACKGROUND_LOCATION",
  "android.permission.RECORD_AUDIO",
  "android.permission.CAMERA",
  "android.permission.READ_PHONE_STATE",
  "android.permission.CALL_PHONE",
  "android.permission.READ_CALL_LOG",
  "android.permission.WRITE_CALL_LOG",
  "android.permission.READ_SMS",
  "android.permission.SEND_SMS",
  "android.permission.RECEIVE_SMS",
  "android.permission.READ_EXTERNAL_STORAGE",
  "android.permission.WRITE_EXTERNAL_STORAGE",
  "android.permission.MANAGE_EXTERNAL_STORAGE",
  "android.permission.SYSTEM_ALERT_WINDOW",
  "android.permission.REQUEST_INSTALL_PACKAGES",
  "android.permission.READ_CALENDAR",
  "android.permission.WRITE_CALENDAR",
  "android.permission.BODY_SENSORS",
  "android.permission.ACTIVITY_RECOGNITION",
  "android.permission.BLUETOOTH_CONNECT",
  "android.permission.BLUETOOTH_SCAN",
]);

function readLength8(buf, offset) {
  let len = buf.readUInt8(offset);
  if ((len & 0x80) !== 0) {
    len = ((len & 0x7f) << 8) | buf.readUInt8(offset + 1);
    return { len, next: offset + 2 };
  }
  return { len, next: offset + 1 };
}

function readLength16(buf, offset) {
  let len = buf.readUInt16LE(offset);
  if ((len & 0x8000) !== 0) {
    len = ((len & 0x7fff) << 16) | buf.readUInt16LE(offset + 2);
    return { len, next: offset + 4 };
  }
  return { len, next: offset + 2 };
}

function parseStringPool(buf, chunkStart, chunkSize) {
  const stringCount = buf.readUInt32LE(chunkStart + 8);
  const flags = buf.readUInt32LE(chunkStart + 16);
  const stringsStart = buf.readUInt32LE(chunkStart + 20);
  const isUtf8 = (flags & UTF8_FLAG) !== 0;

  const offsetsBase = chunkStart + 28;
  const dataBase = chunkStart + stringsStart;
  const strings = new Array(stringCount);

  for (let i = 0; i < stringCount; i++) {
    const relOff = buf.readUInt32LE(offsetsBase + i * 4);
    let p = dataBase + relOff;
    if (p >= chunkStart + chunkSize) {
      strings[i] = "";
      continue;
    }

    if (isUtf8) {
      const charLen = readLength8(buf, p);
      const byteLen = readLength8(buf, charLen.next);
      p = byteLen.next;
      const end = Math.min(p + byteLen.len, chunkStart + chunkSize);
      strings[i] = buf.subarray(p, end).toString("utf8");
    } else {
      const charLen = readLength16(buf, p);
      p = charLen.next;
      const end = Math.min(p + charLen.len * 2, chunkStart + chunkSize);
      strings[i] = buf.subarray(p, end).toString("utf16le");
    }
  }

  return strings;
}

function formatTypedValue(type, data, strings) {
  switch (type) {
    case TYPE_NULL:
      return null;
    case TYPE_STRING:
      return data >= 0 && data < strings.length ? strings[data] : "";
    case TYPE_INT_BOOLEAN:
      return data !== 0;
    case TYPE_INT_DEC:
      return data | 0;
    case TYPE_INT_HEX:
      return "0x" + (data >>> 0).toString(16);
    case TYPE_REFERENCE:
      return "@0x" + (data >>> 0).toString(16).padStart(8, "0");
    case TYPE_ATTRIBUTE:
      return "?0x" + (data >>> 0).toString(16).padStart(8, "0");
    case TYPE_FLOAT: {
      const b = Buffer.allocUnsafe(4);
      b.writeUInt32LE(data >>> 0, 0);
      return Number(b.readFloatLE(0).toFixed(4));
    }
    case TYPE_DIMENSION:
    case TYPE_FRACTION:
      return data;
    default:
      return data;
  }
}

/**
 * Decode an Android Binary XML (AXML) buffer into an AST tree.
 * @param {Buffer} buf
 */
export function decodeAxml(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 8) {
    throw new Error("Invalid AXML buffer: too small");
  }

  const rootType = buf.readUInt16LE(0);
  const rootHeaderSize = buf.readUInt16LE(2);
  const fileSize = buf.readUInt32LE(4);
  if (rootType !== RES_XML_TYPE) {
    throw new Error(`Not an AXML file (expected 0x0003, got 0x${rootType.toString(16)})`);
  }

  let strings = [];
  let resourceIds = [];
  const namespaces = new Map();
  let rootElement = null;
  const stack = [];

  let pos = rootHeaderSize;
  const limit = Math.min(buf.length, fileSize);

  while (pos + 8 <= limit) {
    const type = buf.readUInt16LE(pos);
    const headerSize = buf.readUInt16LE(pos + 2);
    const chunkSize = buf.readUInt32LE(pos + 4);
    if (chunkSize < 8 || pos + chunkSize > buf.length) break;

    if (type === RES_STRING_POOL_TYPE) {
      strings = parseStringPool(buf, pos, chunkSize);
    } else if (type === RES_XML_RESOURCE_MAP_TYPE) {
      const count = Math.floor((chunkSize - headerSize) / 4);
      resourceIds = new Array(count);
      for (let i = 0; i < count; i++) {
        resourceIds[i] = buf.readUInt32LE(pos + headerSize + i * 4);
      }
    } else if (type === RES_XML_START_NAMESPACE_TYPE) {
      const prefixIdx = buf.readInt32LE(pos + headerSize);
      const uriIdx = buf.readInt32LE(pos + headerSize + 4);
      if (prefixIdx >= 0 && uriIdx >= 0) {
        namespaces.set(strings[uriIdx], strings[prefixIdx]);
      }
    } else if (type === RES_XML_END_NAMESPACE_TYPE) {
      // namespace closed
    } else if (type === RES_XML_START_ELEMENT_TYPE) {
      const nsIdx = buf.readInt32LE(pos + headerSize);
      const nameIdx = buf.readInt32LE(pos + headerSize + 4);
      const attrStart = buf.readUInt16LE(pos + headerSize + 8);
      const attrSize = buf.readUInt16LE(pos + headerSize + 10) || 20;
      const attrCount = buf.readUInt16LE(pos + headerSize + 12);

      const tagName = nameIdx >= 0 && nameIdx < strings.length ? strings[nameIdx] : "unknown";
      const attrs = {};

      let attrPos = pos + headerSize + attrStart;
      for (let i = 0; i < attrCount; i++) {
        if (attrPos + 20 > pos + chunkSize) break;
        const aNsIdx = buf.readInt32LE(attrPos);
        const aNameIdx = buf.readInt32LE(attrPos + 4);
        const aRawValIdx = buf.readInt32LE(attrPos + 8);
        const valType = buf.readUInt8(attrPos + 15);
        const valData = buf.readUInt32LE(attrPos + 16);

        const attrName = aNameIdx >= 0 && aNameIdx < strings.length ? strings[aNameIdx] : `attr_${i}`;
        const nsUri = aNsIdx >= 0 && aNsIdx < strings.length ? strings[aNsIdx] : null;
        const prefix = nsUri && namespaces.has(nsUri) ? namespaces.get(nsUri) : null;

        let value;
        if (aRawValIdx >= 0 && aRawValIdx < strings.length && valType === TYPE_STRING) {
          value = strings[aRawValIdx];
        } else {
          value = formatTypedValue(valType, valData, strings);
        }

        const key = prefix ? `${prefix}:${attrName}` : attrName;
        attrs[key] = value;
        // Also allow unprefixed lookup for convenience on standard android: attributes
        if (prefix === "android" && !(attrName in attrs)) {
          attrs[attrName] = value;
        }
        attrPos += attrSize;
      }

      const node = {
        tag: tagName,
        ns: nsIdx >= 0 ? strings[nsIdx] : null,
        attrs,
        children: [],
      };

      if (stack.length === 0) {
        rootElement = node;
      } else {
        stack[stack.length - 1].children.push(node);
      }
      stack.push(node);
    } else if (type === RES_XML_END_ELEMENT_TYPE) {
      stack.pop();
    } else if (type === RES_XML_CDATA_TYPE) {
      const dataIdx = buf.readInt32LE(pos + headerSize);
      if (stack.length > 0 && dataIdx >= 0 && dataIdx < strings.length) {
        stack[stack.length - 1].text = strings[dataIdx];
      }
    }

    pos += chunkSize;
  }

  return { strings, resourceIds, root: rootElement };
}

function getAttr(node, name) {
  if (!node || !node.attrs) return undefined;
  if (name in node.attrs) return node.attrs[name];
  if (`android:${name}` in node.attrs) return node.attrs[`android:${name}`];
  return undefined;
}

function extractIntentFilters(compNode) {
  const filters = [];
  for (const child of compNode.children || []) {
    if (child.tag !== "intent-filter") continue;
    const actions = [];
    const categories = [];
    const schemes = [];
    const hosts = [];
    for (const sub of child.children || []) {
      if (sub.tag === "action") {
        const n = getAttr(sub, "name");
        if (n) actions.push(String(n));
      } else if (sub.tag === "category") {
        const n = getAttr(sub, "name");
        if (n) categories.push(String(n));
      } else if (sub.tag === "data") {
        const s = getAttr(sub, "scheme");
        const h = getAttr(sub, "host");
        if (s) schemes.push(String(s));
        if (h) hosts.push(String(h));
      }
    }
    filters.push({ actions, categories, schemes, hosts });
  }
  return filters;
}

/**
 * Decode and audit a binary AndroidManifest.xml buffer.
 * @param {Buffer} buf
 */
export function analyzeAndroidManifest(buf) {
  const decoded = decodeAxml(buf);
  const manifest = decoded.root;
  if (!manifest || manifest.tag !== "manifest") {
    throw new Error("AXML root element is not <manifest>");
  }

  const packageName = String(getAttr(manifest, "package") || "unknown");
  const versionCode = getAttr(manifest, "versionCode") ?? null;
  const versionName = getAttr(manifest, "versionName") != null ? String(getAttr(manifest, "versionName")) : null;

  let minSdkVersion = null;
  let targetSdkVersion = null;
  const permissions = new Set();
  const features = [];

  for (const child of manifest.children) {
    if (child.tag === "uses-sdk") {
      minSdkVersion = getAttr(child, "minSdkVersion") ?? null;
      targetSdkVersion = getAttr(child, "targetSdkVersion") ?? null;
    } else if (child.tag === "uses-permission" || child.tag === "uses-permission-sdk-23") {
      const name = getAttr(child, "name");
      if (name) permissions.add(String(name));
    } else if (child.tag === "uses-feature") {
      const name = getAttr(child, "name");
      if (name) features.push(String(name));
    }
  }

  const appNode = manifest.children.find((c) => c.tag === "application") || { attrs: {}, children: [] };

  const flags = {
    debuggable: Boolean(getAttr(appNode, "debuggable")),
    allowBackup: getAttr(appNode, "allowBackup") !== undefined ? Boolean(getAttr(appNode, "allowBackup")) : true,
    usesCleartextTraffic:
      getAttr(appNode, "usesCleartextTraffic") !== undefined
        ? Boolean(getAttr(appNode, "usesCleartextTraffic"))
        : targetSdkVersion !== null && Number(targetSdkVersion) < 28,
    testOnly: Boolean(getAttr(appNode, "testOnly")),
    networkSecurityConfig: getAttr(appNode, "networkSecurityConfig") || null,
  };

  const components = {
    activities: [],
    services: [],
    receivers: [],
    providers: [],
  };
  const metaData = {};

  const tagMap = {
    activity: "activities",
    "activity-alias": "activities",
    service: "services",
    receiver: "receivers",
    provider: "providers",
  };

  for (const child of appNode.children) {
    if (child.tag === "meta-data") {
      const k = getAttr(child, "name");
      const v = getAttr(child, "value") ?? getAttr(child, "resource");
      if (k) metaData[String(k)] = v;
      continue;
    }
    const bucket = tagMap[child.tag];
    if (!bucket) continue;

    const name = String(getAttr(child, "name") || "unnamed");
    const explicitExported = getAttr(child, "exported");
    const intentFilters = extractIntentFilters(child);
    const isLauncher = intentFilters.some(
      (f) => f.actions.includes("android.intent.action.MAIN") && f.categories.includes("android.intent.category.LAUNCHER")
    );
    const exported = explicitExported !== undefined ? Boolean(explicitExported) : intentFilters.length > 0;
    const permission = getAttr(child, "permission") || null;

    components[bucket].push({
      name,
      exported,
      explicitExported: explicitExported !== undefined,
      isLauncher,
      permission,
      intentFilters,
    });
  }

  const permissionList = [...permissions].sort();
  const dangerousPermissions = permissionList.filter((p) => DANGEROUS_PERMISSIONS.has(p));

  const findings = [];
  if (flags.debuggable) {
    findings.push({
      ruleId: "ANDROID_DEBUGGABLE",
      severity: "critical",
      category: "manifest",
      title: "Application is debuggable (android:debuggable=true)",
      description:
        "Production APKs with android:debuggable=true allow attaching JDWP debuggers and extracting internal app data via run-as.",
      file: "AndroidManifest.xml",
    });
  }
  if (flags.usesCleartextTraffic) {
    findings.push({
      ruleId: "ANDROID_CLEARTEXT_TRAFFIC",
      severity: "high",
      category: "network",
      title: "Cleartext HTTP traffic allowed (android:usesCleartextTraffic=true)",
      description:
        "The application permits unencrypted HTTP connections, exposing network traffic to interception on untrusted networks.",
      file: "AndroidManifest.xml",
    });
  }
  if (flags.allowBackup) {
    findings.push({
      ruleId: "ANDROID_ALLOW_BACKUP",
      severity: "medium",
      category: "manifest",
      title: "ADB backup enabled (android:allowBackup=true)",
      description:
        "android:allowBackup is enabled (or defaulted to true), allowing local backup extraction of private app files unless backup rules exclude sensitive data.",
      file: "AndroidManifest.xml",
    });
  }
  if (flags.testOnly) {
    findings.push({
      ruleId: "ANDROID_TEST_ONLY",
      severity: "low",
      category: "manifest",
      title: "Application marked android:testOnly=true",
      description: "Test-only builds cannot be installed normally and should not ship to production.",
      file: "AndroidManifest.xml",
    });
  }

  for (const [kind, list] of Object.entries(components)) {
    for (const comp of list) {
      if (comp.exported && !comp.isLauncher && !comp.permission) {
        const sev = kind === "providers" || kind === "services" ? "high" : "medium";
        findings.push({
          ruleId: "ANDROID_EXPORTED_COMPONENT",
          severity: sev,
          category: "manifest",
          title: `Exported ${kind.slice(0, -1)} without permission guard: ${comp.name}`,
          description: `Component "${comp.name}" is exported and lacks an android:permission restriction, allowing other apps on the device to invoke it.`,
          file: "AndroidManifest.xml",
        });
      }
    }
  }

  if (dangerousPermissions.length >= 4) {
    findings.push({
      ruleId: "ANDROID_EXCESSIVE_DANGEROUS_PERMISSIONS",
      severity: "medium",
      category: "privacy",
      title: `App requests ${dangerousPermissions.length} dangerous Android permissions`,
      description: `Dangerous permissions requested: ${dangerousPermissions.join(", ")}`,
      file: "AndroidManifest.xml",
    });
  }

  return {
    packageName,
    versionCode,
    versionName,
    minSdkVersion,
    targetSdkVersion,
    permissions: permissionList,
    dangerousPermissions,
    features,
    flags,
    components,
    metaData,
    findings,
  };
}
