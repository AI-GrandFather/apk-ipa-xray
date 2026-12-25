import { createZip } from "../src/zip.mjs";

const ANDROID_NS = "http://schemas.android.com/apk/res/android";

function pad4(buf) {
  const rem = buf.length % 4;
  return rem === 0 ? buf : Buffer.concat([buf, Buffer.alloc(4 - rem)]);
}

function pad8(buf) {
  const rem = buf.length % 8;
  return rem === 0 ? buf : Buffer.concat([buf, Buffer.alloc(8 - rem)]);
}

function encodeUtf8Len(n) {
  if (n < 0x80) return Buffer.from([n]);
  return Buffer.from([(n >> 8) | 0x80, n & 0xff]);
}

/**
 * Build a spec-compliant Android Binary XML (AXML) AndroidManifest.xml buffer.
 * Supports both UTF-8 (utf8: true) and UTF-16LE (utf8: false) string pools.
 */
export function buildBinaryAxml(opts = {}) {
  const {
    utf8 = true,
    packageName = "com.atharbuilds.samplegame",
    versionCode = 42,
    versionName = "2.4.0",
    minSdk = 24,
    targetSdk = 34,
    permissions = [
      "android.permission.INTERNET",
      "android.permission.ACCESS_NETWORK_STATE",
      "android.permission.CAMERA",
    ],
    debuggable = false,
    allowBackup = true,
    usesCleartextTraffic = false,
    activities = [
      { name: ".MainActivity", exported: true, launcher: true },
      { name: ".DeepLinkActivity", exported: true, launcher: false },
    ],
    services = [],
    metaData = {
      "com.google.android.gms.ads.APPLICATION_ID": "ca-app-pub-3940256099942544~3347511713",
    },
  } = opts;

  const pool = [];
  const poolIndex = new Map();
  function intern(str) {
    if (str == null) return -1;
    const s = String(str);
    if (poolIndex.has(s)) return poolIndex.get(s);
    const idx = pool.length;
    pool.push(s);
    poolIndex.set(s, idx);
    return idx;
  }

  // Pre-intern namespace strings
  const androidPrefixIdx = intern("android");
  const androidUriIdx = intern(ANDROID_NS);

  const xmlChunks = [];

  function makeChunk(type, headerExtra, body) {
    const headerSize = 8 + headerExtra.length;
    const chunkSize = headerSize + body.length;
    const hdr = Buffer.alloc(8);
    hdr.writeUInt16LE(type, 0);
    hdr.writeUInt16LE(headerSize, 2);
    hdr.writeUInt32LE(chunkSize, 4);
    return Buffer.concat([hdr, headerExtra, body]);
  }

  function startNamespace() {
    const extra = Buffer.alloc(8); // lineNumber, comment
    extra.writeInt32LE(1, 0);
    extra.writeInt32LE(-1, 4);
    const body = Buffer.alloc(8);
    body.writeInt32LE(androidPrefixIdx, 0);
    body.writeInt32LE(androidUriIdx, 4);
    xmlChunks.push(makeChunk(0x0100, extra, body));
  }

  function endNamespace() {
    const extra = Buffer.alloc(8);
    extra.writeInt32LE(1, 0);
    extra.writeInt32LE(-1, 4);
    const body = Buffer.alloc(8);
    body.writeInt32LE(androidPrefixIdx, 0);
    body.writeInt32LE(androidUriIdx, 4);
    xmlChunks.push(makeChunk(0x0101, extra, body));
  }

  function startElement(tag, attrs = []) {
    const extra = Buffer.alloc(8);
    extra.writeInt32LE(1, 0);
    extra.writeInt32LE(-1, 4);

    const elemHdr = Buffer.alloc(20);
    elemHdr.writeInt32LE(-1, 0); // ns
    elemHdr.writeInt32LE(intern(tag), 4);
    elemHdr.writeUInt16LE(20, 8); // attributeStart
    elemHdr.writeUInt16LE(20, 10); // attributeSize
    elemHdr.writeUInt16LE(attrs.length, 12);
    elemHdr.writeUInt16LE(0, 14);
    elemHdr.writeUInt16LE(0, 16);
    elemHdr.writeUInt16LE(0, 18);

    const attrBufs = attrs.map((a) => {
      const b = Buffer.alloc(20);
      b.writeInt32LE(a.androidNs ? androidUriIdx : -1, 0);
      b.writeInt32LE(intern(a.name), 4);
      if (a.type === "string") {
        const sIdx = intern(a.value);
        b.writeInt32LE(sIdx, 8); // rawValue
        b.writeUInt16LE(8, 12); // typedValue.size
        b.writeUInt8(0, 14);
        b.writeUInt8(0x03, 15); // TYPE_STRING
        b.writeInt32LE(sIdx, 16);
      } else if (a.type === "bool") {
        b.writeInt32LE(-1, 8);
        b.writeUInt16LE(8, 12);
        b.writeUInt8(0, 14);
        b.writeUInt8(0x12, 15); // TYPE_INT_BOOLEAN
        b.writeUInt32LE(a.value ? 0xffffffff : 0, 16);
      } else if (a.type === "int") {
        b.writeInt32LE(-1, 8);
        b.writeUInt16LE(8, 12);
        b.writeUInt8(0, 14);
        b.writeUInt8(0x10, 15); // TYPE_INT_DEC
        b.writeInt32LE(a.value, 16);
      }
      return b;
    });

    xmlChunks.push(makeChunk(0x0102, extra, Buffer.concat([elemHdr, ...attrBufs])));
  }

  function endElement(tag) {
    const extra = Buffer.alloc(8);
    extra.writeInt32LE(1, 0);
    extra.writeInt32LE(-1, 4);
    const body = Buffer.alloc(8);
    body.writeInt32LE(-1, 0);
    body.writeInt32LE(intern(tag), 4);
    xmlChunks.push(makeChunk(0x0103, extra, body));
  }

  startNamespace();
  startElement("manifest", [
    { name: "package", type: "string", value: packageName, androidNs: false },
    { name: "versionCode", type: "int", value: versionCode, androidNs: true },
    { name: "versionName", type: "string", value: versionName, androidNs: true },
  ]);

  startElement("uses-sdk", [
    { name: "minSdkVersion", type: "int", value: minSdk, androidNs: true },
    { name: "targetSdkVersion", type: "int", value: targetSdk, androidNs: true },
  ]);
  endElement("uses-sdk");

  for (const perm of permissions) {
    startElement("uses-permission", [{ name: "name", type: "string", value: perm, androidNs: true }]);
    endElement("uses-permission");
  }

  startElement("application", [
    { name: "debuggable", type: "bool", value: debuggable, androidNs: true },
    { name: "allowBackup", type: "bool", value: allowBackup, androidNs: true },
    { name: "usesCleartextTraffic", type: "bool", value: usesCleartextTraffic, androidNs: true },
  ]);

  for (const act of activities) {
    const attrs = [
      { name: "name", type: "string", value: act.name, androidNs: true },
      { name: "exported", type: "bool", value: Boolean(act.exported), androidNs: true },
    ];
    if (act.permission) {
      attrs.push({ name: "permission", type: "string", value: act.permission, androidNs: true });
    }
    startElement("activity", attrs);
    if (act.launcher) {
      startElement("intent-filter", []);
      startElement("action", [{ name: "name", type: "string", value: "android.intent.action.MAIN", androidNs: true }]);
      endElement("action");
      startElement("category", [{ name: "name", type: "string", value: "android.intent.category.LAUNCHER", androidNs: true }]);
      endElement("category");
      endElement("intent-filter");
    }
    endElement("activity");
  }

  for (const svc of services) {
    startElement("service", [
      { name: "name", type: "string", value: svc.name, androidNs: true },
      { name: "exported", type: "bool", value: Boolean(svc.exported), androidNs: true },
    ]);
    endElement("service");
  }

  for (const [k, v] of Object.entries(metaData)) {
    startElement("meta-data", [
      { name: "name", type: "string", value: k, androidNs: true },
      { name: "value", type: "string", value: String(v), androidNs: true },
    ]);
    endElement("meta-data");
  }

  endElement("application");
  endElement("manifest");
  endNamespace();

  // Build RES_STRING_POOL_TYPE chunk now that all strings are interned
  const offsets = [];
  const encodedStrings = [];
  let curOff = 0;
  for (const s of pool) {
    offsets.push(curOff);
    let rec;
    if (utf8) {
      const bytes = Buffer.from(s, "utf8");
      rec = Buffer.concat([encodeUtf8Len(s.length), encodeUtf8Len(bytes.length), bytes, Buffer.from([0])]);
    } else {
      const bytes = Buffer.from(s, "utf16le");
      const lenBuf = Buffer.alloc(2);
      lenBuf.writeUInt16LE(s.length, 0);
      rec = Buffer.concat([lenBuf, bytes, Buffer.from([0, 0])]);
    }
    encodedStrings.push(rec);
    curOff += rec.length;
  }

  const offsetTable = Buffer.alloc(offsets.length * 4);
  offsets.forEach((o, i) => offsetTable.writeUInt32LE(o, i * 4));
  const stringData = pad4(Buffer.concat(encodedStrings));

  const spHeaderExtra = Buffer.alloc(20);
  spHeaderExtra.writeUInt32LE(pool.length, 0); // stringCount
  spHeaderExtra.writeUInt32LE(0, 4); // styleCount
  spHeaderExtra.writeUInt32LE(utf8 ? 1 << 8 : 0, 8); // flags
  spHeaderExtra.writeUInt32LE(28 + offsetTable.length, 12); // stringsStart
  spHeaderExtra.writeUInt32LE(0, 16); // stylesStart

  const stringPoolChunk = makeChunk(0x0001, spHeaderExtra, Buffer.concat([offsetTable, stringData]));
  const body = Buffer.concat([stringPoolChunk, ...xmlChunks]);

  const rootHdr = Buffer.alloc(8);
  rootHdr.writeUInt16LE(0x0003, 0); // RES_XML_TYPE
  rootHdr.writeUInt16LE(8, 2);
  rootHdr.writeUInt32LE(8 + body.length, 4);

  return Buffer.concat([rootHdr, body]);
}

/**
 * Build a real 64-bit little-endian Mach-O binary buffer with load commands.
 */
export function buildMachO64(opts = {}) {
  const {
    cputype = 0x0100000c, // arm64
    cpusubtype = 0,
    filetype = 2, // MH_EXECUTE
    flags = 0x00200000, // MH_PIE
    dylibs = [
      "/System/Library/Frameworks/UIKit.framework/UIKit",
      "@rpath/FirebaseAnalytics.framework/FirebaseAnalytics",
      "@rpath/RevenueCat.framework/RevenueCat",
    ],
    rpaths = ["@executable_path/Frameworks"],
    cryptid = 0,
    includeCodeSig = true,
  } = opts;

  const cmds = [];

  // LC_SEGMENT_64 (__TEXT)
  const seg = Buffer.alloc(72);
  seg.writeUInt32LE(0x19, 0);
  seg.writeUInt32LE(72, 4);
  seg.write("__TEXT", 8, "ascii");
  cmds.push(seg);

  // LC_UUID
  const uuidCmd = Buffer.alloc(24);
  uuidCmd.writeUInt32LE(0x1b, 0);
  uuidCmd.writeUInt32LE(24, 4);
  Buffer.from("0123456789abcdef0123456789abcdef", "hex").copy(uuidCmd, 8);
  cmds.push(uuidCmd);

  // LC_BUILD_VERSION (iOS 15.0 / SDK 18.0)
  const bv = Buffer.alloc(24);
  bv.writeUInt32LE(0x32, 0);
  bv.writeUInt32LE(24, 4);
  bv.writeUInt32LE(2, 8); // iOS
  bv.writeUInt32LE((15 << 16) | 0, 12);
  bv.writeUInt32LE((18 << 16) | 0, 16);
  cmds.push(bv);

  // LC_LOAD_DYLIB
  for (const d of dylibs) {
    const strBuf = Buffer.concat([Buffer.from(d, "utf8"), Buffer.from([0])]);
    const rawCmd = Buffer.concat([Buffer.alloc(24), strBuf]);
    const padded = pad8(rawCmd);
    padded.writeUInt32LE(0x0c, 0);
    padded.writeUInt32LE(padded.length, 4);
    padded.writeUInt32LE(24, 8); // name offset
    padded.writeUInt32LE(0, 12); // timestamp
    padded.writeUInt32LE((1 << 16) | 0, 16); // current version 1.0.0
    padded.writeUInt32LE((1 << 16) | 0, 20); // compat version
    cmds.push(padded);
  }

  // LC_RPATH
  for (const rp of rpaths) {
    const strBuf = Buffer.concat([Buffer.from(rp, "utf8"), Buffer.from([0])]);
    const padded = pad8(Buffer.concat([Buffer.alloc(12), strBuf]));
    padded.writeUInt32LE(0x8000001c, 0);
    padded.writeUInt32LE(padded.length, 4);
    padded.writeUInt32LE(12, 8);
    cmds.push(padded);
  }

  // LC_ENCRYPTION_INFO_64
  const enc = Buffer.alloc(24);
  enc.writeUInt32LE(0x2c, 0);
  enc.writeUInt32LE(24, 4);
  enc.writeUInt32LE(4096, 8);
  enc.writeUInt32LE(16384, 12);
  enc.writeUInt32LE(cryptid, 16);
  cmds.push(enc);

  if (includeCodeSig) {
    const cs = Buffer.alloc(16);
    cs.writeUInt32LE(0x1d, 0);
    cs.writeUInt32LE(16, 4);
    cs.writeUInt32LE(20480, 8);
    cs.writeUInt32LE(4096, 12);
    cmds.push(cs);
  }

  const cmdsBuf = Buffer.concat(cmds);
  const hdr = Buffer.alloc(32);
  hdr.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  hdr.writeUInt32LE(cputype >>> 0, 4);
  hdr.writeUInt32LE(cpusubtype >>> 0, 8);
  hdr.writeUInt32LE(filetype, 12);
  hdr.writeUInt32LE(cmds.length, 16);
  hdr.writeUInt32LE(cmdsBuf.length, 20);
  hdr.writeUInt32LE(flags >>> 0, 24);
  hdr.writeUInt32LE(0, 28);

  return Buffer.concat([hdr, cmdsBuf, Buffer.from("embedded_string_ok\0")]);
}

/**
 * Wrap multiple Mach-O slices in a Fat/Universal binary (0xCAFEBABE).
 */
export function buildFatMachO(slices) {
  const hdrSize = 8 + slices.length * 20;
  const fatHdr = Buffer.alloc(hdrSize);
  fatHdr.writeUInt32BE(0xcafebabe, 0);
  fatHdr.writeUInt32BE(slices.length, 4);

  let offset = hdrSize;
  const bodyChunks = [];
  slices.forEach((s, idx) => {
    const off = 8 + idx * 20;
    fatHdr.writeUInt32BE(s.cputype >>> 0, off);
    fatHdr.writeUInt32BE((s.cpusubtype || 0) >>> 0, off + 4);
    fatHdr.writeUInt32BE(offset, off + 8);
    fatHdr.writeUInt32BE(s.buf.length, off + 12);
    fatHdr.writeUInt32BE(0, off + 16);
    bodyChunks.push(s.buf);
    offset += s.buf.length;
  });

  return Buffer.concat([fatHdr, ...bodyChunks]);
}

/**
 * Build a valid bplist00 binary plist for flat string/boolean dictionaries.
 */
export function buildBinaryPlist(obj) {
  const entries = Object.entries(obj);
  const objects = [];
  const offsets = [];

  // Object 0 is root dict
  const keyRefs = [];
  const valRefs = [];
  const dictPlaceholderIdx = objects.length;
  objects.push(null);

  for (const [k, v] of entries) {
    keyRefs.push(objects.length);
    objects.push(Buffer.concat([Buffer.from([0x50 | Math.min(k.length, 15)]), ...(k.length >= 15 ? [Buffer.from([0x10, k.length])] : []), Buffer.from(k, "ascii")]));
    valRefs.push(objects.length);
    if (typeof v === "boolean") {
      objects.push(Buffer.from([v ? 0x09 : 0x08]));
    } else {
      const s = String(v);
      objects.push(Buffer.concat([Buffer.from([0x50 | Math.min(s.length, 15)]), ...(s.length >= 15 ? [Buffer.from([0x10, s.length])] : []), Buffer.from(s, "ascii")]));
    }
  }

  const dictHeader = entries.length < 15
    ? Buffer.from([0xd0 | entries.length])
    : Buffer.from([0xdf, 0x10, entries.length]);
  objects[dictPlaceholderIdx] = Buffer.concat([dictHeader, Buffer.from(keyRefs), Buffer.from(valRefs)]);

  const header = Buffer.from("bplist00", "ascii");
  let pos = header.length;
  for (const o of objects) {
    offsets.push(pos);
    pos += o.length;
  }

  const offsetTableOffset = pos;
  const offsetTable = Buffer.alloc(offsets.length * 2);
  offsets.forEach((o, i) => offsetTable.writeUInt16BE(o, i * 2));

  const trailer = Buffer.alloc(32);
  trailer.writeUInt8(2, 6); // offsetIntSize = 2
  trailer.writeUInt8(1, 7); // objectRefSize = 1
  trailer.writeBigUInt64BE(BigInt(objects.length), 8);
  trailer.writeBigUInt64BE(0n, 16); // topObject = 0
  trailer.writeBigUInt64BE(BigInt(offsetTableOffset), 24);

  return Buffer.concat([header, ...objects, offsetTable, trailer]);
}

/**
 * Build a complete synthetic Android .apk ZIP buffer.
 */
export function buildSyntheticApk(opts = {}) {
  const manifest = buildBinaryAxml(opts.manifest || {});
  const extraFiles = opts.extraFiles || [];
  const files = [
    { name: "AndroidManifest.xml", data: manifest },
    { name: "classes.dex", data: Buffer.from("dex\n035\0" + (opts.dexText || "com.atharbuilds.samplegame https://api.atharbuilds.com/graphql")) },
    { name: "lib/arm64-v8a/libunity.so", data: Buffer.alloc(4096, 0x41) },
    { name: "lib/arm64-v8a/libil2cpp.so", data: Buffer.alloc(6144, 0x42) },
    { name: "res/layout/activity_main.xml", data: "<LinearLayout/>" },
    { name: "assets/config.json", data: JSON.stringify(opts.configJson || {
      api: "https://api.atharbuilds.com/v1",
      legacyEndpoint: "http://legacy.atharbuilds.com/ping",
      firebase: "https://athar-demo-123.firebaseio.com",
      s3Bucket: "https://athar-assets.s3.us-east-1.amazonaws.com/levels.json",
    }, null, 2) },
    { name: "META-INF/com.squareup.okhttp3.version", data: "4.12.0" },
    { name: "META-INF/CERT.RSA", data: Buffer.alloc(256, 0x30) },
    ...extraFiles,
  ];
  return createZip(files);
}

/**
 * Build a complete synthetic iOS .ipa ZIP buffer.
 */
export function buildSyntheticIpa(opts = {}) {
  const appName = opts.appName || "BlockCrush";
  const infoPlistXml = opts.infoPlistXml || `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>${opts.bundleId || "com.atharbuilds.blockcrush"}</string>
  <key>CFBundleDisplayName</key>
  <string>${appName}</string>
  <key>CFBundleExecutable</key>
  <string>${appName}</string>
  <key>CFBundleShortVersionString</key>
  <string>${opts.version || "1.4.2"}</string>
  <key>CFBundleVersion</key>
  <string>${opts.build || "142"}</string>
  <key>MinimumOSVersion</key>
  <string>15.0</string>
  <key>GADApplicationIdentifier</key>
  <string>ca-app-pub-3940256099942544~1458002511</string>
  <key>NSCameraUsageDescription</key>
  <string>Scan QR codes for multiplayer invites.</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <${opts.allowsArbitraryLoads ? "true" : "false"}/>
  </dict>
</dict>
</plist>`;

  const privacyXml = opts.privacyXml === null ? null : (opts.privacyXml || `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>NSPrivacyTracking</key>
  <false/>
  <key>NSPrivacyTrackingDomains</key>
  <array/>
  <key>NSPrivacyAccessedAPITypes</key>
  <array>
    <dict>
      <key>NSPrivacyAccessedAPIType</key>
      <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
      <key>NSPrivacyAccessedAPITypeReasons</key>
      <array>
        <string>CA92.1</string>
      </array>
    </dict>
    <dict>
      <key>NSPrivacyAccessedAPIType</key>
      <string>NSPrivacyAccessedAPICategoryDiskSpace</string>
      <key>NSPrivacyAccessedAPITypeReasons</key>
      <array>
        <string>E174.1</string>
      </array>
    </dict>
  </array>
</dict>
</plist>`);

  const machoBuf = opts.machoBuf || buildMachO64(opts.macho || {});
  const prefix = `Payload/${appName}.app/`;
  const files = [
    { name: `${prefix}Info.plist`, data: infoPlistXml },
    { name: `${prefix}${appName}`, data: machoBuf },
    { name: `${prefix}Frameworks/Sentry.framework/Sentry`, data: Buffer.alloc(2048, 0x55) },
    { name: `${prefix}Frameworks/Lottie.framework/Lottie`, data: Buffer.alloc(1024, 0x66) },
    { name: `${prefix}GoogleService-Info.plist`, data: `<plist><dict><key>API_KEY</key><string>AIzaSyD9xK2mN8pQ4rT6vW1yZ3bC5eG7hJ9kL0m</string></dict></plist>` },
    ...(opts.extraFiles || []),
  ];
  if (privacyXml) {
    files.push({ name: `${prefix}PrivacyInfo.xcprivacy`, data: privacyXml });
  }
  return createZip(files);
}
