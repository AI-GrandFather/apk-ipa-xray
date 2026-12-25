// Mach-O & Fat/Universal binary header and load-command inspector.

const MH_MAGIC = 0xfeedface;
const MH_CIGAM = 0xcefaedfe;
const MH_MAGIC_64 = 0xfeedfacf;
const MH_CIGAM_64 = 0xcffaedfe;
const FAT_MAGIC = 0xcafebabe;
const FAT_CIGAM = 0xbebafeca;
const FAT_MAGIC_64 = 0xcafebabf;
const FAT_CIGAM_64 = 0xbfbafeca;

const CPU_TYPE_MAP = {
  0x00000007: "i386",
  0x01000007: "x86_64",
  0x0000000c: "armv7",
  0x0100000c: "arm64",
  0x0200000c: "arm64_32",
};

const FILE_TYPE_MAP = {
  1: "MH_OBJECT",
  2: "MH_EXECUTE",
  3: "MH_FVMLIB",
  4: "MH_CORE",
  5: "MH_PRELOAD",
  6: "MH_DYLIB",
  7: "MH_DYLINKER",
  8: "MH_BUNDLE",
  9: "MH_DYLIB_STUB",
  10: "MH_DSYM",
  11: "MH_KEXT_BUNDLE",
};

const PLATFORM_MAP = {
  1: "macOS",
  2: "iOS",
  3: "tvOS",
  4: "watchOS",
  5: "bridgeOS",
  6: "MacCatalyst",
  7: "iOSSimulator",
  8: "tvOSSimulator",
  9: "watchOSSimulator",
  11: "visionOS",
  12: "visionOSSimulator",
};

// Mach-O header flags
const MH_ALLOW_STACK_EXECUTION = 0x00020000;
const MH_PIE = 0x00200000;
const MH_NO_HEAP_EXECUTION = 0x01000000;

// Load commands
const LC_SEGMENT = 0x01;
const LC_SEGMENT_64 = 0x19;
const LC_LOAD_DYLIB = 0x0c;
const LC_LOAD_WEAK_DYLIB = 0x80000018;
const LC_REEXPORT_DYLIB = 0x8000001f;
const LC_LAZY_LOAD_DYLIB = 0x20;
const LC_UUID = 0x1b;
const LC_RPATH = 0x8000001c;
const LC_CODE_SIGNATURE = 0x1d;
const LC_ENCRYPTION_INFO = 0x21;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const LC_VERSION_MIN_IPHONEOS = 0x25;
const LC_BUILD_VERSION = 0x32;

function readCString(buf, start, maxEnd) {
  let end = start;
  while (end < maxEnd && buf[end] !== 0) end++;
  return buf.subarray(start, end).toString("utf8");
}

function decodePackedVersion(v) {
  const major = (v >>> 16) & 0xffff;
  const minor = (v >>> 8) & 0xff;
  const patch = v & 0xff;
  return `${major}.${minor}.${patch}`;
}

function formatCpuArch(cputype, cpusubtype) {
  const base = CPU_TYPE_MAP[cputype >>> 0] || `cpu_0x${(cputype >>> 0).toString(16)}`;
  const sub = cpusubtype & 0x00ffffff;
  if (base === "arm64" && sub === 2) return "arm64e";
  return base;
}

/**
 * Check if a buffer begins with a Mach-O or Fat/Universal magic number.
 * @param {Buffer} buf
 * @returns {boolean}
 */
export function isMachO(buf) {
  if (!buf || buf.length < 4) return false;
  const magic = buf.readUInt32BE(0);
  return (
    magic === MH_MAGIC ||
    magic === MH_CIGAM ||
    magic === MH_MAGIC_64 ||
    magic === MH_CIGAM_64 ||
    magic === FAT_MAGIC ||
    magic === FAT_CIGAM ||
    magic === FAT_MAGIC_64 ||
    magic === FAT_CIGAM_64
  );
}

/**
 * Parse a single Mach-O slice starting at sliceOffset.
 */
function parseMachOSlice(buf, sliceOffset, sliceSize) {
  const endLimit = Math.min(buf.length, sliceOffset + sliceSize);
  if (sliceOffset + 28 > endLimit) {
    throw new Error("Truncated Mach-O header");
  }

  const magicLE = buf.readUInt32LE(sliceOffset);
  let is64 = false;
  let littleEndian = true;

  if (magicLE === MH_MAGIC_64) {
    is64 = true;
    littleEndian = true;
  } else if (magicLE === MH_CIGAM_64) {
    is64 = true;
    littleEndian = false;
  } else if (magicLE === MH_MAGIC) {
    is64 = false;
    littleEndian = true;
  } else if (magicLE === MH_CIGAM) {
    is64 = false;
    littleEndian = false;
  } else {
    throw new Error(`Unknown Mach-O magic 0x${magicLE.toString(16)}`);
  }

  const u32 = (off) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const cputype = u32(sliceOffset + 4);
  const cpusubtype = u32(sliceOffset + 8);
  const filetype = u32(sliceOffset + 12);
  const ncmds = u32(sliceOffset + 16);
  const sizeofcmds = u32(sliceOffset + 20);
  const flags = u32(sliceOffset + 24);
  const headerSize = is64 ? 32 : 28;

  const arch = formatCpuArch(cputype, cpusubtype);
  const fileTypeName = FILE_TYPE_MAP[filetype] || `UNKNOWN_${filetype}`;
  const hasPIE = (flags & MH_PIE) !== 0;
  const allowStackExecution = (flags & MH_ALLOW_STACK_EXECUTION) !== 0;
  const noHeapExecution = (flags & MH_NO_HEAP_EXECUTION) !== 0;

  const dylibs = [];
  const frameworks = new Set();
  const rpaths = [];
  const segments = [];
  let encryption = null;
  let hasCodeSignature = false;
  let codeSignatureSize = 0;
  let uuid = null;
  let buildVersion = null;

  let cmdOff = sliceOffset + headerSize;
  const cmdsEnd = Math.min(endLimit, cmdOff + sizeofcmds);

  for (let i = 0; i < ncmds && cmdOff + 8 <= cmdsEnd; i++) {
    const cmd = u32(cmdOff);
    const cmdsize = u32(cmdOff + 4);
    if (cmdsize < 8 || cmdOff + cmdsize > endLimit) break;

    if (
      cmd === LC_LOAD_DYLIB ||
      cmd === LC_LOAD_WEAK_DYLIB ||
      cmd === LC_REEXPORT_DYLIB ||
      cmd === LC_LAZY_LOAD_DYLIB
    ) {
      if (cmdsize >= 24) {
        const nameOffset = u32(cmdOff + 8);
        const currentVersion = decodePackedVersion(u32(cmdOff + 16));
        const dylibPath = readCString(buf, cmdOff + nameOffset, cmdOff + cmdsize);
        const weak = cmd === LC_LOAD_WEAK_DYLIB;
        dylibs.push({ path: dylibPath, version: currentVersion, weak });
        const fwMatch = dylibPath.match(/([^/]+)\.framework\//);
        if (fwMatch) frameworks.add(fwMatch[1]);
      }
    } else if (cmd === LC_RPATH) {
      if (cmdsize >= 12) {
        const pathOffset = u32(cmdOff + 8);
        rpaths.push(readCString(buf, cmdOff + pathOffset, cmdOff + cmdsize));
      }
    } else if (cmd === LC_ENCRYPTION_INFO || cmd === LC_ENCRYPTION_INFO_64) {
      if (cmdsize >= 20) {
        encryption = {
          cryptoff: u32(cmdOff + 8),
          cryptsize: u32(cmdOff + 12),
          cryptid: u32(cmdOff + 16),
          encrypted: u32(cmdOff + 16) !== 0,
        };
      }
    } else if (cmd === LC_CODE_SIGNATURE) {
      hasCodeSignature = true;
      if (cmdsize >= 16) {
        codeSignatureSize = u32(cmdOff + 12);
      }
    } else if (cmd === LC_UUID && cmdsize >= 24) {
      const hex = buf.subarray(cmdOff + 8, cmdOff + 24).toString("hex").toUpperCase();
      uuid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    } else if (cmd === LC_BUILD_VERSION && cmdsize >= 24) {
      const plat = u32(cmdOff + 8);
      buildVersion = {
        platform: PLATFORM_MAP[plat] || `platform_${plat}`,
        minos: decodePackedVersion(u32(cmdOff + 12)),
        sdk: decodePackedVersion(u32(cmdOff + 16)),
      };
    } else if (cmd === LC_VERSION_MIN_IPHONEOS && cmdsize >= 16) {
      buildVersion = {
        platform: "iOS",
        minos: decodePackedVersion(u32(cmdOff + 8)),
        sdk: decodePackedVersion(u32(cmdOff + 12)),
      };
    } else if ((cmd === LC_SEGMENT_64 || cmd === LC_SEGMENT) && cmdsize >= 24) {
      const segName = readCString(buf, cmdOff + 8, cmdOff + 24);
      if (segName) segments.push(segName);
    }

    cmdOff += cmdsize;
  }

  return {
    arch,
    is64,
    fileType: fileTypeName,
    flags: {
      raw: "0x" + (flags >>> 0).toString(16),
      pie: hasPIE,
      allowStackExecution,
      noHeapExecution,
    },
    uuid,
    buildVersion,
    encryption,
    hasCodeSignature,
    codeSignatureSize,
    rpaths,
    segments,
    dylibs,
    frameworks: [...frameworks].sort(),
  };
}

/**
 * Inspect a Mach-O or Fat/Universal binary buffer.
 * @param {Buffer} buf
 * @param {string} [fileName]
 */
export function inspectMachO(buf, fileName = "binary") {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 4) throw new Error("Buffer too small to be Mach-O");

  const magicBE = buf.readUInt32BE(0);
  const slices = [];
  let isFat = false;

  if (magicBE === FAT_MAGIC || magicBE === FAT_MAGIC_64) {
    isFat = true;
    const isFat64 = magicBE === FAT_MAGIC_64;
    const nfat = buf.readUInt32BE(4);
    const entrySize = isFat64 ? 32 : 20;
    for (let i = 0; i < nfat; i++) {
      const off = 8 + i * entrySize;
      if (off + entrySize > buf.length) break;
      const sliceOffset = isFat64 ? Number(buf.readBigUInt64BE(off + 8)) : buf.readUInt32BE(off + 8);
      const sliceSize = isFat64 ? Number(buf.readBigUInt64BE(off + 16)) : buf.readUInt32BE(off + 12);
      if (sliceOffset + 28 <= buf.length) {
        slices.push(parseMachOSlice(buf, sliceOffset, sliceSize));
      }
    }
  } else {
    slices.push(parseMachOSlice(buf, 0, buf.length));
  }

  const findings = [];
  for (const slice of slices) {
    if (slice.fileType === "MH_EXECUTE" && !slice.flags.pie) {
      findings.push({
        ruleId: "IOS_NO_PIE",
        severity: "high",
        category: "binary",
        title: `Mach-O binary (${slice.arch}) compiled without PIE/ASLR`,
        description:
          "MH_PIE is not set on the main executable, disabling Address Space Layout Randomization (ASLR).",
        file: fileName,
      });
    }
    if (slice.flags.allowStackExecution) {
      findings.push({
        ruleId: "IOS_EXEC_STACK",
        severity: "high",
        category: "binary",
        title: `Mach-O binary (${slice.arch}) allows executable stack`,
        description: "MH_ALLOW_STACK_EXECUTION flag is enabled, weakening memory corruption mitigations.",
        file: fileName,
      });
    }
    if (slice.fileType === "MH_EXECUTE" && !slice.hasCodeSignature) {
      findings.push({
        ruleId: "IOS_NO_CODE_SIGNATURE",
        severity: "medium",
        category: "binary",
        title: `Mach-O binary (${slice.arch}) lacks LC_CODE_SIGNATURE`,
        description: "Executable does not contain an embedded Mach-O code signature load command.",
        file: fileName,
      });
    }
    if (slice.encryption && !slice.encryption.encrypted) {
      findings.push({
        ruleId: "IOS_UNENCRYPTED_BINARY",
        severity: "info",
        category: "binary",
        title: `Mach-O slice (${slice.arch}) has cryptid=0 (unencrypted)`,
        description:
          "LC_ENCRYPTION_INFO reports cryptid=0. Normal for local/CI builds, but App Store distribution binaries have FairPlay encryption.",
        file: fileName,
      });
    }
  }

  const architectures = [...new Set(slices.map((s) => s.arch))];
  const allDylibs = [...new Set(slices.flatMap((s) => s.dylibs.map((d) => d.path)))].sort();
  const allFrameworks = [...new Set(slices.flatMap((s) => s.frameworks))].sort();

  return {
    fileName,
    isFat,
    architectures,
    slices,
    dylibs: allDylibs,
    frameworks: allFrameworks,
    findings,
  };
}
