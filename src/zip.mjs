import zlib from "node:zlib";

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const CD_FILE_HEADER_SIG = 0x02014b50;
const LOCAL_FILE_HEADER_SIG = 0x04034b50;

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/**
 * Compute standard IEEE 802.3 CRC-32 checksum.
 * @param {Buffer|Uint8Array} buf
 * @returns {number}
 */
export function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Locate the End of Central Directory (EOCD) record offset.
 * @param {Buffer} buf
 * @returns {number}
 */
function findEocdOffset(buf) {
  const minOffset = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= minOffset; i--) {
    if (buf.readUInt32LE(i) === EOCD_SIG) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        return i;
      }
    }
  }
  throw new Error("Invalid ZIP archive: End of Central Directory record not found");
}

/**
 * Parse ZIP64 extra field values if standard fields are 0xFFFFFFFF / 0xFFFF.
 */
function parseZip64Extra(extra, needUncomp, needComp, needOffset) {
  let pos = 0;
  const out = {};
  while (pos + 4 <= extra.length) {
    const headerId = extra.readUInt16LE(pos);
    const dataSize = extra.readUInt16LE(pos + 2);
    pos += 4;
    if (headerId === 0x0001 && pos + dataSize <= extra.length) {
      let p = pos;
      if (needUncomp && p + 8 <= pos + dataSize) {
        out.uncompressedSize = Number(extra.readBigUInt64LE(p));
        p += 8;
      }
      if (needComp && p + 8 <= pos + dataSize) {
        out.compressedSize = Number(extra.readBigUInt64LE(p));
        p += 8;
      }
      if (needOffset && p + 8 <= pos + dataSize) {
        out.localHeaderOffset = Number(extra.readBigUInt64LE(p));
        p += 8;
      }
      break;
    }
    pos += dataSize;
  }
  return out;
}

/**
 * Pure-Node ZIP archive reader (no external tools or dependencies).
 */
export class ZipArchive {
  /**
   * @param {Buffer} buffer
   */
  constructor(buffer) {
    if (!Buffer.isBuffer(buffer)) {
      buffer = Buffer.from(buffer);
    }
    this.buffer = buffer;
    /** @type {Array<ZipEntry>} */
    this.entries = [];
    /** @type {Map<string, ZipEntry>} */
    this.byName = new Map();
    this._parseCentralDirectory();
  }

  _parseCentralDirectory() {
    const buf = this.buffer;
    const eocdOffset = findEocdOffset(buf);

    let entryCount = buf.readUInt16LE(eocdOffset + 10);
    let cdSize = buf.readUInt32LE(eocdOffset + 12);
    let cdOffset = buf.readUInt32LE(eocdOffset + 16);

    // Check for ZIP64 End of Central Directory Locator right before EOCD
    if (
      (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) &&
      eocdOffset >= 20 &&
      buf.readUInt32LE(eocdOffset - 20) === ZIP64_LOCATOR_SIG
    ) {
      const zip64EocdOffset = Number(buf.readBigUInt64LE(eocdOffset - 12));
      if (zip64EocdOffset + 56 <= buf.length && buf.readUInt32LE(zip64EocdOffset) === ZIP64_EOCD_SIG) {
        entryCount = Number(buf.readBigUInt64LE(zip64EocdOffset + 32));
        cdSize = Number(buf.readBigUInt64LE(zip64EocdOffset + 40));
        cdOffset = Number(buf.readBigUInt64LE(zip64EocdOffset + 48));
      }
    }

    let pos = cdOffset;
    const end = Math.min(buf.length, cdOffset + cdSize);

    for (let i = 0; i < entryCount && pos + 46 <= end; i++) {
      if (buf.readUInt32LE(pos) !== CD_FILE_HEADER_SIG) {
        throw new Error(`Invalid Central Directory header at offset ${pos}`);
      }

      const flags = buf.readUInt16LE(pos + 8);
      const method = buf.readUInt16LE(pos + 10);
      const crc = buf.readUInt32LE(pos + 16);
      let compressedSize = buf.readUInt32LE(pos + 20);
      let uncompressedSize = buf.readUInt32LE(pos + 24);
      const nameLen = buf.readUInt16LE(pos + 28);
      const extraLen = buf.readUInt16LE(pos + 30);
      const commentLen = buf.readUInt16LE(pos + 32);
      let localHeaderOffset = buf.readUInt32LE(pos + 42);

      const nameStart = pos + 46;
      const encoding = (flags & 0x0800) ? "utf8" : "utf8";
      const name = buf.subarray(nameStart, nameStart + nameLen).toString(encoding);

      if (
        compressedSize === 0xffffffff ||
        uncompressedSize === 0xffffffff ||
        localHeaderOffset === 0xffffffff
      ) {
        const extra = buf.subarray(nameStart + nameLen, nameStart + nameLen + extraLen);
        const z64 = parseZip64Extra(
          extra,
          uncompressedSize === 0xffffffff,
          compressedSize === 0xffffffff,
          localHeaderOffset === 0xffffffff
        );
        if (z64.uncompressedSize !== undefined) uncompressedSize = z64.uncompressedSize;
        if (z64.compressedSize !== undefined) compressedSize = z64.compressedSize;
        if (z64.localHeaderOffset !== undefined) localHeaderOffset = z64.localHeaderOffset;
      }

      const entry = {
        name,
        method,
        flags,
        crc32: crc,
        compressedSize,
        uncompressedSize,
        localHeaderOffset,
        isDirectory: name.endsWith("/"),
      };

      this.entries.push(entry);
      this.byName.set(name, entry);
      pos = nameStart + nameLen + extraLen + commentLen;
    }
  }

  /**
   * Look up an entry by exact path.
   * @param {string} name
   */
  getEntry(name) {
    return this.byName.get(name) || null;
  }

  /**
   * Extract and return raw decompressed bytes for an entry.
   * @param {string | object} entryOrName
   * @returns {Buffer}
   */
  readEntry(entryOrName) {
    const entry = typeof entryOrName === "string" ? this.getEntry(entryOrName) : entryOrName;
    if (!entry) {
      throw new Error(`ZIP entry not found: ${entryOrName}`);
    }
    if (entry.isDirectory) return Buffer.alloc(0);

    const buf = this.buffer;
    const off = entry.localHeaderOffset;
    if (off + 30 > buf.length || buf.readUInt32LE(off) !== LOCAL_FILE_HEADER_SIG) {
      throw new Error(`Invalid local file header for "${entry.name}" at offset ${off}`);
    }

    const localNameLen = buf.readUInt16LE(off + 26);
    const localExtraLen = buf.readUInt16LE(off + 28);
    const dataStart = off + 30 + localNameLen + localExtraLen;
    const dataEnd = dataStart + entry.compressedSize;
    if (dataEnd > buf.length) {
      throw new Error(`Truncated ZIP entry data for "${entry.name}"`);
    }

    const raw = buf.subarray(dataStart, dataEnd);
    if (entry.method === 0) {
      return Buffer.from(raw);
    }
    if (entry.method === 8) {
      return zlib.inflateRawSync(raw);
    }
    throw new Error(`Unsupported ZIP compression method ${entry.method} for "${entry.name}"`);
  }

  /**
   * Extract an entry as UTF-8 text.
   * @param {string | object} entryOrName
   * @returns {string}
   */
  readText(entryOrName) {
    return this.readEntry(entryOrName).toString("utf8");
  }
}

/**
 * Create a valid ZIP archive buffer from an array of { name, data, compress? }.
 * Used by tests and fixture generators.
 * @param {Array<{ name: string, data: Buffer | string, compress?: boolean }>} files
 * @returns {Buffer}
 */
export function createZip(files) {
  const localChunks = [];
  const cdChunks = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(file.name, "utf8");
    const rawData = Buffer.isBuffer(file.data) ? file.data : Buffer.from(file.data, "utf8");
    const shouldCompress = file.compress !== false && rawData.length > 0;
    const method = shouldCompress ? 8 : 0;
    const compData = shouldCompress ? zlib.deflateRawSync(rawData) : rawData;
    const crc = crc32(rawData);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(LOCAL_FILE_HEADER_SIG, 0);
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 flag
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0x5421, 12); // mod date
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compData.length, 18);
    localHeader.writeUInt32LE(rawData.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra len

    localChunks.push(localHeader, nameBuf, compData);

    const cdHeader = Buffer.alloc(46);
    cdHeader.writeUInt32LE(CD_FILE_HEADER_SIG, 0);
    cdHeader.writeUInt16LE(20, 4); // version made by
    cdHeader.writeUInt16LE(20, 6); // version needed
    cdHeader.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdHeader.writeUInt16LE(method, 10);
    cdHeader.writeUInt16LE(0, 12);
    cdHeader.writeUInt16LE(0x5421, 14);
    cdHeader.writeUInt32LE(crc, 16);
    cdHeader.writeUInt32LE(compData.length, 20);
    cdHeader.writeUInt32LE(rawData.length, 24);
    cdHeader.writeUInt16LE(nameBuf.length, 28);
    cdHeader.writeUInt16LE(0, 30); // extra len
    cdHeader.writeUInt16LE(0, 32); // comment len
    cdHeader.writeUInt16LE(0, 34); // disk start
    cdHeader.writeUInt16LE(0, 36); // internal attrs
    cdHeader.writeUInt32LE(0, 38); // external attrs
    cdHeader.writeUInt32LE(offset, 42);

    cdChunks.push(cdHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + compData.length;
  }

  const cdBuf = Buffer.concat(cdChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(EOCD_SIG, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, cdBuf, eocd]);
}
