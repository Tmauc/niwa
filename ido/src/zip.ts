// Strict central-directory ZIP reader (stored and deflate only, no runtime dependency).
import { inflateRawSync } from "node:zlib";

const EOCD_SIGNATURE = 0x06054b50;
const CD_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const MIN_EOCD = 22;
const MAX_COMMENT = 65_535;
const MIN_CD_HEADER = 46;
const MIN_LOCAL_HEADER = 30;
const FLAG_ENCRYPTED = 0x0001;
const FLAG_DATA_DESCRIPTOR = 0x0008;
const METHOD_STORED = 0;
const METHOD_DEFLATE = 8;

const utf8 = new TextDecoder("utf-8", { fatal: true });

export interface ZipLimits {
  maxEntries: number;
  maxEntryBytes: number;
  maxTotalBytes: number;
  maxNameBytes: number;
}

export interface ZipEntry {
  name: string;
  data: Uint8Array;
}

interface ParsedEntry {
  name: string;
  method: number;
  crc32: number;
  uncompressedSize: number;
  headerStart: number;
  dataStart: number;
  dataEnd: number;
}

function findEocd(view: DataView, length: number): number {
  const minPos = Math.max(0, length - MIN_EOCD - MAX_COMMENT);
  for (let pos = length - MIN_EOCD; pos >= minPos; pos--) {
    if (view.getUint32(pos, true) !== EOCD_SIGNATURE) continue;
    const commentLen = view.getUint16(pos + 20, true);
    if (pos + MIN_EOCD + commentLen === length) return pos;
  }
  throw new Error("invalid zip: missing end of central directory");
}

function checkName(raw: Uint8Array, maxNameBytes: number): string {
  if (raw.byteLength === 0 || raw.byteLength > maxNameBytes) {
    throw new Error("invalid zip: invalid entry name length");
  }
  let name: string;
  try {
    name = utf8.decode(raw);
  } catch {
    throw new Error("invalid zip: entry name is not valid UTF-8");
  }
  if (/[\u0000-\u001f\u007f\\]/.test(name) || name.startsWith("/") || name.split("/").includes("..")) {
    throw new Error("invalid zip: unsafe entry name");
  }
  return name;
}

function inflateEntry(raw: Uint8Array, uncompressedSize: number, maxOutput: number): Uint8Array {
  // node:zlib rejects maxOutputLength: 0 with ERR_OUT_OF_RANGE, so empty outputs allow 1 byte and are checked below.
  const limit = Math.max(1, maxOutput);
  let inflated: Buffer;
  try {
    inflated = inflateRawSync(raw, { maxOutputLength: limit });
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (code === "ERR_BUFFER_TOO_LARGE") throw new Error("zip entry exceeds uncompressed size limit");
    throw new Error("invalid zip: corrupt deflate stream");
  }
  if (inflated.byteLength !== uncompressedSize) {
    throw new Error("invalid zip: uncompressed size mismatch");
  }
  return new Uint8Array(inflated.buffer, inflated.byteOffset, inflated.byteLength);
}

/**
 * Reads every file entry of a ZIP buffer from its central directory.
 * Rejects ZIP64, multi-disk archives, encryption, unsupported methods, overlapping ranges,
 * header mismatches, bad CRC-32 values, and sizes beyond `limits`.
 */
export function readZip(bytes: Uint8Array, limits: ZipLimits): ZipEntry[] {
  if (bytes.byteLength < MIN_EOCD) throw new Error("invalid zip: too small");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const eocd = findEocd(view, bytes.byteLength);

  const diskNumber = view.getUint16(eocd + 4, true);
  const cdDisk = view.getUint16(eocd + 6, true);
  const entriesOnDisk = view.getUint16(eocd + 8, true);
  const totalEntries = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);

  if (diskNumber !== 0 || cdDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw new Error("invalid zip: multi-disk archives are not supported");
  }
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error("invalid zip: ZIP64 archives are not supported");
  }
  if (totalEntries > limits.maxEntries) {
    throw new Error(`zip has more than ${limits.maxEntries} entries`);
  }
  if (cdOffset + cdSize !== eocd) {
    throw new Error("invalid zip: central directory bounds mismatch");
  }

  const cdEnd = cdOffset + cdSize;
  const entries: ParsedEntry[] = [];
  const names = new Set<string>();
  let declaredTotal = 0;
  let cursor = cdOffset;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + MIN_CD_HEADER > cdEnd) throw new Error("invalid zip: truncated central directory");
    if (view.getUint32(cursor, true) !== CD_SIGNATURE) throw new Error("invalid zip: bad central directory signature");

    const flags = view.getUint16(cursor + 8, true);
    const method = view.getUint16(cursor + 10, true);
    const crc32 = view.getUint32(cursor + 16, true);
    const compressedSize = view.getUint32(cursor + 20, true);
    const uncompressedSize = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const localHeaderOffset = view.getUint32(cursor + 42, true);

    const headerEnd = cursor + MIN_CD_HEADER + nameLen + extraLen + commentLen;
    if (headerEnd > cdEnd) throw new Error("invalid zip: truncated central directory entry");
    if ((flags & FLAG_ENCRYPTED) !== 0) throw new Error("invalid zip: encrypted entries are not supported");
    if (method !== METHOD_STORED && method !== METHOD_DEFLATE) {
      throw new Error(`invalid zip: unsupported compression method ${method}`);
    }
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new Error("invalid zip: ZIP64 entries are not supported");
    }
    if (uncompressedSize > limits.maxEntryBytes) {
      throw new Error("zip entry exceeds uncompressed size limit");
    }
    declaredTotal += uncompressedSize;
    if (declaredTotal > limits.maxTotalBytes) {
      throw new Error("zip exceeds total uncompressed size limit");
    }

    const nameRaw = bytes.subarray(cursor + MIN_CD_HEADER, cursor + MIN_CD_HEADER + nameLen);
    const name = checkName(nameRaw, limits.maxNameBytes);
    if (names.has(name)) throw new Error("invalid zip: duplicate entry name");
    names.add(name);

    if (localHeaderOffset + MIN_LOCAL_HEADER > cdOffset) {
      throw new Error("invalid zip: local header out of bounds");
    }
    if (view.getUint32(localHeaderOffset, true) !== LOCAL_SIGNATURE) {
      throw new Error("invalid zip: bad local header signature");
    }
    const localFlags = view.getUint16(localHeaderOffset + 6, true);
    const localMethod = view.getUint16(localHeaderOffset + 8, true);
    const localCrc = view.getUint32(localHeaderOffset + 14, true);
    const localCompressed = view.getUint32(localHeaderOffset + 18, true);
    const localUncompressed = view.getUint32(localHeaderOffset + 22, true);
    const localNameLen = view.getUint16(localHeaderOffset + 26, true);
    const localExtraLen = view.getUint16(localHeaderOffset + 28, true);

    if ((localFlags & FLAG_ENCRYPTED) !== 0) throw new Error("invalid zip: encrypted entries are not supported");
    if (localMethod !== method) throw new Error("invalid zip: compression method mismatch");
    if ((localFlags & FLAG_DATA_DESCRIPTOR) === 0) {
      if (localCrc !== crc32 || localCompressed !== compressedSize || localUncompressed !== uncompressedSize) {
        throw new Error("invalid zip: local header metadata mismatch");
      }
    }
    const localNameStart = localHeaderOffset + MIN_LOCAL_HEADER;
    const dataStart = localNameStart + localNameLen + localExtraLen;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > cdOffset) throw new Error("invalid zip: entry data out of bounds");
    if (localNameLen !== nameLen || !bytes.subarray(localNameStart, localNameStart + localNameLen).every((b, idx) => b === nameRaw[idx])) {
      throw new Error("invalid zip: entry name mismatch");
    }

    entries.push({ name, method, crc32, uncompressedSize, headerStart: localHeaderOffset, dataStart, dataEnd });
    cursor = headerEnd;
  }

  if (cursor !== cdEnd) throw new Error("invalid zip: trailing central directory bytes");

  // Reject overlapping local entries so one compressed payload cannot be amplified across many entries.
  const ordered = [...entries].sort((a, b) => a.headerStart - b.headerStart);
  for (let i = 1; i < ordered.length; i++) {
    if (ordered[i - 1]!.dataEnd > ordered[i]!.headerStart) {
      throw new Error("invalid zip: overlapping entries");
    }
  }

  const out: ZipEntry[] = [];
  let totalOut = 0;
  for (const entry of entries) {
    const raw = bytes.subarray(entry.dataStart, entry.dataEnd);
    const remaining = limits.maxTotalBytes - totalOut;
    let data: Uint8Array;
    if (entry.method === METHOD_STORED) {
      if (raw.byteLength !== entry.uncompressedSize || raw.byteLength > limits.maxEntryBytes || raw.byteLength > remaining) {
        throw new Error("invalid zip: stored entry size mismatch");
      }
      data = raw.slice();
    } else {
      const cap = Math.min(limits.maxEntryBytes, remaining, entry.uncompressedSize);
      data = inflateEntry(raw, entry.uncompressedSize, cap);
    }
    if ((Bun.hash.crc32(data) >>> 0) !== entry.crc32) {
      throw new Error("invalid zip: CRC-32 mismatch");
    }
    if (entry.name.endsWith("/") && data.byteLength === 0) continue;
    totalOut += data.byteLength;
    out.push({ name: entry.name, data });
  }
  return out;
}
