// Bounded, read-only ZIP entry reader for Firefox .xpi archives.
// Reads only the central directory and the requested text entries (manifest.json, locale messages),
// never extracts to disk, refuses symbolic links and zip bombs, and never loads the whole archive.
import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
import { noLink } from "../../src/kit";

export const MAX_XPI_FILE = 64 * 1024 * 1024;
const MAX_CD = 2 * 1024 * 1024;
const MAX_EOCD_SEARCH = 65_557; // 22-byte EOCD header + max 65535-byte comment
const EOCD_SIG = 0x06054b50;
const CD_SIG = 0x02014b50;
const LFH_SIG = 0x04034b50;
const S_IFMT = 0o170000;
const S_IFLNK = 0o120000;

interface ZipEntry {
  name: string;
  method: number;
  flags: number;
  compressedSize: number;
  uncompressedSize: number;
  localOffset: number;
  isSymlink: boolean;
}

export interface ZipReader {
  readText(entryName: string, maxBytes: number, caseInsensitive?: boolean): { ok: true; text: string | undefined } | { ok: false; error: string };
  close(): void;
}

function readAt(fd: number, length: number, position: number): Buffer {
  const buf = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const n = readSync(fd, buf, total, length - total, position + total);
    if (n === 0) throw new Error("truncated archive");
    total += n;
  }
  return buf;
}

/** Opens an .xpi archive safely and parses its central directory. */
export function openZip(file: string, maxFileBytes = MAX_XPI_FILE): { ok: true; reader: ZipReader } | { ok: false; error: string } {
  let fd: number;
  try {
    noLink(file);
    const flags = constants.O_RDONLY | constants.O_NONBLOCK | (constants.O_NOFOLLOW ? constants.O_NOFOLLOW : 0);
    fd = openSync(file, flags);
  } catch (error) {
    const code = (error as { code?: string }).code;
    if (code === "ELOOP") return { ok: false, error: "symbolic link refused" };
    return { ok: false, error: `unreadable archive (${code ?? (error as Error).message})` };
  }

  let fileSize = 0;
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      closeSync(fd);
      return { ok: false, error: "not a regular file" };
    }
    if (st.size > maxFileBytes) {
      closeSync(fd);
      return { ok: false, error: `archive over ${Math.round(maxFileBytes / 1024 / 1024)} MB` };
    }
    fileSize = st.size;
  } catch (error) {
    closeSync(fd);
    return { ok: false, error: `unreadable archive (${(error as Error).message})` };
  }

  if (fileSize < 22) {
    closeSync(fd);
    return { ok: false, error: "invalid archive (too small)" };
  }

  try {
    const tailLen = Math.min(fileSize, MAX_EOCD_SEARCH);
    const tailOffset = fileSize - tailLen;
    const tail = readAt(fd, tailLen, tailOffset);

    let eocdPos = -1;
    for (let i = tailLen - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === EOCD_SIG) {
        const commentLen = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLen === tailLen) {
          eocdPos = i;
          break;
        }
      }
    }
    if (eocdPos < 0) {
      closeSync(fd);
      return { ok: false, error: "invalid archive (missing end of central directory)" };
    }

    const diskNo = tail.readUInt16LE(eocdPos + 4);
    const cdDiskNo = tail.readUInt16LE(eocdPos + 6);
    const entryCountDisk = tail.readUInt16LE(eocdPos + 8);
    const entryCount = tail.readUInt16LE(eocdPos + 10);
    const cdSize = tail.readUInt32LE(eocdPos + 12);
    const cdOffset = tail.readUInt32LE(eocdPos + 16);

    if (diskNo !== 0 || cdDiskNo !== 0 || entryCountDisk !== entryCount) {
      closeSync(fd);
      return { ok: false, error: "unsupported multi-disk archive" };
    }
    if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      closeSync(fd);
      return { ok: false, error: "unsupported ZIP64 archive" };
    }
    if (cdSize > MAX_CD || cdOffset + cdSize > fileSize) {
      closeSync(fd);
      return { ok: false, error: "invalid archive (central directory out of bounds or too large)" };
    }

    const cd = readAt(fd, cdSize, cdOffset);
    const entries: ZipEntry[] = [];
    let pos = 0;
    for (let i = 0; i < entryCount; i++) {
      if (pos + 46 > cdSize || cd.readUInt32LE(pos) !== CD_SIG) {
        closeSync(fd);
        return { ok: false, error: "invalid archive (corrupt central directory)" };
      }
      const flags = cd.readUInt16LE(pos + 8);
      const method = cd.readUInt16LE(pos + 10);
      const compressedSize = cd.readUInt32LE(pos + 20);
      const uncompressedSize = cd.readUInt32LE(pos + 24);
      const nameLen = cd.readUInt16LE(pos + 28);
      const extraLen = cd.readUInt16LE(pos + 30);
      const commentLen = cd.readUInt16LE(pos + 32);
      const externalAttrs = cd.readUInt32LE(pos + 38);
      const localOffset = cd.readUInt32LE(pos + 42);
      const next = pos + 46 + nameLen + extraLen + commentLen;
      if (next > cdSize) {
        closeSync(fd);
        return { ok: false, error: "invalid archive (truncated central directory entry)" };
      }
      const name = cd.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
      const unixMode = (externalAttrs >>> 16) & S_IFMT;
      entries.push({
        name,
        method,
        flags,
        compressedSize,
        uncompressedSize,
        localOffset,
        isSymlink: unixMode === S_IFLNK,
      });
      pos = next;
    }

    const byExact = new Map<string, ZipEntry>();
    const byLower = new Map<string, ZipEntry>();
    for (const e of entries) {
      if (!byExact.has(e.name)) byExact.set(e.name, e);
      const lower = e.name.toLowerCase();
      if (!byLower.has(lower)) byLower.set(lower, e);
    }

    return {
      ok: true,
      reader: {
        readText(entryName: string, maxBytes: number, caseInsensitive = false) {
          const entry = byExact.get(entryName) ?? (caseInsensitive ? byLower.get(entryName.toLowerCase()) : undefined);
          if (!entry) return { ok: true, text: undefined };
          if (entry.isSymlink) return { ok: false, error: `${entryName}: symbolic link entry refused` };
          if ((entry.flags & 1) !== 0) return { ok: false, error: `${entryName}: encrypted entry refused` };
          if (entry.uncompressedSize > maxBytes) return { ok: false, error: `${entryName}: over ${Math.round(maxBytes / 1024)} KB` };
          if (entry.compressedSize > maxBytes * 2 + 1024) return { ok: false, error: `${entryName}: compressed entry too large` };
          if (entry.method !== 0 && entry.method !== 8) return { ok: false, error: `${entryName}: unsupported compression method ${entry.method}` };
          if (entry.localOffset + 30 > fileSize) return { ok: false, error: `${entryName}: corrupt local header` };
          try {
            const lfh = readAt(fd, 30, entry.localOffset);
            if (lfh.readUInt32LE(0) !== LFH_SIG) return { ok: false, error: `${entryName}: invalid local header` };
            const lfhNameLen = lfh.readUInt16LE(26);
            const lfhExtraLen = lfh.readUInt16LE(28);
            const dataOffset = entry.localOffset + 30 + lfhNameLen + lfhExtraLen;
            if (dataOffset + entry.compressedSize > fileSize) return { ok: false, error: `${entryName}: truncated entry data` };
            const raw = readAt(fd, entry.compressedSize, dataOffset);
            if (entry.method === 0) {
              if (raw.length > maxBytes) return { ok: false, error: `${entryName}: over ${Math.round(maxBytes / 1024)} KB` };
              return { ok: true, text: raw.toString("utf8") };
            }
            // maxOutputLength prevents zip bombs even if uncompressedSize in the header is forged.
            const out = inflateRawSync(raw, { maxOutputLength: maxBytes });
            return { ok: true, text: out.toString("utf8") };
          } catch (error) {
            return { ok: false, error: `${entryName}: cannot read entry (${(error as Error).message})` };
          }
        },
        close() {
          closeSync(fd);
        },
      },
    };
  } catch (error) {
    closeSync(fd);
    return { ok: false, error: `unreadable archive (${(error as Error).message})` };
  }
}
