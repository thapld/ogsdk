import { utf8Decode, utf8Encode } from "./ed25519.ts";
import { OgsPolicyError, OgsValidationError } from "./errors.ts";

export const DEFAULT_MAX_ZIP_INFLATED_BYTES = 256 * 1024 * 1024;
export const DEFAULT_MAX_ZIP_ENTRIES = 10_000;

const MAX_ENTRY_PATH_UTF8_BYTES = 512;
const EOCD_SIGNATURE = 0x06054b50;
const CD_HEADER_SIGNATURE = 0x02014b50;
const LOCAL_HEADER_SIGNATURE = 0x04034b50;
const ZIP64_EXTRA_HEADER_ID = 0x0001;
const UINT32_MAX = 0xffffffff;

const VERSIONED_SO_PATTERN = /\.so(\.[0-9]+)+$/i;
const LEADING_COMBINING_MARK_PATTERN = /^\p{M}/u;

const FORBIDDEN_ASSET_EXTENSIONS = new Set<string>([
  ".dex",
  ".so",
  ".dylib",
  ".dll",
  ".exe",
  ".apk",
  ".apks",
  ".aar",
  ".aab",
  ".ipa",
  ".odex",
  ".vdex",
  ".jar",
  ".framework",
  ".xcframework",
  ".appex",
  ".bundle",
]);

export interface ZipCentralDirectoryEntry {
  readonly path: string;
  readonly compressedSize: number;
  readonly uncompressedSize: number;
  readonly externalAttr: number;
  readonly isDirectory: boolean;
  readonly localHeaderOffset: number;
}

export interface ZipDeclaredFileSpec {
  readonly path: string;
  readonly size_bytes: number;
  readonly sha256?: string;
}

export interface ZipInspectionOptions {
  readonly blockExecutables?: boolean;
  readonly maxInflatedBytes?: number;
  readonly maxEntries?: number;
  readonly declaredFiles?: readonly ZipDeclaredFileSpec[];
}

export interface ZipInspectionResult {
  readonly entries: readonly ZipCentralDirectoryEntry[];
  readonly totalUncompressedBytes: number;
}

/**
 * Checks whether any path segment matches the hardened executable denylist
 * (synchronized with contracts/test-vectors/semver-and-zip-security.json).
 * Trims trailing whitespace and dots before extension inspection to defeat bypasses
 * such as "a.dex " and "a.dex.", and blocks versioned shared libraries (.so.<n>).
 */
export function hasForbiddenAssetExecutablePath(rawPath: string): boolean {
  const withoutFrag = rawPath.split("#")[0];
  const withoutQuery = withoutFrag.split("?")[0];
  if (withoutQuery.trim().length === 0) {
    return false;
  }
  const segments = withoutQuery.split(/[\\/]/);
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg.length === 0) {
      continue;
    }
    const normalized = seg.toLowerCase().replace(/[ \t.]+$/g, "");
    if (normalized.length === 0) {
      continue;
    }
    if (VERSIONED_SO_PATTERN.test(normalized)) {
      return true;
    }
    const dotIdx = normalized.lastIndexOf(".");
    if (dotIdx >= 0) {
      const ext = normalized.slice(dotIdx);
      if (FORBIDDEN_ASSET_EXTENSIONS.has(ext)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Validates an archive or delta manifest entry path against:
 * - UTF-8 byte length ceiling (512 bytes)
 * - NUL / ASCII control bytes
 * - Absolute paths, backslashes, Windows drive prefixes
 * - Parent directory traversal ("..", ".. ", embedded "..")
 * - Leading Unicode combining marks in path segments (e.g. "../\u0301evil", "/\u0301etc", "lib.dylib/\u0301x")
 * - Hardened executable denylist (when blockExecutables is true)
 */
export function validateArchiveEntryPath(
  entryPath: string,
  options?: {
    readonly blockExecutables?: boolean;
    readonly allowTrailingSlashDir?: boolean;
  },
): void {
  if (typeof entryPath !== "string" || entryPath.length === 0) {
    throw new OgsValidationError(`Invalid archive entry path '${String(entryPath)}'.`);
  }
  const utf8Bytes = utf8Encode(entryPath);
  if (utf8Bytes.byteLength === 0 || utf8Bytes.byteLength > MAX_ENTRY_PATH_UTF8_BYTES) {
    throw new OgsValidationError(
      `Archive entry path exceeds ${MAX_ENTRY_PATH_UTF8_BYTES} UTF-8 byte limit (${utf8Bytes.byteLength} bytes).`,
    );
  }
  for (let i = 0; i < utf8Bytes.byteLength; i++) {
    const b = utf8Bytes[i];
    if (b < 0x20 || b === 0x7f) {
      throw new OgsValidationError(
        `Archive entry path contains forbidden control or NUL byte: '${entryPath}'.`,
      );
    }
  }
  if (
    entryPath.startsWith("/") ||
    entryPath.indexOf("\\") !== -1 ||
    /^[A-Za-z]:/.test(entryPath)
  ) {
    throw new OgsPolicyError(
      `Zip-slip absolute or backslash path blocked in OTA archive: '${entryPath}'.`,
    );
  }

  let normalizedPath = entryPath;
  if (options?.allowTrailingSlashDir && normalizedPath.endsWith("/")) {
    normalizedPath = normalizedPath.slice(0, -1);
    if (normalizedPath.length === 0) {
      throw new OgsPolicyError("Root directory entry '/' is forbidden in OTA archive.");
    }
  }

  const segments = normalizedPath.split("/");
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i];
    if (seg.length === 0) {
      throw new OgsPolicyError(`Empty path segment blocked in OTA archive: '${entryPath}'.`);
    }
    if (LEADING_COMBINING_MARK_PATTERN.test(seg)) {
      throw new OgsPolicyError(
        `Leading Unicode combining mark blocked in OTA archive path: '${entryPath}'.`,
      );
    }
    const trimmedSeg = seg.trim();
    if (
      trimmedSeg === "." ||
      trimmedSeg === ".." ||
      trimmedSeg.indexOf("..") !== -1
    ) {
      throw new OgsPolicyError(
        `Zip-slip traversal segment blocked in OTA archive: '${entryPath}'.`,
      );
    }
  }

  if (options?.blockExecutables !== false && hasForbiddenAssetExecutablePath(normalizedPath)) {
    throw new OgsPolicyError(
      `Executable entry forbidden inside OTA archive: '${entryPath}'.`,
    );
  }
}

function readUint64LeAsSafeNumber(view: DataView, offset: number, label: string): number {
  const lo = BigInt(view.getUint32(offset, true));
  const hi = BigInt(view.getUint32(offset + 4, true));
  const val = (hi << 32n) | lo;
  if (val > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new OgsPolicyError(`ZIP64 ${label} exceeds safe integer limit.`);
  }
  return Number(val);
}

function parseZip64ExtraFields(
  zipBytes: Uint8Array,
  extraOffset: number,
  extraLen: number,
  needUncompressed: boolean,
  needCompressed: boolean,
  needLocalOffset: boolean,
): {
  uncompressedSize?: number;
  compressedSize?: number;
  localHeaderOffset?: number;
} {
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  let pos = extraOffset;
  const end = extraOffset + extraLen;
  while (pos + 4 <= end) {
    const headerId = view.getUint16(pos, true);
    const dataSize = view.getUint16(pos + 2, true);
    pos += 4;
    if (pos + dataSize > end) {
      throw new OgsValidationError("Truncated ZIP extra field.");
    }
    if (headerId === ZIP64_EXTRA_HEADER_ID) {
      let cur = pos;
      const limit = pos + dataSize;
      const out: {
        uncompressedSize?: number;
        compressedSize?: number;
        localHeaderOffset?: number;
      } = {};
      if (needUncompressed) {
        if (cur + 8 > limit) {
          throw new OgsValidationError("Truncated ZIP64 uncompressed size.");
        }
        out.uncompressedSize = readUint64LeAsSafeNumber(view, cur, "uncompressed size");
        cur += 8;
      }
      if (needCompressed) {
        if (cur + 8 > limit) {
          throw new OgsValidationError("Truncated ZIP64 compressed size.");
        }
        out.compressedSize = readUint64LeAsSafeNumber(view, cur, "compressed size");
        cur += 8;
      }
      if (needLocalOffset) {
        if (cur + 8 > limit) {
          throw new OgsValidationError("Truncated ZIP64 local header offset.");
        }
        out.localHeaderOffset = readUint64LeAsSafeNumber(view, cur, "local header offset");
      }
      return out;
    }
    pos += dataSize;
  }
  throw new OgsValidationError("Missing required ZIP64 extra field for 0xFFFFFFFF sentinel.");
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/**
 * Pure-TypeScript ZIP Central Directory inspector (zero external dependencies, Chrome 83 safe).
 * Walks EOCD -> Central Directory headers directly to enforce fail-closed security checks:
 * - Path traversal, backslash, leading slash, NUL/control bytes, UTF-8 byte ceiling, Unicode combining marks
 * - Hardened executable denylist (.dex, .so, .so.<n>, .dylib, .xcframework, .aar, .aab, .apks, .appex, .bundle, .framework, ...)
 * - Unix symlinks ((externalAttr >>> 16) & 0o170000 === 0o120000) and special device files
 * - Duplicate filenames & local-header/CD filename desync
 * - Undeclared entries when manifest.files[] is supplied
 * - Inflated size cap & entry count ceiling (zip bomb protection)
 */
export function inspectZipArchive(
  zipBytes: Uint8Array,
  options?: ZipInspectionOptions,
): ZipInspectionResult {
  const blockExecutables = options?.blockExecutables ?? true;
  const maxInflatedBytes = options?.maxInflatedBytes ?? DEFAULT_MAX_ZIP_INFLATED_BYTES;
  const maxEntries = options?.maxEntries ?? DEFAULT_MAX_ZIP_ENTRIES;

  if (zipBytes.byteLength < 22) {
    throw new OgsValidationError("Invalid ZIP archive: smaller than minimum 22-byte EOCD.");
  }

  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  const minEocdPos = Math.max(0, zipBytes.byteLength - 22 - 65535);
  let eocdOffset = -1;
  for (let pos = zipBytes.byteLength - 22; pos >= minEocdPos; pos--) {
    if (view.getUint32(pos, true) === EOCD_SIGNATURE) {
      const commentLen = view.getUint16(pos + 20, true);
      if (pos + 22 + commentLen === zipBytes.byteLength) {
        eocdOffset = pos;
        break;
      }
    }
  }

  if (eocdOffset < 0) {
    throw new OgsValidationError("Invalid ZIP archive: End of Central Directory (EOCD) not found.");
  }

  const diskNumber = view.getUint16(eocdOffset + 4, true);
  const cdStartDisk = view.getUint16(eocdOffset + 6, true);
  const entriesOnDisk = view.getUint16(eocdOffset + 8, true);
  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);

  if (
    diskNumber !== 0 ||
    cdStartDisk !== 0 ||
    entriesOnDisk !== totalEntries ||
    totalEntries === 0xffff ||
    cdSize === UINT32_MAX ||
    cdOffset === UINT32_MAX
  ) {
    throw new OgsPolicyError("Multi-disk or unsupported ZIP64 EOCD archive is forbidden.");
  }
  if (totalEntries > maxEntries) {
    throw new OgsPolicyError(
      `ZIP archive entry count (${totalEntries}) exceeds safety limit (${maxEntries}).`,
    );
  }
  const cdEnd = cdOffset + cdSize;
  if (cdEnd > eocdOffset) {
    throw new OgsValidationError("Invalid ZIP archive: Central Directory extends past EOCD.");
  }

  const declaredMap = new Map<string, ZipDeclaredFileSpec>();
  const enforceDeclaredFiles =
    Array.isArray(options?.declaredFiles) && options.declaredFiles.length > 0;
  if (enforceDeclaredFiles && options?.declaredFiles) {
    for (let i = 0; i < options.declaredFiles.length; i++) {
      const df = options.declaredFiles[i];
      declaredMap.set(df.path, df);
    }
  }

  const entries: ZipCentralDirectoryEntry[] = [];
  const seenNames = new Set<string>();
  let totalUncompressedBytes = 0;
  let cursor = cdOffset;

  for (let i = 0; i < totalEntries; i++) {
    if (cursor + 46 > cdEnd) {
      throw new OgsValidationError("Truncated ZIP Central Directory header.");
    }
    if (view.getUint32(cursor, true) !== CD_HEADER_SIGNATURE) {
      throw new OgsValidationError("Invalid ZIP Central Directory header signature.");
    }

    const generalFlags = view.getUint16(cursor + 8, true);
    if ((generalFlags & 0x0001) !== 0) {
      throw new OgsPolicyError("Encrypted ZIP entries are forbidden in OTA archives.");
    }

    let compressedSize = view.getUint32(cursor + 20, true);
    let uncompressedSize = view.getUint32(cursor + 24, true);
    const fileNameLen = view.getUint16(cursor + 28, true);
    const extraFieldLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const externalAttr = view.getUint32(cursor + 38, true);
    let localHeaderOffset = view.getUint32(cursor + 42, true);

    const nameOffset = cursor + 46;
    const extraOffset = nameOffset + fileNameLen;
    const nextCursor = extraOffset + extraFieldLen + commentLen;
    if (nextCursor > cdEnd) {
      throw new OgsValidationError("Truncated ZIP Central Directory entry metadata.");
    }

    const needUncomp = uncompressedSize === UINT32_MAX;
    const needComp = compressedSize === UINT32_MAX;
    const needOffset = localHeaderOffset === UINT32_MAX;
    if (needUncomp || needComp || needOffset) {
      const z64 = parseZip64ExtraFields(
        zipBytes,
        extraOffset,
        extraFieldLen,
        needUncomp,
        needComp,
        needOffset,
      );
      if (needUncomp && z64.uncompressedSize !== undefined) {
        uncompressedSize = z64.uncompressedSize;
      }
      if (needComp && z64.compressedSize !== undefined) {
        compressedSize = z64.compressedSize;
      }
      if (needOffset && z64.localHeaderOffset !== undefined) {
        localHeaderOffset = z64.localHeaderOffset;
      }
    }

    const nameBytes = zipBytes.subarray(nameOffset, nameOffset + fileNameLen);
    let fileName: string;
    try {
      fileName = utf8Decode(nameBytes);
    } catch {
      throw new OgsValidationError("ZIP archive contains invalid UTF-8 entry filename.");
    }

    // Verify local file header exists and matches CD filename (prevents local/CD desync)
    if (localHeaderOffset + 30 > cdOffset) {
      throw new OgsValidationError(
        `ZIP local header offset out of bounds for entry '${fileName}'.`,
      );
    }
    if (view.getUint32(localHeaderOffset, true) !== LOCAL_HEADER_SIGNATURE) {
      throw new OgsValidationError(
        `Invalid ZIP local file header signature for entry '${fileName}'.`,
      );
    }
    const localNameLen = view.getUint16(localHeaderOffset + 26, true);
    if (localHeaderOffset + 30 + localNameLen > cdOffset) {
      throw new OgsValidationError(
        `Truncated ZIP local file header filename for entry '${fileName}'.`,
      );
    }
    const localNameBytes = zipBytes.subarray(
      localHeaderOffset + 30,
      localHeaderOffset + 30 + localNameLen,
    );
    if (!bytesEqual(nameBytes, localNameBytes)) {
      throw new OgsPolicyError(
        `ZIP local header filename does not match Central Directory for '${fileName}'.`,
      );
    }

    // Unix mode checks: reject symlinks and special device files
    const unixFileType = (externalAttr >>> 16) & 0o170000;
    if (unixFileType === 0o120000) {
      throw new OgsPolicyError(`Unix symlink entry forbidden in OTA ZIP archive: '${fileName}'.`);
    }
    if (
      unixFileType === 0o060000 ||
      unixFileType === 0o020000 ||
      unixFileType === 0o010000 ||
      unixFileType === 0o140000
    ) {
      throw new OgsPolicyError(
        `Special Unix file entry forbidden in OTA ZIP archive: '${fileName}'.`,
      );
    }

    if (seenNames.has(fileName)) {
      throw new OgsPolicyError(`Duplicate entry filename forbidden in OTA ZIP archive: '${fileName}'.`);
    }
    seenNames.add(fileName);

    const isDirectory = fileName.endsWith("/") && uncompressedSize === 0;
    validateArchiveEntryPath(fileName, {
      blockExecutables,
      allowTrailingSlashDir: isDirectory,
    });

    totalUncompressedBytes += uncompressedSize;
    if (
      !Number.isSafeInteger(totalUncompressedBytes) ||
      totalUncompressedBytes > maxInflatedBytes
    ) {
      throw new OgsPolicyError(
        `ZIP archive inflated size (${totalUncompressedBytes} bytes) exceeds cap (${maxInflatedBytes} bytes).`,
      );
    }

    if (enforceDeclaredFiles && !isDirectory) {
      const declared = declaredMap.get(fileName);
      if (!declared) {
        throw new OgsPolicyError(
          `Undeclared entry '${fileName}' not present in manifest.files[].`,
        );
      }
      if (declared.size_bytes !== uncompressedSize) {
        throw new OgsPolicyError(
          `ZIP entry '${fileName}' inflated size (${uncompressedSize}) does not match manifest.files size_bytes (${declared.size_bytes}).`,
        );
      }
    }

    entries.push({
      path: fileName,
      compressedSize,
      uncompressedSize,
      externalAttr,
      isDirectory,
      localHeaderOffset,
    });

    cursor = nextCursor;
  }

  if (cursor !== cdEnd) {
    throw new OgsValidationError("Trailing unparsed bytes inside ZIP Central Directory.");
  }

  return {
    entries,
    totalUncompressedBytes,
  };
}
