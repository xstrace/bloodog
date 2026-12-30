/**
 * Deep VirusTotal / PEstudio / DIE / Sigcheck-grade Offline Binary & File Metadata Engine.
 * 100% Pure TypeScript, ZERO external requests, ZERO crypto.subtle dependency (file:// safe).
 */
import type { HostSeverity } from '../types/triage';

/* ============================================================================
   1. Pure-JS SHA-512 (FIPS 180-4, BigInt-based, file:// safe)
   ============================================================================ */

const MASK64 = 0xffffffffffffffffn;
const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];

function rotr64(x: bigint, n: bigint): bigint {
  return ((x >> n) | (x << (64n - n))) & MASK64;
}

/** Zero-copy streaming SHA-512 (works in file:// without WebCrypto) */
export function computeSHA512(data: Uint8Array): string {
  const origLen = data.length;
  const fullEnd = origLen & ~127;
  const rem = origLen - fullEnd;
  const tailLen = rem < 112 ? 128 : 256;
  const tail = new Uint8Array(tailLen);
  if (rem > 0) tail.set(data.subarray(fullEnd));
  tail[rem] = 0x80;
  const tailDv = new DataView(tail.buffer);
  const bitLen = BigInt(origLen) * 8n;
  tailDv.setBigUint64(tailLen - 16, bitLen >> 64n, false);
  tailDv.setBigUint64(tailLen - 8, bitLen & MASK64, false);

  let h0 = 0x6a09e667f3bcc908n;
  let h1 = 0xbb67ae8584caa73bn;
  let h2 = 0x3c6ef372fe94f82bn;
  let h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n;
  let h5 = 0x9b05688c2b3e6c1fn;
  let h6 = 0x1f83d9abfb41bd6bn;
  let h7 = 0x5be0cd19137e2179n;

  const W = new Array<bigint>(80);
  const dataDv = fullEnd > 0 ? new DataView(data.buffer, data.byteOffset, data.byteLength) : null;

  for (let pass = 0; pass < 2; pass++) {
    const dv = pass === 0 ? dataDv : tailDv;
    if (!dv) continue;
    const limit = pass === 0 ? fullEnd : tailLen;
    for (let off = 0; off < limit; off += 128) {
      for (let i = 0; i < 16; i++) {
        W[i] = dv.getBigUint64(off + i * 8, false);
      }
      for (let i = 16; i < 80; i++) {
        const s0 = rotr64(W[i - 15], 1n) ^ rotr64(W[i - 15], 8n) ^ (W[i - 15] >> 7n);
        const s1 = rotr64(W[i - 2], 19n) ^ rotr64(W[i - 2], 61n) ^ (W[i - 2] >> 6n);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & MASK64;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;

      for (let i = 0; i < 80; i++) {
        const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
        const ch = (e & f) ^ ((~e & MASK64) & g);
        const t1 = (h + S1 + ch + SHA512_K[i] + W[i]) & MASK64;
        const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & MASK64;

        h = g;
        g = f;
        f = e;
        e = (d + t1) & MASK64;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) & MASK64;
      }

      h0 = (h0 + a) & MASK64;
      h1 = (h1 + b) & MASK64;
      h2 = (h2 + c) & MASK64;
      h3 = (h3 + d) & MASK64;
      h4 = (h4 + e) & MASK64;
      h5 = (h5 + f) & MASK64;
      h6 = (h6 + g) & MASK64;
      h7 = (h7 + h) & MASK64;
    }
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(16, '0'))
    .join('');
}

/* ============================================================================
   2. Structured Binary & File Descriptor Types
   ============================================================================ */

export interface PeVersionInfo {
  fixedFileVersion?: string;
  fixedProductVersion?: string;
  fileType?: string;
  companyName?: string;
  fileDescription?: string;
  fileVersion?: string;
  internalName?: string;
  legalCopyright?: string;
  originalFilename?: string;
  productName?: string;
  productVersion?: string;
  comments?: string;
  legalTrademarks?: string;
  privateBuild?: string;
  specialBuild?: string;
  rawStrings: Record<string, string>;
}

export interface PeManifestInfo {
  requestedExecutionLevel?: string;
  uiAccess?: boolean;
  assemblyName?: string;
  assemblyVersion?: string;
  description?: string;
  rawXml: string;
}

export interface PeResourceSummary {
  typeId: number;
  typeName: string;
  count: number;
  totalSize: number;
  maxEntropy: number;
}

export interface PeRichHeaderInfo {
  xorKey: string;
  hashMd5: string;
  entries: Array<{ prodId: number; toolName: string; build: number; count: number }>;
}

export interface MachOInfoPlist {
  bundleName?: string;
  displayName?: string;
  bundleId?: string;
  shortVersion?: string;
  bundleVersion?: string;
  copyright?: string;
  minSystemVersion?: string;
  executable?: string;
  rawStrings: Record<string, string>;
}

export interface BinaryExtendedMetadata {
  // Threat-Intel Pivot Hashes
  imphash?: string;
  authentihash?: string;
  richHeaderHash?: string;
  cdHash?: string;

  // PE Specific
  versionInfo?: PeVersionInfo;
  manifest?: PeManifestInfo;
  resources?: PeResourceSummary[];
  richHeader?: PeRichHeaderInfo;
  imageBase?: string;
  sectionAlignment?: string;
  fileAlignment?: string;
  linkerVersion?: string;
  osVersion?: string;
  subsystemVersion?: string;
  headerChecksum?: string;
  computedChecksum?: string;
  checksumValid?: boolean;
  entryPointSection?: string;
  isDotNet?: boolean;
  tlsCallbacks?: string[];

  // Mach-O Specific
  minOs?: string;
  sdkVersion?: string;
  targetPlatform?: string;
  sourceVersion?: string;
  installName?: string;
  rpaths?: string[];
  infoPlist?: MachOInfoPlist;

  // ELF Specific
  osAbi?: string;
  interpreter?: string;
  soname?: string;
  elfRpaths?: string[];
  compilerComment?: string;
  goVersion?: string;
  importedSymCount?: number;
  exportedSymCount?: number;
}

export interface FileByteStats {
  printableRatio: number; // 0..100
  nullRatio: number; // 0..100
  highByteRatio: number; // 0..100
  uniqueBytes: number; // 0..256
}

export interface FileDescriptionField {
  label: string;
  value: string;
  mono?: boolean;
  alert?: boolean;
}

export interface FileDescriptionProfile {
  headline?: string;
  vendorOrAuthor?: string;
  version?: string;
  originalName?: string;
  copyright?: string;
  fields: FileDescriptionField[];
}

export interface MitreCapability {
  tactic: string;
  techniqueId: string;
  label: string;
  severity: HostSeverity;
  evidence: string;
}

/* ============================================================================
   3. PE Imphash, Checksum, Rich Header, Resource Directory, VS_VERSION_INFO, Manifest & TLS
   ============================================================================ */

export function computePeImphash(
  libraries: Array<{ name: string; functions: string[] }>,
  md5Fn: (data: Uint8Array) => string,
): string | undefined {
  const parts: string[] = [];
  for (const lib of libraries) {
    const cleanDll = lib.name
      .trim()
      .toLowerCase()
      .replace(/\.(ocx|sys|dll)$/i, '');
    if (!cleanDll) continue;
    for (const fn of lib.functions) {
      const f = fn.trim();
      if (!f) continue;
      if (/^ordinal#(\d+)$/i.test(f)) {
        const ord = f.replace(/^ordinal#/i, '');
        parts.push(`${cleanDll}.ord${ord}`);
      } else {
        parts.push(`${cleanDll}.${f.toLowerCase()}`);
      }
    }
  }
  if (parts.length === 0) return undefined;
  const enc = new TextEncoder().encode(parts.join(','));
  return md5Fn(enc);
}

/** Standard Windows MapFileAndCheckSum PE checksum algorithm */
export function computePeChecksum(bytes: Uint8Array, checksumFieldOffset: number): number {
  let sum = 0;
  const len = bytes.length;
  for (let i = 0; i < len; i += 2) {
    if (i === checksumFieldOffset || i === checksumFieldOffset + 2) continue;
    const word = i + 1 < len ? bytes[i] | (bytes[i + 1] << 8) : bytes[i];
    sum += word;
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  sum = (sum & 0xffff) + (sum >>> 16);
  return (sum + len) >>> 0;
}

const RICH_PROD_NAMES: Record<number, string> = {
  0x0001: 'Import0',
  0x0004: 'Linker (Old)',
  0x000a: 'MASM',
  0x000e: 'CVTRes',
  0x0013: 'Linker',
  0x005d: 'Import (VS2005)',
  0x0060: 'C++ Compiler (VS2005)',
  0x0078: 'Linker (VS2008)',
  0x0093: 'Import (VS2010)',
  0x00aa: 'C Compiler (VS2010)',
  0x00ab: 'C++ Compiler (VS2010)',
  0x00c9: 'Linker (VS2012)',
  0x00da: 'Import (VS2013)',
  0x00e0: 'C++ Compiler (VS2013)',
  0x00ff: 'C++ Compiler (VS2015)',
  0x0101: 'MASM (VS2017+)',
  0x0102: 'Linker (VS2017+)',
  0x0103: 'Export (VS2017+)',
  0x0104: 'Import (VS2017+)',
  0x0105: 'C Compiler (VS2017+)',
  0x0106: 'C++ Compiler (VS2017+)',
  0x0109: 'C++ Compiler (VS2019/2022)',
};

export function parsePeRichHeader(
  bytes: Uint8Array,
  peOffset: number,
  md5Fn: (data: Uint8Array) => string,
): PeRichHeaderInfo | undefined {
  if (peOffset < 0x60 || peOffset > bytes.length) return undefined;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  // Locate "Rich" signature before peOffset
  let richPos = -1;
  for (let i = Math.min(peOffset - 8, 0x400); i >= 0x40; i -= 4) {
    if (
      bytes[i] === 0x52 &&
      bytes[i + 1] === 0x69 &&
      bytes[i + 2] === 0x63 &&
      bytes[i + 3] === 0x68
    ) {
      richPos = i;
      break;
    }
  }
  if (richPos < 0x50 || richPos + 8 > peOffset) return undefined;

  const xorKey = dv.getUint32(richPos + 4, true);
  // Find "DanS" (0x536e6144 ^ xorKey) walking backward
  const expectedDans = (0x536e6144 ^ xorKey) >>> 0;
  let dansPos = -1;
  for (let i = richPos - 16; i >= 0x40; i -= 4) {
    if (dv.getUint32(i, true) === expectedDans) {
      dansPos = i;
      break;
    }
  }
  if (dansPos < 0) return undefined;

  const clearLen = richPos - dansPos;
  if (clearLen < 16 || clearLen > 2048 || clearLen % 4 !== 0) return undefined;
  const clearData = new Uint8Array(clearLen);
  const cdv = new DataView(clearData.buffer);
  for (let o = 0; o < clearLen; o += 4) {
    cdv.setUint32(o, (dv.getUint32(dansPos + o, true) ^ xorKey) >>> 0, true);
  }

  const entries: PeRichHeaderInfo['entries'] = [];
  for (let o = 16; o + 8 <= clearLen; o += 8) {
    const compId = cdv.getUint32(o, true);
    const count = cdv.getUint32(o + 4, true);
    const build = compId & 0xffff;
    const prodId = (compId >>> 16) & 0xffff;
    if (count > 0 && count < 100000) {
      entries.push({
        prodId,
        toolName: RICH_PROD_NAMES[prodId] || `Tool#0x${prodId.toString(16)}`,
        build,
        count,
      });
    }
  }

  return {
    xorKey: `0x${xorKey.toString(16).padStart(8, '0')}`,
    hashMd5: md5Fn(clearData),
    entries: entries.slice(0, 24),
  };
}

const PE_RESOURCE_TYPES: Record<number, string> = {
  1: 'RT_CURSOR',
  2: 'RT_BITMAP',
  3: 'RT_ICON',
  4: 'RT_MENU',
  5: 'RT_DIALOG',
  6: 'RT_STRING',
  9: 'RT_ACCELERATOR',
  10: 'RT_RCDATA',
  11: 'RT_MESSAGETABLE',
  12: 'RT_GROUP_CURSOR',
  14: 'RT_GROUP_ICON',
  16: 'RT_VERSION',
  24: 'RT_MANIFEST',
};

const KNOWN_VERSION_KEYS = [
  'CompanyName',
  'FileDescription',
  'FileVersion',
  'InternalName',
  'LegalCopyright',
  'OriginalFilename',
  'ProductName',
  'ProductVersion',
  'Comments',
  'LegalTrademarks',
  'PrivateBuild',
  'SpecialBuild',
] as const;

function readUtf16LeZ(bytes: Uint8Array, offset: number, maxChars = 260): { text: string; endOffset: number } {
  let text = '';
  let i = offset;
  const limit = Math.min(bytes.length - 1, offset + maxChars * 2);
  while (i < limit) {
    const ch = bytes[i] | (bytes[i + 1] << 8);
    i += 2;
    if (ch === 0) break;
    if (ch >= 0x20 || ch === 0x09) text += String.fromCharCode(ch);
  }
  return { text: text.trim(), endOffset: i };
}

function align4(n: number): number {
  return (n + 3) & ~3;
}

/**
 * Parse Windows VS_VERSION_INFO binary resource (RT_VERSION = 16).
 * Extracts VS_FIXEDFILEINFO (4-part FileVersion/ProductVersion/FileType) and
 * all StringFileInfo UTF-16LE metadata strings (CompanyName, FileDescription, OriginalFilename, etc.).
 */
export function parseVsVersionInfoBlob(blob: Uint8Array): PeVersionInfo | undefined {
  if (blob.length < 40) return undefined;
  const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const info: PeVersionInfo = { rawStrings: {} };

  // 1. Locate VS_FIXEDFILEINFO signature 0xFEEF04BD (little-endian: BD 04 EF FE)
  for (let i = 0; i + 52 <= Math.min(blob.length, 256); i += 2) {
    if (dv.getUint32(i, true) === 0xfeef04bd) {
      const fvMs = dv.getUint32(i + 8, true);
      const fvLs = dv.getUint32(i + 12, true);
      const pvMs = dv.getUint32(i + 16, true);
      const pvLs = dv.getUint32(i + 20, true);
      const fType = dv.getUint32(i + 36, true);
      info.fixedFileVersion = `${fvMs >>> 16}.${fvMs & 0xffff}.${fvLs >>> 16}.${fvLs & 0xffff}`;
      info.fixedProductVersion = `${pvMs >>> 16}.${pvMs & 0xffff}.${pvLs >>> 16}.${pvLs & 0xffff}`;
      const ftMap: Record<number, string> = {
        1: 'Application (VFT_APP)',
        2: 'Dynamic Link Library (VFT_DLL)',
        3: 'Driver (VFT_DRV)',
        4: 'Font (VFT_FONT)',
        7: 'Static Library (VFT_STATIC_LIB)',
      };
      if (ftMap[fType]) info.fileType = ftMap[fType];
      break;
    }
  }

  // 2. Parse String structures inside VS_VERSION_INFO
  // Each String struct: wLength (u16), wValueLength (u16 chars), wType (u16, 1=text), szKey (UTF-16LE NUL), pad4, Value (UTF-16LE NUL)
  const encodeUtf16Le = (s: string): Uint8Array => {
    const out = new Uint8Array((s.length + 1) * 2);
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      out[i * 2] = c & 0xff;
      out[i * 2 + 1] = c >>> 8;
    }
    return out;
  };

  for (const key of KNOWN_VERSION_KEYS) {
    const needle = encodeUtf16Le(key);
    for (let pos = 6; pos + needle.length <= blob.length; pos += 2) {
      let match = true;
      for (let k = 0; k < needle.length; k++) {
        if (blob[pos + k] !== needle[k]) {
          match = false;
          break;
        }
      }
      if (!match) continue;
      // Validate preceding String header (wLength, wValueLength, wType=1)
      const hdrPos = pos - 6;
      const wLength = dv.getUint16(hdrPos, true);
      const wValueLength = dv.getUint16(hdrPos + 2, true);
      const wType = dv.getUint16(hdrPos + 4, true);
      if (wType !== 1 || wLength < needle.length + 6 || hdrPos + wLength > blob.length + 4) {
        continue;
      }
      if (wValueLength === 0) break;
      const valOff = align4(pos + needle.length);
      if (valOff < blob.length) {
        const { text } = readUtf16LeZ(blob, valOff, Math.min(260, wValueLength + 4));
        if (text) {
          info.rawStrings[key] = text;
          break;
        }
      }
    }
  }

  // Assign typed convenience fields
  info.companyName = info.rawStrings.CompanyName;
  info.fileDescription = info.rawStrings.FileDescription;
  info.fileVersion = info.rawStrings.FileVersion || info.fixedFileVersion;
  info.internalName = info.rawStrings.InternalName;
  info.legalCopyright = info.rawStrings.LegalCopyright;
  info.originalFilename = info.rawStrings.OriginalFilename;
  info.productName = info.rawStrings.ProductName;
  info.productVersion = info.rawStrings.ProductVersion || info.fixedProductVersion;
  info.comments = info.rawStrings.Comments;
  info.legalTrademarks = info.rawStrings.LegalTrademarks;
  info.privateBuild = info.rawStrings.PrivateBuild;
  info.specialBuild = info.rawStrings.SpecialBuild;

  if (!info.fixedFileVersion && Object.keys(info.rawStrings).length === 0) return undefined;
  return info;
}

function parseManifestXml(xml: string): PeManifestInfo {
  const clean = xml.replace(/^\uFEFF/, '').trim();
  const levelM = clean.match(/requestedExecutionLevel[^>]*level=["']([^"']+)["']/i);
  const uiM = clean.match(/requestedExecutionLevel[^>]*uiAccess=["']([^"']+)["']/i);
  const asmM = clean.match(/<assemblyIdentity[^>]*name=["']([^"']+)["']/i);
  const verM = clean.match(/<assemblyIdentity[^>]*version=["']([^"']+)["']/i);
  const descM = clean.match(/<description[^>]*>([^<]+)<\/description>/i);
  return {
    requestedExecutionLevel: levelM?.[1],
    uiAccess: uiM ? uiM[1].toLowerCase() === 'true' : undefined,
    assemblyName: asmM?.[1],
    assemblyVersion: verM?.[1],
    description: descM?.[1]?.trim(),
    rawXml: clean.slice(0, 6000),
  };
}

export function parsePeResources(
  bytes: Uint8Array,
  rsrcDirRva: number,
  rsrcDirSize: number,
  rvaToOffset: (rva: number) => number,
  calcEntropyFn: (data: Uint8Array, start: number, len: number) => number,
): {
  versionInfo?: PeVersionInfo;
  manifest?: PeManifestInfo;
  resources: PeResourceSummary[];
} {
  const resources: PeResourceSummary[] = [];
  let versionInfo: PeVersionInfo | undefined;
  let manifest: PeManifestInfo | undefined;

  if (rsrcDirRva <= 0 || rsrcDirSize < 16) {
    return { versionInfo, manifest, resources };
  }
  const rsrcBase = rvaToOffset(rsrcDirRva);
  if (rsrcBase < 0 || rsrcBase + 16 > bytes.length) {
    return { versionInfo, manifest, resources };
  }

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const byType = new Map<number, PeResourceSummary>();

  const readDirEntries = (dirRelOff: number): Array<{ idOrName: number; isNamed: boolean; isSubDir: boolean; offset: number }> => {
    const abs = rsrcBase + dirRelOff;
    if (abs < rsrcBase || abs + 16 > bytes.length) return [];
    const numNamed = dv.getUint16(abs + 12, true);
    const numId = dv.getUint16(abs + 14, true);
    const total = Math.min(128, numNamed + numId);
    const entries = [];
    for (let i = 0; i < total; i++) {
      const eOff = abs + 16 + i * 8;
      if (eOff + 8 > bytes.length) break;
      const nameOrId = dv.getUint32(eOff, true);
      const dataOrSub = dv.getUint32(eOff + 4, true);
      entries.push({
        idOrName: nameOrId & 0x7fffffff,
        isNamed: Boolean(nameOrId & 0x80000000),
        isSubDir: Boolean(dataOrSub & 0x80000000),
        offset: dataOrSub & 0x7fffffff,
      });
    }
    return entries;
  };

  const level1 = readDirEntries(0);
  for (const tEntry of level1) {
    const typeId = tEntry.isNamed ? 0 : tEntry.idOrName;
    const typeName = tEntry.isNamed
      ? 'CUSTOM'
      : PE_RESOURCE_TYPES[typeId] || `TYPE_${typeId}`;

    const collectLeaves = (relOff: number, depth: number) => {
      if (depth > 3) return;
      const subs = readDirEntries(relOff);
      for (const s of subs) {
        if (s.isSubDir) {
          collectLeaves(s.offset, depth + 1);
        } else {
          const dataEntryAbs = rsrcBase + s.offset;
          if (dataEntryAbs + 16 > bytes.length) continue;
          const dataRva = dv.getUint32(dataEntryAbs, true);
          const dataSize = dv.getUint32(dataEntryAbs + 4, true);
          const dataAbs = rvaToOffset(dataRva);
          if (dataAbs < 0 || dataSize <= 0 || dataAbs + dataSize > bytes.length) continue;

          const ent = calcEntropyFn(bytes, dataAbs, Math.min(dataSize, 65536));
          let bucket = byType.get(typeId);
          if (!bucket) {
            bucket = { typeId, typeName, count: 0, totalSize: 0, maxEntropy: 0 };
            byType.set(typeId, bucket);
          }
          bucket.count += 1;
          bucket.totalSize += dataSize;
          if (ent > bucket.maxEntropy) bucket.maxEntropy = ent;

          if (typeId === 16 && !versionInfo && dataSize <= 65536) {
            versionInfo = parseVsVersionInfoBlob(bytes.subarray(dataAbs, dataAbs + dataSize));
          } else if (typeId === 24 && !manifest && dataSize <= 65536) {
            try {
              const xml = new TextDecoder('utf-8', { fatal: false }).decode(
                bytes.subarray(dataAbs, dataAbs + dataSize),
              );
              if (xml.includes('<assembly') || xml.includes('trustInfo')) {
                manifest = parseManifestXml(xml);
              }
            } catch {
              // ignore
            }
          }
        }
      }
    };

    if (tEntry.isSubDir) collectLeaves(tEntry.offset, 1);
  }

  for (const s of byType.values()) resources.push(s);
  resources.sort((a, b) => b.totalSize - a.totalSize);
  return { versionInfo, manifest, resources };
}

/** Parse PE TLS Callbacks (DataDirectory[9]) */
export function parsePeTlsCallbacks(
  bytes: Uint8Array,
  tlsRva: number,
  isPE64: boolean,
  imageBaseBig: bigint,
  rvaToOffset: (rva: number) => number,
): string[] {
  if (tlsRva <= 0) return [];
  const tlsOff = rvaToOffset(tlsRva);
  if (tlsOff < 0) return [];
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let callbacksVa = 0n;
  if (isPE64) {
    if (tlsOff + 32 > bytes.length) return [];
    callbacksVa = dv.getBigUint64(tlsOff + 24, true);
  } else {
    if (tlsOff + 16 > bytes.length) return [];
    callbacksVa = BigInt(dv.getUint32(tlsOff + 12, true));
  }
  if (callbacksVa <= imageBaseBig) return [];
  const cbRva = Number(callbacksVa - imageBaseBig);
  if (!Number.isSafeInteger(cbRva) || cbRva <= 0) return [];
  const cbOff = rvaToOffset(cbRva);
  if (cbOff < 0) return [];

  const callbacks: string[] = [];
  const ptrSize = isPE64 ? 8 : 4;
  for (let i = 0; i < 16; i++) {
    const pos = cbOff + i * ptrSize;
    if (pos + ptrSize > bytes.length) break;
    const va = isPE64 ? dv.getBigUint64(pos, true) : BigInt(dv.getUint32(pos, true));
    if (va === 0n) break;
    callbacks.push(`0x${va.toString(16)}`);
  }
  return callbacks;
}

/* ============================================================================
   4. macOS Mach-O Extended Metadata (__info_plist, LC_BUILD_VERSION, RPATH, CDHash)
   ============================================================================ */

function decodePackedVersion32(v: number): string {
  const major = (v >>> 16) & 0xffff;
  const minor = (v >>> 8) & 0xff;
  const patch = v & 0xff;
  return patch > 0 ? `${major}.${minor}.${patch}` : `${major}.${minor}`;
}

export function parseMachOInfoPlistXml(xml: string): MachOInfoPlist | undefined {
  if (!xml.includes('<plist') && !xml.includes('<dict')) return undefined;
  const rawStrings: Record<string, string> = {};
  const pairRe = /<key>\s*([^<]+?)\s*<\/key>\s*<string>\s*([^<]*?)\s*<\/string>/gi;
  let m: RegExpExecArray | null;
  while ((m = pairRe.exec(xml)) !== null) {
    const k = m[1].trim();
    const v = m[2].trim();
    if (k && v) rawStrings[k] = v;
  }
  if (Object.keys(rawStrings).length === 0) return undefined;
  return {
    bundleName: rawStrings.CFBundleName,
    displayName: rawStrings.CFBundleDisplayName,
    bundleId: rawStrings.CFBundleIdentifier,
    shortVersion: rawStrings.CFBundleShortVersionString,
    bundleVersion: rawStrings.CFBundleVersion,
    copyright: rawStrings.NSHumanReadableCopyright,
    minSystemVersion: rawStrings.LSMinimumSystemVersion,
    executable: rawStrings.CFBundleExecutable,
    rawStrings,
  };
}

export function extractMachOCdHash(
  sigBlob: Uint8Array,
  sha256Fn: (data: Uint8Array) => string,
): string | undefined {
  if (sigBlob.length < 12) return undefined;
  const dv = new DataView(sigBlob.buffer, sigBlob.byteOffset, sigBlob.byteLength);
  if (dv.getUint32(0, false) !== 0xfade0cc0) return undefined;
  const count = Math.min(32, dv.getUint32(8, false));
  for (let i = 0; i < count; i++) {
    const idxOff = 12 + i * 8;
    if (idxOff + 8 > sigBlob.length) break;
    const slotOffset = dv.getUint32(idxOff + 4, false);
    if (slotOffset + 8 > sigBlob.length) continue;
    const subMagic = dv.getUint32(slotOffset, false);
    const subLen = dv.getUint32(slotOffset + 4, false);
    if (subMagic === 0xfade0c02 && subLen >= 44 && slotOffset + subLen <= sigBlob.length) {
      // Apple CDHash is the first 20 bytes (40 hex chars) of SHA-256 of the CodeDirectory blob
      return sha256Fn(sigBlob.subarray(slotOffset, slotOffset + subLen)).slice(0, 40);
    }
  }
  return undefined;
}

export function parseMachOExtendedMetadata(
  slice: Uint8Array,
  is64: boolean,
  le: boolean,
  ncmds: number,
  readAsciiFn: (b: Uint8Array, off: number, max: number) => string,
  sha256Fn: (b: Uint8Array) => string,
): Partial<BinaryExtendedMetadata> {
  const sdv = new DataView(slice.buffer, slice.byteOffset, slice.byteLength);
  const u32 = (o: number) => sdv.getUint32(o, le);
  const u64 = (o: number) => {
    const lo = sdv.getUint32(le ? o : o + 4, le);
    const hi = sdv.getUint32(le ? o + 4 : o, le);
    return hi * 0x100000000 + lo;
  };
  const hdrSize = is64 ? 32 : 28;
  const rpaths: string[] = [];
  const meta: Partial<BinaryExtendedMetadata> = {};

  const platMap: Record<number, string> = {
    1: 'macOS',
    2: 'iOS',
    3: 'tvOS',
    4: 'watchOS',
    6: 'Mac Catalyst',
    7: 'iOS Simulator',
  };

  let cmdOff = hdrSize;
  for (let i = 0; i < Math.min(ncmds, 256); i++) {
    if (cmdOff + 8 > slice.length) break;
    const cmd = u32(cmdOff);
    const cmdSize = u32(cmdOff + 4);
    if (cmdSize < 8 || cmdOff + cmdSize > slice.length) break;

    if (cmd === 0x32 && cmdSize >= 24) {
      // LC_BUILD_VERSION
      const plat = u32(cmdOff + 8);
      const minos = u32(cmdOff + 12);
      const sdk = u32(cmdOff + 16);
      meta.targetPlatform = platMap[plat] || `Platform #${plat}`;
      meta.minOs = decodePackedVersion32(minos);
      meta.sdkVersion = decodePackedVersion32(sdk);
    } else if ((cmd === 0x24 || cmd === 0x25) && cmdSize >= 16) {
      // LC_VERSION_MIN_MACOSX / LC_VERSION_MIN_IPHONEOS
      meta.targetPlatform = cmd === 0x24 ? 'macOS' : 'iOS';
      meta.minOs = decodePackedVersion32(u32(cmdOff + 8));
      meta.sdkVersion = decodePackedVersion32(u32(cmdOff + 12));
    } else if (cmd === 0x2a && cmdSize >= 16) {
      // LC_SOURCE_VERSION (A.B.C.D.E packed in 64-bit)
      const lo = BigInt(sdv.getUint32(le ? cmdOff + 8 : cmdOff + 12, le));
      const hi = BigInt(sdv.getUint32(le ? cmdOff + 12 : cmdOff + 8, le));
      const sv = (hi << 32n) | lo;
      const a = Number((sv >> 40n) & 0xffffffn);
      const b = Number((sv >> 30n) & 0x3ffn);
      const c = Number((sv >> 20n) & 0x3ffn);
      const d = Number((sv >> 10n) & 0x3ffn);
      const e = Number(sv & 0x3ffn);
      meta.sourceVersion = [a, b, c, d, e].join('.').replace(/(\.0)+$/, '') || '0.0';
    } else if (cmd === 0x8000001c && cmdSize >= 12) {
      // LC_RPATH
      const strOff = u32(cmdOff + 8);
      if (strOff < cmdSize) {
        const rp = readAsciiFn(slice, cmdOff + strOff, cmdSize - strOff);
        if (rp) rpaths.push(rp);
      }
    } else if (cmd === 0x0d && cmdSize >= 24) {
      // LC_ID_DYLIB
      const strOff = u32(cmdOff + 8);
      if (strOff < cmdSize) {
        meta.installName = readAsciiFn(slice, cmdOff + strOff, cmdSize - strOff);
      }
    } else if (cmd === 0x1d && cmdSize >= 16) {
      // LC_CODE_SIGNATURE -> CDHash
      const dataOff = u32(cmdOff + 8);
      const dataSize = u32(cmdOff + 12);
      if (dataOff > 0 && dataOff + dataSize <= slice.length) {
        meta.cdHash = extractMachOCdHash(slice.subarray(dataOff, dataOff + dataSize), sha256Fn);
      }
    } else if (cmd === 0x19 && cmdSize >= 72) {
      // LC_SEGMENT_64 -> check nested __info_plist section
      const nsects = u32(cmdOff + 64);
      for (let s = 0; s < Math.min(nsects, 64); s++) {
        const sOff = cmdOff + 72 + s * 80;
        if (sOff + 80 > cmdOff + cmdSize) break;
        const sectName = readAsciiFn(slice, sOff, 16);
        if (sectName === '__info_plist') {
          const pSize = u64(sOff + 40);
          const pOff = u32(sOff + 48);
          if (pOff > 0 && pSize > 20 && pSize <= 131072 && pOff + pSize <= slice.length) {
            try {
              const xml = new TextDecoder('utf-8', { fatal: false }).decode(
                slice.subarray(pOff, pOff + pSize),
              );
              meta.infoPlist = parseMachOInfoPlistXml(xml);
            } catch {
              // ignore
            }
          }
        }
      }
    }

    cmdOff += cmdSize;
  }

  if (rpaths.length > 0) meta.rpaths = rpaths;
  return meta;
}

/* ============================================================================
   5. Universal Byte Stats, MIME Type, Extension Mismatch, Capabilities & Report Export
   ============================================================================ */

export function computeFileByteStats(bytes: Uint8Array): FileByteStats {
  if (bytes.length === 0) {
    return { printableRatio: 0, nullRatio: 0, highByteRatio: 0, uniqueBytes: 0 };
  }
  // Sample cleanly up to 2 MB so large files stay instantaneous
  const sampleLen = Math.min(bytes.length, 2 * 1024 * 1024);
  const seen = new Uint8Array(256);
  let printable = 0;
  let nulls = 0;
  let high = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    seen[b] = 1;
    if (b === 0) nulls++;
    else if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) printable++;
    else if (b >= 128) high++;
  }
  let uniqueBytes = 0;
  for (let i = 0; i < 256; i++) uniqueBytes += seen[i];
  return {
    printableRatio: Number(((printable / sampleLen) * 100).toFixed(1)),
    nullRatio: Number(((nulls / sampleLen) * 100).toFixed(1)),
    highByteRatio: Number(((high / sampleLen) * 100).toFixed(1)),
    uniqueBytes,
  };
}

export function detectMimeType(format: string, fileName: string, platform?: string): string {
  const ext = fileName.toLowerCase().split('.').pop() || '';
  if (format === 'PE') return 'application/vnd.microsoft.portable-executable';
  if (format === 'ELF') return 'application/x-elf';
  if (format === 'Mach-O') return 'application/x-mach-binary';
  if (format === 'PDF') return 'application/pdf';
  if (format === 'EML') return 'message/rfc822';
  if (format === 'MSG') return 'application/vnd.ms-outlook';
  if (format === 'LNK') return 'application/x-ms-shortcut';
  if (format === 'RTF') return 'application/rtf';
  if (format === 'Office') {
    if (ext === 'docx' || ext === 'docm') return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
    if (ext === 'xlsx' || ext === 'xlsm') return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
    if (ext === 'pptx' || ext === 'pptm') return 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
    return 'application/msword';
  }
  if (format === 'ZIP') {
    if (ext === 'apk') return 'application/vnd.android.package-archive';
    if (ext === 'jar') return 'application/java-archive';
    return 'application/zip';
  }
  if (format === 'Image') {
    if (ext === 'png') return 'image/png';
    if (ext === 'gif') return 'image/gif';
    return 'image/jpeg';
  }
  if (format === 'Cert') return 'application/pkix-cert';
  if (format === 'Script') return 'text/x-script';
  if (format === 'Text') return 'text/plain';
  if (platform === 'Windows') return 'application/vnd.microsoft.portable-executable';
  return 'application/octet-stream';
}

const DOC_MEDIA_EXTS = new Set([
  'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv', 'rtf',
  'jpg', 'jpeg', 'png', 'gif', 'bmp', 'webp', 'mp4', 'mp3', 'svg', 'html', 'htm',
]);

export function detectExtensionMismatch(fileName: string, format: string): string | undefined {
  const parts = fileName.toLowerCase().split('.');
  if (parts.length < 2) return undefined;
  const ext = parts[parts.length - 1];

  // Classic masquerading: executable binary disguised with document/image/text extension!
  if ((format === 'PE' || format === 'ELF' || format === 'Mach-O') && DOC_MEDIA_EXTS.has(ext)) {
    return `扩展名伪装：文件后缀为 .${ext}，但实际魔数头是 ${format} 可执行二进制程序！`;
  }
  if (format === 'LNK' && ext !== 'lnk' && DOC_MEDIA_EXTS.has(ext)) {
    return `扩展名伪装：文件后缀为 .${ext}，但实际内容为 Windows 快捷方式 (.lnk)！`;
  }
  if (format === 'Script' && ['jpg', 'jpeg', 'png', 'gif', 'pdf', 'docx', 'xlsx'].includes(ext)) {
    return `扩展名伪装：文件后缀为 .${ext}，但实际内容为可执行脚本文本！`;
  }
  if (format === 'ZIP' && ['jpg', 'jpeg', 'png', 'gif', 'pdf', 'txt'].includes(ext)) {
    return `扩展名不匹配：文件后缀为 .${ext}，但实际文件头为 ZIP 压缩归档！`;
  }
  return undefined;
}

const MITRE_TACTIC_MAP: Array<{ prefix: string; tactic: string }> = [
  { prefix: 'T1566', tactic: '初始访问 (Initial Access)' },
  { prefix: 'T1190', tactic: '初始访问 (Initial Access)' },
  { prefix: 'T1059', tactic: '命令执行 (Execution)' },
  { prefix: 'T1106', tactic: '命令执行 (Execution)' },
  { prefix: 'T1204', tactic: '命令执行 (Execution)' },
  { prefix: 'T1221', tactic: '命令执行 (Execution)' },
  { prefix: 'T1547', tactic: '持久化 (Persistence)' },
  { prefix: 'T1543', tactic: '持久化 (Persistence)' },
  { prefix: 'T1053', tactic: '持久化 (Persistence)' },
  { prefix: 'T1055', tactic: '权限提升 / 注入 (Privilege Escalation)' },
  { prefix: 'T1548', tactic: '权限提升 (Privilege Escalation)' },
  { prefix: 'T1027', tactic: '防御规避 (Defense Evasion)' },
  { prefix: 'T1036', tactic: '防御规避 (Defense Evasion)' },
  { prefix: 'T1553', tactic: '防御规避 (Defense Evasion)' },
  { prefix: 'T1574', tactic: '防御规避 / 劫持 (Defense Evasion)' },
  { prefix: 'T1140', tactic: '防御规避 (Defense Evasion)' },
  { prefix: 'T1003', tactic: '凭证窃取 (Credential Access)' },
  { prefix: 'T1071', tactic: '命令控制 (Command & Control)' },
  { prefix: 'T1105', tactic: '命令控制 (Command & Control)' },
];

export function inferMitreTactic(techniqueId?: string, category?: string): string {
  if (techniqueId) {
    for (const m of MITRE_TACTIC_MAP) {
      if (techniqueId.startsWith(m.prefix)) return m.tactic;
    }
  }
  const c = (category || '').toLowerCase();
  if (c.includes('注入') || c.includes('内存')) return '权限提升 / 注入 (Privilege Escalation)';
  if (c.includes('凭证')) return '凭证窃取 (Credential Access)';
  if (c.includes('加壳') || c.includes('混淆') || c.includes('伪装') || c.includes('签名') || c.includes('规避')) {
    return '防御规避 (Defense Evasion)';
  }
  if (c.includes('钓鱼') || c.includes('邮件')) return '初始访问 (Initial Access)';
  if (c.includes('宏') || c.includes('脚本') || c.includes('api') || c.includes('快捷方式')) {
    return '命令执行 (Execution)';
  }
  if (c.includes('外联') || c.includes('网络') || c.includes('c2')) return '命令控制 (Command & Control)';
  return '静态特征与风险研判';
}
