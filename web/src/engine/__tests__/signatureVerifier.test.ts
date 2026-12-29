import { describe, expect, it } from 'vitest';
import {
  analyzeBinaryOrFile,
  createDemoMacOSMachO,
  createDemoSignedPE,
  createDemoWindowsPE,
} from '../artifactAnalyzer';

describe('Offline Cryptographic Binary Signature Integrity Verifier', () => {
  describe('Windows PE Authenticode (SpcIndirectDataContent SHA-256)', () => {
    it('verifies a valid Authenticode-signed PE64 as integrityStatus === valid', () => {
      const sample = createDemoSignedPE();
      const res = analyzeBinaryOrFile(sample.name, sample.bytes, 'file');

      expect(res.format).toBe('PE');
      expect(res.binary).toBeDefined();
      const sig = res.binary!.signature;
      expect(sig.signed).toBe(true);
      expect(sig.subjects.some((s) => s.includes('Contoso Security Updater'))).toBe(true);
      expect(sig.verification).toBeDefined();
      expect(sig.verification!.integrityStatus).toBe('valid');
      expect(sig.verification!.algorithm).toBe('SHA-256');
      expect(sig.verification!.expectedDigest).toBe(sig.verification!.computedDigest);
      expect(sig.verification!.certExpired).toBe(false);
      expect(sig.verification!.cliVerifyCommand).toContain('signtool verify /pa /v');
      expect(res.findings.some((f) => f.id === 'pe_sig_tampered')).toBe(false);
    });

    it('detects ANY 1-byte tamper in signed PE code/data as tampered + critical finding', () => {
      const sample = createDemoSignedPE();
      const tampered = new Uint8Array(sample.bytes);
      // Flip 1 single bit inside .rdata section (offset 0xa95)
      tampered[0xa95] ^= 0x01;

      const res = analyzeBinaryOrFile('tampered_updater.exe', tampered, 'file');
      const v = res.binary!.signature.verification!;
      expect(v.integrityStatus).toBe('tampered');
      expect(v.expectedDigest).not.toBe(v.computedDigest);
      expect(res.findings.some((f) => f.id === 'pe_sig_tampered' && f.severity === 'critical')).toBe(true);
    });

    it('excludes PE CheckSum field (optOffset+64) per official Authenticode spec', () => {
      const sample = createDemoSignedPE();
      const modifiedChecksum = new Uint8Array(sample.bytes);
      // PE64: peOffset = 0x80, optOffset = 0x98, CheckSum is 4 bytes at 0x98 + 64 = 0xd8
      const dv = new DataView(modifiedChecksum.buffer);
      dv.setUint32(0xd8, 0xdeadbeef, true);

      const res = analyzeBinaryOrFile(sample.name, modifiedChecksum, 'file');
      expect(res.binary!.signature.verification!.integrityStatus).toBe('valid');
    });

    it('marks unsigned PE cleanly as unsigned with signtool command', () => {
      const sample = createDemoWindowsPE();
      const res = analyzeBinaryOrFile(sample.name, sample.bytes, 'file');
      expect(res.binary!.signature.signed).toBe(false);
      expect(res.binary!.signature.verification?.integrityStatus).toBe('unsigned');
    });
  });

  describe('macOS Mach-O LC_CODE_SIGNATURE (CodeDirectory Page & Entitlements Hashes)', () => {
    it('verifies all code pages and Special Slot -5 Entitlements on intact Ad-Hoc Mach-O', () => {
      const sample = createDemoMacOSMachO();
      const res = analyzeBinaryOrFile(sample.name, sample.bytes, 'file');

      expect(res.format).toBe('Mach-O');
      const v = res.binary!.signature.verification!;
      expect(v).toBeDefined();
      expect(v.integrityStatus).toBe('adhoc_valid');
      expect(v.algorithm).toBe('SHA-256');
      expect(v.verifiedPages).toBe(1);
      expect(v.totalPages).toBe(1);
      expect(v.tamperedPages).toEqual([]);
      expect(v.entitlementsVerified).toBe(true);
      expect(v.cliVerifyCommand).toContain('codesign -vv --deep --strict');
      expect(res.findings.some((f) => f.id === 'macho_sig_tampered')).toBe(false);
    });

    it('detects 1-byte code tamper inside __TEXT and reports tamperedPages: [0]', () => {
      const sample = createDemoMacOSMachO();
      const tampered = new Uint8Array(sample.bytes);
      // Flip 1 byte in __TEXT (offset 0x225)
      tampered[0x225] ^= 0xff;

      const res = analyzeBinaryOrFile('patched_arm64.macho', tampered, 'file');
      const v = res.binary!.signature.verification!;
      expect(v.integrityStatus).toBe('tampered');
      expect(v.tamperedPages).toEqual([0]);
      expect(v.entitlementsVerified).toBe(true);
      expect(res.findings.some((f) => f.id === 'macho_sig_tampered' && f.severity === 'critical')).toBe(true);
    });

    it('detects 1-byte tamper inside embedded Entitlements XML (Special Slot -5)', () => {
      const sample = createDemoMacOSMachO();
      const tampered = new Uint8Array(sample.bytes);
      // Entitlements blob starts at 0x700 + 0x150 = 0x850, XML begins at 0x858
      tampered[0x870] ^= 0x01;

      const res = analyzeBinaryOrFile('ent_tampered.macho', tampered, 'file');
      const v = res.binary!.signature.verification!;
      expect(v.integrityStatus).toBe('tampered');
      expect(v.tamperedPages).toEqual([]);
      expect(v.entitlementsVerified).toBe(false);
      expect(res.findings.some((f) => f.id === 'macho_sig_tampered' && f.severity === 'critical')).toBe(true);
    });
  });
});
