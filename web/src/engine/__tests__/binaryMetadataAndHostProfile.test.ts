import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { strToU8, zipSync } from 'fflate';
import {
  analyzeBinaryOrFile,
  computeMD5,
  computeSHA512,
  createDemoMacOSMachO,
  createDemoSignedPE,
  createDemoWindowsPE,
} from '../artifactAnalyzer';
import { computePeImphash } from '../binaryMetadata';
import { parseAnyEvidenceFile, validateHostTriage } from '../evidenceLoader';
import { analyzeHostFleet } from '../hostRules';
import demoTriageFleetRaw from '../demoTriageFleet.json';

describe('VirusTotal-Grade Binary Metadata, File Descriptions & Host Profile Engine', () => {
  it('computes FIPS 180-4 SHA-512 identically to Node crypto across edge sizes', () => {
    const empty = new Uint8Array(0);
    expect(computeSHA512(empty)).toBe(createHash('sha512').update(empty).digest('hex'));

    const boundary112 = new Uint8Array(112).fill(0x61);
    expect(computeSHA512(boundary112)).toBe(createHash('sha512').update(boundary112).digest('hex'));

    const payload = new Uint8Array(65537);
    for (let i = 0; i < payload.length; i++) payload[i] = (i * 31 + 17) & 0xff;
    expect(computeSHA512(payload)).toBe(createHash('sha512').update(payload).digest('hex'));
  });

  it('extracts PE VS_VERSION_INFO, Manifest, Rich Header, Imphash, CheckSum & OriginalFilename masquerading', () => {
    const pe = createDemoWindowsPE();
    // Rename to invoice_update.exe (non-generic) to verify T1036.003 OriginalFilename masquerading
    const res = analyzeBinaryOrFile('invoice_update.exe', pe.bytes, 'file');

    expect(res.format).toBe('PE');
    expect(res.mimeType).toBe('application/vnd.microsoft.portable-executable');
    expect(res.hashes.sha512).toBe(createHash('sha512').update(pe.bytes).digest('hex'));
    expect(res.byteStats.uniqueBytes).toBeGreaterThan(20);

    const ext = res.binary?.extended;
    expect(ext).toBeDefined();
    expect(ext?.versionInfo?.companyName).toBe('Contoso Infrastructure Systems');
    expect(ext?.versionInfo?.fileDescription).toBe('Host Process for Windows Update Services');
    expect(ext?.versionInfo?.productName).toBe('Contoso Endpoint Telemetry Agent');
    expect(ext?.versionInfo?.originalFilename).toBe('BeaconLoader.exe');
    expect(ext?.versionInfo?.fileVersion).toBe('10.0.19041.3803');
    expect(ext?.versionInfo?.legalCopyright).toContain('Contoso Corp');

    expect(ext?.manifest?.requestedExecutionLevel).toBe('requireAdministrator');
    expect(ext?.manifest?.assemblyName).toBe('Contoso.Endpoint.Updater');
    expect(ext?.resources?.some((r) => r.typeName === 'RT_VERSION')).toBe(true);
    expect(ext?.resources?.some((r) => r.typeName === 'RT_MANIFEST')).toBe(true);

    expect(ext?.richHeader?.hashMd5).toMatch(/^[0-9a-f]{32}$/);
    expect(ext?.richHeader?.entries.length).toBeGreaterThanOrEqual(3);
    expect(ext?.checksumValid).toBe(true);
    expect(ext?.entryPointSection).toBe('.text');
    expect(ext?.linkerVersion).toBe('14.36');

    const expectedImphash = computePeImphash(res.binary!.libraries, computeMD5);
    expect(ext?.imphash).toBe(expectedImphash);
    expect(ext?.imphash).toMatch(/^[0-9a-f]{32}$/);

    // OriginalFilename mismatch triggers T1036.003 finding
    expect(res.findings.some((f) => f.id === 'pe_orig_name_mismatch' && f.mitre === 'T1036.003')).toBe(true);
    expect(res.fileDescription.headline).toBe('Host Process for Windows Update Services');
    expect(res.fileDescription.vendorOrAuthor).toBe('Contoso Infrastructure Systems');
    expect(res.capabilities.length).toBeGreaterThan(2);

    // Authentihash surfaced on signed PE
    const signedPe = createDemoSignedPE();
    const signedRes = analyzeBinaryOrFile(signedPe.name, signedPe.bytes, 'file');
    expect(signedRes.binary?.extended?.authentihash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('extracts macOS Mach-O __info_plist, LC_BUILD_VERSION, LC_UUID & CDHash cleanly', () => {
    const sample = createDemoMacOSMachO();
    const res = analyzeBinaryOrFile(sample.name, sample.bytes, 'file');

    expect(res.format).toBe('Mach-O');
    expect(res.mimeType).toBe('application/x-mach-binary');
    const ext = res.binary?.extended;
    expect(ext?.targetPlatform).toBe('macOS');
    expect(ext?.minOs).toBe('13.0');
    expect(ext?.sdkVersion).toBe('14.5');
    expect(ext?.cdHash).toMatch(/^[0-9a-f]{40}$/);
    expect(res.binary?.buildId).toBe('9B2F7E44-C10A-48E2-A7D1-035F8C2B9E14');

    expect(ext?.infoPlist?.displayName).toBe('System Sync Helper');
    expect(ext?.infoPlist?.bundleId).toBe('com.apple.system.syncd-helper');
    expect(ext?.infoPlist?.shortVersion).toBe('2.4.1');
    expect(ext?.infoPlist?.copyright).toContain('SyncTools Utility');
    expect(res.fileDescription.headline).toBe('System Sync Helper');
  });

  it('detects real Linux ELF extended metadata and flags PE disguised as .pdf', () => {
    // Disguised PE with .pdf extension
    const pe = createDemoWindowsPE();
    const fakePdf = analyzeBinaryOrFile('Q4_Invoice.pdf', pe.bytes, 'file');
    expect(fakePdf.extensionMismatch).toBeDefined();
    expect(fakePdf.findings.some((f) => f.id === 'ext_mismatch' && f.severity === 'critical')).toBe(true);

    // Real system Linux ELF binary
    const elfPath = existsSync('/usr/bin/env') ? '/usr/bin/env' : '/bin/ls';
    if (existsSync(elfPath)) {
      const elfBytes = new Uint8Array(readFileSync(elfPath));
      const elfRes = analyzeBinaryOrFile('env', elfBytes, 'file');
      expect(elfRes.format).toBe('ELF');
      expect(elfRes.mimeType).toBe('application/x-elf');
      expect(elfRes.binary?.extended?.osAbi).toBeTruthy();
      expect(elfRes.fileDescription.fields.length).toBeGreaterThanOrEqual(3);
    }
  });

  it('validates v2.0 host asset profiles, detects hosts hijack & disabled Defender, and enriches legacy v1.0 ZIPs', async () => {
    const hosts = (demoTriageFleetRaw as any[]).map((h, i) => validateHostTriage(h, `h_${i}`));
    expect(hosts[0].hardware?.cpuModel).toContain('Xeon');
    expect(hosts[0].networkConfig?.interfaces.length).toBeGreaterThanOrEqual(2);
    expect(hosts[0].networkConfig?.interfaces[0].mac).toBe('00:50:56:a1:20:15');
    expect(hosts[0].disks?.length).toBeGreaterThanOrEqual(2);
    expect(hosts[0].securityControls?.length).toBeGreaterThanOrEqual(4);

    const audit = analyzeHostFleet(hosts);
    expect(audit.findings.some((f) => f.ruleId === 'HT-018')).toBe(true); // /etc/hosts hijack on web-prod-01
    expect(audit.findings.some((f) => f.ruleId === 'HT-019')).toBe(true); // Disabled Defender on WIN-JUMP-01

    // Legacy v1.0 ZIP without hardware/networkConfig fields in triage.json, enriched automatically from raw/
    const legacyTriage = {
      schemaVersion: '1.0',
      kind: 'host_triage',
      metadata: {
        tool: 'BloodDog-Triage',
        collectedAt: '2026-01-01T00:00:00Z',
        os: 'linux',
        osVersion: 'Debian 12',
        kernel: '6.1.0-18-amd64',
        hostname: 'legacy-srv-01',
        domain: '',
        ips: ['192.168.10.22'],
        currentUser: 'root',
        isElevated: true,
        uptime: 'up 5 days',
        timezone: 'UTC',
        warnings: [],
      },
      processes: [],
      connections: [],
      persistence: [],
      users: [],
      logins: [],
      commands: [],
      suspiciousFiles: [],
      events: [],
    };
    const zipBytes = zipSync({
      'triage.json': strToU8(JSON.stringify(legacyTriage)),
      'raw/uname.txt': strToU8('Linux legacy-srv-01 6.1.0-18-amd64 #1 SMP x86_64 GNU/Linux\n'),
      'raw/ip_addr.txt': strToU8(
        '2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n' +
          '    link/ether aa:bb:cc:dd:ee:01 brd ff:ff:ff:ff:ff:ff\n' +
          '    inet 192.168.10.22/24 brd 192.168.10.255 scope global eth0\n',
      ),
      'raw/ip_route.txt': strToU8('default via 192.168.10.1 dev eth0\n'),
      'raw/hosts.txt': strToU8('127.0.0.1 localhost\n127.0.0.1 virustotal.com\n'),
      'raw/arp_neigh.txt': strToU8('192.168.10.1 dev eth0 lladdr 11:22:33:44:55:66 REACHABLE\n'),
    });

    const parsed = await parseAnyEvidenceFile(new File([zipBytes], 'legacy.zip'));
    expect(parsed.kind).toBe('host_triage');
    if (parsed.kind === 'host_triage') {
      const snap = parsed.snapshots[0];
      expect(snap.hardware?.arch).toBe('x86_64');
      expect(snap.networkConfig?.interfaces[0].name).toBe('eth0');
      expect(snap.networkConfig?.interfaces[0].mac).toBe('aa:bb:cc:dd:ee:01');
      expect(snap.networkConfig?.defaultGateway).toBe('192.168.10.1 (eth0)');
      expect(snap.networkConfig?.hostsEntries[0].suspicious).toBe(true);
      expect(snap.networkConfig?.arpNeighbors[0].mac).toBe('11:22:33:44:55:66');
    }
  });
});
