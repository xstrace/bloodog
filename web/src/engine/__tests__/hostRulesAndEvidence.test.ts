import { describe, expect, it } from 'vitest';
import { gzipSync, strToU8, zipSync } from 'fflate';
import demoTriageFleetRaw from '../demoTriageFleet.json';
import demoSnapshotRaw from '../demoSnapshot.json';
import { analyzeHostFleet, isPrivateIp } from '../hostRules';
import { parseAnyEvidenceFile, validateHostTriage } from '../evidenceLoader';

describe('Host Triage Rules, Timeline & Multi-Host Fleet Stacking', () => {
  const hosts = (demoTriageFleetRaw as any[]).map((h, i) => validateHostTriage(h, `h_${i}`));
  const audit = analyzeHostFleet(hosts);

  it('classifies RFC1918 / loopback / public IPs accurately', () => {
    expect(isPrivateIp('10.0.1.5')).toBe(true);
    expect(isPrivateIp('172.16.5.1')).toBe(true);
    expect(isPrivateIp('192.168.1.10')).toBe(true);
    expect(isPrivateIp('127.0.0.1')).toBe(true);
    expect(isPrivateIp('198.51.100.23')).toBe(false);
    expect(isPrivateIp('8.8.8.8')).toBe(false);
  });

  it('detects critical threats across Linux + Windows fleet and builds sorted timeline', () => {
    expect(hosts.length).toBe(3);
    expect(audit.findings.length).toBeGreaterThan(5);
    expect(audit.findings.some((f) => f.severity === 'critical')).toBe(true);

    // Timeline is strictly chronological
    expect(audit.timeline.length).toBeGreaterThan(5);
    for (let i = 1; i < audit.timeline.length; i++) {
      expect(audit.timeline[i].tsMs).toBeGreaterThanOrEqual(audit.timeline[i - 1].tsMs);
    }
  });

  it('surfaces rare single-host malicious artifacts via Fleet Stacking', () => {
    const rareSusp = audit.stacking.filter((s) => s.isRare && s.suspicious);
    expect(rareSusp.length).toBeGreaterThan(0);
    // Common baseline processes across multiple hosts have hostCount > 1 and isRare === false
    const common = audit.stacking.filter((s) => s.hostCount >= 2 && !s.isRare);
    expect(common.length).toBeGreaterThan(0);
  });

  it('auto-sniffs host triage .zip archives and gzipped AD snapshots in browser memory', async () => {
    const zipBytes = zipSync({
      'triage.json': strToU8(JSON.stringify(demoTriageFleetRaw[0])),
    });
    const zipFile = new File([zipBytes], 'triage_web01.zip', { type: 'application/zip' });
    const parsedHost = await parseAnyEvidenceFile(zipFile);
    expect(parsedHost.kind).toBe('host_triage');
    if (parsedHost.kind === 'host_triage') {
      expect(parsedHost.snapshots[0].metadata.hostname).toBe(
        (demoTriageFleetRaw[0] as any).metadata.hostname,
      );
    }

    const gzBytes = gzipSync(strToU8(JSON.stringify(demoSnapshotRaw)));
    const gzFile = new File([gzBytes], 'corp_ad.json.gz', { type: 'application/gzip' });
    const parsedAd = await parseAnyEvidenceFile(gzFile);
    expect(parsedAd.kind).toBe('ad');
    if (parsedAd.kind === 'ad') {
      expect(parsedAd.snapshot.metadata.domain).toBe('CORP.LOCAL');
    }
  });
});
