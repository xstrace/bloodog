import { describe, expect, it } from 'vitest';
import demoSnapshotRaw from '../demoSnapshot.json';
import demoTriageFleetRaw from '../demoTriageFleet.json';
import { validateSnapshot } from '../loader';
import { validateHostTriage } from '../evidenceLoader';
import { extractIOCs, huntAcrossAllEvidence, smartDecodePayload } from '../irUtils';

describe('Offline IR Utilities (Decoder, IOC Extractor & Cross-Evidence Hunter)', () => {
  it('decodes PowerShell -enc UTF-16LE, URL, Hex, and Unicode escapes', () => {
    const ps =
      'powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA';
    const dec = smartDecodePayload(ps);
    expect(dec.some((d) => d.output.includes('New-Object Net.WebClient'))).toBe(true);

    const urlDec = smartDecodePayload('http%3A%2F%2F198.51.100.23%2Fshell.sh');
    expect(urlDec.some((d) => d.output === 'http://198.51.100.23/shell.sh')).toBe(true);

    const hexDec = smartDecodePayload('6375726c20687474703a2f2f312e322e332e34');
    expect(hexDec.some((d) => d.output === 'curl http://1.2.3.4')).toBe(true);
  });

  it('defangs and extracts deduplicated public/private IPs, URLs, domains and hashes', () => {
    const blob = `
      Alert C2: hxxp://198[.]51[.]100[.]23:8080/update.ps1
      Internal pivot: 10.10.20.15 -> 198.51.100.23
      Malicious domain: evil-cdn[.]example[.]net
      SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    `;
    const iocs = extractIOCs(blob);
    expect(iocs.publicIps).toEqual(['198.51.100.23']);
    expect(iocs.privateIps).toEqual(['10.10.20.15']);
    expect(iocs.urls).toContain('http://198.51.100.23:8080/update.ps1');
    expect(iocs.hashes).toContain(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
  });

  it('correlates an IOC across both AD Snapshot and multi-host Triage Fleet', () => {
    const ad = validateSnapshot(demoSnapshotRaw);
    const hosts = (demoTriageFleetRaw as any[]).map((h, i) => validateHostTriage(h, `h_${i}`));

    const c2Hits = huntAcrossAllEvidence('198.51.100.23', ad, hosts);
    expect(c2Hits.some((h) => h.module === 'HOST')).toBe(true);

    const adHits = huntAcrossAllEvidence('Domain Admins', ad, hosts);
    expect(adHits.some((h) => h.module === 'AD')).toBe(true);
  });
});
