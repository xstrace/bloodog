import { describe, expect, it } from 'vitest';
import { deflateSync, gzipSync, strToU8 } from 'fflate';
import {
  analyzeTextDeep,
  applyManualTransform,
  TEXT_DEMO_SAMPLES,
  xorBruteforceText,
} from '../textAnalyzer';

describe('Deep Text, Command, JWT, Web-Attack & Email-Header Engine', () => {
  it('unwraps CMD caret + PowerShell -EncodedCommand + variable inlining + backtick + -f + concat', () => {
    const psSample = TEXT_DEMO_SAMPLES.find((s) => s.id === 'ps_obf')!;
    const res = analyzeTextDeep(psSample.text, psSample.label);

    expect(res.layers.length).toBeGreaterThanOrEqual(4);
    expect(res.finalText).toContain('http://198.51.100.23:8080/stage2.ps1');
    expect(res.finalText).toContain('New-Object');
    expect(res.iocs.publicIps).toContain('198.51.100.23');
    expect(res.verdict).toBe('malicious');
  });

  it('detects Log4Shell JNDI, SQLi, CVE IDs & decodes insecure alg=none JWT', () => {
    const webSample = TEXT_DEMO_SAMPLES.find((s) => s.id === 'web_jndi')!;
    const res = analyzeTextDeep(webSample.text, webSample.label);

    expect(res.findings.some((f) => f.id === 'TXT-04')).toBe(true); // JNDI
    expect(res.findings.some((f) => f.id === 'TXT-06')).toBe(true); // SQLi
    expect(res.iocs.cves).toContain('CVE-2021-44228');
    expect(res.jwts.length).toBe(1);
    expect(res.jwts[0].algorithm).toBe('none');
    expect(res.jwts[0].payload.role).toBe('superadmin');
    expect(res.jwts[0].warnings.length).toBeGreaterThan(0);
  });

  it('parses raw SMTP headers, RFC2047 Chinese subjects, SPF/DKIM/DMARC & Received hops', () => {
    const mailSample = TEXT_DEMO_SAMPLES.find((s) => s.id === 'mail_hdr')!;
    const res = analyzeTextDeep(mailSample.text, mailSample.label);

    expect(res.emailHeaderTrace).toBeDefined();
    expect(res.emailHeaderTrace?.spf).toBe('FAIL');
    expect(res.emailHeaderTrace?.dkim).toBe('FAIL');
    expect(res.emailHeaderTrace?.dmarc).toBe('FAIL');
    expect(res.emailHeaderTrace?.subject).toContain('2026');
    expect(res.emailHeaderTrace?.spoofingWarnings.length).toBeGreaterThanOrEqual(3);
    expect(res.emailHeaderTrace?.hops[0].ip).toBe('198.51.100.23');
  });

  it('executes all interactive manual CyberChef transforms & text XOR brute-force accurately', () => {
    expect(applyManualTransform('SGVsbG8gQmxvb2REb2c=', 'b64_utf8').output).toBe('Hello BloodDog');
    expect(applyManualTransform('http%3A%2F%2F1.2.3.4%2Fa', 'url_decode').output).toBe('http://1.2.3.4/a');
    expect(applyManualTransform('6375726c2061', 'hex_decode').output).toBe('curl a');
    expect(applyManualTransform('&#x68;&#x74;&#x74;&#x70;', 'html_decode').output).toBe('http');
    expect(applyManualTransform('uryyb', 'rot13').output).toBe('hello');
    expect(applyManualTransform('hsab | lruc', 'reverse').output).toBe('curl | bash');
    expect(applyManualTransform('{"a":1}', 'pretty_json').output).toContain('\n  "a": 1\n');

    const gz = Buffer.from(gzipSync(strToU8('secret_gzip_cmd'))).toString('base64');
    expect(applyManualTransform(gz, 'b64_gzip').output).toBe('secret_gzip_cmd');

    const def = Buffer.from(deflateSync(strToU8('secret_deflate_cmd'))).toString('base64');
    expect(applyManualTransform(def, 'b64_deflate').output).toBe('secret_deflate_cmd');

    // Hex-encoded XOR payload (key 0x42)
    const clear = strToU8('powershell http://198.51.100.23/x.ps1');
    const hexXor = Array.from(clear, (b) => (b ^ 0x42).toString(16).padStart(2, '0')).join('');
    const cands = xorBruteforceText(hexXor);
    expect(cands[0]?.keyHex).toBe('0x42');
  });
});
