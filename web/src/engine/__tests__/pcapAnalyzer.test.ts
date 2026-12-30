import { describe, expect, it } from 'vitest';
import { gzipSync } from 'fflate';
import {
  analyzePcapBytes,
  analyzePcapFileWithProgress,
  createDemoAptExfilPcap,
  createDemoLateralScanPcap,
  createDemoMegaScanPcap,
  ipToSubnet24,
  isPcapMagicBytes,
} from '../pcapAnalyzer';

describe('Pure-Browser PCAP / PCAPNG Visual Flow Analyzer & NDR Engine', () => {
  it('parses real binary APT exfil PCAP and detects C2 Beaconing, Exfil, DNS Tunnel, Lateral Sweep, TLS SNI+JA3, BasicAuth & Carved PE', () => {
    const sample = createDemoAptExfilPcap();
    expect(isPcapMagicBytes(sample.bytes)).toBe(true);

    const res = analyzePcapBytes(sample.name, sample.bytes);
    expect(res.containerFormat).toBe('PCAP');
    expect(res.totalPackets).toBeGreaterThan(40);
    expect(res.flows.length).toBeGreaterThan(15);
    expect(res.edges.length).toBeGreaterThan(5);
    expect(res.sankeyLinks.length).toBeGreaterThan(5);
    expect(res.hosts.length).toBeGreaterThan(5);
    expect(res.timeline.length).toBeGreaterThanOrEqual(12);
    expect(res.verdict).toBe('malicious');

    // Domain enrichment from DNS & TLS SNI
    expect(res.ipToDomains['198.51.100.23']).toContain('cdn-sync.evil');
    expect(res.ipToDomains['140.82.121.6']).toContain('api.github.com');

    // TLS SNI + real 32-char MD5 JA3
    const c2Tls = res.tlsSessions.find((t) => t.sni === 'cdn-sync.evil');
    expect(c2Tls).toBeDefined();
    expect(c2Tls!.ja3).toMatch(/^[0-9a-f]{32}$/);
    expect(c2Tls!.sessionCount).toBe(7);

    // NDR Rule Suite Verification
    const ruleIds = new Set(res.findings.map((f) => f.ruleId));
    expect(ruleIds.has('NET-001')).toBe(true); // Periodic 60s C2 Beaconing
    expect(ruleIds.has('NET-002')).toBe(true); // Outbound Asymmetric Data Exfil
    expect(ruleIds.has('NET-003')).toBe(true); // DNS Tunneling (*.exfil-tun.xyz)
    expect(ruleIds.has('NET-004B')).toBe(true); // Lateral SMB Sweep (5 hosts)
    expect(ruleIds.has('NET-005')).toBe(true); // Direct-IP TLS without SNI
    expect(ruleIds.has('NET-006')).toBe(true); // HTTP Basic Auth cleartext
    expect(ruleIds.has('NET-007B')).toBe(true); // Carved PE payload

    // Carved executable payload ready for 1-click handoff to File Analyzer
    expect(res.carvedPayloads.length).toBe(1);
    expect(res.carvedPayloads[0].fileName).toBe('stage2_beacon.exe');
    expect(res.carvedPayloads[0].bytes[0]).toBe(0x4d); // 'M'
    expect(res.carvedPayloads[0].bytes[1]).toBe(0x5a); // 'Z'
  });

  it('detects Vertical SYN Port Scan, URL-encoded SQLi Web Attack, and Oversized ICMP Tunnel', () => {
    const sample = createDemoLateralScanPcap();
    const res = analyzePcapBytes(sample.name, sample.bytes);
    const ruleIds = new Set(res.findings.map((f) => f.ruleId));

    expect(ruleIds.has('NET-004A')).toBe(true); // 18-port vertical SYN scan
    expect(ruleIds.has('NET-007')).toBe(true); // SQLi + sqlmap UA
    expect(ruleIds.has('NET-008')).toBe(true); // Oversized ICMP tunnel
    expect(res.httpEvents.some((e) => e.suspicious?.includes('Web 攻击'))).toBe(true);
  });

  it('parses modern PCAPNG container (SHB + IDB + EPB with Linux SLL DLT 113) and gzipped .pcap.gz', () => {
    // 1. Gzipped PCAP auto-inflation
    const classic = createDemoLateralScanPcap();
    const gz = gzipSync(classic.bytes);
    const gzRes = analyzePcapBytes('captured.pcap.gz', gz);
    expect(gzRes.containerFormat).toBe('PCAP');
    expect(gzRes.totalPackets).toBeGreaterThan(20);

    // 2. Minimal authentic PCAPNG with Linux Cooked SLL (DLT 113) + IPv4 + UDP DNS packet
    // Build a 16-byte Linux SLL header + 20B IPv4 + 8B UDP
    const pkt = new Uint8Array(16 + 20 + 8);
    const pdv = new DataView(pkt.buffer);
    pdv.setUint16(14, 0x0800, false); // EtherType IPv4 in SLL
    pkt[16] = 0x45;
    pdv.setUint16(18, 28, false);
    pkt[25] = 17; // UDP
    pkt.set([10, 0, 0, 5], 28);
    pkt.set([8, 8, 8, 8], 32);
    pdv.setUint16(36, 51234, false);
    pdv.setUint16(38, 53, false);
    pdv.setUint16(40, 8, false);

    // SHB (28B) + IDB (20B) + EPB (32 + aligned(44)=44 = 76B)
    const shbLen = 28;
    const idbLen = 20;
    const epbLen = 32 + 44;
    const ng = new Uint8Array(shbLen + idbLen + epbLen);
    const dv = new DataView(ng.buffer);

    // SHB
    dv.setUint32(0, 0x0a0d0d0a, true);
    dv.setUint32(4, shbLen, true);
    dv.setUint32(8, 0x1a2b3c4d, true); // LE byte-order magic
    dv.setUint16(12, 1, true);
    dv.setUint32(shbLen - 4, shbLen, true);

    // IDB (LinkType 113 = Linux SLL)
    let o = shbLen;
    dv.setUint32(o, 0x00000001, true);
    dv.setUint32(o + 4, idbLen, true);
    dv.setUint16(o + 8, 113, true);
    dv.setUint32(o + 12, 65535, true);
    dv.setUint32(o + idbLen - 4, idbLen, true);

    // EPB
    o += idbLen;
    dv.setUint32(o, 0x00000006, true);
    dv.setUint32(o + 4, epbLen, true);
    dv.setUint32(o + 8, 0, true); // iface 0
    const tsUsec = BigInt(Date.UTC(2026, 0, 1, 12, 0, 0)) * 1000n;
    dv.setUint32(o + 12, Number(tsUsec >> 32n), true);
    dv.setUint32(o + 16, Number(tsUsec & 0xffffffffn), true);
    dv.setUint32(o + 20, pkt.length, true);
    dv.setUint32(o + 24, pkt.length, true);
    ng.set(pkt, o + 28);
    dv.setUint32(o + epbLen - 4, epbLen, true);

    expect(isPcapMagicBytes(ng)).toBe(true);
    const ngRes = analyzePcapBytes('sll_capture.pcapng', ng);
    expect(ngRes.containerFormat).toBe('PCAPNG');
    expect(ngRes.linkTypeLabel).toContain('Linux Cooked SLL');
    expect(ngRes.parsedIpPackets).toBe(1);
    expect(ngRes.flows[0].srcIp).toBe('10.0.0.5');
    expect(ngRes.flows[0].dstIp).toBe('8.8.8.8');
    expect(ngRes.flows[0].dstPort).toBe(53);
  });

  it('rejects oversized >80 MB PCAP files safely without OOM', async () => {
    const fakeLarge = {
      name: 'huge_mirror.pcap',
      size: 95 * 1024 * 1024,
      arrayBuffer: async () => new ArrayBuffer(0),
    } as unknown as File;
    await expect(analyzePcapFileWithProgress(fakeLarge)).rejects.toThrow(/80 MB/);
  });

  it('handles extreme-scale 260+ host scan storm rapidly with accurate /24 subnet mapping and scaleWarnings', () => {
    expect(ipToSubnet24('10.20.10.77')).toBe('10.20.10.0/24');
    expect(ipToSubnet24('2001:db8:abcd:0012::1')).toBe('2001:db8:abcd::/48');

    const t0 = Date.now();
    const mega = createDemoMegaScanPcap();
    const res = analyzePcapBytes(mega.name, mega.bytes);
    const elapsedMs = Date.now() - t0;

    expect(elapsedMs).toBeLessThan(2000);
    expect(res.hosts.length).toBeGreaterThanOrEqual(230);
    expect(res.edges.length).toBeGreaterThanOrEqual(230);
    expect(res.scaleWarnings.length).toBeGreaterThan(0);
    expect(res.verdict).toBe('malicious');

    const ruleIds = new Set(res.findings.map((f) => f.ruleId));
    expect(ruleIds.has('NET-004B')).toBe(true); // Massive SMB/RDP/SSH lateral sweep across 3 subnets
    expect(ruleIds.has('NET-001')).toBe(true); // Periodic C2 beacon
    expect(ruleIds.has('NET-002')).toBe(true); // Heavy exfiltration
  });

  it('enforces bounded flow table cap (>8,000 flows) gracefully without crashing or losing packet totals', () => {
    // Synthesize a 9,500-flow SYN flood across 9,500 distinct target IPs!
    const count = 9500;
    const frameLen = 14 + 20 + 20;
    const buf = new Uint8Array(24 + count * (16 + frameLen));
    const dv = new DataView(buf.buffer);
    dv.setUint32(0, 0xa1b2c3d4, true);
    dv.setUint16(4, 2, true);
    dv.setUint16(6, 4, true);
    dv.setUint32(16, 65535, true);
    dv.setUint32(20, 1, true);

    let off = 24;
    for (let i = 0; i < count; i++) {
      dv.setUint32(off, 1735540000 + Math.floor(i / 500), true);
      dv.setUint32(off + 4, (i % 500) * 1000, true);
      dv.setUint32(off + 8, frameLen, true);
      dv.setUint32(off + 12, frameLen, true);
      const f = off + 16;
      // Ethernet IPv4
      dv.setUint16(f + 12, 0x0800, false);
      // IPv4 TCP
      buf[f + 14] = 0x45;
      dv.setUint16(f + 16, 40, false);
      buf[f + 22] = 64;
      buf[f + 23] = 6;
      // src 10.99.0.1 -> dst 10.(i>>16).(i>>8&255).(i&255)
      buf[f + 26] = 10; buf[f + 27] = 99; buf[f + 28] = 0; buf[f + 29] = 1;
      buf[f + 30] = 172; buf[f + 31] = 16 + ((i >> 8) & 0x3f); buf[f + 32] = (i >> 4) & 0xff; buf[f + 33] = (i % 250) + 1;
      // TCP ports & SYN
      dv.setUint16(f + 34, 40000 + (i % 20000), false);
      dv.setUint16(f + 36, 445, false);
      buf[f + 46] = 0x50;
      buf[f + 47] = 0x02;
      off += 16 + frameLen;
    }

    const t0 = Date.now();
    const res = analyzePcapBytes('syn_flood_9500_flows.pcap', buf);
    const elapsedMs = Date.now() - t0;

    expect(elapsedMs).toBeLessThan(3000);
    expect(res.totalPackets).toBe(count);
    expect(res.truncatedFlows).toBe(true);
    expect(res.droppedFlowCount).toBe(count - 8000);
    expect(res.flows.length).toBe(8000);
    expect(res.scaleWarnings.some((w) => w.includes('8,000'))).toBe(true);
  });
});
