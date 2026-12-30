import { gunzipSync, strFromU8, unzipSync } from 'fflate';
import type { ADSnapshot } from '../types/snapshot';
import type {
  HostArpNeighbor,
  HostDiskInfo,
  HostHardwareInfo,
  HostHostsEntry,
  HostNetworkConfig,
  HostNetworkInterface,
  HostSecurityControl,
  HostTriageSnapshot,
} from '../types/triage';
import { validateSnapshot as validateAdSnapshot } from './loader';

export type LoadedEvidence =
  | { kind: 'ad'; snapshot: ADSnapshot; filename: string }
  | { kind: 'host_triage'; snapshots: HostTriageSnapshot[]; filename: string };

const SUSPICIOUS_HOSTS_DOMAINS =
  /(microsoft|windowsupdate|virustotal|kaspersky|crowdstrike|sentinelone|sophos|symantec|mcafee|defender|apple\.com|icloud|github|ubuntu|debian|centos|redhat|aliyun|tencent|google|cloudflare|okta|duo|login\.)/i;

function classifyHostsSuspicious(ip: string, hostnames: string[]): boolean {
  const joined = hostnames.join(' ');
  // Loopback or sinkhole overriding well-known security / OS / cloud domains is a classic hosts-file hijack
  if ((ip === '127.0.0.1' || ip === '0.0.0.0' || ip === '::1') && SUSPICIOUS_HOSTS_DOMAINS.test(joined)) {
    return true;
  }
  // Mapping a well-known external domain to a non-loopback IP
  if (ip !== '127.0.0.1' && ip !== '::1' && ip !== '0.0.0.0' && SUSPICIOUS_HOSTS_DOMAINS.test(joined)) {
    return true;
  }
  return false;
}

function inferIfaceType(name: string): string {
  const n = name.toLowerCase();
  if (n === 'lo' || n === 'lo0' || n.includes('loopback')) return 'Loopback';
  if (/^(utun|tun|tap|wg|tailscale|ppp|ipsec|zt|feth|veth)/.test(n)) return 'VPN / Tunnel';
  if (/^(docker|br-|virbr|vnic|vmnet|bridge|vboxnet|awdl|llw|anpi|ap\d)/.test(n)) return 'Virtual / Bridge';
  if (/^(wl|wlan|wifi|wi-fi|airport)/.test(n)) return 'Wi-Fi';
  if (/^(en\d|eth|ens|enp|eno|em\d|ethernet)/.test(n)) return 'Ethernet / NIC';
  return 'Interface';
}

function parseRawHostsText(text: string): HostHostsEntry[] {
  const entries: HostHostsEntry[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const ip = parts[0];
    const hostnames = parts.slice(1);
    if (
      (ip === '127.0.0.1' || ip === '::1' || ip === '255.255.255.255' || ip.startsWith('fe00:') || ip.startsWith('ff0')) &&
      hostnames.every((h) => /^(localhost|broadcasthost|ip6-.*|localhost\.localdomain)$/i.test(h))
    ) {
      continue;
    }
    entries.push({
      ip,
      hostnames,
      suspicious: classifyHostsSuspicious(ip, hostnames),
    });
  }
  return entries.slice(0, 80);
}

function parseRawIpAddrText(text: string): HostNetworkInterface[] {
  const ifaces: HostNetworkInterface[] = [];
  let curr: HostNetworkInterface | null = null;
  for (const line of text.split(/\r?\n/)) {
    const hdr = line.match(/^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+<([^>]*)>(?:.*mtu\s+(\d+))?(?:.*state\s+(\S+))?/);
    if (hdr) {
      const name = hdr[1].trim();
      const flags = hdr[2] || '';
      const mtu = hdr[3] ? Number(hdr[3]) : undefined;
      const stateRaw = (hdr[4] || '').toUpperCase();
      const status: 'UP' | 'DOWN' | 'UNKNOWN' =
        stateRaw === 'UP' || flags.includes('UP') ? (stateRaw === 'DOWN' ? 'DOWN' : 'UP') : 'DOWN';
      curr = { name, mac: '', ipv4: [], ipv6: [], status, mtu, type: inferIfaceType(name) };
      ifaces.push(curr);
      continue;
    }
    if (!curr) continue;
    const macM = line.match(/link\/(?:ether|loopback)\s+([0-9a-f:]{17})/i);
    if (macM && macM[1] !== '00:00:00:00:00:00') curr.mac = macM[1].toLowerCase();
    const v4 = line.match(/^\s+inet\s+([0-9.]+(?:\/\d+)?)/);
    if (v4) curr.ipv4.push(v4[1]);
    const v6 = line.match(/^\s+inet6\s+([0-9a-f:]+(?:\/\d+)?)/i);
    if (v6) curr.ipv6.push(v6[1]);
  }
  return ifaces;
}

function parseRawIpRouteDefault(text: string): string | undefined {
  const m = text.match(/default\s+via\s+([0-9a-f.:]+)(?:\s+dev\s+(\S+))?/i);
  if (!m) return undefined;
  return m[2] ? `${m[1]} (${m[2]})` : m[1];
}

function parseRawArpNeigh(text: string): HostArpNeighbor[] {
  const out: HostArpNeighbor[] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^([0-9a-f.:]+)\s+dev\s+(\S+)\s+lladdr\s+([0-9a-f:]{17})\s*(\S*)/i);
    if (m) {
      out.push({ ip: m[1], iface: m[2], mac: m[3].toLowerCase(), state: m[4] || '' });
    }
  }
  return out.slice(0, 100);
}

function normalizeHardware(raw: any, fallbackArch?: string): HostHardwareInfo | undefined {
  if (!raw || typeof raw !== 'object') {
    return fallbackArch
      ? { arch: fallbackArch, cpuModel: '', cpuCores: 0, memoryTotalMb: 0 }
      : undefined;
  }
  return {
    arch: String(raw.arch || fallbackArch || ''),
    cpuModel: String(raw.cpuModel || ''),
    cpuCores: Number(raw.cpuCores) || 0,
    memoryTotalMb: Number(raw.memoryTotalMb) || 0,
    memoryUsedMb: raw.memoryUsedMb !== undefined && raw.memoryUsedMb !== null ? Number(raw.memoryUsedMb) : undefined,
    manufacturer: raw.manufacturer ? String(raw.manufacturer) : undefined,
    model: raw.model ? String(raw.model) : undefined,
    serialNumber: raw.serialNumber ? String(raw.serialNumber) : undefined,
    uuid: raw.uuid ? String(raw.uuid) : undefined,
    virtualization: raw.virtualization ? String(raw.virtualization) : undefined,
  };
}

function normalizeNetworkConfig(raw: any): HostNetworkConfig | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const interfaces: HostNetworkInterface[] = Array.isArray(raw.interfaces)
    ? raw.interfaces
        .filter((i: any) => i && i.name)
        .map((i: any) => {
          const st = String(i.status || 'UNKNOWN').toUpperCase();
          return {
            name: String(i.name),
            mac: String(i.mac || '').toLowerCase(),
            ipv4: Array.isArray(i.ipv4) ? i.ipv4.map(String).filter(Boolean) : [],
            ipv6: Array.isArray(i.ipv6) ? i.ipv6.map(String).filter(Boolean) : [],
            status: st === 'UP' || st === 'ACTIVE' ? 'UP' : st === 'DOWN' || st === 'INACTIVE' ? 'DOWN' : 'UNKNOWN',
            mtu: Number(i.mtu) || undefined,
            type: i.type ? String(i.type) : inferIfaceType(String(i.name)),
          };
        })
    : [];
  const hostsEntries: HostHostsEntry[] = Array.isArray(raw.hostsEntries)
    ? raw.hostsEntries
        .filter((h: any) => h && h.ip && Array.isArray(h.hostnames) && h.hostnames.length > 0)
        .map((h: any) => {
          const ip = String(h.ip);
          const hostnames = h.hostnames.map(String);
          return {
            ip,
            hostnames,
            suspicious: h.suspicious !== undefined ? Boolean(h.suspicious) : classifyHostsSuspicious(ip, hostnames),
          };
        })
    : [];
  const arpNeighbors: HostArpNeighbor[] = Array.isArray(raw.arpNeighbors)
    ? raw.arpNeighbors
        .filter((a: any) => a && a.ip)
        .map((a: any) => ({
          ip: String(a.ip),
          mac: String(a.mac || '').toLowerCase(),
          iface: String(a.iface || ''),
          state: a.state ? String(a.state) : undefined,
        }))
    : [];
  return {
    interfaces,
    defaultGateway: raw.defaultGateway ? String(raw.defaultGateway) : undefined,
    dnsServers: Array.isArray(raw.dnsServers) ? raw.dnsServers.map(String).filter(Boolean) : [],
    hostsEntries,
    arpNeighbors,
  };
}

function normalizeDisks(raw: any): HostDiskInfo[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) return undefined;
  return raw
    .filter((d: any) => d && (d.mountPoint || d.device))
    .map((d: any) => ({
      device: String(d.device || ''),
      mountPoint: String(d.mountPoint || ''),
      fsType: String(d.fsType || ''),
      totalGb: Number(d.totalGb) || 0,
      usedGb: Number(d.usedGb) || 0,
      usedPercent: Number(d.usedPercent) || 0,
    }));
}

function normalizeSecurityControls(raw: any): HostSecurityControl[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) return undefined;
  return raw
    .filter((s: any) => s && s.name)
    .map((s: any) => {
      const st = String(s.status || 'unknown').toLowerCase();
      return {
        name: String(s.name),
        status:
          st === 'enabled' || st === 'disabled' || st === 'warning' ? (st as HostSecurityControl['status']) : 'unknown',
        detail: String(s.detail || ''),
      };
    });
}

export function validateHostTriage(raw: any, fallbackId?: string): HostTriageSnapshot {
  if (!raw || typeof raw !== 'object' || !raw.metadata) {
    throw new Error('主机取证快照缺少 metadata 字段。');
  }
  const m = raw.metadata;
  const hostname = String(m.hostname || fallbackId || 'unknown-host');
  const collectedAt = String(m.collectedAt || new Date().toISOString());
  const id = String(raw.id || `${hostname}_${collectedAt}`).replace(/[^A-Za-z0-9._-]/g, '_');
  const archStr = m.arch ? String(m.arch) : raw.hardware?.arch ? String(raw.hardware.arch) : undefined;

  return {
    id,
    schemaVersion: String(raw.schemaVersion || '1.0'),
    kind: 'host_triage',
    metadata: {
      tool: String(m.tool || 'BloodDog-Triage'),
      collectorVersion: m.collectorVersion ? String(m.collectorVersion) : undefined,
      collectedAt,
      os: m.os === 'windows' || m.os === 'macos' ? m.os : 'linux',
      osVersion: String(m.osVersion || 'Unknown OS'),
      kernel: String(m.kernel || ''),
      arch: archStr,
      hostname,
      fqdn: m.fqdn ? String(m.fqdn) : undefined,
      domain: String(m.domain || ''),
      ips: Array.isArray(m.ips) ? m.ips.map(String) : [],
      currentUser: String(m.currentUser || ''),
      isElevated: Boolean(m.isElevated),
      uptime: String(m.uptime || ''),
      bootTime: m.bootTime ? String(m.bootTime) : undefined,
      timezone: String(m.timezone || 'UTC'),
      warnings: Array.isArray(m.warnings) ? m.warnings.map(String) : [],
    },
    hardware: normalizeHardware(raw.hardware, archStr),
    networkConfig: normalizeNetworkConfig(raw.networkConfig),
    disks: normalizeDisks(raw.disks),
    securityControls: normalizeSecurityControls(raw.securityControls),
    processes: Array.isArray(raw.processes) ? raw.processes : [],
    connections: Array.isArray(raw.connections) ? raw.connections : [],
    persistence: Array.isArray(raw.persistence) ? raw.persistence : [],
    users: Array.isArray(raw.users) ? raw.users : [],
    logins: Array.isArray(raw.logins) ? raw.logins : [],
    commands: Array.isArray(raw.commands) ? raw.commands : [],
    suspiciousFiles: Array.isArray(raw.suspiciousFiles) ? raw.suspiciousFiles : [],
    events: Array.isArray(raw.events) ? raw.events : [],
  };
}

/**
 * Backward-compatible enrichment for legacy v1.0 ZIP triage bundles that stored
 * raw/ip_addr.txt, raw/ip_route.txt, raw/arp_neigh.txt, raw/hosts.txt, raw/uname.txt.
 */
function enrichHostFromZipRawFiles(snapshot: HostTriageSnapshot, zipEntries: Record<string, Uint8Array>): void {
  const findEntry = (suffix: string): string | null => {
    const key = Object.keys(zipEntries).find((k) => k.toLowerCase().endsWith(suffix.toLowerCase()));
    if (!key) return null;
    try {
      return strFromU8(zipEntries[key]);
    } catch {
      return null;
    }
  };

  if (!snapshot.hardware?.arch) {
    const uname = findEntry('raw/uname.txt');
    if (uname) {
      const m = uname.match(/\b(x86_64|aarch64|arm64|i686|i386|armv7l|riscv64)\b/);
      if (m) {
        snapshot.metadata.arch = snapshot.metadata.arch || m[1];
        snapshot.hardware = {
          arch: m[1],
          cpuModel: snapshot.hardware?.cpuModel || '',
          cpuCores: snapshot.hardware?.cpuCores || 0,
          memoryTotalMb: snapshot.hardware?.memoryTotalMb || 0,
          ...snapshot.hardware,
        };
      }
    }
  }

  const ipAddrTxt = findEntry('raw/ip_addr.txt');
  const ipRouteTxt = findEntry('raw/ip_route.txt');
  const hostsTxt = findEntry('raw/hosts.txt');
  const arpTxt = findEntry('raw/arp_neigh.txt');

  if (ipAddrTxt || ipRouteTxt || hostsTxt || arpTxt) {
    const nc: HostNetworkConfig = snapshot.networkConfig || {
      interfaces: [],
      dnsServers: [],
      hostsEntries: [],
      arpNeighbors: [],
    };
    if (nc.interfaces.length === 0 && ipAddrTxt) nc.interfaces = parseRawIpAddrText(ipAddrTxt);
    if (!nc.defaultGateway && ipRouteTxt) nc.defaultGateway = parseRawIpRouteDefault(ipRouteTxt);
    if (nc.hostsEntries.length === 0 && hostsTxt) nc.hostsEntries = parseRawHostsText(hostsTxt);
    if (nc.arpNeighbors.length === 0 && arpTxt) nc.arpNeighbors = parseRawArpNeigh(arpTxt);
    if (
      nc.interfaces.length > 0 ||
      nc.defaultGateway ||
      nc.dnsServers.length > 0 ||
      nc.hostsEntries.length > 0 ||
      nc.arpNeighbors.length > 0
    ) {
      snapshot.networkConfig = nc;
    }
  }
}

function classifyParsedJson(parsed: unknown, filename: string): LoadedEvidence {
  // Array of host triage snapshots (fleet export)
  if (Array.isArray(parsed) && parsed.length > 0 && parsed[0]?.kind === 'host_triage') {
    return {
      kind: 'host_triage',
      snapshots: parsed.map((item, idx) => validateHostTriage(item, `${filename}_${idx}`)),
      filename,
    };
  }

  if (parsed && typeof parsed === 'object') {
    const obj = parsed as Record<string, any>;
    if (obj.kind === 'host_triage' || (Array.isArray(obj.processes) && Array.isArray(obj.connections))) {
      return {
        kind: 'host_triage',
        snapshots: [validateHostTriage(obj, filename)],
        filename,
      };
    }
    if (Array.isArray(obj.nodes) && Array.isArray(obj.edges)) {
      return {
        kind: 'ad',
        snapshot: validateAdSnapshot(obj),
        filename,
      };
    }
  }

  throw new Error(
    `无法识别文件格式 (${filename})。请上传 BloodDog AD 快照 (.json/.json.gz) 或主机取证包 (.zip/.json/.json.gz)。`,
  );
}

/**
 * Auto-detect and parse any uploaded evidence file (.zip, .json.gz, .json)
 * 100% locally in browser memory via fflate (zero network, works under file://).
 */
export async function parseAnyEvidenceFile(file: File): Promise<LoadedEvidence> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const lower = file.name.toLowerCase();

  // 1. ZIP archive (PK\x03\x04) — used by triage_linux.sh / triage_macos.sh / triage_windows.ps1
  const isZip =
    lower.endsWith('.zip') ||
    (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04);

  if (isZip) {
    const entries = unzipSync(bytes);
    const names = Object.keys(entries);
    // Look for triage.json first, then any .json / .json.gz inside archive
    const triageKey =
      names.find((n) => n.toLowerCase() === 'triage.json' || n.toLowerCase().endsWith('/triage.json')) ||
      names.find((n) => n.toLowerCase().endsWith('.json')) ||
      names.find((n) => n.toLowerCase().endsWith('.json.gz'));

    if (!triageKey) {
      throw new Error(`ZIP 压缩包 (${file.name}) 内未找到 triage.json 或有效的 JSON 快照文件。`);
    }

    let innerBytes = entries[triageKey];
    if (triageKey.toLowerCase().endsWith('.gz')) {
      innerBytes = gunzipSync(innerBytes);
    }
    const text = strFromU8(innerBytes).replace(/^\uFEFF/, '');
    const parsed = JSON.parse(text);
    const result = classifyParsedJson(parsed, file.name);
    if (result.kind === 'host_triage' && result.snapshots.length === 1) {
      enrichHostFromZipRawFiles(result.snapshots[0], entries);
    }
    return result;
  }

  // 2. GZIP file (\x1f\x8b)
  const isGzip =
    lower.endsWith('.gz') ||
    (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b);

  const text = (isGzip ? strFromU8(gunzipSync(bytes)) : strFromU8(bytes)).replace(/^\uFEFF/, '');

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`文件 (${file.name}) JSON 解析失败，请确认文件完整未损坏。`);
  }

  return classifyParsedJson(parsed, file.name);
}
