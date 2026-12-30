export type HostOS = 'linux' | 'windows' | 'macos';

export interface HostMetadata {
  tool: string;
  collectorVersion?: string;
  collectedAt: string;
  os: HostOS;
  osVersion: string;
  kernel: string;
  arch?: string;
  hostname: string;
  fqdn?: string;
  domain: string;
  ips: string[];
  currentUser: string;
  isElevated: boolean;
  uptime: string;
  bootTime?: string;
  timezone: string;
  warnings: string[];
}

export interface HostHardwareInfo {
  arch: string;
  cpuModel: string;
  cpuCores: number;
  memoryTotalMb: number;
  memoryUsedMb?: number;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  uuid?: string;
  virtualization?: string;
}

export interface HostNetworkInterface {
  name: string;
  mac: string;
  ipv4: string[];
  ipv6: string[];
  status: 'UP' | 'DOWN' | 'UNKNOWN';
  mtu?: number;
  type?: string;
}

export interface HostHostsEntry {
  ip: string;
  hostnames: string[];
  suspicious?: boolean;
}

export interface HostArpNeighbor {
  ip: string;
  mac: string;
  iface: string;
  state?: string;
}

export interface HostNetworkConfig {
  interfaces: HostNetworkInterface[];
  defaultGateway?: string;
  dnsServers: string[];
  hostsEntries: HostHostsEntry[];
  arpNeighbors: HostArpNeighbor[];
}

export interface HostDiskInfo {
  device: string;
  mountPoint: string;
  fsType: string;
  totalGb: number;
  usedGb: number;
  usedPercent: number;
}

export interface HostSecurityControl {
  name: string;
  status: 'enabled' | 'disabled' | 'warning' | 'unknown';
  detail: string;
}

export interface TriageProcess {
  pid: number;
  ppid: number;
  user: string;
  name: string;
  exe: string;
  deleted: boolean;
  cmdline: string;
  startTime: string;
  cpu: number;
  mem: number;
  cwd: string;
}

export interface TriageConnection {
  proto: string;
  state: string;
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  pid: number;
  processName: string;
}

export interface TriagePersistence {
  id: string;
  category:
    | 'cron'
    | 'systemd'
    | 'service'
    | 'scheduled_task'
    | 'registry_run'
    | 'wmi'
    | 'launchd'
    | 'ssh_key'
    | 'profile'
    | 'preload'
    | 'startup'
    | string;
  name: string;
  path: string;
  command: string;
  user: string;
  enabled: boolean;
  modifiedAt: string;
}

export interface TriageUser {
  username: string;
  uid: string;
  gid: string;
  shell: string;
  home: string;
  isPrivileged: boolean;
  hasPassword: boolean;
  groups: string[];
}

export interface TriageLogin {
  timestamp: string;
  user: string;
  sourceIp: string;
  status: 'success' | 'failed';
  method: string;
  detail: string;
}

export interface TriageCommand {
  timestamp: string;
  user: string;
  shell: string;
  command: string;
}

export interface TriageSuspiciousFile {
  path: string;
  size: number;
  mode: string;
  owner: string;
  modifiedAt: string;
  reason: string;
}

export interface TriageEvent {
  timestamp: string;
  source: string;
  eventId: string;
  level: 'critical' | 'warning' | 'info';
  user: string;
  sourceIp: string;
  summary: string;
  detail: string;
}

export interface HostTriageSnapshot {
  id: string;
  schemaVersion: string;
  kind: 'host_triage';
  metadata: HostMetadata;
  hardware?: HostHardwareInfo;
  networkConfig?: HostNetworkConfig;
  disks?: HostDiskInfo[];
  securityControls?: HostSecurityControl[];
  processes: TriageProcess[];
  connections: TriageConnection[];
  persistence: TriagePersistence[];
  users: TriageUser[];
  logins: TriageLogin[];
  commands: TriageCommand[];
  suspiciousFiles: TriageSuspiciousFile[];
  events: TriageEvent[];
}

export type HostSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface HostFinding {
  id: string;
  ruleId: string;
  hostId: string;
  hostname: string;
  severity: HostSeverity;
  category: 'process' | 'network' | 'persistence' | 'account' | 'event' | 'file' | 'command';
  title: string;
  evidence: string;
  remediation: string;
  pid?: number;
  remoteIp?: string;
  timestamp?: string;
}

export interface TimelineEntry {
  id: string;
  timestamp: string;
  tsMs: number;
  hostId: string;
  hostname: string;
  kind: 'process' | 'login' | 'command' | 'event' | 'file' | 'persistence';
  severity: HostSeverity | 'info';
  title: string;
  detail: string;
  actor: string;
  sourceIp?: string;
}

export interface StackingItem {
  key: string;
  category: 'process' | 'persistence' | 'outbound' | 'listener' | 'user';
  label: string;
  detail: string;
  hosts: string[];
  hostCount: number;
  totalHosts: number;
  isRare: boolean;
  suspicious: boolean;
}

export type MitreTactic =
  | '初始访问'
  | '命令执行'
  | '持久化驻留'
  | '权限提升'
  | '防御规避'
  | '凭证窃取'
  | '内网横向'
  | '命令控制 (C2)'
  | '数据外泄';

export interface StoryboardItem {
  id: string;
  pinnedAt: string;
  eventTime: string;
  sourceModule: 'AD' | 'HOST' | 'ARTIFACT' | 'MANUAL';
  sourceHostOrDomain: string;
  tactic: MitreTactic;
  severity: HostSeverity;
  title: string;
  evidence: string;
  note: string;
}

export type WorkspaceModule = 'text' | 'file' | 'pcap' | 'host' | 'ad';
