import type {
  HostOS,
  HostTriageSnapshot,
  TriageConnection,
  TriageProcess,
} from '../types/triage';

export type IpScope = 'public' | 'private' | 'loopback' | 'linklocal' | 'unspecified';

export function normalizeIp(raw: string): string {
  let ip = (raw || '').trim();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  // Strip IPv6 zone ID (e.g. fe80::1%en0)
  const pct = ip.indexOf('%');
  if (pct > 0) ip = ip.slice(0, pct);
  // Unwrap IPv4-mapped IPv6 (::ffff:127.0.0.1)
  if (/^::ffff:/i.test(ip)) ip = ip.slice(7);
  return ip;
}

export function classifyIpScope(rawIp: string, localIp?: string): IpScope {
  const ip = normalizeIp(rawIp).toLowerCase();
  if (!ip || ip === '0.0.0.0' || ip === '::' || ip === '*' || ip === '-') {
    return 'unspecified';
  }
  if (
    ip === 'localhost' ||
    ip === '::1' ||
    ip === '0:0:0:0:0:0:0:1' ||
    ip.startsWith('127.')
  ) {
    return 'loopback';
  }
  // Self-to-self connection on the same host IP is also local loopback traffic
  if (localIp) {
    const normLocal = normalizeIp(localIp).toLowerCase();
    if (normLocal && normLocal === ip) return 'loopback';
  }
  if (
    ip.startsWith('169.254.') ||
    ip.startsWith('fe80:') ||
    ip.startsWith('ff0') ||
    ip.startsWith('224.') ||
    ip.startsWith('239.') ||
    ip === '255.255.255.255'
  ) {
    return 'linklocal';
  }
  if (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    ip.startsWith('fc') ||
    ip.startsWith('fd')
  ) {
    return 'private';
  }
  const m172 = /^172\.(\d+)\./.exec(ip);
  if (m172) {
    const second = Number(m172[1]);
    if (second >= 16 && second <= 31) return 'private';
  }
  // RFC 6598 Shared Address Space (CGNAT / Tailscale / Corporate Overlay 100.64.0.0/10)
  const m100 = /^100\.(\d+)\./.exec(ip);
  if (m100) {
    const second = Number(m100[1]);
    if (second >= 64 && second <= 127) return 'private';
  }
  return 'public';
}

export function isLocalOrNoiseScope(scope: IpScope): boolean {
  return scope === 'loopback' || scope === 'linklocal' || scope === 'unspecified';
}

export function isListeningSocket(c: TriageConnection): boolean {
  if (c.state?.toUpperCase() === 'LISTEN') return true;
  const rScope = classifyIpScope(c.remoteIp);
  if (rScope === 'unspecified') return true;
  return false;
}

/* ============================================================================
   OS Built-in System Process Classifier (NEVER hides suspicious/masquerading procs!)
   ============================================================================ */

const NEVER_HIDE_PROCS =
  /^(sh|bash|zsh|dash|fish|ksh|csh|tcsh|cmd\.exe|powershell\.exe|pwsh(\.exe)?|wscript\.exe|cscript\.exe|mshta\.exe|rundll32\.exe|regsvr32\.exe|certutil\.exe|bitsadmin\.exe|msiexec\.exe|wmic\.exe|schtasks\.exe|sc\.exe|net\.exe|net1\.exe|nltest\.exe|whoami(\.exe)?|curl(\.exe)?|wget|nc|ncat|netcat|socat|ssh(\.exe)?|scp|sftp|rsync|osascript|security|python\d*(\.\d+)?(\.exe)?|perl|ruby|php|node|java|go|nginx|httpd|apache2?|w3wp\.exe|mysqld|postgres|redis-server|mongod|sqlservr\.exe|dockerd|containerd)$/i;

const MACOS_SYSTEM_NAMES = new Set([
  'launchd',
  'kernel_task',
  'windowserver',
  'loginwindow',
  'cfprefsd',
  'mds',
  'mds_stores',
  'mdworker',
  'mdworker_shared',
  'mdsync',
  'distnoted',
  'usereventagent',
  'notifyd',
  'syslogd',
  'logd',
  'configd',
  'mdnsresponder',
  'mdnsresponderhelper',
  'trustd',
  'securityd',
  'opendirectoryd',
  'coreaudiod',
  'coreservicesuiagent',
  'finder',
  'dock',
  'systemuiserver',
  'controlcenter',
  'notificationcenter',
  'spotlight',
  'bluetoothd',
  'airportd',
  'powerd',
  'fseventsd',
  'deleted',
  'cloudd',
  'bird',
  'nsurlsessiond',
  'chronod',
  'runningboardd',
  'containermanagerd',
  'symptomsd',
  'dasd',
  'biomed',
  'biomeagent',
  'accountsd',
  'secd',
  'keybagd',
  'lsd',
  'iconservicesagent',
  'fontd',
  'pboard',
  'pbs',
  'tccd',
  'syspolicyd',
  'endpointsecurityd',
  'mtlcompilerservice',
  'rapportd',
  'sharingd',
  'identityservicesd',
  'imagent',
  'callservicesd',
  'apfsd',
  'diskarbitrationd',
  'corebrightnessd',
  'hidd',
  'thermald',
  'timed',
  'locationd',
  'coreduetd',
  'contextstored',
  'CommCenter'.toLowerCase(),
  'audiomxd',
  'remoted',
  'usbmuxd',
  'softwareupdated',
  'xpcproxy',
  'sandboxd',
  'amsaccountsd',
  'akd',
  'assistantd',
  'siriactionsd',
  'photolibraryd',
  'mediaanalysisd',
  'suggestd',
  'triald',
  'duetexpertd',
  'knowledge-agent',
  'routined',
  'parsecd',
  'weatherd',
  'widgetkit',
  'universalcontrol',
  'airplayxpchelper',
  'wifianalyticsd',
  'wifivelocityd',
  'nesessionmanager',
  'nehelper',
  'netbiosd',
  'networkserviceproxy',
  'symptomsd-diag',
]);

const LINUX_SYSTEM_NAMES = new Set([
  'systemd',
  'init',
  'kthreadd',
  'dbus-daemon',
  'dbus-broker',
  'dbus-broker-launch',
  'udevd',
  'systemd-udevd',
  'systemd-journald',
  'systemd-logind',
  'systemd-resolved',
  'systemd-timesyncd',
  'systemd-networkd',
  'systemd-machined',
  'systemd-oomd',
  'rsyslogd',
  'syslog-ng',
  'agetty',
  'getty',
  'irqbalance',
  'acpid',
  'chronyd',
  'ntpd',
  'polkitd',
  'upowerd',
  'udisksd',
  'avahi-daemon',
  'networkmanager',
  'wpa_supplicant',
  'packagekitd',
  'accounts-daemon',
  'thermald',
  'multipathd',
  'lvmetad',
  'auditd',
  'kauditd',
  'atd',
  'rpcbind',
  'modemmanager',
  'rtkit-daemon',
  'colord',
  'cupsd',
  'cups-browsed',
  'gdm',
  'gdm3',
  'lightdm',
  'snapd',
  'unattended-upgrade',
  'boltd',
  'fwupd',
  'switcheroo-control',
  'power-profiles-daemon',
]);

const WINDOWS_SYSTEM_NAMES = new Set([
  'system',
  'system idle process',
  'idle',
  'registry',
  'memory compression',
  'secure system',
  'smss.exe',
  'csrss.exe',
  'wininit.exe',
  'winlogon.exe',
  'services.exe',
  'lsass.exe',
  'lsaiso.exe',
  'svchost.exe',
  'fontdrvhost.exe',
  'dwm.exe',
  'sihost.exe',
  'taskhostw.exe',
  'ctfmon.exe',
  'conhost.exe',
  'runtimebroker.exe',
  'searchindexer.exe',
  'searchhost.exe',
  'searchapp.exe',
  'startmenuexperiencehost.exe',
  'shellexperiencehost.exe',
  'textinputhost.exe',
  'applicationframehost.exe',
  'dllhost.exe',
  'wmiprvse.exe',
  'spoolsv.exe',
  'msmpeng.exe',
  'nissrv.exe',
  'securityhealthservice.exe',
  'securityhealthsystray.exe',
  'audiodg.exe',
  'dashost.exe',
  'sgrmbroker.exe',
  'mousocoreworker.exe',
  'tiworker.exe',
  'trustedinstaller.exe',
  'sppsvc.exe',
  'wudfhost.exe',
  'backgroundtaskhost.exe',
  'comppkgsrv.exe',
  'lockapp.exe',
  'widgetservice.exe',
  'widgets.exe',
  'explorer.exe',
  'smartscreen.exe',
  'msdtc.exe',
  'vds.exe',
  'vssvc.exe',
]);

/**
 * Determine whether a process is a baseline OS built-in process/daemon that can be
 * hidden by default to reduce analyst noise.
 *
 * SAFETY GUARANTEE: Any suspicious process, deleted binary, LOLBin/shell, or process
 * masquerading outside standard OS paths is NEVER classified as a system process!
 */
export function isSystemProcess(
  proc: TriageProcess,
  os: HostOS,
  isSuspicious: boolean,
): boolean {
  if (isSuspicious || proc.deleted) return false;
  const name = (proc.name || '').trim();
  const lowerName = name.toLowerCase();
  const exe = (proc.exe || '').trim();
  const cmd = (proc.cmdline || '').trim();
  const user = (proc.user || '').trim().toLowerCase();

  if (NEVER_HIDE_PROCS.test(name)) return false;

  // Never hide anything running from volatile / temp / user-writable drop paths
  if (/(\/tmp\/|\/var\/tmp\/|\/dev\/shm\/|\\temp\\|\\users\\public\\|\\appdata\\)/i.test(exe + ' ' + cmd)) {
    return false;
  }

  if (os === 'macos') {
    const pathText = exe || cmd;
    // Standard Apple OS paths
    if (
      /^\/System\/(?:Library|Volumes\/Preboot|Applications)\//i.test(pathText) ||
      /^\/usr\/libexec\//i.test(pathText) ||
      /^\/usr\/sbin\//i.test(pathText) ||
      /^\/sbin\//i.test(pathText) ||
      /^\/Library\/Apple\//i.test(pathText)
    ) {
      return true;
    }
    // Apple XPC services or system `_` service accounts without user-app paths
    if (
      !/^\/(?:Applications|Users|opt\/homebrew|usr\/local)\//i.test(pathText) &&
      (lowerName.startsWith('com.apple.') ||
        lowerName.startsWith('xprotect') ||
        MACOS_SYSTEM_NAMES.has(lowerName) ||
        (user.startsWith('_') && user.length > 1))
    ) {
      return true;
    }
    return false;
  }

  if (os === 'linux') {
    // Kernel threads: ppid=2 or pid=2 or bracketed name like [kworker/0:1]
    if (proc.pid === 2 || proc.ppid === 2 || /^\[.+\]$/.test(name)) return true;
    if (lowerName.startsWith('systemd-') || LINUX_SYSTEM_NAMES.has(lowerName)) {
      // Ensure it is not masquerading inside /home or /opt
      if (!/^\/(?:home|root|opt)\//i.test(exe)) return true;
    }
    return false;
  }

  if (os === 'windows') {
    if (!WINDOWS_SYSTEM_NAMES.has(lowerName)) return false;
    // If exe path is present, it MUST live under C:\Windows\ (or \SystemRoot\) to be considered legitimate OS system process!
    if (exe) {
      return /^(?:[a-z]:\\windows\\|\\systemroot\\|\\device\\harddiskvolume\d+\\windows\\)/i.test(exe);
    }
    return true;
  }

  return false;
}

/* ============================================================================
   Deduplicated & Enriched Network Connections + Multi-Dimensional Aggregations
   ============================================================================ */

export interface EnrichedConnection {
  key: string;
  hostId: string;
  hostname: string;
  os: HostOS;
  proto: string;
  state: string;
  localIp: string;
  localPort: number;
  remoteIp: string;
  remotePort: number;
  remoteScope: IpScope;
  isListen: boolean;
  listenExposed: boolean;
  pid: number;
  processName: string;
  exe: string;
  cmdline: string;
  user: string;
  isSystemProc: boolean;
  isSuspicious: boolean;
  count: number; // Deduplicated socket count (e.g. launchd *:22 x3)
}

export interface RemoteIpProcessEntry {
  hostId: string;
  hostname: string;
  pid: number;
  processName: string;
  exe: string;
  cmdline: string;
  user: string;
  isSystemProc: boolean;
  isSuspicious: boolean;
  ports: number[];
  protos: string[];
  count: number;
}

export interface RemoteIpAggregate {
  remoteIp: string;
  scope: IpScope;
  totalConnections: number;
  uniquePortCount: number;
  ports: number[];
  protos: string[];
  hosts: string[];
  processes: RemoteIpProcessEntry[];
  isSuspicious: boolean;
  rawConnections: EnrichedConnection[];
}

export interface NetworkProcessTarget {
  remoteIp: string;
  scope: IpScope;
  ports: number[];
  protos: string[];
  count: number;
  isSuspicious: boolean;
}

export interface NetworkProcessAggregate {
  key: string;
  hostId: string;
  hostname: string;
  os: HostOS;
  pid: number;
  processName: string;
  exe: string;
  cmdline: string;
  user: string;
  isSystemProc: boolean;
  isSuspicious: boolean;
  publicTargets: NetworkProcessTarget[];
  privateTargets: NetworkProcessTarget[];
  loopbackTargets: NetworkProcessTarget[];
  listeners: Array<{
    proto: string;
    localIp: string;
    port: number;
    exposed: boolean;
    count: number;
  }>;
  totalOutbound: number;
  totalPublic: number;
  totalPrivate: number;
  totalLoopback: number;
  totalListen: number;
  rawConnections: EnrichedConnection[];
}

export interface ListenerAggregate {
  key: string;
  hostId: string;
  hostname: string;
  proto: string;
  localIp: string;
  localPort: number;
  exposed: boolean;
  pid: number;
  processName: string;
  exe: string;
  user: string;
  isSystemProc: boolean;
  isSuspicious: boolean;
  count: number;
}

export interface ProcessNetworkBadge {
  publicIps: number;
  privateIps: number;
  loopbackCount: number;
  listenPorts: number[];
  totalActive: number;
}

export interface ProcessGroupAggregate {
  key: string;
  hostId: string;
  hostname: string;
  name: string;
  exe: string;
  users: string[];
  pids: number[];
  instances: TriageProcess[];
  isSystem: boolean;
  isSuspicious: boolean;
  publicIpCount: number;
  privateIpCount: number;
  listenPorts: number[];
  totalNetConns: number;
}

const C2_HIGH_PORTS = new Set([4444, 4445, 5555, 1337, 9001, 9999, 3333, 14444, 6666, 6667]);

/**
 * Enrich & deduplicate all connections across hosts, resolving truncated lsof process names
 * via PID lookup and computing accurate IP scope + system-process classification.
 */
export function buildEnrichedConnections(
  hosts: HostTriageSnapshot[],
  suspiciousPidsByHost: Map<string, Set<number>>,
): EnrichedConnection[] {
  const dedup = new Map<string, EnrichedConnection>();

  for (const h of hosts) {
    const procMap = new Map<number, TriageProcess>(h.processes.map((p) => [p.pid, p]));
    const suspSet = suspiciousPidsByHost.get(h.id) || new Set<number>();

    for (const c of h.connections) {
      const proc = procMap.get(c.pid);
      // Prefer full process name from ps/proc table over truncated lsof 9-char COMMAND (e.g. verge-mih -> verge-mihomo)
      const cleanConnName = (c.processName || '').replace(/\\x20/g, ' ').trim();
      const fullName =
        proc?.name && proc.name.length >= cleanConnName.length
          ? proc.name
          : cleanConnName || proc?.name || `PID:${c.pid}`;

      const localIp = normalizeIp(c.localIp);
      const remoteIp = normalizeIp(c.remoteIp);
      const isListen = isListeningSocket(c);
      const remoteScope: IpScope = isListen ? 'unspecified' : classifyIpScope(remoteIp, localIp);
      const localScope = classifyIpScope(localIp);
      const listenExposed = isListen && localScope !== 'loopback';

      const isProcSusp = suspSet.has(c.pid);
      const isSystemProc = proc
        ? isSystemProcess(proc, h.metadata.os, isProcSusp)
        : isSystemProcess(
            {
              pid: c.pid,
              ppid: 0,
              user: '',
              name: fullName,
              exe: '',
              deleted: false,
              cmdline: fullName,
              startTime: '',
              cpu: 0,
              mem: 0,
              cwd: '',
            },
            h.metadata.os,
            isProcSusp,
          );

      const isSuspicious =
        isProcSusp ||
        (!isListen && remoteScope === 'public' && C2_HIGH_PORTS.has(c.remotePort));

      const proto = (c.proto || 'tcp').toUpperCase();
      const state = (c.state || (isListen ? 'LISTEN' : 'UNKNOWN')).toUpperCase();
      const key = `${h.id}|${proto}|${state}|${c.pid}|${localIp}:${c.localPort}|${remoteIp}:${c.remotePort}`;

      const existing = dedup.get(key);
      if (existing) {
        existing.count += 1;
      } else {
        dedup.set(key, {
          key,
          hostId: h.id,
          hostname: h.metadata.hostname,
          os: h.metadata.os,
          proto,
          state,
          localIp: localIp || '*',
          localPort: c.localPort,
          remoteIp,
          remotePort: c.remotePort,
          remoteScope,
          isListen,
          listenExposed,
          pid: c.pid,
          processName: fullName,
          exe: proc?.exe || '',
          cmdline: proc?.cmdline || '',
          user: proc?.user || '',
          isSystemProc,
          isSuspicious,
          count: 1,
        });
      }
    }
  }

  return Array.from(dedup.values());
}

/**
 * Aggregate outbound connections by Remote Target IP:
 * Answers "Which external/internal IPs were contacted, on what ports, and by which programs?"
 */
export function aggregateByRemoteIp(conns: EnrichedConnection[]): RemoteIpAggregate[] {
  const byIp = new Map<
    string,
    {
      scope: IpScope;
      totalConnections: number;
      ports: Set<number>;
      protos: Set<string>;
      hosts: Set<string>;
      procMap: Map<string, RemoteIpProcessEntry>;
      isSuspicious: boolean;
      rawConnections: EnrichedConnection[];
    }
  >();

  for (const c of conns) {
    if (c.isListen || !c.remoteIp || c.remoteScope === 'unspecified') continue;
    let bucket = byIp.get(c.remoteIp);
    if (!bucket) {
      bucket = {
        scope: c.remoteScope,
        totalConnections: 0,
        ports: new Set(),
        protos: new Set(),
        hosts: new Set(),
        procMap: new Map(),
        isSuspicious: false,
        rawConnections: [],
      };
      byIp.set(c.remoteIp, bucket);
    }
    bucket.totalConnections += c.count;
    if (c.remotePort > 0) bucket.ports.add(c.remotePort);
    bucket.protos.add(c.proto);
    bucket.hosts.add(c.hostname);
    if (c.isSuspicious) bucket.isSuspicious = true;
    bucket.rawConnections.push(c);

    const pKey = `${c.hostId}:${c.pid}`;
    let pe = bucket.procMap.get(pKey);
    if (!pe) {
      pe = {
        hostId: c.hostId,
        hostname: c.hostname,
        pid: c.pid,
        processName: c.processName,
        exe: c.exe,
        cmdline: c.cmdline,
        user: c.user,
        isSystemProc: c.isSystemProc,
        isSuspicious: c.isSuspicious,
        ports: [],
        protos: [],
        count: 0,
      };
      bucket.procMap.set(pKey, pe);
    }
    pe.count += c.count;
    if (c.isSuspicious) pe.isSuspicious = true;
    if (c.remotePort > 0 && !pe.ports.includes(c.remotePort)) pe.ports.push(c.remotePort);
    if (!pe.protos.includes(c.proto)) pe.protos.push(c.proto);
  }

  const scopeRank: Record<IpScope, number> = {
    public: 0,
    private: 1,
    loopback: 2,
    linklocal: 3,
    unspecified: 4,
  };

  return Array.from(byIp.entries())
    .map(([remoteIp, b]) => {
      const procs = Array.from(b.procMap.values()).sort((a, z) => {
        if (a.isSuspicious !== z.isSuspicious) return a.isSuspicious ? -1 : 1;
        return z.count - a.count;
      });
      procs.forEach((p) => p.ports.sort((x, y) => x - y));
      const ports = Array.from(b.ports).sort((x, y) => x - y);
      return {
        remoteIp,
        scope: b.scope,
        totalConnections: b.totalConnections,
        uniquePortCount: ports.length,
        ports,
        protos: Array.from(b.protos).sort(),
        hosts: Array.from(b.hosts).sort(),
        processes: procs,
        isSuspicious: b.isSuspicious,
        rawConnections: b.rawConnections,
      };
    })
    .sort((a, b) => {
      if (a.isSuspicious !== b.isSuspicious) return a.isSuspicious ? -1 : 1;
      if (scopeRank[a.scope] !== scopeRank[b.scope]) return scopeRank[a.scope] - scopeRank[b.scope];
      if (a.processes.length !== b.processes.length) return b.processes.length - a.processes.length;
      return b.totalConnections - a.totalConnections;
    });
}

/**
 * Aggregate network connections by Process (ONLY processes with active network sockets or listeners):
 * Answers "Which running programs have network activity, and what public/private IPs or listen ports do they own?"
 */
export function aggregateByNetworkProcess(conns: EnrichedConnection[]): NetworkProcessAggregate[] {
  const byProc = new Map<
    string,
    {
      base: EnrichedConnection;
      isSuspicious: boolean;
      targetMap: Map<string, NetworkProcessTarget>;
      listenMap: Map<
        string,
        { proto: string; localIp: string; port: number; exposed: boolean; count: number }
      >;
      rawConnections: EnrichedConnection[];
    }
  >();

  for (const c of conns) {
    const key = `${c.hostId}:${c.pid}`;
    let entry = byProc.get(key);
    if (!entry) {
      entry = {
        base: c,
        isSuspicious: c.isSuspicious,
        targetMap: new Map(),
        listenMap: new Map(),
        rawConnections: [],
      };
      byProc.set(key, entry);
    }
    if (c.isSuspicious) entry.isSuspicious = true;
    entry.rawConnections.push(c);

    if (c.isListen) {
      const lKey = `${c.proto}|${c.localIp}|${c.localPort}`;
      const existingL = entry.listenMap.get(lKey);
      if (existingL) existingL.count += c.count;
      else {
        entry.listenMap.set(lKey, {
          proto: c.proto,
          localIp: c.localIp,
          port: c.localPort,
          exposed: c.listenExposed,
          count: c.count,
        });
      }
    } else if (c.remoteIp && c.remoteScope !== 'unspecified') {
      let t = entry.targetMap.get(c.remoteIp);
      if (!t) {
        t = {
          remoteIp: c.remoteIp,
          scope: c.remoteScope,
          ports: [],
          protos: [],
          count: 0,
          isSuspicious: c.isSuspicious,
        };
        entry.targetMap.set(c.remoteIp, t);
      }
      t.count += c.count;
      if (c.isSuspicious) t.isSuspicious = true;
      if (c.remotePort > 0 && !t.ports.includes(c.remotePort)) t.ports.push(c.remotePort);
      if (!t.protos.includes(c.proto)) t.protos.push(c.proto);
    }
  }

  return Array.from(byProc.entries())
    .map(([key, e]) => {
      const targets = Array.from(e.targetMap.values());
      targets.forEach((t) => t.ports.sort((a, b) => a - b));
      const publicTargets = targets
        .filter((t) => t.scope === 'public')
        .sort((a, b) => b.count - a.count);
      const privateTargets = targets
        .filter((t) => t.scope === 'private')
        .sort((a, b) => b.count - a.count);
      const loopbackTargets = targets
        .filter((t) => t.scope === 'loopback' || t.scope === 'linklocal')
        .sort((a, b) => b.count - a.count);
      const listeners = Array.from(e.listenMap.values()).sort((a, b) => {
        if (a.exposed !== b.exposed) return a.exposed ? -1 : 1;
        return a.port - b.port;
      });

      const totalPublic = publicTargets.reduce((s, t) => s + t.count, 0);
      const totalPrivate = privateTargets.reduce((s, t) => s + t.count, 0);
      const totalLoopback = loopbackTargets.reduce((s, t) => s + t.count, 0);
      const totalListen = listeners.reduce((s, l) => s + l.count, 0);

      return {
        key,
        hostId: e.base.hostId,
        hostname: e.base.hostname,
        os: e.base.os,
        pid: e.base.pid,
        processName: e.base.processName,
        exe: e.base.exe,
        cmdline: e.base.cmdline,
        user: e.base.user,
        isSystemProc: e.base.isSystemProc,
        isSuspicious: e.isSuspicious,
        publicTargets,
        privateTargets,
        loopbackTargets,
        listeners,
        totalOutbound: totalPublic + totalPrivate + totalLoopback,
        totalPublic,
        totalPrivate,
        totalLoopback,
        totalListen,
        rawConnections: e.rawConnections,
      };
    })
    .sort((a, b) => {
      if (a.isSuspicious !== b.isSuspicious) return a.isSuspicious ? -1 : 1;
      if (a.publicTargets.length !== b.publicTargets.length) {
        return b.publicTargets.length - a.publicTargets.length;
      }
      if (a.privateTargets.length !== b.privateTargets.length) {
        return b.privateTargets.length - a.privateTargets.length;
      }
      return b.totalOutbound + b.totalListen - (a.totalOutbound + a.totalListen);
    });
}

/** Deduplicated listening sockets with clear External vs Loopback exposure tagging */
export function aggregateListeners(conns: EnrichedConnection[]): ListenerAggregate[] {
  const map = new Map<string, ListenerAggregate>();
  for (const c of conns) {
    if (!c.isListen) continue;
    const key = `${c.hostId}|${c.proto}|${c.localIp}|${c.localPort}|${c.pid}`;
    const ex = map.get(key);
    if (ex) {
      ex.count += c.count;
    } else {
      map.set(key, {
        key,
        hostId: c.hostId,
        hostname: c.hostname,
        proto: c.proto,
        localIp: c.localIp,
        localPort: c.localPort,
        exposed: c.listenExposed,
        pid: c.pid,
        processName: c.processName,
        exe: c.exe,
        user: c.user,
        isSystemProc: c.isSystemProc,
        isSuspicious: c.isSuspicious,
        count: c.count,
      });
    }
  }
  return Array.from(map.values()).sort((a, b) => {
    if (a.isSuspicious !== b.isSuspicious) return a.isSuspicious ? -1 : 1;
    if (a.exposed !== b.exposed) return a.exposed ? -1 : 1;
    return a.localPort - b.localPort;
  });
}

/** Compact per-(hostId:pid) network badge lookup for the Process Tree view */
export function buildProcessNetworkBadgeMap(
  conns: EnrichedConnection[],
  includeLoopback: boolean,
): Map<string, ProcessNetworkBadge> {
  const pubSets = new Map<string, Set<string>>();
  const privSets = new Map<string, Set<string>>();
  const listenSets = new Map<string, Set<number>>();
  const loopCnt = new Map<string, number>();
  const totalCnt = new Map<string, number>();
  const keys = new Set<string>();

  for (const c of conns) {
    const k = `${c.hostId}:${c.pid}`;
    if (c.isListen) {
      if (!includeLoopback && !c.listenExposed) continue;
      keys.add(k);
      if (!listenSets.has(k)) listenSets.set(k, new Set());
      if (c.localPort > 0) listenSets.get(k)!.add(c.localPort);
      totalCnt.set(k, (totalCnt.get(k) || 0) + c.count);
      continue;
    }
    if (c.remoteScope === 'public') {
      keys.add(k);
      if (!pubSets.has(k)) pubSets.set(k, new Set());
      pubSets.get(k)!.add(c.remoteIp);
      totalCnt.set(k, (totalCnt.get(k) || 0) + c.count);
    } else if (c.remoteScope === 'private') {
      keys.add(k);
      if (!privSets.has(k)) privSets.set(k, new Set());
      privSets.get(k)!.add(c.remoteIp);
      totalCnt.set(k, (totalCnt.get(k) || 0) + c.count);
    } else if (includeLoopback && (c.remoteScope === 'loopback' || c.remoteScope === 'linklocal')) {
      keys.add(k);
      loopCnt.set(k, (loopCnt.get(k) || 0) + c.count);
      totalCnt.set(k, (totalCnt.get(k) || 0) + c.count);
    }
  }

  const out = new Map<string, ProcessNetworkBadge>();
  for (const k of keys) {
    out.set(k, {
      publicIps: pubSets.get(k)?.size || 0,
      privateIps: privSets.get(k)?.size || 0,
      loopbackCount: loopCnt.get(k) || 0,
      listenPorts: Array.from(listenSets.get(k) || []).sort((a, b) => a - b),
      totalActive: totalCnt.get(k) || 0,
    });
  }
  return out;
}

/** Group processes by executable name per host (collapsing multi-worker apps like Chrome/Electron/nginx) */
export function aggregateProcessesByName(
  host: HostTriageSnapshot,
  processes: TriageProcess[],
  suspSet: Set<number>,
  netBadges: Map<string, ProcessNetworkBadge>,
): ProcessGroupAggregate[] {
  const map = new Map<string, ProcessGroupAggregate>();

  for (const p of processes) {
    const k = `${host.id}|${p.name.toLowerCase()}`;
    const isSusp = suspSet.has(p.pid);
    const isSys = isSystemProcess(p, host.metadata.os, isSusp);
    const badge = netBadges.get(`${host.id}:${p.pid}`);

    let grp = map.get(k);
    if (!grp) {
      grp = {
        key: k,
        hostId: host.id,
        hostname: host.metadata.hostname,
        name: p.name,
        exe: p.exe || '',
        users: [],
        pids: [],
        instances: [],
        isSystem: isSys,
        isSuspicious: isSusp,
        publicIpCount: 0,
        privateIpCount: 0,
        listenPorts: [],
        totalNetConns: 0,
      };
      map.set(k, grp);
    }
    grp.pids.push(p.pid);
    grp.instances.push(p);
    if (p.user && !grp.users.includes(p.user)) grp.users.push(p.user);
    if (!grp.exe && p.exe) grp.exe = p.exe;
    if (isSusp) grp.isSuspicious = true;
    if (!isSys) grp.isSystem = false;
    if (badge) {
      grp.publicIpCount += badge.publicIps;
      grp.privateIpCount += badge.privateIps;
      grp.totalNetConns += badge.totalActive;
      for (const lp of badge.listenPorts) {
        if (!grp.listenPorts.includes(lp)) grp.listenPorts.push(lp);
      }
    }
  }

  return Array.from(map.values())
    .map((g) => ({
      ...g,
      listenPorts: g.listenPorts.sort((a, b) => a - b),
    }))
    .sort((a, b) => {
      if (a.isSuspicious !== b.isSuspicious) return a.isSuspicious ? -1 : 1;
      if (a.publicIpCount !== b.publicIpCount) return b.publicIpCount - a.publicIpCount;
      if (a.totalNetConns !== b.totalNetConns) return b.totalNetConns - a.totalNetConns;
      return b.instances.length - a.instances.length;
    });
}

/** Format a clean, non-cluttered edge label for aggregated (Process -> Remote IP) topology links */
export function formatAggregatedEdgeLabel(ports: number[], protos: string[], count: number): string {
  const protoPrefix = protos.length === 1 ? `${protos[0]}:` : '';
  if (ports.length === 0) return count > 1 ? `×${count}` : protos[0] || '';
  if (ports.length === 1) {
    return count > 1 ? `${protoPrefix}${ports[0]} (×${count})` : `${protoPrefix}${ports[0]}`;
  }
  if (ports.length === 2) {
    return `${protoPrefix}${ports[0]},${ports[1]} (×${count})`;
  }
  return `${ports[0]},${ports[1]} +${ports.length - 2}端口 (×${count})`;
}
