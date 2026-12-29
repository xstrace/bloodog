import { describe, expect, it } from 'vitest';
import type { HostTriageSnapshot } from '../../types/triage';
import {
  aggregateByNetworkProcess,
  aggregateByRemoteIp,
  aggregateListeners,
  aggregateProcessesByName,
  buildEnrichedConnections,
  buildProcessNetworkBadgeMap,
  classifyIpScope,
  formatAggregatedEdgeLabel,
  isSystemProcess,
} from '../hostAnalytics';

function createRealMacBookFixture(): HostTriageSnapshot {
  const loopbackSockets = Array.from({ length: 30 }, (_, i) => ({
    proto: 'tcp',
    state: 'ESTABLISHED',
    localIp: '127.0.0.1',
    localPort: 50000 + i,
    remoteIp: '127.0.0.1',
    remotePort: 49600 + i,
    pid: 39438,
    processName: 'verge-mih', // truncated lsof 9-char command!
  }));

  return {
    id: 'mac_bigbook',
    schemaVersion: '1.0',
    kind: 'host_triage',
    metadata: {
      tool: 'bloodog-triage-macos',
      collectedAt: '2026-12-29T13:00:00Z',
      os: 'macos',
      osVersion: 'macOS 15.2',
      kernel: '24.2.0',
      hostname: 'bigbook',
      domain: '',
      ips: ['100.116.192.82'],
      currentUser: 'alice',
      isElevated: true,
      uptime: '3 days',
      timezone: 'CST',
      warnings: [],
    },
    processes: [
      {
        pid: 1,
        ppid: 0,
        user: 'root',
        name: 'launchd',
        exe: '/sbin/launchd',
        deleted: false,
        cmdline: '/sbin/launchd',
        startTime: '',
        cpu: 0.1,
        mem: 0.2,
        cwd: '/',
      },
      {
        pid: 140,
        ppid: 1,
        user: '_windowserver',
        name: 'WindowServer',
        exe: '/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer',
        deleted: false,
        cmdline: '/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer -daemon',
        startTime: '',
        cpu: 4.5,
        mem: 2.1,
        cwd: '/',
      },
      {
        pid: 220,
        ppid: 1,
        user: '_mdnsresponder',
        name: 'mDNSResponder',
        exe: '/usr/sbin/mDNSResponder',
        deleted: false,
        cmdline: '/usr/sbin/mDNSResponder',
        startTime: '',
        cpu: 0.2,
        mem: 0.1,
        cwd: '/',
      },
      {
        pid: 39438,
        ppid: 1,
        user: 'alice',
        name: 'verge-mihomo',
        exe: '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo',
        deleted: false,
        cmdline: '/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -d /Users/alice/.config',
        startTime: '',
        cpu: 1.8,
        mem: 0.9,
        cwd: '/Users/alice',
      },
      {
        pid: 41002,
        ppid: 1,
        user: 'alice',
        name: 'Google Chrome Helper',
        exe: '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper',
        deleted: false,
        cmdline: '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper --type=renderer',
        startTime: '',
        cpu: 2.1,
        mem: 3.0,
        cwd: '/Users/alice',
      },
      {
        pid: 41003,
        ppid: 1,
        user: 'alice',
        name: 'Google Chrome Helper',
        exe: '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper',
        deleted: false,
        cmdline: '/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper --type=gpu',
        startTime: '',
        cpu: 1.0,
        mem: 1.2,
        cwd: '/Users/alice',
      },
      {
        pid: 99999,
        ppid: 1,
        user: 'alice',
        name: 'launchd',
        exe: '/tmp/launchd', // Masqueraded system name in /tmp!
        deleted: false,
        cmdline: '/tmp/launchd --beacon 198.51.100.23',
        startTime: '',
        cpu: 0.3,
        mem: 0.1,
        cwd: '/tmp',
      },
    ],
    connections: [
      // 3x duplicate launchd *:22 listeners
      { proto: 'tcp', state: 'LISTEN', localIp: '*', localPort: 22, remoteIp: '', remotePort: 0, pid: 1, processName: 'launchd' },
      { proto: 'tcp', state: 'LISTEN', localIp: '*', localPort: 22, remoteIp: '', remotePort: 0, pid: 1, processName: 'launchd' },
      { proto: 'tcp', state: 'LISTEN', localIp: '*', localPort: 22, remoteIp: '', remotePort: 0, pid: 1, processName: 'launchd' },
      // Localhost listener on verge-mihomo
      { proto: 'tcp', state: 'LISTEN', localIp: '127.0.0.1', localPort: 7897, remoteIp: '', remotePort: 0, pid: 39438, processName: 'verge-mih' },
      // 30 noisy 127.0.0.1 loopback sockets
      ...loopbackSockets,
      // Real external outbound connections (multiple sockets to same IP -> must aggregate!)
      { proto: 'tcp', state: 'ESTABLISHED', localIp: '100.116.192.82', localPort: 54001, remoteIp: '1.1.1.1', remotePort: 443, pid: 39438, processName: 'verge-mih' },
      { proto: 'tcp', state: 'ESTABLISHED', localIp: '100.116.192.82', localPort: 54002, remoteIp: '1.1.1.1', remotePort: 443, pid: 39438, processName: 'verge-mih' },
      { proto: 'tcp', state: 'ESTABLISHED', localIp: '100.116.192.82', localPort: 54003, remoteIp: '1.1.1.1', remotePort: 8443, pid: 41002, processName: 'Google\\x20Chrome' },
      // Tailscale/CGNAT internal peer
      { proto: 'tcp', state: 'ESTABLISHED', localIp: '100.116.192.82', localPort: 55100, remoteIp: '100.116.192.10', remotePort: 22, pid: 39438, processName: 'verge-mih' },
      // Suspicious masqueraded /tmp/launchd C2 connection
      { proto: 'tcp', state: 'ESTABLISHED', localIp: '100.116.192.82', localPort: 55200, remoteIp: '198.51.100.23', remotePort: 4444, pid: 99999, processName: 'launchd' },
    ],
    persistence: [],
    users: [],
    logins: [],
    commands: [],
    suspiciousFiles: [],
    events: [],
  };
}

describe('Host Analyst Process & Network Filtering + Aggregation Engine', () => {
  it('accurately classifies public, RFC1918/Tailscale private, loopback, link-local, and self-IP traffic', () => {
    expect(classifyIpScope('1.1.1.1')).toBe('public');
    expect(classifyIpScope('198.51.100.23')).toBe('public');
    expect(classifyIpScope('10.0.1.5')).toBe('private');
    expect(classifyIpScope('192.168.1.20')).toBe('private');
    expect(classifyIpScope('100.116.192.82')).toBe('private'); // RFC 6598 Tailscale/CGNAT
    expect(classifyIpScope('127.0.0.1')).toBe('loopback');
    expect(classifyIpScope('::1')).toBe('loopback');
    expect(classifyIpScope('::ffff:127.0.0.1')).toBe('loopback');
    expect(classifyIpScope('100.116.192.82', '100.116.192.82')).toBe('loopback'); // Self-to-self
    expect(classifyIpScope('fe80::1%en0')).toBe('linklocal');
    expect(classifyIpScope('*')).toBe('unspecified');
  });

  it('hides genuine macOS/Linux/Windows OS built-in daemons while NEVER hiding masqueraded or suspicious processes', () => {
    const host = createRealMacBookFixture();
    const byPid = new Map(host.processes.map((p) => [p.pid, p]));

    expect(isSystemProcess(byPid.get(1)!, 'macos', false)).toBe(true); // /sbin/launchd
    expect(isSystemProcess(byPid.get(140)!, 'macos', false)).toBe(true); // WindowServer
    expect(isSystemProcess(byPid.get(220)!, 'macos', false)).toBe(true); // mDNSResponder
    expect(isSystemProcess(byPid.get(39438)!, 'macos', false)).toBe(false); // /Applications/Clash Verge...
    // Masqueraded /tmp/launchd must NEVER be hidden even if not yet marked suspicious!
    expect(isSystemProcess(byPid.get(99999)!, 'macos', false)).toBe(false);
    // Suspicious process is NEVER hidden even if named svchost.exe under System32
    expect(
      isSystemProcess(
        {
          pid: 888,
          ppid: 4,
          user: 'SYSTEM',
          name: 'svchost.exe',
          exe: 'C:\\Windows\\System32\\svchost.exe',
          deleted: false,
          cmdline: 'svchost.exe -k evil',
          startTime: '',
          cpu: 0,
          mem: 0,
          cwd: '',
        },
        'windows',
        true,
      ),
    ).toBe(false);
    // Legitimate svchost.exe in System32 IS a system process, but fake svchost.exe in Public is NOT
    expect(
      isSystemProcess(
        {
          pid: 889,
          ppid: 4,
          user: 'SYSTEM',
          name: 'svchost.exe',
          exe: 'C:\\Windows\\System32\\svchost.exe',
          deleted: false,
          cmdline: 'svchost.exe -k netsvcs',
          startTime: '',
          cpu: 0,
          mem: 0,
          cwd: '',
        },
        'windows',
        false,
      ),
    ).toBe(true);
    expect(
      isSystemProcess(
        {
          pid: 890,
          ppid: 4,
          user: 'user',
          name: 'svchost.exe',
          exe: 'C:\\Users\\Public\\svchost.exe',
          deleted: false,
          cmdline: 'C:\\Users\\Public\\svchost.exe',
          startTime: '',
          cpu: 0,
          mem: 0,
          cwd: '',
        },
        'windows',
        false,
      ),
    ).toBe(false);
  });

  it('resolves truncated lsof names (verge-mih -> verge-mihomo), deduplicates launchd *:22, and aggregates by Remote IP & Process', () => {
    const host = createRealMacBookFixture();
    const suspMap = new Map<string, Set<number>>([[host.id, new Set([99999])]]);
    const enriched = buildEnrichedConnections([host], suspMap);

    // 3 identical launchd *:22 sockets deduplicated into 1 with count === 3
    const sshListeners = aggregateListeners(enriched).filter((l) => l.localPort === 22);
    expect(sshListeners.length).toBe(1);
    expect(sshListeners[0].count).toBe(3);
    expect(sshListeners[0].exposed).toBe(true);

    // Default analyst filter: exclude loopback & system processes
    const defaultFiltered = enriched.filter(
      (c) =>
        !c.isSystemProc &&
        (c.isListen ? c.listenExposed : c.remoteScope === 'public' || c.remoteScope === 'private'),
    );

    // All 30 127.0.0.1 loopback sockets and launchd system listeners are filtered out!
    expect(defaultFiltered.some((c) => c.remoteScope === 'loopback')).toBe(false);
    expect(defaultFiltered.some((c) => c.pid === 1)).toBe(false);

    // Aggregate by Remote IP: 198.51.100.23 (suspicious C2 first!), 1.1.1.1 (2 programs: verge-mihomo + Chrome Helper), 100.116.192.10 (private)
    const byIp = aggregateByRemoteIp(defaultFiltered);
    expect(byIp.map((a) => a.remoteIp)).toEqual(['198.51.100.23', '1.1.1.1', '100.116.192.10']);
    const cf = byIp.find((a) => a.remoteIp === '1.1.1.1')!;
    expect(cf.totalConnections).toBe(3);
    expect(cf.ports).toEqual([443, 8443]);
    expect(cf.processes.map((p) => p.processName)).toContain('verge-mihomo'); // Resolved from truncated 'verge-mih'!
    expect(cf.processes.map((p) => p.processName)).toContain('Google Chrome Helper');

    // Aggregate by Networked Process: ONLY processes with network activity!
    const byProc = aggregateByNetworkProcess(defaultFiltered);
    expect(byProc.map((p) => p.pid)).toEqual([99999, 39438, 41002]);
    const verge = byProc.find((p) => p.pid === 39438)!;
    expect(verge.processName).toBe('verge-mihomo');
    expect(verge.publicTargets.length).toBe(1);
    expect(verge.privateTargets.length).toBe(1);

    // Process grouping collapses 2 Chrome Helper PIDs into 1 group
    const badges = buildProcessNetworkBadgeMap(enriched, false);
    const nonSysProcs = host.processes.filter((p) => !isSystemProcess(p, 'macos', p.pid === 99999));
    const groups = aggregateProcessesByName(host, nonSysProcs, new Set([99999]), badges);
    const chromeGroup = groups.find((g) => g.name === 'Google Chrome Helper')!;
    expect(chromeGroup.instances.length).toBe(2);
    expect(chromeGroup.publicIpCount).toBe(1);
  });

  it('formats concise non-cluttered aggregated edge labels', () => {
    expect(formatAggregatedEdgeLabel([443], ['TCP'], 1)).toBe('TCP:443');
    expect(formatAggregatedEdgeLabel([443], ['TCP'], 14)).toBe('TCP:443 (×14)');
    expect(formatAggregatedEdgeLabel([80, 443], ['TCP'], 5)).toBe('TCP:80,443 (×5)');
    expect(formatAggregatedEdgeLabel([80, 443, 8080, 8443], ['TCP'], 20)).toBe('80,443 +2端口 (×20)');
  });
});
