import React, { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
// @ts-ignore
import dagre from 'cytoscape-dagre';
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Clock,
  Code2,
  Cpu,
  Crosshair,
  Download,
  Eye,
  EyeOff,
  FileWarning,
  Focus,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Maximize2,
  Network,
  Plus,
  Radio,
  Search,
  Server,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import type {
  HostTriageSnapshot,
  StackingItem,
  TriageProcess,
} from '../types/triage';
import { analyzeHostFleet, isPrivateIp } from '../engine/hostRules';
import {
  aggregateByNetworkProcess,
  aggregateByRemoteIp,
  aggregateListeners,
  aggregateProcessesByName,
  buildEnrichedConnections,
  buildProcessNetworkBadgeMap,
  formatAggregatedEdgeLabel,
  isSystemProcess,
  type EnrichedConnection,
  type IpScope,
} from '../engine/hostAnalytics';
import { getGraphPalette, SeverityBadge, type ThemeMode } from './uiTheme';
import { HostAssetProfilePanel } from './HostAssetProfilePanel';

let dagreInitHost = false;
if (!dagreInitHost) {
  cytoscape.use(dagre);
  dagreInitHost = true;
}

type HostTab = 'overview' | 'system' | 'processes' | 'network' | 'persistence' | 'timeline' | 'stacking';

interface HostTriageViewProps {
  hosts: HostTriageSnapshot[];
  theme: ThemeMode;
  onAddHostFiles: (files: FileList) => Promise<void>;
  onRemoveHost: (hostId: string) => void;
  onOpenCollectorGuide: () => void;
  onOpenDecoder: (text: string) => void;
  onHuntIoc: (ioc: string) => void;
}

const OS_STYLE: Record<string, { label: string; bg: string; text: string }> = {
  linux: { label: 'Linux', bg: 'var(--green-soft)', text: 'var(--green)' },
  windows: { label: 'Windows', bg: 'var(--accent-soft)', text: 'var(--accent)' },
  macos: { label: 'macOS', bg: 'var(--purple-soft)', text: 'var(--purple)' },
};

const PERSIST_LABELS: Record<string, string> = {
  cron: 'Cron 定时任务',
  systemd: 'Systemd 服务',
  service: 'Windows 服务',
  scheduled_task: '计划任务',
  registry_run: '注册表 Run',
  wmi: 'WMI 事件订阅',
  launchd: 'macOS Launchd',
  ssh_key: 'SSH 公钥',
  profile: 'Shell 启动脚本',
  preload: 'ld.so.preload',
  startup: '启动目录',
};

function formatTs(iso?: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19);
}

function getNetStylesheet(theme: ThemeMode): any[] {
  const p = getGraphPalette(theme);
  return [
    {
      selector: 'node',
      style: {
        shape: 'round-rectangle',
        width: 'label',
        height: 36,
        padding: '10px',
        'background-color': p.compoundBg,
        'border-width': 2,
        'border-color': 'data(color)',
        label: 'data(label)',
        color: p.labelColor,
        'font-size': 10.5,
        'font-weight': 600,
        'text-valign': 'center',
        'text-halign': 'center',
        'text-wrap': 'wrap',
        'font-family': '-apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif',
      },
    },
    {
      selector: 'node[kind = "external"]',
      style: {
        'background-color': theme === 'dark' ? '#3a1a1d' : '#fff0ef',
        shape: 'diamond',
        width: 100,
        height: 56,
      },
    },
    {
      selector: 'node[kind = "loopback"]',
      style: {
        'background-color': theme === 'dark' ? '#2c2c2e' : '#f2f2f7',
        shape: 'round-rectangle',
        'border-style': 'dashed',
      },
    },
    {
      selector: 'edge',
      style: {
        width: 'data(width)',
        'line-color': 'data(color)',
        'target-arrow-color': 'data(color)',
        'target-arrow-shape': 'triangle',
        'curve-style': 'bezier',
        'control-point-step-size': 28,
        label: 'data(label)',
        color: p.edgeLabelColor,
        'font-size': 9.5,
        'font-weight': 600,
        'font-family': '"SF Mono", ui-monospace, Menlo, monospace',
        'text-background-color': p.labelBg,
        'text-background-opacity': 0.94,
        'text-background-padding': '2.5px',
      },
    },
  ];
}

type NetFocusTarget =
  | { kind: 'ip'; ip: string }
  | { kind: 'proc'; key: string; label: string }
  | null;

const SCOPE_BADGE: Record<IpScope, { label: string; bg: string; fg: string }> = {
  public: { label: '公网', bg: 'var(--red-soft)', fg: 'var(--red)' },
  private: { label: '内网', bg: 'var(--orange-soft)', fg: 'var(--orange)' },
  loopback: { label: '回环', bg: 'var(--bg-subtle)', fg: 'var(--text-secondary)' },
  linklocal: { label: '链路本地', bg: 'var(--bg-subtle)', fg: 'var(--text-tertiary)' },
  unspecified: { label: '监听', bg: 'var(--accent-soft)', fg: 'var(--accent)' },
};

/**
 * Aggregated, Non-Hairball Network Communication Topology:
 * - Strictly 1 merged edge per (Process -> Remote IP) pair (summarizing ports & socket counts)
 * - Respects analyst scope/system filters & supports 1-click IP/Process subgraph focus
 * - Automatically converges Top 20 highest-priority remote targets to avoid unreadable hairballs
 */
function HostNetworkGraph({
  connections,
  hostsById,
  theme,
  focusTarget,
  showAllTargets,
  hiddenLoopbackCount,
  hiddenSystemCount,
  onToggleShowAll,
  onClearFocus,
  onSelectIp,
  onHoverProc,
  onLeaveHover,
}: {
  connections: EnrichedConnection[];
  hostsById: Map<string, HostTriageSnapshot>;
  theme: ThemeMode;
  focusTarget: NetFocusTarget;
  showAllTargets: boolean;
  hiddenLoopbackCount: number;
  hiddenSystemCount: number;
  onToggleShowAll: () => void;
  onClearFocus: () => void;
  onSelectIp: (ip: string) => void;
  onHoverProc?: (hostId: string, pid: number, rect: { top: number; bottom: number; left: number; right: number }) => void;
  onLeaveHover?: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  const { elements, totalUniqueIps, shownUniqueIps, hiddenIpCount } = useMemo(() => {
    // Filter to outbound connections matching optional focus target
    const outbound = connections.filter((c) => {
      if (c.isListen || !c.remoteIp || c.remoteScope === 'unspecified') return false;
      if (focusTarget?.kind === 'ip') return c.remoteIp === focusTarget.ip;
      if (focusTarget?.kind === 'proc') return `${c.hostId}:${c.pid}` === focusTarget.key;
      return true;
    });

    if (outbound.length === 0) {
      return { elements: [] as ElementDefinition[], totalUniqueIps: 0, shownUniqueIps: 0, hiddenIpCount: 0 };
    }

    // Prioritize Remote IPs (Suspicious -> Public -> Private -> Loopback -> Connection Count)
    // Hard safety cap (MAX_SAFE_GRAPH_IPS = 45) so Cytoscape dagre NEVER freezes even if a proxy/scanner hits 500+ IPs!
    const ipAggs = aggregateByRemoteIp(outbound);
    const MAX_DEFAULT_IPS = 20;
    const MAX_SAFE_GRAPH_IPS = 45;
    const visibleIpAggs =
      showAllTargets || focusTarget
        ? ipAggs.slice(0, MAX_SAFE_GRAPH_IPS)
        : ipAggs.slice(0, MAX_DEFAULT_IPS);
    const allowedIps = new Set(visibleIpAggs.map((a) => a.remoteIp));

    // Merge all sockets per (hostId, pid, remoteIp) into ONE single aggregated edge!
    const mergedEdges = new Map<
      string,
      {
        hostId: string;
        hostname: string;
        pid: number;
        processName: string;
        isSuspicious: boolean;
        remoteIp: string;
        scope: IpScope;
        ports: Set<number>;
        protos: Set<string>;
        count: number;
      }
    >();

    for (const c of outbound) {
      if (!allowedIps.has(c.remoteIp)) continue;
      const edgeKey = `${c.hostId}:${c.pid}->${c.remoteIp}`;
      let m = mergedEdges.get(edgeKey);
      if (!m) {
        m = {
          hostId: c.hostId,
          hostname: c.hostname,
          pid: c.pid,
          processName: c.processName,
          isSuspicious: c.isSuspicious,
          remoteIp: c.remoteIp,
          scope: c.remoteScope,
          ports: new Set(),
          protos: new Set(),
          count: 0,
        };
        mergedEdges.set(edgeKey, m);
      }
      m.count += c.count;
      if (c.isSuspicious) m.isSuspicious = true;
      if (c.remotePort > 0) m.ports.add(c.remotePort);
      m.protos.add(c.proto);
    }

    const els: ElementDefinition[] = [];
    const added = new Set<string>();
    const addNode = (id: string, data: Record<string, any>) => {
      if (added.has(id)) return;
      added.add(id);
      els.push({ group: 'nodes', data: { id, ...data } });
    };

    for (const edge of mergedEdges.values()) {
      const host = hostsById.get(edge.hostId);
      const hid = `H:${edge.hostId}`;
      addNode(hid, {
        label: `${edge.hostname}\n(${host?.metadata.ips[0] || host?.metadata.os || ''})`,
        kind: 'host',
        color: '#5856d6',
      });

      const pidKey = `P:${edge.hostId}:${edge.pid}`;
      addNode(pidKey, {
        label: `${edge.processName} (${edge.pid})`,
        kind: 'proc',
        hostId: edge.hostId,
        pid: edge.pid,
        color: edge.isSuspicious ? '#ff3b30' : '#007aff',
      });

      const e1 = `E1:${hid}:${pidKey}`;
      if (!added.has(e1)) {
        added.add(e1);
        els.push({
          group: 'edges',
          data: { id: e1, source: hid, target: pidKey, label: '', color: '#8e8e93', width: 1.6 },
        });
      }

      const isExt = edge.scope === 'public';
      const isLoop = edge.scope === 'loopback' || edge.scope === 'linklocal';
      const rid = `IP:${edge.remoteIp}`;
      const scopeTag = isExt ? '[公网]' : isLoop ? '[回环]' : '[内网]';
      addNode(rid, {
        label: `${edge.remoteIp}\n${scopeTag}`,
        kind: isExt ? 'external' : isLoop ? 'loopback' : 'internal',
        remoteIp: edge.remoteIp,
        color: isExt ? '#ff3b30' : isLoop ? '#8e8e93' : '#ff9500',
      });

      const sortedPorts = Array.from(edge.ports).sort((a, b) => a - b);
      const sortedProtos = Array.from(edge.protos).sort();
      const label = formatAggregatedEdgeLabel(sortedPorts, sortedProtos, edge.count);
      const width = Number(Math.min(4.2, 1.8 + Math.log2(edge.count + 1) * 0.65).toFixed(2));

      els.push({
        group: 'edges',
        data: {
          id: `E2:${pidKey}:${rid}`,
          source: pidKey,
          target: rid,
          label,
          width,
          color: isExt ? '#ff3b30' : isLoop ? '#8e8e93' : '#ff9500',
        },
      });
    }

    return {
      elements: els,
      totalUniqueIps: ipAggs.length,
      shownUniqueIps: visibleIpAggs.length,
      hiddenIpCount: Math.max(0, ipAggs.length - visibleIpAggs.length),
    };
  }, [connections, hostsById, focusTarget, showAllTargets]);

  useEffect(() => {
    if (!ref.current) return;
    if (cyRef.current) {
      cyRef.current.destroy();
      cyRef.current = null;
    }
    if (elements.length === 0) return;

    const cy = cytoscape({
      container: ref.current,
      elements,
      style: getNetStylesheet(theme),
      minZoom: 0.25,
      maxZoom: 2.5,
    });

    cy.on('tap', 'node', (ev) => {
      const rip = ev.target.data('remoteIp');
      if (rip) onSelectIp(rip);
    });

    cy.on('mouseover', 'node[kind = "proc"]', (ev) => {
      const hostId = ev.target.data('hostId');
      const pid = ev.target.data('pid');
      if (!hostId || pid === undefined || !onHoverProc || !ref.current) return;
      const box = ref.current.getBoundingClientRect();
      const pos = ev.target.renderedPosition();
      const x = box.left + pos.x;
      const y = box.top + pos.y;
      onHoverProc(hostId, pid, { top: y - 18, bottom: y + 18, left: x - 40, right: x + 40 });
    });

    cy.on('mouseout', 'node[kind = "proc"]', () => {
      onLeaveHover?.();
    });

    cy.layout({
      name: 'dagre',
      rankDir: 'LR',
      rankSep: 175,
      nodeSep: 42,
      padding: 36,
      animate: false,
    } as any).run();

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [elements]);

  useEffect(() => {
    if (cyRef.current) {
      cyRef.current.style(getNetStylesheet(theme));
    }
  }, [theme]);

  if (elements.length === 0) {
    return (
      <div
        className="h-[220px] flex flex-col items-center justify-center gap-2 text-center px-6 text-[13px] rounded-xl"
        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
      >
        <div>当前筛选条件下没有可展示的外联通信边。</div>
        <div className="text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
          {hiddenLoopbackCount > 0 && `已自动隐藏 ${hiddenLoopbackCount} 条本地回环 (127.0.0.1 / ::1) 连接`}
          {hiddenLoopbackCount > 0 && hiddenSystemCount > 0 && ' · '}
          {hiddenSystemCount > 0 && `已隐藏 ${hiddenSystemCount} 条系统内置进程连接`}
          {(hiddenLoopbackCount > 0 || hiddenSystemCount > 0) && '（可勾选上方筛选开关展开查看）'}
        </div>
        {focusTarget && (
          <button
            onClick={onClearFocus}
            className="apple-btn-secondary mt-1 px-3 py-1 text-[11.5px]"
          >
            清除当前聚焦
          </button>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
        <div className="flex flex-wrap items-center gap-2">
          <span style={{ color: 'var(--text-secondary)' }}>
            展示 <strong className="font-mono">{shownUniqueIps}</strong> / {totalUniqueIps} 个远端目标（同进程到同 IP 已自动聚合为单边）
          </span>
          {focusTarget && (
            <span
              className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full font-semibold"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              <Focus className="w-3 h-3" />
              聚焦：{focusTarget.kind === 'ip' ? focusTarget.ip : focusTarget.label}
              <button onClick={onClearFocus} className="cursor-pointer hover:opacity-75">
                <X className="w-3 h-3" />
              </button>
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          {hiddenIpCount > 0 && !showAllTargets && !focusTarget && (
            <button
              onClick={onToggleShowAll}
              className="px-2.5 py-1 rounded-lg font-medium cursor-pointer"
              style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
            >
              + 展开更多（上限 Top 45 / 共 {totalUniqueIps}）
            </button>
          )}
          {hiddenIpCount > 0 && (showAllTargets || focusTarget) && (
            <span
              className="px-2.5 py-1 rounded-lg font-medium"
              style={{ backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }}
            >
              已保护性收敛至 Top 45（其余 {hiddenIpCount} 个请在下方列表翻页/检索）
            </span>
          )}
          {showAllTargets && totalUniqueIps > 20 && !focusTarget && (
            <button
              onClick={onToggleShowAll}
              className="px-2.5 py-1 rounded-lg font-medium cursor-pointer"
              style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
            >
              收敛回 Top 20
            </button>
          )}
          <button
            onClick={() => cyRef.current?.fit(undefined, 32)}
            className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
          >
            <Maximize2 className="w-3 h-3" />
            适配画面
          </button>
        </div>
      </div>
      <div
        ref={ref}
        className="w-full h-[360px] apple-freeform-grid rounded-xl"
        style={{ border: '1px solid var(--border)' }}
      />
    </div>
  );
}

export function HostTriageView({
  hosts,
  theme,
  onAddHostFiles,
  onRemoveHost,
  onOpenCollectorGuide,
  onOpenDecoder,
  onHuntIoc,
}: HostTriageViewProps) {
  const [selectedHostId, setSelectedHostId] = useState<string>('ALL');
  const [tab, setTab] = useState<HostTab>('overview');
  // Process tab analyst controls
  const [procSearch, setProcSearch] = useState('');
  const [procViewMode, setProcViewMode] = useState<'tree' | 'grouped'>('tree');
  const [showSystemProcs, setShowSystemProcs] = useState(false); // Hide OS built-in daemons by default!
  const [onlyNetProcs, setOnlyNetProcs] = useState(false);
  const [onlySuspProcs, setOnlySuspProcs] = useState(false);
  const [expandedProcGroups, setExpandedProcGroups] = useState<Set<string>>(new Set());
  // Network tab analyst controls
  const [netViewMode, setNetViewMode] = useState<'by_ip' | 'by_proc' | 'listeners' | 'raw'>('by_ip');
  const [netSearch, setNetSearch] = useState('');
  const [netShowPublic, setNetShowPublic] = useState(true);
  const [netShowPrivate, setNetShowPrivate] = useState(true);
  const [netShowLoopback, setNetShowLoopback] = useState(false); // Hide 127.0.0.1 / ::1 / link-local by default!
  const [netShowSystemProcs, setNetShowSystemProcs] = useState(false); // Hide OS built-in daemons by default!
  const [netFocus, setNetFocus] = useState<NetFocusTarget>(null);
  const [netGraphExpandedAll, setNetGraphExpandedAll] = useState(false);
  const [netGraphCollapsed, setNetGraphCollapsed] = useState(false);
  const [expandedNetRows, setExpandedNetRows] = useState<Set<string>>(new Set());
  // Bi-directional Process <-> Network Hover Popover & Highlight state
  const [hoverCard, setHoverCard] = useState<
    | {
        kind: 'process';
        hostId: string;
        pid: number;
        rect: { top: number; bottom: number; left: number; right: number };
      }
    | {
        kind: 'net';
        hostId: string;
        pid: number;
        processName: string;
        rect: { top: number; bottom: number; left: number; right: number };
      }
    | null
  >(null);
  const [highlightedProcKey, setHighlightedProcKey] = useState<string | null>(null);
  const hoverCloseTimerRef = useRef<number | null>(null);
  // Other tabs
  const [stackCat, setStackCat] = useState<StackingItem['category'] | 'all'>('all');
  const [rareOnly, setRareOnly] = useState(true);
  const [tlKind, setTlKind] = useState<string>('all');
  const [tlHighOnly, setTlHighOnly] = useState(false);
  const [netListLimit, setNetListLimit] = useState(80);
  const [tlLimit, setTlLimit] = useState(100);
  const [stackLimit, setStackLimit] = useState(100);
  const [collapsedPids, setCollapsedPids] = useState<Set<string>>(new Set());
  const addInputRef = useRef<HTMLInputElement>(null);

  const audit = useMemo(() => analyzeHostFleet(hosts), [hosts]);

  useEffect(() => {
    if (selectedHostId !== 'ALL' && !hosts.some((h) => h.id === selectedHostId)) {
      setSelectedHostId(hosts.length === 1 ? hosts[0].id : 'ALL');
    }
  }, [hosts, selectedHostId]);

  const activeHosts = useMemo(
    () => (selectedHostId === 'ALL' ? hosts : hosts.filter((h) => h.id === selectedHostId)),
    [hosts, selectedHostId],
  );

  const hostsById = useMemo(() => new Map(hosts.map((h) => [h.id, h])), [hosts]);

  const activeFindings = useMemo(
    () =>
      selectedHostId === 'ALL'
        ? audit.findings
        : audit.findingsByHost.get(selectedHostId) || [],
    [audit, selectedHostId],
  );

  const activeTimeline = useMemo(() => {
    return audit.timeline.filter((ev) => {
      if (selectedHostId !== 'ALL' && ev.hostId !== selectedHostId) return false;
      if (tlKind !== 'all' && ev.kind !== tlKind) return false;
      if (tlHighOnly && ev.severity !== 'critical' && ev.severity !== 'high') return false;
      return true;
    });
  }, [audit.timeline, selectedHostId, tlKind, tlHighOnly]);

  // All deduplicated & enriched network connections for activeHosts
  const activeEnrichedConns = useMemo(
    () => buildEnrichedConnections(activeHosts, audit.suspiciousPidsByHost),
    [activeHosts, audit.suspiciousPidsByHost],
  );

  // Per-(hostId:pid) network badges for Process Tree (excluding loopback unless toggled in network)
  const procNetBadges = useMemo(
    () => buildProcessNetworkBadgeMap(activeEnrichedConns, false),
    [activeEnrichedConns],
  );
  const procNetBadgesWithLoopback = useMemo(
    () => buildProcessNetworkBadgeMap(activeEnrichedConns, true),
    [activeEnrichedConns],
  );

  // Hidden noise counters for transparent analyst feedback in Network Tab
  const netNoiseStats = useMemo(() => {
    let loopbackConns = 0;
    let systemConns = 0;
    const publicIps = new Set<string>();
    const privateIps = new Set<string>();
    for (const c of activeEnrichedConns) {
      if (c.isSystemProc) systemConns += c.count;
      if (!netShowSystemProcs && c.isSystemProc) continue;
      if (!c.isListen) {
        if (c.remoteScope === 'loopback' || c.remoteScope === 'linklocal') {
          loopbackConns += c.count;
        } else if (c.remoteScope === 'public') {
          publicIps.add(c.remoteIp);
        } else if (c.remoteScope === 'private') {
          privateIps.add(c.remoteIp);
        }
      }
    }
    return {
      loopbackConns,
      systemConns,
      totalPublicIps: publicIps.size,
      totalPrivateIps: privateIps.size,
    };
  }, [activeEnrichedConns, netShowSystemProcs]);

  // Filtered connections governed by the unified Network analyst filter bar
  const filteredNetworkConns = useMemo(() => {
    const q = netSearch.trim().toLowerCase();
    return activeEnrichedConns.filter((c) => {
      if (!netShowSystemProcs && c.isSystemProc) return false;
      if (c.isListen) {
        if (!netShowLoopback && !c.listenExposed) return false;
      } else {
        if (c.remoteScope === 'public' && !netShowPublic) return false;
        if (c.remoteScope === 'private' && !netShowPrivate) return false;
        if ((c.remoteScope === 'loopback' || c.remoteScope === 'linklocal') && !netShowLoopback) {
          return false;
        }
      }
      if (q) {
        const hay = `${c.hostname} ${c.processName} ${c.pid} ${c.exe} ${c.user} ${c.localIp}:${c.localPort} ${c.remoteIp}:${c.remotePort} ${c.proto} ${c.state}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [activeEnrichedConns, netShowSystemProcs, netShowPublic, netShowPrivate, netShowLoopback, netSearch]);

  const remoteIpAggs = useMemo(
    () => aggregateByRemoteIp(filteredNetworkConns),
    [filteredNetworkConns],
  );
  const netProcAggs = useMemo(
    () => aggregateByNetworkProcess(filteredNetworkConns),
    [filteredNetworkConns],
  );
  const listenerAggs = useMemo(
    () => aggregateListeners(filteredNetworkConns),
    [filteredNetworkConns],
  );

  // Total system processes hidden across activeHosts when showSystemProcs is OFF
  const procNoiseStats = useMemo(() => {
    let totalProcs = 0;
    let systemProcs = 0;
    let networkedProcs = 0;
    for (const h of activeHosts) {
      const suspSet = audit.suspiciousPidsByHost.get(h.id) || new Set<number>();
      for (const p of h.processes) {
        totalProcs++;
        if (isSystemProcess(p, h.metadata.os, suspSet.has(p.pid))) systemProcs++;
        if (procNetBadges.has(`${h.id}:${p.pid}`)) networkedProcs++;
      }
    }
    return { totalProcs, systemProcs, networkedProcs };
  }, [activeHosts, audit.suspiciousPidsByHost, procNetBadges]);

  const toggleSetItem = (setter: React.Dispatch<React.SetStateAction<Set<string>>>, key: string) => {
    setter((prev) => {
      const next = new Set(prev);
      next.has(key) ? next.delete(key) : next.add(key);
      return next;
    });
  };

  // Fast O(1) lookup maps for bi-directional Process <-> Network hover popovers
  const procLookupMap = useMemo(() => {
    const map = new Map<
      string,
      {
        host: HostTriageSnapshot;
        proc: TriageProcess;
        parent?: TriageProcess;
        isSusp: boolean;
        isSys: boolean;
      }
    >();
    for (const h of hosts) {
      const byPid = new Map(h.processes.map((p) => [p.pid, p]));
      const suspSet = audit.suspiciousPidsByHost.get(h.id) || new Set<number>();
      for (const p of h.processes) {
        const isSusp = suspSet.has(p.pid);
        map.set(`${h.id}:${p.pid}`, {
          host: h,
          proc: p,
          parent: byPid.get(p.ppid),
          isSusp,
          isSys: isSystemProcess(p, h.metadata.os, isSusp),
        });
      }
    }
    return map;
  }, [hosts, audit.suspiciousPidsByHost]);

  const connsByProcKey = useMemo(() => {
    const all = buildEnrichedConnections(hosts, audit.suspiciousPidsByHost);
    const map = new Map<string, EnrichedConnection[]>();
    for (const c of all) {
      const k = `${c.hostId}:${c.pid}`;
      const list = map.get(k) || [];
      list.push(c);
      map.set(k, list);
    }
    return map;
  }, [hosts, audit.suspiciousPidsByHost]);

  const cancelCloseHover = () => {
    if (hoverCloseTimerRef.current !== null) {
      window.clearTimeout(hoverCloseTimerRef.current);
      hoverCloseTimerRef.current = null;
    }
  };

  const scheduleCloseHover = () => {
    cancelCloseHover();
    hoverCloseTimerRef.current = window.setTimeout(() => {
      setHoverCard(null);
    }, 180);
  };

  const openProcessHover = (
    hostId: string,
    pid: number,
    rect: { top: number; bottom: number; left: number; right: number },
  ) => {
    cancelCloseHover();
    setHoverCard({ kind: 'process', hostId, pid, rect });
  };

  const openNetworkHover = (
    hostId: string,
    pid: number,
    processName: string,
    rect: { top: number; bottom: number; left: number; right: number },
  ) => {
    cancelCloseHover();
    setHoverCard({ kind: 'net', hostId, pid, processName, rect });
  };

  const jumpToProcessNetwork = (hostId: string, pid: number, processName: string, isSys: boolean) => {
    setHoverCard(null);
    if (isSys) setNetShowSystemProcs(true);
    setNetFocus({ kind: 'proc', key: `${hostId}:${pid}`, label: `${processName} (${pid})` });
    setNetViewMode('by_proc');
    setNetGraphCollapsed(false);
    setTab('network');
  };

  const jumpToProcessInTree = (hostId: string, pid: number, isSys: boolean) => {
    setHoverCard(null);
    if (selectedHostId !== 'ALL' && selectedHostId !== hostId) {
      setSelectedHostId(hostId);
    }
    if (isSys) setShowSystemProcs(true);
    setOnlySuspProcs(false);
    setOnlyNetProcs(false);
    setProcSearch('');
    setProcViewMode('tree');
    setTab('processes');
    const targetKey = `${hostId}:${pid}`;
    setHighlightedProcKey(targetKey);
    window.setTimeout(() => {
      const row = document.getElementById(`proc-row-${hostId}-${pid}`);
      row?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 80);
    window.setTimeout(() => {
      setHighlightedProcKey((curr) => (curr === targetKey ? null : curr));
    }, 3600);
  };

  const buildProcessRows = (host: HostTriageSnapshot) => {
    const suspSet = audit.suspiciousPidsByHost.get(host.id) || new Set<number>();
    const procMap = new Map(host.processes.map((p) => [p.pid, p]));
    const childrenMap = new Map<number, TriageProcess[]>();
    const roots: TriageProcess[] = [];

    for (const p of host.processes) {
      if (p.ppid !== p.pid && procMap.has(p.ppid)) {
        const list = childrenMap.get(p.ppid) || [];
        list.push(p);
        childrenMap.set(p.ppid, list);
      } else {
        roots.push(p);
      }
    }

    const q = procSearch.trim().toLowerCase();
    const isFiltering = Boolean(q || onlySuspProcs || onlyNetProcs || !showSystemProcs);
    const directMatched = new Set<number>();
    const allowedPids = new Set<number>();

    for (const p of host.processes) {
      const isSusp = suspSet.has(p.pid);
      const isSys = isSystemProcess(p, host.metadata.os, isSusp);
      if (!showSystemProcs && isSys) continue;
      const matchSearch =
        !q ||
        `${p.pid} ${p.name} ${p.user} ${p.exe} ${p.cmdline}`.toLowerCase().includes(q);
      const matchSusp = !onlySuspProcs || isSusp;
      const matchNet = !onlyNetProcs || procNetBadges.has(`${host.id}:${p.pid}`);

      if (matchSearch && matchSusp && matchNet) {
        directMatched.add(p.pid);
        allowedPids.add(p.pid);
        let curr = procMap.get(p.ppid);
        let guard = 0;
        while (curr && guard < 20) {
          allowedPids.add(curr.pid);
          curr = procMap.get(curr.ppid);
          guard++;
        }
      }
    }

    const rows: Array<{
      proc: TriageProcess;
      depth: number;
      hasChildren: boolean;
      isSusp: boolean;
      isSys: boolean;
      isBridgeAncestor: boolean;
    }> = [];
    const walk = (p: TriageProcess, depth: number) => {
      if (isFiltering && !allowedPids.has(p.pid)) return;
      const kids = (childrenMap.get(p.pid) || []).filter(
        (k) => !isFiltering || allowedPids.has(k.pid),
      );
      const key = `${host.id}:${p.pid}`;
      const isSusp = suspSet.has(p.pid);
      const isSys = isSystemProcess(p, host.metadata.os, isSusp);
      rows.push({
        proc: p,
        depth,
        hasChildren: kids.length > 0,
        isSusp,
        isSys,
        isBridgeAncestor: isFiltering && !directMatched.has(p.pid),
      });
      if (!collapsedPids.has(key)) {
        kids.forEach((k) => walk(k, depth + 1));
      }
    };

    roots.forEach((r) => walk(r, 0));
    return { rows, directMatchCount: directMatched.size };
  };

  const getFilteredFlatProcesses = (host: HostTriageSnapshot): TriageProcess[] => {
    const suspSet = audit.suspiciousPidsByHost.get(host.id) || new Set<number>();
    const q = procSearch.trim().toLowerCase();
    return host.processes.filter((p) => {
      const isSusp = suspSet.has(p.pid);
      const isSys = isSystemProcess(p, host.metadata.os, isSusp);
      if (!showSystemProcs && isSys) return false;
      if (onlySuspProcs && !isSusp) return false;
      if (onlyNetProcs && !procNetBadges.has(`${host.id}:${p.pid}`)) return false;
      if (q && !`${p.pid} ${p.name} ${p.user} ${p.exe} ${p.cmdline}`.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });
  };

  const filteredStacking = useMemo(() => {
    return audit.stacking.filter((s) => {
      if (stackCat !== 'all' && s.category !== stackCat) return false;
      if (rareOnly && !s.isRare && !s.suspicious) return false;
      return true;
    });
  }, [audit.stacking, stackCat, rareOnly]);

  const criticalCount = activeFindings.filter((f) => f.severity === 'critical').length;
  const highCount = activeFindings.filter((f) => f.severity === 'high').length;

  return (
    <div className="min-h-screen flex flex-col">
      {/* Sticky Host Fleet + Sub-view Navigation Header (always accessible when scrolling!) */}
      <div className="sticky top-0 z-20 apple-glass-bar">
      {/* Top Host Fleet Strip */}
      <div
        className="px-6 py-2.5 flex flex-wrap items-center gap-2"
        style={{
          borderBottom: '1px solid var(--border-subtle)',
        }}
      >
        <button
          onClick={() => setSelectedHostId('ALL')}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-semibold transition cursor-pointer"
          style={
            selectedHostId === 'ALL'
              ? {
                  backgroundColor: 'var(--accent-soft)',
                  color: 'var(--accent)',
                  border: '1px solid var(--accent-border)',
                }
              : {
                  backgroundColor: 'var(--bg-subtle)',
                  color: 'var(--text-secondary)',
                  border: '1px solid transparent',
                }
          }
        >
          <Layers className="w-3.5 h-3.5" />
          全部主机 ({hosts.length})
        </button>

        {hosts.map((h) => {
          const active = selectedHostId === h.id;
          const score = audit.scoreByHost.get(h.id) ?? 100;
          const hFinds = audit.findingsByHost.get(h.id)?.length || 0;
          const osMeta = OS_STYLE[h.metadata.os] || OS_STYLE.linux;
          const scoreBg =
            score < 50 ? 'var(--red-soft)' : score < 80 ? 'var(--orange-soft)' : 'var(--green-soft)';
          const scoreText =
            score < 50 ? 'var(--red)' : score < 80 ? 'var(--orange)' : 'var(--green)';
          return (
            <div
              key={h.id}
              onClick={() => setSelectedHostId(h.id)}
              className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full text-[12px] transition cursor-pointer"
              style={
                active
                  ? {
                      backgroundColor: 'var(--bg-surface)',
                      color: 'var(--text-primary)',
                      border: '1.5px solid var(--accent)',
                      boxShadow: 'var(--shadow-pill)',
                    }
                  : {
                      backgroundColor: 'var(--bg-subtle)',
                      color: 'var(--text-primary)',
                      border: '1px solid transparent',
                    }
              }
            >
              <span
                className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                style={{ backgroundColor: osMeta.bg, color: osMeta.text }}
              >
                {osMeta.label}
              </span>
              <span className="font-semibold">{h.metadata.hostname}</span>
              <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                {h.metadata.ips[0] || ''}
              </span>
              <span
                className="px-2 py-0.5 rounded-full font-mono text-[10px] font-semibold"
                style={{ backgroundColor: scoreBg, color: scoreText }}
              >
                {hFinds > 0 ? `${hFinds} 告警` : '正常'}
              </span>
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  onRemoveHost(h.id);
                }}
                className="ml-0.5 p-0.5 rounded hover:bg-[var(--red-soft)] transition cursor-pointer"
                style={{ color: 'var(--text-tertiary)' }}
                title="移除此主机快照"
              >
                <Trash2 className="w-3 h-3" />
              </button>
            </div>
          );
        })}

        <input
          ref={addInputRef}
          type="file"
          multiple
          accept=".zip,.json,.gz,.json.gz"
          className="hidden"
          onChange={(e) => {
            if (e.target.files?.length) onAddHostFiles(e.target.files);
            e.target.value = '';
          }}
        />
        <div className="ml-auto flex items-center gap-2">
          <button
            onClick={onOpenCollectorGuide}
            className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
          >
            <Download className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
            下载采集脚本
          </button>
          <button
            onClick={() => addInputRef.current?.click()}
            className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
          >
            <Plus className="w-3.5 h-3.5" />
            追加主机包 (.zip)
          </button>
        </div>
      </div>

      {/* Sub-view Apple Segmented Navigation Bar */}
      <div
        className="px-6 py-2 flex items-center justify-between gap-2 overflow-x-auto"
        style={{
          borderBottom: '1px solid var(--border)',
        }}
      >
        <div className="apple-segmented">
          {[
            { id: 'overview', label: '风险研判总览', icon: ShieldAlert, count: activeFindings.length },
            { id: 'system', label: '主机画像与配置', icon: Server },
            { id: 'processes', label: '交互式进程树', icon: Cpu },
            { id: 'network', label: '网络外联拓扑', icon: Network },
            { id: 'persistence', label: '持久化与账号', icon: KeyRound },
            { id: 'timeline', label: '统一攻击时间线', icon: Clock, count: activeTimeline.length },
            {
              id: 'stacking',
              label: '多机稀有度对比 (Stacking)',
              icon: Layers,
              badge: hosts.length >= 2 ? `${hosts.length}台` : undefined,
            },
          ].map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <button
                key={t.id}
                onClick={() => setTab(t.id as HostTab)}
                data-active={active}
                className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] whitespace-nowrap"
              >
                <Icon className="w-3.5 h-3.5" />
                {t.label}
                {t.count !== undefined && (
                  <span
                    className="px-1.5 py-0.2 rounded-full font-mono text-[10px] font-semibold tabular-nums"
                    style={{
                      backgroundColor: active ? 'var(--accent-soft)' : 'var(--bg-hover)',
                      color: active ? 'var(--accent)' : 'var(--text-secondary)',
                    }}
                  >
                    {t.count}
                  </span>
                )}
                {t.badge && (
                  <span
                    className="px-1.5 py-0.2 rounded-full font-mono text-[10px] font-semibold"
                    style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                  >
                    {t.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>
      </div>

      {/* Main Content Body */}
      <div className="flex-1 p-6 lg:p-8 max-w-[1440px] w-full mx-auto space-y-6">
        {/* TAB 1: Overview & Findings */}
        {tab === 'overview' && (
          <>
            {/* Host Identity, Hardware, Network & Posture Hero Card (whenever 1 host is focused) */}
            {activeHosts.length === 1 && (
              <HostAssetProfilePanel
                host={activeHosts[0]}
                compact
                onOpenFullProfile={() => setTab('system')}
                onOpenCollectorGuide={onOpenCollectorGuide}
                onHuntIoc={onHuntIoc}
              />
            )}

            {/* KPI Row */}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
              {[
                {
                  label: '分析主机数',
                  val: activeHosts.length,
                  sub: activeHosts.map((h) => h.metadata.os).join(' / '),
                  color: 'var(--accent)',
                },
                {
                  label: '严重告警',
                  val: criticalCount,
                  sub: '需立即隔离处置',
                  color: criticalCount > 0 ? 'var(--red)' : 'var(--green)',
                },
                {
                  label: '高危告警',
                  val: highCount,
                  sub: '疑似横向 / 持久化',
                  color: highCount > 0 ? 'var(--orange)' : 'var(--green)',
                },
                {
                  label: '采集进程总数',
                  val: activeHosts.reduce((s, h) => s + h.processes.length, 0),
                  sub: '含父子进程树',
                  color: 'var(--text-primary)',
                },
                {
                  label: '公网外联会话',
                  val: activeHosts.reduce(
                    (s, h) =>
                      s +
                      h.connections.filter(
                        (c) => c.state !== 'LISTEN' && c.remoteIp && !isPrivateIp(c.remoteIp),
                      ).length,
                    0,
                  ),
                  sub: '直连公网 IP',
                  color: 'var(--orange)',
                },
                {
                  label: '持久化条目',
                  val: activeHosts.reduce((s, h) => s + h.persistence.length, 0),
                  sub: 'Cron/服务/Run/WMI/SSH',
                  color: 'var(--purple)',
                },
              ].map((k) => (
                <div key={k.label} className="apple-card rounded-2xl p-4">
                  <div className="text-[12px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    {k.label}
                  </div>
                  <div
                    className="text-[28px] font-bold mt-1 tracking-tight tabular-nums leading-none"
                    style={{ color: k.color }}
                  >
                    {k.val}
                  </div>
                  <div
                    className="text-[11px] mt-2 truncate"
                    style={{ color: 'var(--text-tertiary)' }}
                  >
                    {k.sub}
                  </div>
                </div>
              ))}
            </div>

            {/* Host Summary Cards when viewing ALL */}
            {selectedHostId === 'ALL' && hosts.length > 1 && (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                {hosts.map((h) => {
                  const score = audit.scoreByHost.get(h.id) ?? 100;
                  const fList = audit.findingsByHost.get(h.id) || [];
                  const crit = fList.filter((f) => f.severity === 'critical').length;
                  const scoreColor = score < 50 ? 'var(--red)' : score < 80 ? 'var(--orange)' : 'var(--green)';
                  const scoreBg = score < 50 ? 'var(--red-soft)' : score < 80 ? 'var(--orange-soft)' : 'var(--green-soft)';
                  return (
                    <div
                      key={h.id}
                      onClick={() => setSelectedHostId(h.id)}
                      className="apple-card rounded-2xl p-5 transition cursor-pointer hover:translate-y-[-1px] space-y-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <Server className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                            <span
                              className="text-[15px] font-semibold tracking-tight"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              {h.metadata.hostname}
                            </span>
                          </div>
                          <div
                            className="text-[12px] mt-0.5"
                            style={{ color: 'var(--text-secondary)' }}
                          >
                            {h.metadata.osVersion} · {h.metadata.ips.join(', ')}
                          </div>
                          {h.hardware && (
                            <div
                              className="text-[11px] font-mono mt-1 truncate"
                              style={{ color: 'var(--text-tertiary)' }}
                            >
                              {h.hardware.cpuCores ? `${h.hardware.cpuCores}C` : ''}
                              {h.hardware.memoryTotalMb ? ` / ${(h.hardware.memoryTotalMb / 1024).toFixed(0)}G RAM` : ''}
                              {h.hardware.virtualization ? ` · ${h.hardware.virtualization}` : ''}
                              {h.networkConfig?.interfaces?.[0]?.mac ? ` · ${h.networkConfig.interfaces[0].mac}` : ''}
                            </div>
                          )}
                        </div>
                        <span
                          className="px-2.5 py-1 rounded-full font-mono text-[13px] font-bold tabular-nums"
                          style={{ backgroundColor: scoreBg, color: scoreColor }}
                        >
                          {score}分
                        </span>
                      </div>
                      <div
                        className="flex items-center justify-between text-[12px] pt-3"
                        style={{ borderTop: '1px solid var(--border-subtle)' }}
                      >
                        <span style={{ color: 'var(--text-secondary)' }}>
                          进程 {h.processes.length} · 持久化 {h.persistence.length} · 事件 {h.events.length}
                        </span>
                        <span
                          className="font-semibold"
                          style={{ color: crit > 0 ? 'var(--red)' : 'var(--green)' }}
                        >
                          {crit > 0 ? `${crit} 项严重失陷` : '未发现异常'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Findings List */}
            <div className="apple-card rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <h3
                  className="text-[16px] font-semibold tracking-tight flex items-center gap-2"
                  style={{ color: 'var(--text-primary)' }}
                >
                  <AlertTriangle className="w-4 h-4" style={{ color: 'var(--red-solid)' }} />
                  自动化应急威胁研判清单 ({activeFindings.length})
                </h3>
                {hosts.length >= 2 && (
                  <button
                    onClick={() => setTab('stacking')}
                    className="text-[13px] font-medium cursor-pointer hover:underline"
                    style={{ color: 'var(--accent)' }}
                  >
                    切换到多机稀有度对比 (Stacking) →
                  </button>
                )}
              </div>

              {activeFindings.length === 0 ? (
                <div
                  className="p-8 rounded-xl text-center text-[13px] font-medium"
                  style={{
                    backgroundColor: 'var(--green-soft)',
                    color: 'var(--green)',
                    border: '1px solid var(--green-border)',
                  }}
                >
                  当前主机未命中已知恶意进程、异常外联、可疑持久化或反取证规则。
                </div>
              ) : (
                <div className="space-y-3">
                  {activeFindings.map((f) => {
                    const hasEnc = /(-enc|base64|[A-Za-z0-9+/]{40,}={0,2})/i.test(f.evidence);
                    return (
                      <div
                        key={f.id}
                        className="rounded-xl p-4 space-y-3 transition"
                        style={{
                          backgroundColor: 'var(--bg-surface-alt)',
                          border: '1px solid var(--border)',
                        }}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="flex items-center gap-2 flex-wrap">
                            <SeverityBadge severity={f.severity} />
                            <span
                              className="font-mono text-[11px]"
                              style={{ color: 'var(--text-tertiary)' }}
                            >
                              {f.ruleId}
                            </span>
                            <span
                              className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                              style={{
                                backgroundColor: 'var(--accent-soft)',
                                color: 'var(--accent)',
                              }}
                            >
                              {f.hostname}
                            </span>
                            <span
                              className="text-[14px] font-semibold"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              {f.title}
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {hasEnc && (
                              <button
                                onClick={() => onOpenDecoder(f.evidence)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer transition"
                                style={{
                                  backgroundColor: 'var(--purple-soft)',
                                  color: 'var(--purple)',
                                }}
                              >
                                <Code2 className="w-3 h-3" />
                                解码载荷
                              </button>
                            )}
                            {f.remoteIp && (
                              <button
                                onClick={() => onHuntIoc(f.remoteIp!)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer transition"
                                style={{
                                  backgroundColor: 'var(--orange-soft)',
                                  color: 'var(--orange)',
                                }}
                              >
                                <Crosshair className="w-3 h-3" />
                                反查 IP
                              </button>
                            )}
                          </div>
                        </div>

                        <div
                          className="p-3 rounded-lg font-mono text-[11.5px] break-all"
                          style={{
                            backgroundColor: 'var(--bg-code)',
                            color: 'var(--text-primary)',
                            border: '1px solid var(--border-subtle)',
                          }}
                        >
                          {f.evidence}
                        </div>
                        <div className="text-[12.5px]" style={{ color: 'var(--green)' }}>
                          <strong>处置建议：</strong>
                          {f.remediation}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </>
        )}

        {/* TAB 1.5: Host Asset Profile, Hardware, NICs, Disks & Security Posture */}
        {tab === 'system' && (
          <div className="space-y-6">
            {activeHosts.map((h) => (
              <HostAssetProfilePanel
                key={h.id}
                host={h}
                onOpenCollectorGuide={onOpenCollectorGuide}
                onHuntIoc={onHuntIoc}
              />
            ))}
          </div>
        )}

        {/* TAB 2: Interactive Process Tree & Program Grouping */}
        {tab === 'processes' && (
          <div className="space-y-4">
            <div className="apple-card rounded-2xl p-4 space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <div className="relative flex-1 min-w-[240px] max-w-md">
                  <Search
                    className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2"
                    style={{ color: 'var(--text-tertiary)' }}
                  />
                  <input
                    type="text"
                    value={procSearch}
                    onChange={(e) => setProcSearch(e.target.value)}
                    placeholder="检索进程名、PID、命令行、路径或运行用户..."
                    className="apple-input w-full pl-9 pr-3 py-1.5 text-[13px]"
                  />
                </div>

                <div className="apple-segmented">
                  <button
                    onClick={() => setProcViewMode('tree')}
                    data-active={procViewMode === 'tree'}
                    className="apple-segmented-item px-3 py-1.5 text-[12px]"
                  >
                    进程树视图
                  </button>
                  <button
                    onClick={() => setProcViewMode('grouped')}
                    data-active={procViewMode === 'grouped'}
                    className="apple-segmented-item px-3 py-1.5 text-[12px]"
                  >
                    按程序名聚合
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <label
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none transition font-medium"
                  style={
                    showSystemProcs
                      ? {
                          backgroundColor: 'var(--accent-soft)',
                          color: 'var(--accent)',
                          border: '1px solid var(--accent-border)',
                        }
                      : {
                          backgroundColor: 'var(--bg-subtle)',
                          color: 'var(--text-secondary)',
                          border: '1px solid var(--border)',
                        }
                  }
                >
                  <input
                    type="checkbox"
                    checked={showSystemProcs}
                    onChange={(e) => setShowSystemProcs(e.target.checked)}
                    className="accent-[var(--accent)] cursor-pointer"
                  />
                  显示系统内置进程
                  {!showSystemProcs && procNoiseStats.systemProcs > 0 && (
                    <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                      (已隐藏 {procNoiseStats.systemProcs})
                    </span>
                  )}
                </label>

                <label
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none transition font-medium"
                  style={
                    onlyNetProcs
                      ? {
                          backgroundColor: 'var(--accent-soft)',
                          color: 'var(--accent)',
                          border: '1px solid var(--accent-border)',
                        }
                      : {
                          backgroundColor: 'var(--bg-subtle)',
                          color: 'var(--text-secondary)',
                          border: '1px solid var(--border)',
                        }
                  }
                >
                  <input
                    type="checkbox"
                    checked={onlyNetProcs}
                    onChange={(e) => setOnlyNetProcs(e.target.checked)}
                    className="accent-[var(--accent)] cursor-pointer"
                  />
                  仅看有外联/监听的进程 ({procNoiseStats.networkedProcs})
                </label>

                <label
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none transition font-medium"
                  style={
                    onlySuspProcs
                      ? {
                          backgroundColor: 'var(--red-soft)',
                          color: 'var(--red)',
                          border: '1px solid var(--red-border)',
                        }
                      : {
                          backgroundColor: 'var(--bg-subtle)',
                          color: 'var(--text-secondary)',
                          border: '1px solid var(--border)',
                        }
                  }
                >
                  <input
                    type="checkbox"
                    checked={onlySuspProcs}
                    onChange={(e) => setOnlySuspProcs(e.target.checked)}
                    className="accent-[var(--red-solid)] cursor-pointer"
                  />
                  仅看异常进程及其父子链
                </label>

                <span className="ml-auto text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
                  注：命中告警、临时目录执行或伪装系统名的进程永不隐藏
                </span>
              </div>
            </div>

            {activeHosts.map((host) => {
              const suspSet = audit.suspiciousPidsByHost.get(host.id) || new Set<number>();

              if (procViewMode === 'grouped') {
                const flat = getFilteredFlatProcesses(host);
                const groups = aggregateProcessesByName(host, flat, suspSet, procNetBadges);
                return (
                  <div key={host.id} className="apple-card rounded-2xl overflow-hidden">
                    <div
                      className="px-5 py-3.5 flex items-center justify-between text-[13px]"
                      style={{
                        backgroundColor: 'var(--bg-surface-alt)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <span
                        className="font-semibold flex items-center gap-2"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        <Cpu className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                        {host.metadata.hostname} — 按程序名聚合 ({groups.length} 类程序 · {flat.length} / {host.processes.length} 进程)
                      </span>
                      <span className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                        {host.metadata.osVersion}
                      </span>
                    </div>

                    <div className="overflow-x-auto">
                      <table className="w-full text-[12.5px] text-left">
                        <thead
                          style={{
                            backgroundColor: 'var(--bg-subtle)',
                            color: 'var(--text-secondary)',
                            borderBottom: '1px solid var(--border)',
                          }}
                        >
                          <tr>
                            <th className="py-2.5 px-4 font-semibold">程序名</th>
                            <th className="py-2.5 px-2 font-semibold">实例数</th>
                            <th className="py-2.5 px-2 font-semibold">运行用户</th>
                            <th className="py-2.5 px-3 font-semibold">网络活动汇总</th>
                            <th className="py-2.5 px-3 font-semibold">可执行路径 (exe)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {groups.length === 0 ? (
                            <tr>
                              <td
                                colSpan={5}
                                className="py-10 text-center text-[13px]"
                                style={{ color: 'var(--text-tertiary)' }}
                              >
                                当前筛选条件下无匹配进程（可尝试勾选“显示系统内置进程”或清空检索词）。
                              </td>
                            </tr>
                          ) : (
                            groups.map((grp) => {
                              const expanded = expandedProcGroups.has(grp.key);
                              return (
                                <React.Fragment key={grp.key}>
                                  <tr
                                    onClick={() => toggleSetItem(setExpandedProcGroups, grp.key)}
                                    className="transition hover:bg-[var(--bg-hover)] cursor-pointer"
                                    style={{
                                      backgroundColor: grp.isSuspicious ? 'var(--red-soft)' : undefined,
                                      borderBottom: '1px solid var(--border-subtle)',
                                    }}
                                  >
                                    <td className="py-2.5 px-4 whitespace-nowrap">
                                      <div className="flex items-center gap-1.5">
                                        {expanded ? (
                                          <ChevronDown className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                                        ) : (
                                          <ChevronRight className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                                        )}
                                        <span
                                          className="font-semibold"
                                          style={{ color: grp.isSuspicious ? 'var(--red)' : 'var(--text-primary)' }}
                                        >
                                          {grp.name}
                                        </span>
                                        {grp.isSuspicious && (
                                          <span
                                            className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                                            style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                          >
                                            可疑
                                          </span>
                                        )}
                                        {grp.isSystem && (
                                          <span
                                            className="px-1.5 py-0.5 rounded-full text-[10px]"
                                            style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
                                          >
                                            系统
                                          </span>
                                        )}
                                      </div>
                                    </td>
                                    <td className="py-2.5 px-2 font-mono font-semibold" style={{ color: 'var(--accent)' }}>
                                      ×{grp.instances.length}
                                    </td>
                                    <td className="py-2.5 px-2 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                                      {grp.users.join(', ') || '-'}
                                    </td>
                                    <td className="py-2.5 px-3">
                                      <div className="flex flex-wrap items-center gap-1 font-mono text-[11px]">
                                        {grp.publicIpCount > 0 && (
                                          <span
                                            className="px-2 py-0.5 rounded-full font-semibold"
                                            style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                          >
                                            公网 {grp.publicIpCount} IP
                                          </span>
                                        )}
                                        {grp.privateIpCount > 0 && (
                                          <span
                                            className="px-2 py-0.5 rounded-full font-semibold"
                                            style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                                          >
                                            内网 {grp.privateIpCount} IP
                                          </span>
                                        )}
                                        {grp.listenPorts.length > 0 && (
                                          <span
                                            className="px-2 py-0.5 rounded-full"
                                            style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                          >
                                            监听 :{grp.listenPorts.slice(0, 3).join(',')}
                                            {grp.listenPorts.length > 3 ? '…' : ''}
                                          </span>
                                        )}
                                        {grp.totalNetConns === 0 && (
                                          <span style={{ color: 'var(--text-tertiary)' }}>无外联/对外监听</span>
                                        )}
                                      </div>
                                    </td>
                                    <td
                                      className="py-2.5 px-3 font-mono text-[11.5px] max-w-md truncate"
                                      style={{ color: 'var(--text-secondary)' }}
                                      title={grp.exe}
                                    >
                                      {grp.exe || '—'}
                                    </td>
                                  </tr>
                                  {expanded && (
                                    <tr style={{ backgroundColor: 'var(--bg-surface-alt)' }}>
                                      <td colSpan={5} className="px-8 py-3">
                                        <div className="space-y-1.5">
                                          {grp.instances.map((inst) => {
                                            const b = procNetBadgesWithLoopback.get(`${host.id}:${inst.pid}`);
                                            const instSusp = suspSet.has(inst.pid);
                                            const instSys = isSystemProcess(inst, host.metadata.os, instSusp);
                                            return (
                                              <div
                                                key={inst.pid}
                                                className="flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg font-mono text-[11.5px]"
                                                style={{ backgroundColor: 'var(--bg-code)', border: '1px solid var(--border-subtle)' }}
                                              >
                                                <div className="min-w-0 flex-1 break-all">
                                                  <span className="font-semibold" style={{ color: 'var(--accent)' }}>
                                                    PID {inst.pid}
                                                  </span>{' '}
                                                  <span style={{ color: 'var(--text-tertiary)' }}>
                                                    (PPID {inst.ppid} · {inst.user})
                                                  </span>
                                                  <span className="ml-2" style={{ color: 'var(--text-primary)' }}>
                                                    {inst.cmdline}
                                                  </span>
                                                </div>
                                                {b && b.totalActive > 0 && (
                                                  <button
                                                    onClick={(e) => {
                                                      e.stopPropagation();
                                                      jumpToProcessNetwork(host.id, inst.pid, inst.name, instSys);
                                                    }}
                                                    onMouseEnter={(e) => {
                                                      const r = e.currentTarget.getBoundingClientRect();
                                                      openNetworkHover(host.id, inst.pid, inst.name, {
                                                        top: r.top,
                                                        bottom: r.bottom,
                                                        left: r.left,
                                                        right: r.right,
                                                      });
                                                    }}
                                                    onMouseLeave={scheduleCloseHover}
                                                    className="px-2 py-0.5 rounded font-sans text-[11px] font-medium cursor-pointer shrink-0"
                                                    style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                                  >
                                                    查看网络连接 →
                                                  </button>
                                                )}
                                              </div>
                                            );
                                          })}
                                        </div>
                                      </td>
                                    </tr>
                                  )}
                                </React.Fragment>
                              );
                            })
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                );
              }

              const { rows, directMatchCount } = buildProcessRows(host);
              return (
                <div key={host.id} className="apple-card rounded-2xl overflow-hidden">
                  <div
                    className="px-5 py-3.5 flex items-center justify-between text-[13px]"
                    style={{
                      backgroundColor: 'var(--bg-surface-alt)',
                      borderBottom: '1px solid var(--border)',
                    }}
                  >
                    <span
                      className="font-semibold flex items-center gap-2"
                      style={{ color: 'var(--text-primary)' }}
                    >
                      <Cpu className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                      {host.metadata.hostname} — 进程树 (命中 {directMatchCount} / 共 {host.processes.length})
                    </span>
                    <span className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                      {host.metadata.osVersion}
                    </span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-[12.5px] text-left">
                      <thead
                        style={{
                          backgroundColor: 'var(--bg-subtle)',
                          color: 'var(--text-secondary)',
                          borderBottom: '1px solid var(--border)',
                        }}
                      >
                        <tr>
                          <th className="py-2.5 px-4 font-semibold whitespace-nowrap">进程树 (Name)</th>
                          <th className="py-2.5 px-2 font-semibold whitespace-nowrap">PID / PPID</th>
                          <th className="py-2.5 px-2 font-semibold whitespace-nowrap">用户</th>
                          <th className="py-2.5 px-2 font-semibold whitespace-nowrap">网络活动</th>
                          <th className="py-2.5 px-3 font-semibold">完整命令行与路径</th>
                          <th className="py-2.5 px-4 font-semibold text-right whitespace-nowrap">操作</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rows.length === 0 ? (
                          <tr>
                            <td
                              colSpan={6}
                              className="py-10 text-center text-[13px]"
                              style={{ color: 'var(--text-tertiary)' }}
                            >
                              当前筛选条件下无匹配进程（已隐藏系统内置进程，可勾选上方开关查看全量）。
                            </td>
                          </tr>
                        ) : (
                          rows.map(({ proc, depth, hasChildren, isSusp, isSys, isBridgeAncestor }) => {
                            const key = `${host.id}:${proc.pid}`;
                            const isCol = collapsedPids.has(key);
                            const badge = procNetBadges.get(key);
                            const hasEnc = /(-enc|base64|[A-Za-z0-9+/]{32,}={0,2})/i.test(proc.cmdline);
                            return (
                              <tr
                                key={key}
                                id={`proc-row-${host.id}-${proc.pid}`}
                                className="transition hover:bg-[var(--bg-hover)]"
                                style={{
                                  backgroundColor:
                                    highlightedProcKey === key
                                      ? 'var(--accent-soft)'
                                      : isSusp
                                        ? 'var(--red-soft)'
                                        : undefined,
                                  boxShadow:
                                    highlightedProcKey === key
                                      ? 'inset 3px 0 0 var(--accent)'
                                      : undefined,
                                  opacity: isBridgeAncestor ? 0.62 : 1,
                                  borderBottom: '1px solid var(--border-subtle)',
                                }}
                              >
                                <td className="py-2.5 px-4 whitespace-nowrap">
                                  <div
                                    className="flex items-center gap-1.5"
                                    style={{ paddingLeft: `${depth * 18}px` }}
                                  >
                                    {hasChildren ? (
                                      <button
                                        onClick={() =>
                                          setCollapsedPids((prev) => {
                                            const n = new Set(prev);
                                            n.has(key) ? n.delete(key) : n.add(key);
                                            return n;
                                          })
                                        }
                                        className="cursor-pointer"
                                        style={{ color: 'var(--text-tertiary)' }}
                                      >
                                        {isCol ? (
                                          <ChevronRight className="w-3.5 h-3.5" />
                                        ) : (
                                          <ChevronDown className="w-3.5 h-3.5" />
                                        )}
                                      </button>
                                    ) : (
                                      <span
                                        className="w-3.5 inline-block"
                                        style={{ color: 'var(--border-strong)' }}
                                      >
                                        └
                                      </span>
                                    )}
                                    <span
                                      className="font-semibold"
                                      style={{ color: isSusp ? 'var(--red)' : 'var(--text-primary)' }}
                                    >
                                      {proc.name}
                                    </span>
                                    {proc.deleted && (
                                      <span
                                        className="px-1.5 py-0.5 rounded-full text-[10px] font-mono font-semibold"
                                        style={{
                                          backgroundColor: 'var(--red-soft)',
                                          color: 'var(--red)',
                                          border: '1px solid var(--red-border)',
                                        }}
                                      >
                                        DELETED
                                      </span>
                                    )}
                                    {isSusp && !proc.deleted && (
                                      <span
                                        className="px-1.5 py-0.5 rounded-full text-[10px] font-semibold"
                                        style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                      >
                                        可疑
                                      </span>
                                    )}
                                    {isBridgeAncestor && isSys && (
                                      <span
                                        className="px-1.5 py-0.5 rounded-full text-[9.5px]"
                                        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
                                      >
                                        系统父链
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td
                                  className="py-2.5 px-2 font-mono whitespace-nowrap"
                                  style={{ color: 'var(--text-secondary)' }}
                                >
                                  {proc.pid}{' '}
                                  <span style={{ color: 'var(--text-tertiary)' }}>/ {proc.ppid}</span>
                                </td>
                                <td
                                  className="py-2.5 px-2 whitespace-nowrap"
                                  style={{ color: 'var(--text-secondary)' }}
                                >
                                  {proc.user || '-'}
                                </td>
                                <td className="py-2.5 px-2 font-mono whitespace-nowrap">
                                  {badge ? (
                                    <button
                                      onClick={() => jumpToProcessNetwork(host.id, proc.pid, proc.name, isSys)}
                                      onMouseEnter={(e) => {
                                        const r = e.currentTarget.getBoundingClientRect();
                                        openNetworkHover(host.id, proc.pid, proc.name, {
                                          top: r.top,
                                          bottom: r.bottom,
                                          left: r.left,
                                          right: r.right,
                                        });
                                      }}
                                      onMouseLeave={scheduleCloseHover}
                                      className="inline-flex flex-wrap items-center gap-1 cursor-pointer hover:opacity-85"
                                    >
                                      {badge.publicIps > 0 && (
                                        <span
                                          className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                                          style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                        >
                                          公网 ×{badge.publicIps}
                                        </span>
                                      )}
                                      {badge.privateIps > 0 && (
                                        <span
                                          className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                                          style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                                        >
                                          内网 ×{badge.privateIps}
                                        </span>
                                      )}
                                      {badge.listenPorts.length > 0 && (
                                        <span
                                          className="px-2 py-0.5 rounded-full text-[10.5px]"
                                          style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                        >
                                          :{badge.listenPorts[0]}
                                          {badge.listenPorts.length > 1 ? `+${badge.listenPorts.length - 1}` : ''}
                                        </span>
                                      )}
                                    </button>
                                  ) : (connsByProcKey.get(key)?.length || 0) > 0 ? (
                                    <button
                                      onMouseEnter={(e) => {
                                        const r = e.currentTarget.getBoundingClientRect();
                                        openNetworkHover(host.id, proc.pid, proc.name, {
                                          top: r.top,
                                          bottom: r.bottom,
                                          left: r.left,
                                          right: r.right,
                                        });
                                      }}
                                      onMouseLeave={scheduleCloseHover}
                                      onClick={() => {
                                        setNetShowLoopback(true);
                                        jumpToProcessNetwork(host.id, proc.pid, proc.name, isSys);
                                      }}
                                      className="px-2 py-0.5 rounded-full text-[10.5px] cursor-pointer"
                                      style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
                                    >
                                      仅回环
                                    </button>
                                  ) : (
                                    <span style={{ color: 'var(--text-tertiary)' }}>-</span>
                                  )}
                                </td>
                                <td
                                  className="py-2.5 px-3 font-mono text-[11.5px] max-w-xl break-all"
                                  style={{ color: 'var(--text-primary)' }}
                                >
                                  <div>{proc.cmdline}</div>
                                  {proc.exe && proc.exe !== proc.cmdline && (
                                    <div
                                      className="text-[10.5px] mt-0.5"
                                      style={{ color: 'var(--text-tertiary)' }}
                                    >
                                      exe: {proc.exe}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2.5 px-4 text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-1.5">
                                    {hasEnc ? (
                                      <button
                                        onClick={() => onOpenDecoder(proc.cmdline)}
                                        className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                        style={{
                                          backgroundColor: 'var(--purple-soft)',
                                          color: 'var(--purple)',
                                        }}
                                      >
                                        解码载荷
                                      </button>
                                    ) : (
                                      <span style={{ color: 'var(--text-tertiary)' }}>—</span>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* TAB 3: Analyst Network Aggregation & Non-Hairball Topology */}
        {tab === 'network' && (
          <div className="space-y-5">
            {/* Unified Analyst Filter Bar (controls BOTH topology & all aggregated tables!) */}
            <div className="apple-card rounded-2xl p-4 space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <div className="relative flex-1 min-w-[230px] max-w-md">
                  <Search
                    className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2"
                    style={{ color: 'var(--text-tertiary)' }}
                  />
                  <input
                    type="text"
                    value={netSearch}
                    onChange={(e) => setNetSearch(e.target.value)}
                    placeholder="过滤远端 IP、端口、进程名或可执行路径..."
                    className="apple-input w-full pl-9 pr-3 py-1.5 text-[13px]"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[12px]">
                  <label
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none font-medium"
                    style={
                      netShowPublic
                        ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)', border: '1px solid var(--red-border)' }
                        : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', border: '1px solid var(--border)' }
                    }
                  >
                    <input
                      type="checkbox"
                      checked={netShowPublic}
                      onChange={(e) => setNetShowPublic(e.target.checked)}
                      className="accent-[var(--red-solid)] cursor-pointer"
                    />
                    公网外联 ({netNoiseStats.totalPublicIps} IP)
                  </label>

                  <label
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none font-medium"
                    style={
                      netShowPrivate
                        ? { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)', border: '1px solid var(--orange-border)' }
                        : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', border: '1px solid var(--border)' }
                    }
                  >
                    <input
                      type="checkbox"
                      checked={netShowPrivate}
                      onChange={(e) => setNetShowPrivate(e.target.checked)}
                      className="accent-[var(--orange-solid)] cursor-pointer"
                    />
                    内网出站 ({netNoiseStats.totalPrivateIps} IP)
                  </label>

                  <label
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none font-medium"
                    style={
                      netShowLoopback
                        ? { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }
                        : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', border: '1px solid var(--border)' }
                    }
                  >
                    <input
                      type="checkbox"
                      checked={netShowLoopback}
                      onChange={(e) => setNetShowLoopback(e.target.checked)}
                      className="accent-[var(--accent)] cursor-pointer"
                    />
                    显示本地回环 (127.0.0.1 / ::1)
                    {!netShowLoopback && netNoiseStats.loopbackConns > 0 && (
                      <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                        (已隐藏 {netNoiseStats.loopbackConns})
                      </span>
                    )}
                  </label>

                  <label
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full cursor-pointer select-none font-medium"
                    style={
                      netShowSystemProcs
                        ? { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }
                        : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', border: '1px solid var(--border)' }
                    }
                  >
                    <input
                      type="checkbox"
                      checked={netShowSystemProcs}
                      onChange={(e) => setNetShowSystemProcs(e.target.checked)}
                      className="accent-[var(--accent)] cursor-pointer"
                    />
                    显示系统内置进程
                    {!netShowSystemProcs && netNoiseStats.systemConns > 0 && (
                      <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                        (已隐藏 {netNoiseStats.systemConns})
                      </span>
                    )}
                  </label>
                </div>
              </div>

              {/* Compact Analyst Summary Metrics */}
              <div
                className="flex flex-wrap items-center gap-5 pt-2.5 text-[12px]"
                style={{ borderTop: '1px solid var(--border-subtle)', color: 'var(--text-secondary)' }}
              >
                <span>
                  外联目标 IP：<strong className="font-mono" style={{ color: 'var(--text-primary)' }}>{remoteIpAggs.length}</strong>
                  {' '}（公网 <strong className="font-mono" style={{ color: 'var(--red)' }}>{remoteIpAggs.filter((a) => a.scope === 'public').length}</strong> · 内网 <strong className="font-mono" style={{ color: 'var(--orange)' }}>{remoteIpAggs.filter((a) => a.scope === 'private').length}</strong>）
                </span>
                <span>
                  活跃联网进程：<strong className="font-mono" style={{ color: 'var(--accent)' }}>{netProcAggs.length}</strong> 个
                </span>
                <span>
                  对外暴露监听：<strong className="font-mono" style={{ color: 'var(--purple)' }}>{listenerAggs.filter((l) => l.exposed).length}</strong> 个
                </span>
                <span>
                  去重连接数：<strong className="font-mono" style={{ color: 'var(--text-primary)' }}>{filteredNetworkConns.length}</strong> 条
                </span>
              </div>
            </div>

            {/* Clean Aggregated Network Topology Card */}
            <div className="apple-card rounded-2xl p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3
                    className="text-[15px] font-semibold flex items-center gap-2"
                    style={{ color: 'var(--text-primary)' }}
                  >
                    <Globe className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                    主机 ↔ 进程 ↔ 远端 IP 聚合通信拓扑图
                  </h3>
                  <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                    默认隐藏本地回环与系统噪声，同进程到同一 IP 的多条短连接自动合并为单条带计数聚合边；点击下方表格“聚焦拓扑”可孤立单点链路，点击远端 IP 节点跨全库反查。
                  </p>
                </div>
                <button
                  onClick={() => setNetGraphCollapsed((v) => !v)}
                  className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  {netGraphCollapsed ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
                  {netGraphCollapsed ? '展开拓扑图' : '收起拓扑图'}
                </button>
              </div>
              {!netGraphCollapsed && (
                <HostNetworkGraph
                  connections={filteredNetworkConns}
                  hostsById={hostsById}
                  theme={theme}
                  focusTarget={netFocus}
                  showAllTargets={netGraphExpandedAll}
                  hiddenLoopbackCount={!netShowLoopback ? netNoiseStats.loopbackConns : 0}
                  hiddenSystemCount={!netShowSystemProcs ? netNoiseStats.systemConns : 0}
                  onToggleShowAll={() => setNetGraphExpandedAll((v) => !v)}
                  onClearFocus={() => setNetFocus(null)}
                  onSelectIp={onHuntIoc}
                  onHoverProc={(hostId, pid, rect) => openProcessHover(hostId, pid, rect)}
                  onLeaveHover={scheduleCloseHover}
                />
              )}
            </div>

            {/* Multi-Perspective Network Aggregation Panel */}
            <div className="apple-card rounded-2xl overflow-hidden">
              <div
                className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-[13px]"
                style={{
                  backgroundColor: 'var(--bg-surface-alt)',
                  borderBottom: '1px solid var(--border)',
                }}
              >
                <div className="apple-segmented">
                  {[
                    { id: 'by_ip', label: `按远端 IP 聚合 (${remoteIpAggs.length})` },
                    { id: 'by_proc', label: `按联网进程聚合 (${netProcAggs.length})` },
                    { id: 'listeners', label: `监听端口汇总 (${listenerAggs.length})` },
                    { id: 'raw', label: `去重连接明细 (${filteredNetworkConns.length})` },
                  ].map((m) => (
                    <button
                      key={m.id}
                      onClick={() => setNetViewMode(m.id as typeof netViewMode)}
                      data-active={netViewMode === m.id}
                      className="apple-segmented-item px-3 py-1.5 text-[12px]"
                    >
                      {m.label}
                    </button>
                  ))}
                </div>
                {netFocus && (
                  <button
                    onClick={() => setNetFocus(null)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11.5px] font-medium cursor-pointer"
                    style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                  >
                    <Focus className="w-3 h-3" />
                    当前聚焦：{netFocus.kind === 'ip' ? netFocus.ip : netFocus.label}
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>

              {/* VIEW A: Aggregate by Remote IP */}
              {netViewMode === 'by_ip' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-[12.5px] text-left">
                    <thead
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <tr>
                        <th className="py-2.5 px-4 font-semibold whitespace-nowrap">远端目标 IP</th>
                        <th className="py-2.5 px-3 font-semibold whitespace-nowrap">涉及程序 (悬停看详情 · 点击聚焦)</th>
                        <th className="py-2.5 px-3 font-semibold whitespace-nowrap">目标端口</th>
                        <th className="py-2.5 px-2 font-semibold whitespace-nowrap">连接数</th>
                        <th className="py-2.5 px-3 font-semibold whitespace-nowrap">来源主机</th>
                        <th className="py-2.5 px-4 font-semibold text-right whitespace-nowrap">操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {remoteIpAggs.length === 0 ? (
                        <tr>
                          <td
                            colSpan={6}
                            className="py-10 text-center text-[13px]"
                            style={{ color: 'var(--text-tertiary)' }}
                          >
                            当前条件下无外联目标 IP（已自动隐藏 127.0.0.1 / ::1 本地回环与系统内置进程）。
                          </td>
                        </tr>
                      ) : (
                        remoteIpAggs.slice(0, netListLimit).map((agg) => {
                          const rowKey = `ip:${agg.remoteIp}`;
                          const expanded = expandedNetRows.has(rowKey);
                          const sb = SCOPE_BADGE[agg.scope];
                          return (
                            <React.Fragment key={rowKey}>
                              <tr
                                onClick={() => toggleSetItem(setExpandedNetRows, rowKey)}
                                className="transition hover:bg-[var(--bg-hover)] cursor-pointer"
                                style={{
                                  backgroundColor: agg.isSuspicious ? 'var(--red-soft)' : undefined,
                                  borderBottom: '1px solid var(--border-subtle)',
                                }}
                              >
                                <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                                  <div className="flex items-center gap-2">
                                    {expanded ? (
                                      <ChevronDown className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                                    )}
                                    <span
                                      className="font-bold"
                                      style={{ color: agg.scope === 'public' ? 'var(--red)' : 'var(--text-primary)' }}
                                    >
                                      {agg.remoteIp}
                                    </span>
                                    <span
                                      className="px-2 py-0.5 rounded-full font-sans text-[10.5px] font-semibold"
                                      style={{ backgroundColor: sb.bg, color: sb.fg }}
                                    >
                                      {sb.label}
                                    </span>
                                    {agg.isSuspicious && (
                                      <span
                                        className="px-1.5 py-0.5 rounded-full font-sans text-[10px] font-bold"
                                        style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}
                                      >
                                        高危
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3">
                                  <div className="flex flex-wrap gap-1.5">
                                    {agg.processes.slice(0, 6).map((p) => (
                                      <button
                                        key={`${p.hostId}:${p.pid}`}
                                        onClick={(e) => {
                                          e.stopPropagation();
                                          setNetFocus({
                                            kind: 'proc',
                                            key: `${p.hostId}:${p.pid}`,
                                            label: `${p.processName} (${p.pid})`,
                                          });
                                          setNetGraphCollapsed(false);
                                        }}
                                        onMouseEnter={(e) => {
                                          const r = e.currentTarget.getBoundingClientRect();
                                          openProcessHover(p.hostId, p.pid, {
                                            top: r.top,
                                            bottom: r.bottom,
                                            left: r.left,
                                            right: r.right,
                                          });
                                        }}
                                        onMouseLeave={scheduleCloseHover}
                                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg font-mono text-[11px] cursor-pointer hover:opacity-80"
                                        style={
                                          p.isSuspicious
                                            ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                                            : { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }
                                        }
                                      >
                                        <span className="font-semibold">{p.processName}</span>
                                        <span className="opacity-70">({p.pid})</span>
                                        <span className="opacity-75">×{p.count}</span>
                                      </button>
                                    ))}
                                    {agg.processes.length > 6 && (
                                      <span
                                        className="px-2 py-0.5 rounded-lg text-[11px]"
                                        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
                                      >
                                        +{agg.processes.length - 6} 进程
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3 font-mono text-[11.5px]">
                                  <div className="flex flex-wrap gap-1">
                                    {agg.ports.slice(0, 6).map((pt) => (
                                      <span
                                        key={pt}
                                        className="px-1.5 py-0.5 rounded"
                                        style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                                      >
                                        :{pt}
                                      </span>
                                    ))}
                                    {agg.ports.length > 6 && (
                                      <span className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                                        +{agg.ports.length - 6}
                                      </span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2.5 px-2 font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>
                                  {agg.totalConnections}
                                </td>
                                <td className="py-2.5 px-3 text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                                  {agg.hosts.join(', ')}
                                </td>
                                <td className="py-2.5 px-4 text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-1.5">
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setNetFocus({ kind: 'ip', ip: agg.remoteIp });
                                        setNetGraphCollapsed(false);
                                      }}
                                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                      style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                    >
                                      聚焦拓扑
                                    </button>
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        onHuntIoc(agg.remoteIp);
                                      }}
                                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                      style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                                    >
                                      跨源反查
                                    </button>
                                  </div>
                                </td>
                              </tr>
                              {expanded && (
                                <tr style={{ backgroundColor: 'var(--bg-surface-alt)' }}>
                                  <td colSpan={6} className="px-8 py-3">
                                    <div className="space-y-1.5">
                                      <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                                        关联程序与底层四元组明细 ({agg.rawConnections.length} 条去重连接)：
                                      </div>
                                      {agg.rawConnections.slice(0, 40).map((rc) => (
                                        <div
                                          key={rc.key}
                                          className="flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg font-mono text-[11.5px]"
                                          style={{ backgroundColor: 'var(--bg-code)', border: '1px solid var(--border-subtle)' }}
                                        >
                                          <div className="flex flex-wrap items-center gap-2">
                                            <span className="font-sans font-semibold" style={{ color: 'var(--text-primary)' }}>
                                              {rc.hostname}
                                            </span>
                                            <span style={{ color: 'var(--accent)' }}>
                                              {rc.processName} ({rc.pid})
                                            </span>
                                            <span style={{ color: 'var(--text-tertiary)' }}>
                                              {rc.proto} {rc.state}
                                            </span>
                                            <span style={{ color: 'var(--text-secondary)' }}>
                                              {rc.localIp}:{rc.localPort} → {rc.remoteIp}:{rc.remotePort}
                                            </span>
                                            {rc.count > 1 && (
                                              <span
                                                className="px-1.5 rounded font-semibold"
                                                style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                              >
                                                ×{rc.count}
                                              </span>
                                            )}
                                          </div>
                                          {rc.exe && (
                                            <span className="text-[10.5px] truncate max-w-sm" style={{ color: 'var(--text-tertiary)' }}>
                                              {rc.exe}
                                            </span>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                  {remoteIpAggs.length > netListLimit && (
                    <div className="px-4 py-3 flex items-center justify-between text-[12px]" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                      <span>当前展示 Top {netListLimit} / 共 {remoteIpAggs.length.toLocaleString()} 个远端目标 IP</span>
                      <button
                        onClick={() => setNetListLimit((n) => n + 100)}
                        className="apple-btn-secondary px-3 py-1 text-[12px]"
                      >
                        再加载 100 个 IP
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* VIEW B: Aggregate by Networked Process (ONLY processes with network connections!) */}
              {netViewMode === 'by_proc' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-[12.5px] text-left">
                    <thead
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <tr>
                        <th className="py-2.5 px-4 font-semibold">联网进程 (PID · 用户)</th>
                        <th className="py-2.5 px-3 font-semibold">公网外联目标</th>
                        <th className="py-2.5 px-3 font-semibold">内网通信目标</th>
                        <th className="py-2.5 px-3 font-semibold">监听端口</th>
                        <th className="py-2.5 px-4 font-semibold text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      {netProcAggs.length === 0 ? (
                        <tr>
                          <td
                            colSpan={5}
                            className="py-10 text-center text-[13px]"
                            style={{ color: 'var(--text-tertiary)' }}
                          >
                            当前筛选条件下无活跃联网进程。
                          </td>
                        </tr>
                      ) : (
                        netProcAggs.slice(0, netListLimit).map((proc) => {
                          const rowKey = `proc:${proc.key}`;
                          const expanded = expandedNetRows.has(rowKey);
                          return (
                            <React.Fragment key={rowKey}>
                              <tr
                                onClick={() => toggleSetItem(setExpandedNetRows, rowKey)}
                                className="transition hover:bg-[var(--bg-hover)] cursor-pointer"
                                style={{
                                  backgroundColor: proc.isSuspicious ? 'var(--red-soft)' : undefined,
                                  borderBottom: '1px solid var(--border-subtle)',
                                }}
                              >
                                <td className="py-2.5 px-4">
                                  <div
                                    className="flex items-center gap-1.5 flex-wrap"
                                    onMouseEnter={(e) => {
                                      const r = e.currentTarget.getBoundingClientRect();
                                      openProcessHover(proc.hostId, proc.pid, {
                                        top: r.top,
                                        bottom: r.bottom,
                                        left: r.left,
                                        right: r.right,
                                      });
                                    }}
                                    onMouseLeave={scheduleCloseHover}
                                  >
                                    {expanded ? (
                                      <ChevronDown className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--text-tertiary)' }} />
                                    ) : (
                                      <ChevronRight className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--text-tertiary)' }} />
                                    )}
                                    <span
                                      className="font-semibold underline decoration-dotted underline-offset-4"
                                      style={{ color: proc.isSuspicious ? 'var(--red)' : 'var(--text-primary)' }}
                                    >
                                      {proc.processName}
                                    </span>
                                    <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                                      (PID {proc.pid})
                                    </span>
                                    <span
                                      className="px-1.5 py-0.5 rounded-full text-[10px]"
                                      style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
                                    >
                                      {proc.hostname}
                                    </span>
                                    {proc.isSystemProc && (
                                      <span
                                        className="px-1.5 py-0.5 rounded-full text-[10px]"
                                        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
                                      >
                                        系统
                                      </span>
                                    )}
                                  </div>
                                  {(proc.exe || proc.user) && (
                                    <div
                                      className="font-mono text-[10.5px] mt-0.5 pl-5 truncate max-w-xs"
                                      style={{ color: 'var(--text-tertiary)' }}
                                      title={proc.exe}
                                    >
                                      {[proc.user, proc.exe].filter(Boolean).join(' · ')}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2.5 px-3">
                                  {proc.publicTargets.length === 0 ? (
                                    <span className="text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>—</span>
                                  ) : (
                                    <div className="flex flex-wrap gap-1 font-mono text-[11px]">
                                      {proc.publicTargets.slice(0, 4).map((t) => (
                                        <button
                                          key={t.remoteIp}
                                          onClick={(e) => {
                                            e.stopPropagation();
                                            onHuntIoc(t.remoteIp);
                                          }}
                                          className="px-2 py-0.5 rounded-lg cursor-pointer hover:opacity-80"
                                          style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                          title={`端口: ${t.ports.join(', ')} · 点击跨源反查`}
                                        >
                                          {t.remoteIp}
                                          {t.ports.length > 0 ? `:${t.ports[0]}` : ''}
                                          {t.count > 1 ? ` ×${t.count}` : ''}
                                        </button>
                                      ))}
                                      {proc.publicTargets.length > 4 && (
                                        <span className="px-1.5 py-0.5 text-[10.5px]" style={{ color: 'var(--red)' }}>
                                          +{proc.publicTargets.length - 4} IP
                                        </span>
                                      )}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2.5 px-3">
                                  {proc.privateTargets.length === 0 ? (
                                    <span className="text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>—</span>
                                  ) : (
                                    <div className="flex flex-wrap gap-1 font-mono text-[11px]">
                                      {proc.privateTargets.slice(0, 3).map((t) => (
                                        <span
                                          key={t.remoteIp}
                                          className="px-2 py-0.5 rounded-lg"
                                          style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                                        >
                                          {t.remoteIp}
                                          {t.ports.length > 0 ? `:${t.ports[0]}` : ''}
                                          {t.count > 1 ? ` ×${t.count}` : ''}
                                        </span>
                                      ))}
                                      {proc.privateTargets.length > 3 && (
                                        <span className="px-1.5 py-0.5 text-[10.5px]" style={{ color: 'var(--orange)' }}>
                                          +{proc.privateTargets.length - 3}
                                        </span>
                                      )}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2.5 px-3 font-mono text-[11px]">
                                  {proc.listeners.length === 0 ? (
                                    <span style={{ color: 'var(--text-tertiary)' }}>—</span>
                                  ) : (
                                    <div className="flex flex-wrap gap-1">
                                      {proc.listeners.slice(0, 4).map((l, i) => (
                                        <span
                                          key={i}
                                          className="px-2 py-0.5 rounded-lg"
                                          style={
                                            l.exposed
                                              ? { backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }
                                              : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                                          }
                                        >
                                          {l.localIp}:{l.port}
                                          {l.count > 1 ? ` ×${l.count}` : ''}
                                        </span>
                                      ))}
                                    </div>
                                  )}
                                </td>
                                <td className="py-2.5 px-4 text-right whitespace-nowrap">
                                  {proc.totalOutbound > 0 && (
                                    <button
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        setNetFocus({
                                          kind: 'proc',
                                          key: proc.key,
                                          label: `${proc.processName} (${proc.pid})`,
                                        });
                                        setNetGraphCollapsed(false);
                                      }}
                                      className="px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                      style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                    >
                                      聚焦拓扑
                                    </button>
                                  )}
                                </td>
                              </tr>
                              {expanded && (
                                <tr style={{ backgroundColor: 'var(--bg-surface-alt)' }}>
                                  <td colSpan={5} className="px-8 py-3 space-y-2">
                                    {proc.cmdline && (
                                      <div
                                        className="p-2 rounded-lg font-mono text-[11px] break-all"
                                        style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}
                                      >
                                        <strong style={{ color: 'var(--text-primary)' }}>Cmdline: </strong>
                                        {proc.cmdline}
                                      </div>
                                    )}
                                    <div className="space-y-1">
                                      {proc.rawConnections.slice(0, 40).map((rc) => (
                                        <div
                                          key={rc.key}
                                          className="flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg font-mono text-[11px]"
                                          style={{ backgroundColor: 'var(--bg-code)', border: '1px solid var(--border-subtle)' }}
                                        >
                                          <div className="flex flex-wrap items-center gap-2">
                                            <span>{rc.proto} {rc.state}</span>
                                            <span style={{ color: 'var(--text-secondary)' }}>
                                              {rc.localIp}:{rc.localPort} → {rc.isListen ? '(LISTEN)' : `${rc.remoteIp}:${rc.remotePort}`}
                                            </span>
                                            {rc.count > 1 && (
                                              <span
                                                className="px-1.5 rounded font-semibold"
                                                style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                              >
                                                ×{rc.count}
                                              </span>
                                            )}
                                          </div>
                                          {!rc.isListen && rc.remoteIp && (
                                            <button
                                              onClick={() => onHuntIoc(rc.remoteIp)}
                                              className="font-sans text-[11px] font-medium cursor-pointer"
                                              style={{ color: 'var(--orange)' }}
                                            >
                                              反查 {rc.remoteIp}
                                            </button>
                                          )}
                                        </div>
                                      ))}
                                    </div>
                                  </td>
                                </tr>
                              )}
                            </React.Fragment>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                  {netProcAggs.length > netListLimit && (
                    <div className="px-4 py-3 flex items-center justify-between text-[12px]" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                      <span>当前展示 Top {netListLimit} / 共 {netProcAggs.length.toLocaleString()} 个联网进程</span>
                      <button
                        onClick={() => setNetListLimit((n) => n + 100)}
                        className="apple-btn-secondary px-3 py-1 text-[12px]"
                      >
                        再加载 100 个进程
                      </button>
                    </div>
                  )}
                </div>
              )}

              {/* VIEW C: Deduplicated Listening Ports */}
              {netViewMode === 'listeners' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-[12.5px] text-left">
                    <thead
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <tr>
                        <th className="py-2.5 px-4 font-semibold">主机</th>
                        <th className="py-2.5 px-3 font-semibold">监听地址与端口</th>
                        <th className="py-2.5 px-3 font-semibold">暴露范围</th>
                        <th className="py-2.5 px-3 font-semibold">所属进程 (PID)</th>
                        <th className="py-2.5 px-3 font-semibold">运行用户与路径</th>
                        <th className="py-2.5 px-4 font-semibold text-right">句柄数</th>
                      </tr>
                    </thead>
                    <tbody className="font-mono">
                      {listenerAggs.length === 0 ? (
                        <tr>
                          <td
                            colSpan={6}
                            className="py-10 text-center font-sans text-[13px]"
                            style={{ color: 'var(--text-tertiary)' }}
                          >
                            当前筛选条件下无监听端口（可勾选“显示系统内置进程”或“显示本地回环”查看全部监听）。
                          </td>
                        </tr>
                      ) : (
                        listenerAggs.map((l) => (
                          <tr
                            key={l.key}
                            className="transition hover:bg-[var(--bg-hover)]"
                            style={{ borderBottom: '1px solid var(--border-subtle)' }}
                          >
                            <td className="py-2.5 px-4 font-sans font-semibold" style={{ color: 'var(--text-primary)' }}>
                              {l.hostname}
                            </td>
                            <td className="py-2.5 px-3 font-bold" style={{ color: 'var(--text-primary)' }}>
                              <span style={{ color: 'var(--text-tertiary)' }}>{l.proto}</span> {l.localIp}:{l.localPort}
                            </td>
                            <td className="py-2.5 px-3 font-sans">
                              <span
                                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold"
                                style={
                                  l.exposed
                                    ? { backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }
                                    : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                                }
                              >
                                <Radio className="w-3 h-3" />
                                {l.exposed ? '对外监听' : '仅本机'}
                              </span>
                            </td>
                            <td className="py-2.5 px-3" style={{ color: 'var(--accent)' }}>
                              <button
                                onClick={() => jumpToProcessInTree(l.hostId, l.pid, l.isSystemProc)}
                                onMouseEnter={(e) => {
                                  const r = e.currentTarget.getBoundingClientRect();
                                  openProcessHover(l.hostId, l.pid, {
                                    top: r.top,
                                    bottom: r.bottom,
                                    left: r.left,
                                    right: r.right,
                                  });
                                }}
                                onMouseLeave={scheduleCloseHover}
                                className="cursor-pointer hover:underline text-left"
                              >
                                {l.processName} <span style={{ color: 'var(--text-tertiary)' }}>({l.pid})</span>
                              </button>
                            </td>
                            <td className="py-2.5 px-3 text-[11.5px] max-w-md truncate" style={{ color: 'var(--text-secondary)' }}>
                              {[l.user, l.exe].filter(Boolean).join(' · ') || '—'}
                            </td>
                            <td className="py-2.5 px-4 text-right" style={{ color: 'var(--text-secondary)' }}>
                              ×{l.count}
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              )}

              {/* VIEW D: Deduplicated Raw Connections */}
              {netViewMode === 'raw' && (
                <div className="overflow-x-auto">
                  <table className="w-full text-[12.5px] text-left">
                    <thead
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <tr>
                        <th className="py-2.5 px-4 font-semibold">主机</th>
                        <th className="py-2.5 px-3 font-semibold">协议 / 状态</th>
                        <th className="py-2.5 px-3 font-semibold">进程 (PID)</th>
                        <th className="py-2.5 px-3 font-semibold">本地地址</th>
                        <th className="py-2.5 px-3 font-semibold">远端地址</th>
                        <th className="py-2.5 px-4 font-semibold text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="font-mono">
                      {filteredNetworkConns.slice(0, 400).map((c) => {
                        const sb = SCOPE_BADGE[c.remoteScope];
                        return (
                          <tr
                            key={c.key}
                            className="transition hover:bg-[var(--bg-hover)]"
                            style={{
                              backgroundColor: c.remoteScope === 'public' ? 'var(--red-soft)' : undefined,
                              borderBottom: '1px solid var(--border-subtle)',
                            }}
                          >
                            <td
                              className="py-2.5 px-4 font-sans font-semibold"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              {c.hostname}
                            </td>
                            <td className="py-2.5 px-3">
                              <span style={{ color: 'var(--text-primary)' }}>{c.proto}</span>{' '}
                              <span style={{ color: 'var(--text-tertiary)' }}>{c.state}</span>
                              {c.count > 1 && (
                                <span
                                  className="ml-1.5 px-1.5 py-0.2 rounded font-semibold text-[10.5px]"
                                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                                >
                                  ×{c.count}
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-3" style={{ color: 'var(--accent)' }}>
                              <button
                                onClick={() => jumpToProcessInTree(c.hostId, c.pid, c.isSystemProc)}
                                onMouseEnter={(e) => {
                                  const r = e.currentTarget.getBoundingClientRect();
                                  openProcessHover(c.hostId, c.pid, {
                                    top: r.top,
                                    bottom: r.bottom,
                                    left: r.left,
                                    right: r.right,
                                  });
                                }}
                                onMouseLeave={scheduleCloseHover}
                                className="cursor-pointer hover:underline text-left"
                              >
                                {c.processName}{' '}
                                <span style={{ color: 'var(--text-tertiary)' }}>({c.pid})</span>
                              </button>
                            </td>
                            <td className="py-2.5 px-3" style={{ color: 'var(--text-secondary)' }}>
                              {c.localIp}:{c.localPort}
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={c.remoteScope === 'public' ? 'font-bold' : ''}
                                style={{ color: c.remoteScope === 'public' ? 'var(--red)' : 'var(--text-primary)' }}
                              >
                                {c.isListen ? '(LISTEN)' : `${c.remoteIp}:${c.remotePort}`}
                              </span>
                              {!c.isListen && (
                                <span
                                  className="ml-2 px-1.5 py-0.5 rounded-full font-sans text-[10px] font-semibold"
                                  style={{ backgroundColor: sb.bg, color: sb.fg }}
                                >
                                  {sb.label}
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-4 text-right font-sans">
                              {!c.isListen && c.remoteIp && (
                                <button
                                  onClick={() => onHuntIoc(c.remoteIp)}
                                  className="px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer transition"
                                  style={{
                                    backgroundColor: 'var(--orange-soft)',
                                    color: 'var(--orange)',
                                  }}
                                >
                                  跨源反查
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 4: Persistence, Local Accounts & Dropped Files */}
        {tab === 'persistence' && (
          <div className="space-y-5">
            <div className="apple-card rounded-2xl overflow-hidden">
              <div
                className="px-5 py-3.5 text-[14px] font-semibold flex items-center gap-2"
                style={{
                  backgroundColor: 'var(--bg-surface-alt)',
                  borderBottom: '1px solid var(--border)',
                  color: 'var(--text-primary)',
                }}
              >
                <KeyRound className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
                持久化自启动机制体检 (Cron / Systemd / 计划任务 / 服务 / 注册表 / WMI / SSH Keys / Preload)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-[12.5px] text-left">
                  <thead
                    style={{
                      backgroundColor: 'var(--bg-subtle)',
                      color: 'var(--text-secondary)',
                      borderBottom: '1px solid var(--border)',
                    }}
                  >
                    <tr>
                      <th className="py-2.5 px-4 font-semibold">主机</th>
                      <th className="py-2.5 px-3 font-semibold">类型</th>
                      <th className="py-2.5 px-3 font-semibold">名称 / 用户</th>
                      <th className="py-2.5 px-3 font-semibold">路径与执行载荷</th>
                      <th className="py-2.5 px-4 font-semibold text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeHosts.flatMap((h) =>
                      h.persistence.map((p) => {
                        const isRisky =
                          p.category === 'preload' ||
                          p.category === 'wmi' ||
                          /(curl.*\|.*sh|\/tmp\/|\/dev\/shm\/|\\Public\\|-enc|backdoor|kali|libhide)/i.test(
                            p.command + ' ' + p.name,
                          );
                        return (
                          <tr
                            key={`${h.id}_${p.id}`}
                            className="transition hover:bg-[var(--bg-hover)]"
                            style={{
                              backgroundColor: isRisky ? 'var(--red-soft)' : undefined,
                              borderBottom: '1px solid var(--border-subtle)',
                            }}
                          >
                            <td
                              className="py-2.5 px-4 font-semibold"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              {h.metadata.hostname}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span
                                className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                                style={
                                  isRisky
                                    ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                                    : {
                                        backgroundColor: 'var(--bg-subtle)',
                                        color: 'var(--text-secondary)',
                                      }
                                }
                              >
                                {PERSIST_LABELS[p.category] || p.category}
                              </span>
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                                {p.name}
                              </div>
                              <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                                {p.user}
                              </div>
                            </td>
                            <td
                              className="py-2.5 px-3 font-mono text-[11.5px] max-w-xl break-all"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              <div>{p.command}</div>
                              <div
                                className="text-[10.5px] mt-0.5"
                                style={{ color: 'var(--text-tertiary)' }}
                              >
                                {p.path}
                              </div>
                            </td>
                            <td className="py-2.5 px-4 text-right whitespace-nowrap">
                              <div className="inline-flex gap-1.5">
                                {/-enc/i.test(p.command) ? (
                                  <button
                                    onClick={() => onOpenDecoder(p.command)}
                                    className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                    style={{
                                      backgroundColor: 'var(--purple-soft)',
                                      color: 'var(--purple)',
                                    }}
                                  >
                                    解码载荷
                                  </button>
                                ) : (
                                  <span style={{ color: 'var(--text-tertiary)' }}>—</span>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      }),
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Accounts & Suspicious Files Side-by-side */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="apple-card rounded-2xl p-5 space-y-3">
                <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                  本地特权与可登录账号
                </h3>
                <div className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {activeHosts.flatMap((h) =>
                    h.users.map((u, idx) => {
                      const isShadowRoot =
                        h.metadata.os === 'linux' && u.uid === '0' && u.username !== 'root';
                      return (
                        <div
                          key={`${h.id}_u_${idx}`}
                          className="py-2.5 flex items-center justify-between gap-2"
                        >
                          <div>
                            <div className="flex items-center gap-2 flex-wrap">
                              <span
                                className="font-semibold"
                                style={{ color: 'var(--text-primary)' }}
                              >
                                {u.username}
                              </span>
                              <span
                                className="text-[11px]"
                                style={{ color: 'var(--text-tertiary)' }}
                              >
                                {h.metadata.hostname}
                              </span>
                              {isShadowRoot && (
                                <span
                                  className="px-2 py-0.5 rounded-full text-[10px] font-bold"
                                  style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                >
                                  UID=0 影子后门
                                </span>
                              )}
                              {u.isPrivileged && !isShadowRoot && (
                                <span
                                  className="px-2 py-0.5 rounded-full text-[10px] font-semibold"
                                  style={{
                                    backgroundColor: 'var(--orange-soft)',
                                    color: 'var(--orange)',
                                  }}
                                >
                                  特权账号
                                </span>
                              )}
                            </div>
                            <div
                              className="font-mono text-[11px] mt-0.5"
                              style={{ color: 'var(--text-secondary)' }}
                            >
                              UID/SID: {u.uid} · Shell: {u.shell} · 组: {u.groups.join(', ') || '-'}
                            </div>
                          </div>
                        </div>
                      );
                    }),
                  )}
                </div>
              </div>

              <div className="apple-card rounded-2xl p-5 space-y-3">
                <h3
                  className="text-[15px] font-semibold flex items-center gap-2"
                  style={{ color: 'var(--text-primary)' }}
                >
                  <FileWarning className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
                  临时 / 上传 / 公共目录可疑落地文件
                </h3>
                <div className="divide-y divide-[var(--border-subtle)] text-[12.5px]">
                  {activeHosts.flatMap((h) =>
                    h.suspiciousFiles.map((f, idx) => (
                      <div key={`${h.id}_f_${idx}`} className="py-2.5 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span
                            className="font-mono font-medium break-all"
                            style={{ color: 'var(--red)' }}
                          >
                            {f.path}
                          </span>
                          <span
                            className="text-[11px] shrink-0"
                            style={{ color: 'var(--text-tertiary)' }}
                          >
                            {h.metadata.hostname}
                          </span>
                        </div>
                        <div
                          className="text-[11.5px] flex flex-wrap gap-3"
                          style={{ color: 'var(--text-secondary)' }}
                        >
                          <span>{f.reason}</span>
                          <span className="font-mono">{(f.size / 1024).toFixed(1)} KB</span>
                          <span className="font-mono">{formatTs(f.modifiedAt)}</span>
                        </div>
                      </div>
                    )),
                  )}
                  {activeHosts.every((h) => h.suspiciousFiles.length === 0) && (
                    <div
                      className="py-8 text-center text-[12.5px]"
                      style={{ color: 'var(--text-tertiary)' }}
                    >
                      未发现临时目录可疑文件。
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 5: Unified Chronological Attack Timeline */}
        {tab === 'timeline' && (
          <div className="apple-card rounded-2xl p-6 space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3
                className="text-[16px] font-semibold flex items-center gap-2"
                style={{ color: 'var(--text-primary)' }}
              >
                <Activity className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                统一攻击时间线 ({activeTimeline.length} 条记录)
              </h3>
              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <div className="apple-segmented">
                  {[
                    { id: 'all', label: '全部' },
                    { id: 'process', label: '进程' },
                    { id: 'login', label: '登录' },
                    { id: 'command', label: '命令' },
                    { id: 'persistence', label: '持久化' },
                    { id: 'event', label: '安全事件' },
                    { id: 'file', label: '文件' },
                  ].map((k) => (
                    <button
                      key={k.id}
                      onClick={() => setTlKind(k.id)}
                      data-active={tlKind === k.id}
                      className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
                    >
                      {k.label}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() => setTlHighOnly((v) => !v)}
                  className="px-3 py-1.5 rounded-full text-[12px] font-medium cursor-pointer transition"
                  style={
                    tlHighOnly
                      ? {
                          backgroundColor: 'var(--red-soft)',
                          color: 'var(--red)',
                          border: '1px solid var(--red-border)',
                        }
                      : {
                          backgroundColor: 'var(--bg-subtle)',
                          color: 'var(--text-secondary)',
                          border: '1px solid var(--border)',
                        }
                  }
                >
                  仅严重/高危
                </button>
              </div>
            </div>

            <div
              className="relative pl-6 space-y-3"
              style={{ borderLeft: '2px solid var(--border-strong)' }}
            >
              {activeTimeline.slice(0, tlLimit).map((ev) => {
                const dotColor =
                  ev.severity === 'critical'
                    ? 'var(--red-solid)'
                    : ev.severity === 'high'
                      ? 'var(--orange-solid)'
                      : ev.severity === 'medium'
                        ? 'var(--amber-solid)'
                        : 'var(--accent)';
                return (
                  <div
                    key={ev.id}
                    className="relative rounded-xl p-4 space-y-2"
                    style={{
                      backgroundColor: 'var(--bg-surface-alt)',
                      border: '1px solid var(--border)',
                    }}
                  >
                    <span
                      className="w-3 h-3 rounded-full absolute -left-[31px] top-4"
                      style={{
                        backgroundColor: dotColor,
                        boxShadow: '0 0 0 4px var(--bg-surface)',
                      }}
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className="font-mono text-[11.5px] font-semibold"
                          style={{ color: 'var(--accent)' }}
                        >
                          {formatTs(ev.timestamp)}
                        </span>
                        <span
                          className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                          style={{
                            backgroundColor: 'var(--bg-subtle)',
                            color: 'var(--text-secondary)',
                          }}
                        >
                          {ev.hostname}
                        </span>
                        {ev.severity !== 'info' && <SeverityBadge severity={ev.severity} />}
                        <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                          {ev.title}
                        </span>
                      </div>
                    </div>
                    <div
                      className="font-mono text-[11.5px] break-all"
                      style={{ color: 'var(--text-secondary)' }}
                    >
                      {ev.detail}
                    </div>
                    {(ev.actor || ev.sourceIp) && (
                      <div
                        className="text-[11.5px] flex items-center gap-3"
                        style={{ color: 'var(--text-tertiary)' }}
                      >
                        {ev.actor && <span>主体: {ev.actor}</span>}
                        {ev.sourceIp && (
                          <button
                            onClick={() => onHuntIoc(ev.sourceIp!)}
                            className="font-medium hover:underline cursor-pointer"
                            style={{ color: 'var(--orange)' }}
                          >
                            来源 IP: {ev.sourceIp} (点此反查)
                          </button>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
            {activeTimeline.length > tlLimit && (
              <div className="text-center pt-2">
                <button
                  onClick={() => setTlLimit((n) => n + 120)}
                  className="apple-btn-secondary px-4 py-1.5 text-[12px]"
                >
                  加载更多时间线事件（已显示 {tlLimit} / 共 {activeTimeline.length.toLocaleString()}）
                </button>
              </div>
            )}
          </div>
        )}

        {/* TAB 6: Multi-Host Fleet Stacking (Rarity Analysis!) */}
        {tab === 'stacking' && (
          <div className="apple-card rounded-2xl p-6 space-y-5">
            {hosts.length < 2 ? (
              <div className="py-12 text-center space-y-3">
                <HardDrive
                  className="w-10 h-10 mx-auto opacity-45"
                  style={{ color: 'var(--accent)' }}
                />
                <h3
                  className="text-[17px] font-semibold"
                  style={{ color: 'var(--text-primary)' }}
                >
                  多机稀有度对比 (Fleet Stacking) 需要至少 2 台主机取证包
                </h3>
                <p
                  className="text-[13px] max-w-md mx-auto leading-relaxed"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  应急排查时，点击上方「追加主机取证包」再拖入 1 台或几台同网段正常业务机器的 .zip，系统将自动折叠所有机器共有的正常基线，把只在 1 台机器上冒出来的异常进程、计划任务、外联 IP 和后门账号直接置顶标红。
                </p>
                <button
                  onClick={() => addInputRef.current?.click()}
                  className="apple-btn-primary px-4 py-2 text-[13px]"
                >
                  + 追加主机 .zip 进行多机对比
                </button>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3
                      className="text-[16px] font-semibold"
                      style={{ color: 'var(--text-primary)' }}
                    >
                      多机稀有度对比 (Stacking · 共 {hosts.length} 台主机)
                    </h3>
                    <p className="text-[12.5px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                      只在 1 台机器上出现的孤立进程/持久化/公网外联/特权账号自动置顶，同业务机器共有基线自动降噪。
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[12px]">
                    <div className="apple-segmented">
                      {[
                        { id: 'all', label: '全部维度' },
                        { id: 'process', label: '进程' },
                        { id: 'persistence', label: '持久化' },
                        { id: 'outbound', label: '外联' },
                        { id: 'listener', label: '监听' },
                        { id: 'user', label: '账号' },
                      ].map((c) => (
                        <button
                          key={c.id}
                          onClick={() => setStackCat(c.id as typeof stackCat)}
                          data-active={stackCat === c.id}
                          className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
                        >
                          {c.label}
                        </button>
                      ))}
                    </div>
                    <button
                      onClick={() => setRareOnly((v) => !v)}
                      className="px-3 py-1.5 rounded-full text-[12px] font-medium cursor-pointer transition"
                      style={
                        rareOnly
                          ? {
                              backgroundColor: 'var(--orange-soft)',
                              color: 'var(--orange)',
                              border: '1px solid var(--orange-border)',
                            }
                          : {
                              backgroundColor: 'var(--bg-subtle)',
                              color: 'var(--text-secondary)',
                              border: '1px solid var(--border)',
                            }
                      }
                    >
                      仅看稀有/可疑项
                    </button>
                  </div>
                </div>

                <div
                  className="overflow-x-auto rounded-xl"
                  style={{ border: '1px solid var(--border)' }}
                >
                  <table className="w-full text-[12.5px] text-left">
                    <thead
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <tr>
                        <th className="py-2.5 px-4 font-semibold">出现频次 (稀有度)</th>
                        <th className="py-2.5 px-3 font-semibold">维度</th>
                        <th className="py-2.5 px-3 font-semibold">资产项</th>
                        <th className="py-2.5 px-3 font-semibold">详情 / 命令</th>
                        <th className="py-2.5 px-4 font-semibold">所在主机</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredStacking.slice(0, stackLimit).map((s) => (
                        <tr
                          key={s.key}
                          className="transition hover:bg-[var(--bg-hover)]"
                          style={{
                            backgroundColor: s.suspicious
                              ? 'var(--red-soft)'
                              : s.isRare
                                ? 'var(--orange-soft)'
                                : undefined,
                            borderBottom: '1px solid var(--border-subtle)',
                          }}
                        >
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <span
                              className="px-2.5 py-0.5 rounded-full font-mono text-[11px] font-bold"
                              style={
                                s.suspicious
                                  ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                                  : s.isRare
                                    ? {
                                        backgroundColor: 'var(--orange-soft)',
                                        color: 'var(--orange)',
                                      }
                                    : {
                                        backgroundColor: 'var(--bg-subtle)',
                                        color: 'var(--text-secondary)',
                                      }
                              }
                            >
                              {s.hostCount} / {s.totalHosts} 台
                              {s.isRare ? ' · 独有' : ''}
                            </span>
                          </td>
                          <td
                            className="py-2.5 px-3 whitespace-nowrap"
                            style={{ color: 'var(--text-secondary)' }}
                          >
                            {s.category}
                          </td>
                          <td
                            className="py-2.5 px-3 font-semibold"
                            style={{ color: 'var(--text-primary)' }}
                          >
                            {s.label}
                          </td>
                          <td
                            className="py-2.5 px-3 font-mono text-[11.5px] max-w-md break-all"
                            style={{ color: 'var(--text-secondary)' }}
                          >
                            {s.detail}
                          </td>
                          <td className="py-2.5 px-4">
                            <div className="flex flex-wrap gap-1.5">
                              {s.hosts.slice(0, 12).map((hn) => (
                                <span
                                  key={hn}
                                  className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                                  style={{
                                    backgroundColor: 'var(--accent-soft)',
                                    color: 'var(--accent)',
                                  }}
                                >
                                  {hn}
                                </span>
                              ))}
                              {s.hosts.length > 12 && (
                                <span className="px-2 py-0.5 rounded-full text-[11px] font-mono" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}>
                                  +{s.hosts.length - 12} 台
                                </span>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {filteredStacking.length > stackLimit && (
                    <div className="px-4 py-3 flex items-center justify-between text-[12px]" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                      <span>当前展示前 {stackLimit} / 共 {filteredStacking.length.toLocaleString()} 项对比资产</span>
                      <button
                        onClick={() => setStackLimit((n) => n + 120)}
                        className="apple-btn-secondary px-3 py-1 text-[12px]"
                      >
                        再加载 120 项
                      </button>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        )}
      </div>

      {/* Bi-directional Floating Hover Detail Popover (Process <-> Network) */}
      {hoverCard && (() => {
        const cardW = 400;
        const vw = typeof window !== 'undefined' ? window.innerWidth : 1440;
        const vh = typeof window !== 'undefined' ? window.innerHeight : 900;
        const left = Math.max(12, Math.min(vw - cardW - 12, hoverCard.rect.left));
        const showBelow = vh - hoverCard.rect.bottom >= 270;
        const posStyle: React.CSSProperties = showBelow
          ? { top: hoverCard.rect.bottom + 8, left, width: Math.min(cardW, vw - 24) }
          : { bottom: vh - hoverCard.rect.top + 8, left, width: Math.min(cardW, vw - 24) };

        if (hoverCard.kind === 'process') {
          const info = procLookupMap.get(`${hoverCard.hostId}:${hoverCard.pid}`);
          const pConns = connsByProcKey.get(`${hoverCard.hostId}:${hoverCard.pid}`) || [];
          const pubCount = new Set(pConns.filter((x) => !x.isListen && x.remoteScope === 'public').map((x) => x.remoteIp)).size;
          const privCount = new Set(pConns.filter((x) => !x.isListen && x.remoteScope === 'private').map((x) => x.remoteIp)).size;
          const listenPorts = Array.from(new Set(pConns.filter((x) => x.isListen && x.localPort > 0).map((x) => x.localPort))).sort((a, b) => a - b);
          const hasEnc = info ? /(-enc|base64|[A-Za-z0-9+/]{32,}={0,2})/i.test(info.proc.cmdline) : false;

          return (
            <div
              onMouseEnter={cancelCloseHover}
              onMouseLeave={scheduleCloseHover}
              className="fixed z-50 rounded-2xl p-4 space-y-2.5 text-[12px]"
              style={{
                ...posStyle,
                backgroundColor: 'var(--bg-surface)',
                border: '1px solid var(--border-strong)',
                boxShadow: '0 18px 48px rgba(0,0,0,0.18)',
              }}
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <Cpu className="w-3.5 h-3.5 shrink-0" style={{ color: info?.isSusp ? 'var(--red)' : 'var(--accent)' }} />
                    <span className="font-bold text-[13.5px] truncate" style={{ color: info?.isSusp ? 'var(--red)' : 'var(--text-primary)' }}>
                      {info?.proc.name || `PID ${hoverCard.pid}`}
                    </span>
                    <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                      PID {hoverCard.pid}
                    </span>
                    {info?.isSusp && (
                      <span className="px-1.5 py-0.2 rounded-full text-[10px] font-bold" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                        可疑告警
                      </span>
                    )}
                    {info?.isSys && (
                      <span className="px-1.5 py-0.2 rounded-full text-[10px]" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}>
                        系统进程
                      </span>
                    )}
                  </div>
                  {info && (
                    <div className="text-[11px] mt-0.5 flex flex-wrap gap-x-2.5" style={{ color: 'var(--text-secondary)' }}>
                      <span>用户: <strong className="font-mono">{info.proc.user || '-'}</strong></span>
                      <span>
                        父进程: <strong className="font-mono">{info.parent ? `${info.parent.name} (${info.proc.ppid})` : `PPID ${info.proc.ppid}`}</strong>
                      </span>
                      {(info.proc.cpu > 0 || info.proc.mem > 0) && (
                        <span className="font-mono">CPU {info.proc.cpu}% · MEM {info.proc.mem}%</span>
                      )}
                    </div>
                  )}
                </div>
                <button onClick={() => setHoverCard(null)} className="p-0.5 rounded hover:bg-[var(--bg-hover)] cursor-pointer" style={{ color: 'var(--text-tertiary)' }}>
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>

              {info ? (
                <>
                  {info.proc.exe && (
                    <div className="space-y-0.5">
                      <div className="text-[10.5px] font-semibold" style={{ color: 'var(--text-tertiary)' }}>可执行路径 (exe)</div>
                      <div className="font-mono text-[11px] break-all px-2 py-1 rounded-lg" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}>
                        {info.proc.exe}
                      </div>
                    </div>
                  )}
                  {info.proc.cmdline && (
                    <div className="space-y-0.5">
                      <div className="text-[10.5px] font-semibold" style={{ color: 'var(--text-tertiary)' }}>完整命令行 (cmdline)</div>
                      <div className="font-mono text-[11px] break-all px-2 py-1.5 rounded-lg max-h-24 overflow-y-auto" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}>
                        {info.proc.cmdline}
                      </div>
                    </div>
                  )}
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                    {pubCount > 0 && (
                      <span className="px-2 py-0.5 rounded-full font-semibold" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                        公网 {pubCount} IP
                      </span>
                    )}
                    {privCount > 0 && (
                      <span className="px-2 py-0.5 rounded-full font-semibold" style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}>
                        内网 {privCount} IP
                      </span>
                    )}
                    {listenPorts.length > 0 && (
                      <span className="px-2 py-0.5 rounded-full" style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}>
                        监听 :{listenPorts.slice(0, 4).join(',')}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-2" style={{ borderTop: '1px solid var(--border-subtle)' }}>
                    <button
                      onClick={() => jumpToProcessInTree(hoverCard.hostId, hoverCard.pid, info.isSys)}
                      className="apple-btn-primary px-2.5 py-1 text-[11.5px]"
                    >
                      在进程树中定位 →
                    </button>
                    <div className="flex items-center gap-1.5">
                      {hasEnc && (
                        <button
                          onClick={() => {
                            setHoverCard(null);
                            onOpenDecoder(info.proc.cmdline);
                          }}
                          className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                          style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
                        >
                          解码载荷
                        </button>
                      )}
                      <button
                        onClick={() => {
                          setHoverCard(null);
                          setNetFocus({
                            kind: 'proc',
                            key: `${hoverCard.hostId}:${hoverCard.pid}`,
                            label: `${info.proc.name} (${hoverCard.pid})`,
                          });
                          setNetGraphCollapsed(false);
                        }}
                        className="apple-btn-secondary px-2 py-1 text-[11px]"
                      >
                        聚焦拓扑
                      </button>
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
                  快照进程表中未找到 PID {hoverCard.pid}（可能为采集瞬间已退出的短生命周期进程）。
                </div>
              )}
            </div>
          );
        }

        // kind === 'net': Hovering a Process's network badge -> show its live connections!
        const pConns = connsByProcKey.get(`${hoverCard.hostId}:${hoverCard.pid}`) || [];
        const info = procLookupMap.get(`${hoverCard.hostId}:${hoverCard.pid}`);
        const outboundNonLoop = aggregateByRemoteIp(
          pConns.filter((c) => !c.isListen && c.remoteScope !== 'loopback' && c.remoteScope !== 'linklocal'),
        );
        const loopCount = pConns
          .filter((c) => !c.isListen && (c.remoteScope === 'loopback' || c.remoteScope === 'linklocal'))
          .reduce((s, c) => s + c.count, 0);
        const listeners = aggregateListeners(pConns);

        return (
          <div
            onMouseEnter={cancelCloseHover}
            onMouseLeave={scheduleCloseHover}
            className="fixed z-50 rounded-2xl p-4 space-y-2.5 text-[12px]"
            style={{
              ...posStyle,
              backgroundColor: 'var(--bg-surface)',
              border: '1px solid var(--border-strong)',
              boxShadow: '0 18px 48px rgba(0,0,0,0.18)',
            }}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 min-w-0">
                <Network className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
                <span className="font-bold text-[13px] truncate" style={{ color: 'var(--text-primary)' }}>
                  {hoverCard.processName} ({hoverCard.pid}) 的网络连接
                </span>
              </div>
              <button onClick={() => setHoverCard(null)} className="p-0.5 rounded hover:bg-[var(--bg-hover)] cursor-pointer" style={{ color: 'var(--text-tertiary)' }}>
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            {outboundNonLoop.length > 0 && (
              <div className="space-y-1 max-h-40 overflow-y-auto">
                <div className="text-[10.5px] font-semibold" style={{ color: 'var(--text-tertiary)' }}>
                  外联目标 ({outboundNonLoop.length} IP)
                </div>
                {outboundNonLoop.slice(0, 10).map((t) => {
                  const sb = SCOPE_BADGE[t.scope];
                  return (
                    <div
                      key={t.remoteIp}
                      className="flex items-center justify-between gap-2 px-2 py-1 rounded-lg font-mono text-[11px]"
                      style={{ backgroundColor: 'var(--bg-code)' }}
                    >
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span className="px-1.5 py-0.2 rounded font-sans text-[10px] font-semibold shrink-0" style={{ backgroundColor: sb.bg, color: sb.fg }}>
                          {sb.label}
                        </span>
                        <span className="font-semibold truncate" style={{ color: t.scope === 'public' ? 'var(--red)' : 'var(--text-primary)' }}>
                          {t.remoteIp}
                        </span>
                        <span style={{ color: 'var(--text-tertiary)' }}>
                          :{t.ports.slice(0, 3).join(',')}
                          {t.ports.length > 3 ? '…' : ''}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span style={{ color: 'var(--text-secondary)' }}>×{t.totalConnections}</span>
                        <button
                          onClick={() => {
                            setHoverCard(null);
                            onHuntIoc(t.remoteIp);
                          }}
                          className="font-sans text-[10.5px] font-medium cursor-pointer"
                          style={{ color: 'var(--orange)' }}
                        >
                          反查
                        </button>
                      </div>
                    </div>
                  );
                })}
                {outboundNonLoop.length > 10 && (
                  <div className="text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                    … 还有 {outboundNonLoop.length - 10} 个远端 IP，点击下方跳转查看全部
                  </div>
                )}
              </div>
            )}

            {listeners.length > 0 && (
              <div className="space-y-1">
                <div className="text-[10.5px] font-semibold" style={{ color: 'var(--text-tertiary)' }}>
                  监听端口 ({listeners.length})
                </div>
                <div className="flex flex-wrap gap-1 font-mono text-[11px]">
                  {listeners.slice(0, 8).map((l) => (
                    <span
                      key={l.key}
                      className="px-2 py-0.5 rounded-lg"
                      style={
                        l.exposed
                          ? { backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }
                          : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                      }
                    >
                      {l.proto} {l.localIp}:{l.localPort}
                      {l.count > 1 ? ` ×${l.count}` : ''}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {loopCount > 0 && (
              <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                另有 <strong className="font-mono">{loopCount}</strong> 条本地回环 (127.0.0.1 / ::1) 连接
              </div>
            )}

            <div className="flex items-center justify-between pt-2" style={{ borderTop: '1px solid var(--border-subtle)' }}>
              <button
                onClick={() => {
                  if (outboundNonLoop.length === 0 && loopCount > 0) setNetShowLoopback(true);
                  jumpToProcessNetwork(
                    hoverCard.hostId,
                    hoverCard.pid,
                    hoverCard.processName,
                    Boolean(info?.isSys),
                  );
                }}
                className="apple-btn-primary px-2.5 py-1 text-[11.5px]"
              >
                在网络分析中聚焦该进程 →
              </button>
              <span className="text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                共 {pConns.reduce((s, c) => s + c.count, 0)} 条连接
              </span>
            </div>
          </div>
        );
      })()}
    </div>
  );
}
