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
  FileWarning,
  Globe,
  HardDrive,
  KeyRound,
  Layers,
  Network,
  Pin,
  Plus,
  Search,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import type {
  HostFinding,
  HostTriageSnapshot,
  MitreTactic,
  StackingItem,
  TriageProcess,
} from '../types/triage';
import { analyzeHostFleet, isPrivateIp } from '../engine/hostRules';
import { getGraphPalette, SeverityBadge, type ThemeMode } from './uiTheme';

let dagreInitHost = false;
if (!dagreInitHost) {
  cytoscape.use(dagre);
  dagreInitHost = true;
}

type HostTab = 'overview' | 'processes' | 'network' | 'persistence' | 'timeline' | 'stacking';

interface HostTriageViewProps {
  hosts: HostTriageSnapshot[];
  theme: ThemeMode;
  onAddHostFiles: (files: FileList) => Promise<void>;
  onRemoveHost: (hostId: string) => void;
  onPinToStoryboard: (item: {
    eventTime: string;
    sourceModule: 'HOST';
    sourceHostOrDomain: string;
    tactic: MitreTactic;
    severity: HostFinding['severity'];
    title: string;
    evidence: string;
  }) => void;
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

function guessTactic(cat: HostFinding['category']): MitreTactic {
  switch (cat) {
    case 'process':
      return '命令执行';
    case 'network':
      return '命令控制 (C2)';
    case 'persistence':
      return '持久化驻留';
    case 'account':
      return '权限提升';
    case 'event':
      return '防御规避';
    case 'command':
      return '命令执行';
    default:
      return '初始访问';
  }
}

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
      selector: 'edge',
      style: {
        width: 2.2,
        'line-color': 'data(color)',
        'target-arrow-color': 'data(color)',
        'target-arrow-shape': 'triangle',
        'curve-style': 'bezier',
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

/** Interactive Cytoscape Network Topology for a single host or entire fleet */
function HostNetworkGraph({
  hosts,
  theme,
  suspiciousPidsByHost,
  onSelectIp,
}: {
  hosts: HostTriageSnapshot[];
  theme: ThemeMode;
  suspiciousPidsByHost: Map<string, Set<number>>;
  onSelectIp: (ip: string) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  const elements = useMemo<ElementDefinition[]>(() => {
    const els: ElementDefinition[] = [];
    const added = new Set<string>();
    const addNode = (id: string, data: Record<string, any>) => {
      if (added.has(id)) return;
      added.add(id);
      els.push({ group: 'nodes', data: { id, ...data } });
    };

    for (const h of hosts) {
      const hid = `H:${h.id}`;
      addNode(hid, {
        label: `${h.metadata.hostname}\n(${h.metadata.ips[0] || h.metadata.os})`,
        kind: 'host',
        color: '#5856d6',
      });

      const suspPids = suspiciousPidsByHost.get(h.id) || new Set<number>();
      for (const c of h.connections) {
        if (
          c.state === 'LISTEN' ||
          !c.remoteIp ||
          c.remoteIp === '0.0.0.0' ||
          c.remoteIp === '::' ||
          c.remoteIp === '*'
        ) {
          continue;
        }
        const pidKey = `P:${h.id}:${c.pid}`;
        const pname = c.processName || `PID ${c.pid}`;
        const isSusp = suspPids.has(c.pid);
        addNode(pidKey, {
          label: `${pname} (${c.pid})`,
          kind: 'proc',
          color: isSusp ? '#ff3b30' : '#007aff',
        });
        const e1 = `E1:${hid}:${pidKey}`;
        if (!added.has(e1)) {
          added.add(e1);
          els.push({
            group: 'edges',
            data: { id: e1, source: hid, target: pidKey, label: '', color: '#8e8e93' },
          });
        }

        const isExt = !isPrivateIp(c.remoteIp);
        const rid = `IP:${c.remoteIp}`;
        addNode(rid, {
          label: `${c.remoteIp}\n${isExt ? '[公网]' : '[内网]'}`,
          kind: isExt ? 'external' : 'internal',
          remoteIp: c.remoteIp,
          color: isExt ? '#ff3b30' : '#ff9500',
        });

        const e2 = `E2:${pidKey}:${rid}:${c.remotePort}`;
        if (!added.has(e2)) {
          added.add(e2);
          els.push({
            group: 'edges',
            data: {
              id: e2,
              source: pidKey,
              target: rid,
              label: `${c.proto.toUpperCase()}:${c.remotePort}`,
              color: isExt ? '#ff3b30' : '#ff9500',
            },
          });
        }
      }
    }
    return els;
  }, [hosts, suspiciousPidsByHost]);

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
      minZoom: 0.3,
      maxZoom: 2.5,
    });

    cy.on('tap', 'node', (ev) => {
      const rip = ev.target.data('remoteIp');
      if (rip) onSelectIp(rip);
    });

    cy.layout({
      name: 'dagre',
      rankDir: 'LR',
      rankSep: 150,
      nodeSep: 42,
      padding: 40,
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
        className="h-[340px] flex items-center justify-center text-[13px] rounded-xl"
        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
      >
        当前主机没有活跃的外部/内网出站网络连接。
      </div>
    );
  }

  return (
    <div
      ref={ref}
      className="w-full h-[360px] apple-freeform-grid rounded-xl"
      style={{ border: '1px solid var(--border)' }}
    />
  );
}

export function HostTriageView({
  hosts,
  theme,
  onAddHostFiles,
  onRemoveHost,
  onPinToStoryboard,
  onOpenDecoder,
  onHuntIoc,
}: HostTriageViewProps) {
  const [selectedHostId, setSelectedHostId] = useState<string>('ALL');
  const [tab, setTab] = useState<HostTab>('overview');
  const [procSearch, setProcSearch] = useState('');
  const [onlySuspProcs, setOnlySuspProcs] = useState(false);
  const [netFilter, setNetFilter] = useState<'all' | 'external' | 'internal' | 'listen'>('all');
  const [stackCat, setStackCat] = useState<StackingItem['category'] | 'all'>('all');
  const [rareOnly, setRareOnly] = useState(true);
  const [tlKind, setTlKind] = useState<string>('all');
  const [tlHighOnly, setTlHighOnly] = useState(false);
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

    const allowedPids = new Set<number>();
    const q = procSearch.trim().toLowerCase();
    for (const p of host.processes) {
      const matchSearch =
        !q ||
        `${p.pid} ${p.name} ${p.user} ${p.exe} ${p.cmdline}`.toLowerCase().includes(q);
      const matchSusp = !onlySuspProcs || suspSet.has(p.pid);
      if (matchSearch && matchSusp) {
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

    const rows: Array<{ proc: TriageProcess; depth: number; hasChildren: boolean; isSusp: boolean }> = [];
    const walk = (p: TriageProcess, depth: number) => {
      if ((q || onlySuspProcs) && !allowedPids.has(p.pid)) return;
      const kids = (childrenMap.get(p.pid) || []).filter(
        (k) => !(q || onlySuspProcs) || allowedPids.has(k.pid),
      );
      const key = `${host.id}:${p.pid}`;
      rows.push({
        proc: p,
        depth,
        hasChildren: kids.length > 0,
        isSusp: suspSet.has(p.pid),
      });
      if (!collapsedPids.has(key)) {
        kids.forEach((k) => walk(k, depth + 1));
      }
    };

    roots.forEach((r) => walk(r, 0));
    return rows;
  };

  const connCountByHostPid = useMemo(() => {
    const m = new Map<string, number>();
    for (const h of hosts) {
      for (const c of h.connections) {
        const k = `${h.id}:${c.pid}`;
        m.set(k, (m.get(k) || 0) + 1);
      }
    }
    return m;
  }, [hosts]);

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
    <div className="min-h-[calc(100vh-54px)] flex flex-col">
      {/* Top Host Fleet Strip */}
      <div
        className="px-6 py-2.5 flex flex-wrap items-center gap-2"
        style={{
          backgroundColor: 'var(--bg-surface)',
          borderBottom: '1px solid var(--border)',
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
        <button
          onClick={() => addInputRef.current?.click()}
          className="apple-btn-secondary ml-auto inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
        >
          <Plus className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
          追加主机取证包 (.zip)
        </button>
      </div>

      {/* Sub-view Apple Segmented Navigation Bar */}
      <div
        className="px-6 py-2 flex items-center justify-between gap-2 overflow-x-auto"
        style={{
          backgroundColor: 'var(--bg-surface-alt)',
          borderBottom: '1px solid var(--border)',
        }}
      >
        <div className="apple-segmented">
          {[
            { id: 'overview', label: '风险研判总览', icon: ShieldAlert, count: activeFindings.length },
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

      {/* Main Content Body */}
      <div className="flex-1 p-6 lg:p-8 max-w-[1440px] w-full mx-auto space-y-6">
        {/* TAB 1: Overview & Findings */}
        {tab === 'overview' && (
          <>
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
                            <button
                              onClick={() =>
                                onPinToStoryboard({
                                  eventTime: f.timestamp || new Date().toISOString(),
                                  sourceModule: 'HOST',
                                  sourceHostOrDomain: f.hostname,
                                  tactic: guessTactic(f.category),
                                  severity: f.severity,
                                  title: `[${f.hostname}] ${f.title}`,
                                  evidence: f.evidence,
                                })
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer transition"
                              style={{
                                backgroundColor: 'var(--accent-soft)',
                                color: 'var(--accent)',
                              }}
                            >
                              <Pin className="w-3 h-3" />
                              钉到案情线
                            </button>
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

        {/* TAB 2: Interactive Process Tree */}
        {tab === 'processes' && (
          <div className="space-y-4">
            <div className="apple-card rounded-2xl p-4 flex flex-wrap items-center gap-3">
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
              <button
                onClick={() => setOnlySuspProcs((v) => !v)}
                className="px-3.5 py-1.5 rounded-full text-[12px] font-medium transition cursor-pointer"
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
                仅看异常进程及其父子链
              </button>
            </div>

            {activeHosts.map((host) => {
              const rows = buildProcessRows(host);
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
                      {host.metadata.hostname} — 进程树 ({rows.length} / {host.processes.length})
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
                          <th className="py-2.5 px-4 font-semibold">进程树 (Name)</th>
                          <th className="py-2.5 px-2 font-semibold">PID / PPID</th>
                          <th className="py-2.5 px-2 font-semibold">用户</th>
                          <th className="py-2.5 px-2 font-semibold">网络</th>
                          <th className="py-2.5 px-3 font-semibold">完整命令行与路径</th>
                          <th className="py-2.5 px-4 font-semibold text-right">操作</th>
                        </tr>
                      </thead>
                      <tbody>
                        {rows.map(({ proc, depth, hasChildren, isSusp }) => {
                          const key = `${host.id}:${proc.pid}`;
                          const isCol = collapsedPids.has(key);
                          const netCnt = connCountByHostPid.get(key) || 0;
                          const hasEnc = /(-enc|base64|[A-Za-z0-9+/]{32,}={0,2})/i.test(proc.cmdline);
                          return (
                            <tr
                              key={key}
                              className="transition hover:bg-[var(--bg-hover)]"
                              style={{
                                backgroundColor: isSusp ? 'var(--red-soft)' : undefined,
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
                              <td className="py-2.5 px-2 font-mono">
                                {netCnt > 0 ? (
                                  <span
                                    className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                                    style={{
                                      backgroundColor: 'var(--accent-soft)',
                                      color: 'var(--accent)',
                                    }}
                                  >
                                    {netCnt} 连接
                                  </span>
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
                                  {hasEnc && (
                                    <button
                                      onClick={() => onOpenDecoder(proc.cmdline)}
                                      className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                      style={{
                                        backgroundColor: 'var(--purple-soft)',
                                        color: 'var(--purple)',
                                      }}
                                    >
                                      解码
                                    </button>
                                  )}
                                  <button
                                    onClick={() =>
                                      onPinToStoryboard({
                                        eventTime: proc.startTime || host.metadata.collectedAt,
                                        sourceModule: 'HOST',
                                        sourceHostOrDomain: host.metadata.hostname,
                                        tactic: '命令执行',
                                        severity: isSusp ? 'critical' : 'medium',
                                        title: `[${host.metadata.hostname}] 进程 ${proc.name} (PID ${proc.pid})`,
                                        evidence: `User=${proc.user} | Exe=${proc.exe} | Cmd=${proc.cmdline}`,
                                      })
                                    }
                                    className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer inline-flex items-center gap-1"
                                    style={{
                                      backgroundColor: 'var(--accent-soft)',
                                      color: 'var(--accent)',
                                    }}
                                    title="钉到案情故事板"
                                  >
                                    <Pin className="w-3 h-3" />
                                    钉入
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* TAB 3: Network Topology & Connections */}
        {tab === 'network' && (
          <div className="space-y-5">
            <div className="apple-card rounded-2xl p-5 space-y-3">
              <div>
                <h3
                  className="text-[15px] font-semibold flex items-center gap-2"
                  style={{ color: 'var(--text-primary)' }}
                >
                  <Globe className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                  主机 ↔ 进程 ↔ 远端 IP 通信拓扑图
                </h3>
                <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                  红色菱形为公网外联目标，琥珀色为内网连接；点击任意远端 IP 节点立即跨全部证据反查。
                </p>
              </div>
              <HostNetworkGraph
                hosts={activeHosts}
                theme={theme}
                suspiciousPidsByHost={audit.suspiciousPidsByHost}
                onSelectIp={onHuntIoc}
              />
            </div>

            <div className="apple-card rounded-2xl overflow-hidden">
              <div
                className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-[13px]"
                style={{
                  backgroundColor: 'var(--bg-surface-alt)',
                  borderBottom: '1px solid var(--border)',
                }}
              >
                <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                  网络连接与监听明细
                </span>
                <div className="apple-segmented">
                  {[
                    { id: 'all', label: '全部' },
                    { id: 'external', label: '仅公网外联' },
                    { id: 'internal', label: '仅内网出站' },
                    { id: 'listen', label: '仅监听端口' },
                  ].map((f) => (
                    <button
                      key={f.id}
                      onClick={() => setNetFilter(f.id as typeof netFilter)}
                      data-active={netFilter === f.id}
                      className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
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
                      <th className="py-2.5 px-3 font-semibold">协议 / 状态</th>
                      <th className="py-2.5 px-3 font-semibold">进程 (PID)</th>
                      <th className="py-2.5 px-3 font-semibold">本地地址</th>
                      <th className="py-2.5 px-3 font-semibold">远端地址</th>
                      <th className="py-2.5 px-4 font-semibold text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="font-mono">
                    {activeHosts.flatMap((h) =>
                      h.connections
                        .filter((c) => {
                          const isListen =
                            c.state === 'LISTEN' ||
                            !c.remoteIp ||
                            c.remoteIp === '0.0.0.0' ||
                            c.remoteIp === '::';
                          if (netFilter === 'listen') return isListen;
                          if (netFilter === 'external') return !isListen && !isPrivateIp(c.remoteIp);
                          if (netFilter === 'internal') return !isListen && isPrivateIp(c.remoteIp);
                          return true;
                        })
                        .map((c, idx) => {
                          const isExt =
                            c.state !== 'LISTEN' &&
                            Boolean(c.remoteIp) &&
                            !isPrivateIp(c.remoteIp);
                          return (
                            <tr
                              key={`${h.id}_${idx}`}
                              className="transition hover:bg-[var(--bg-hover)]"
                              style={{
                                backgroundColor: isExt ? 'var(--red-soft)' : undefined,
                                borderBottom: '1px solid var(--border-subtle)',
                              }}
                            >
                              <td
                                className="py-2.5 px-4 font-sans font-semibold"
                                style={{ color: 'var(--text-primary)' }}
                              >
                                {h.metadata.hostname}
                              </td>
                              <td className="py-2.5 px-3">
                                <span style={{ color: 'var(--text-primary)' }}>
                                  {c.proto.toUpperCase()}
                                </span>{' '}
                                <span style={{ color: 'var(--text-tertiary)' }}>{c.state}</span>
                              </td>
                              <td className="py-2.5 px-3" style={{ color: 'var(--accent)' }}>
                                {c.processName || '-'}{' '}
                                <span style={{ color: 'var(--text-tertiary)' }}>({c.pid})</span>
                              </td>
                              <td className="py-2.5 px-3" style={{ color: 'var(--text-secondary)' }}>
                                {c.localIp}:{c.localPort}
                              </td>
                              <td className="py-2.5 px-3">
                                <span
                                  className={isExt ? 'font-bold' : ''}
                                  style={{ color: isExt ? 'var(--red)' : 'var(--text-primary)' }}
                                >
                                  {c.remoteIp}:{c.remotePort}
                                </span>
                                {isExt && (
                                  <span
                                    className="ml-2 px-1.5 py-0.5 rounded-full font-sans text-[10px] font-semibold"
                                    style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                  >
                                    公网
                                  </span>
                                )}
                              </td>
                              <td className="py-2.5 px-4 text-right font-sans">
                                {c.remoteIp && c.remoteIp !== '0.0.0.0' && c.remoteIp !== '::' && (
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
                        }),
                    )}
                  </tbody>
                </table>
              </div>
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
                                {/-enc/i.test(p.command) && (
                                  <button
                                    onClick={() => onOpenDecoder(p.command)}
                                    className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer"
                                    style={{
                                      backgroundColor: 'var(--purple-soft)',
                                      color: 'var(--purple)',
                                    }}
                                  >
                                    解码
                                  </button>
                                )}
                                <button
                                  onClick={() =>
                                    onPinToStoryboard({
                                      eventTime: p.modifiedAt || h.metadata.collectedAt,
                                      sourceModule: 'HOST',
                                      sourceHostOrDomain: h.metadata.hostname,
                                      tactic: '持久化驻留',
                                      severity: isRisky ? 'critical' : 'medium',
                                      title: `[${h.metadata.hostname}] 持久化 (${p.category}): ${p.name}`,
                                      evidence: `${p.path} → ${p.command}`,
                                    })
                                  }
                                  className="px-2 py-1 rounded-lg text-[11px] font-medium cursor-pointer inline-flex items-center gap-1"
                                  style={{
                                    backgroundColor: 'var(--accent-soft)',
                                    color: 'var(--accent)',
                                  }}
                                >
                                  <Pin className="w-3 h-3" />
                                  钉入
                                </button>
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
              {activeTimeline.map((ev) => {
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
                      <button
                        onClick={() =>
                          onPinToStoryboard({
                            eventTime: ev.timestamp,
                            sourceModule: 'HOST',
                            sourceHostOrDomain: ev.hostname,
                            tactic:
                              ev.kind === 'login'
                                ? '内网横向'
                                : ev.kind === 'persistence'
                                  ? '持久化驻留'
                                  : '命令执行',
                            severity: ev.severity === 'info' ? 'medium' : ev.severity,
                            title: `[${ev.hostname}] ${ev.title}`,
                            evidence: ev.detail,
                          })
                        }
                        className="px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer inline-flex items-center gap-1"
                        style={{
                          backgroundColor: 'var(--accent-soft)',
                          color: 'var(--accent)',
                        }}
                      >
                        <Pin className="w-3 h-3" />
                        钉入案情
                      </button>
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
                      {filteredStacking.map((s) => (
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
                              {s.hosts.map((hn) => (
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
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
