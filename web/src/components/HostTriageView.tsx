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
  Terminal,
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
import { SeverityBadge } from './uiTheme';

let dagreInitHost = false;
if (!dagreInitHost) {
  cytoscape.use(dagre);
  dagreInitHost = true;
}

type HostTab = 'overview' | 'processes' | 'network' | 'persistence' | 'timeline' | 'stacking';

interface HostTriageViewProps {
  hosts: HostTriageSnapshot[];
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

const OS_BADGE: Record<string, { label: string; cls: string }> = {
  linux: { label: 'Linux', cls: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35' },
  windows: { label: 'Windows', cls: 'bg-sky-500/15 text-sky-300 border-sky-500/35' },
  macos: { label: 'macOS', cls: 'bg-purple-500/15 text-purple-300 border-purple-500/35' },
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

/** Interactive Cytoscape Network Topology for a single host or entire fleet */
function HostNetworkGraph({
  hosts,
  suspiciousPidsByHost,
  onSelectIp,
}: {
  hosts: HostTriageSnapshot[];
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
        color: '#6366f1',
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
          color: isSusp ? '#f43f5e' : '#06b6d4',
        });
        const e1 = `E1:${hid}:${pidKey}`;
        if (!added.has(e1)) {
          added.add(e1);
          els.push({
            group: 'edges',
            data: { id: e1, source: hid, target: pidKey, label: '', color: '#475569' },
          });
        }

        const isExt = !isPrivateIp(c.remoteIp);
        const rid = `IP:${c.remoteIp}`;
        addNode(rid, {
          label: `${c.remoteIp}\n${isExt ? '[公网]' : '[内网]'}`,
          kind: isExt ? 'external' : 'internal',
          remoteIp: c.remoteIp,
          color: isExt ? '#f43f5e' : '#f59e0b',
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
              color: isExt ? '#fb7185' : '#fbbf24',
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
      style: [
        {
          selector: 'node',
          style: {
            shape: 'round-rectangle',
            width: 'label',
            height: 36,
            padding: '10px',
            'background-color': '#111b30',
            'border-width': 2,
            'border-color': 'data(color)',
            label: 'data(label)',
            color: '#f1f5f9',
            'font-size': 10.5,
            'font-weight': 600,
            'text-valign': 'center',
            'text-halign': 'center',
            'text-wrap': 'wrap',
            'font-family': 'Inter, PingFang SC, Microsoft YaHei, sans-serif',
          },
        },
        {
          selector: 'node[kind = "external"]',
          style: {
            'background-color': '#2c101b',
            shape: 'diamond',
            width: 96,
            height: 54,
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
            color: '#e2e8f0',
            'font-size': 9.5,
            'font-family': 'JetBrains Mono, ui-monospace, monospace',
            'text-background-color': '#090d16',
            'text-background-opacity': 0.9,
            'text-background-padding': '2px',
          },
        },
      ],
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

  if (elements.length === 0) {
    return (
      <div className="h-[340px] flex items-center justify-center text-xs text-slate-500">
        当前主机没有活跃的外部/内网出站网络连接。
      </div>
    );
  }

  return <div ref={ref} className="w-full h-[360px] bg-tactical-grid rounded-xl border border-slate-800" />;
}

export function HostTriageView({
  hosts,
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

  // Keep selectedHostId valid if hosts change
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

  // Build Process Tree rows for the active host(s)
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

    // If filtering to suspicious chains, include suspicious nodes + their ancestors + descendants
    const allowedPids = new Set<number>();
    const q = procSearch.trim().toLowerCase();
    for (const p of host.processes) {
      const matchSearch =
        !q ||
        `${p.pid} ${p.name} ${p.user} ${p.exe} ${p.cmdline}`.toLowerCase().includes(q);
      const matchSusp = !onlySuspProcs || suspSet.has(p.pid);
      if (matchSearch && matchSusp) {
        allowedPids.add(p.pid);
        // Include ancestors so tree hierarchy remains unbroken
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
    <div className="min-h-[calc(100vh-57px)] flex flex-col">
      {/* Top Host Fleet Strip */}
      <div className="px-6 py-3 bg-[#0b1120] border-b border-slate-800/90 flex flex-wrap items-center gap-2">
        <button
          onClick={() => setSelectedHostId('ALL')}
          className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold border transition cursor-pointer ${
            selectedHostId === 'ALL'
              ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/45'
              : 'bg-slate-900 text-slate-300 border-slate-800 hover:border-slate-700'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          全部主机 ({hosts.length})
        </button>

        {hosts.map((h) => {
          const active = selectedHostId === h.id;
          const score = audit.scoreByHost.get(h.id) ?? 100;
          const hFinds = audit.findingsByHost.get(h.id)?.length || 0;
          const osB = OS_BADGE[h.metadata.os] || OS_BADGE.linux;
          return (
            <div
              key={h.id}
              onClick={() => setSelectedHostId(h.id)}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs border transition cursor-pointer ${
                active
                  ? 'bg-slate-800 text-white border-cyan-500/50'
                  : 'bg-slate-900/80 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              <span className={`px-1.5 py-0.5 rounded text-[10px] border ${osB.cls}`}>
                {osB.label}
              </span>
              <span className="font-semibold">{h.metadata.hostname}</span>
              <span className="font-mono text-[11px] text-slate-400">
                {h.metadata.ips[0] || ''}
              </span>
              <span
                className={`px-1.5 py-0.5 rounded font-mono text-[10px] font-bold ${
                  score < 50
                    ? 'bg-rose-500/20 text-rose-300'
                    : score < 80
                      ? 'bg-amber-500/20 text-amber-300'
                      : 'bg-emerald-500/20 text-emerald-300'
                }`}
              >
                {hFinds > 0 ? `${hFinds} 告警` : '正常'}
              </span>
              <button
                onClick={(e) => {
                  e.stopPropagation();
                  onRemoveHost(h.id);
                }}
                className="text-slate-500 hover:text-rose-400 ml-0.5 cursor-pointer"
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
          className="ml-auto inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 text-xs font-medium transition cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          追加主机取证包 (.zip)
        </button>
      </div>

      {/* Sub-view Navigation Bar */}
      <div className="px-6 py-2 bg-[#0d1424] border-b border-slate-800/80 flex flex-wrap items-center gap-1.5 text-xs">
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
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition cursor-pointer border ${
                active
                  ? 'bg-cyan-500/15 text-cyan-200 border-cyan-500/40'
                  : 'text-slate-400 border-transparent hover:text-slate-100 hover:bg-slate-800/60'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {t.label}
              {t.count !== undefined && (
                <span className="px-1.5 py-0.2 rounded-full bg-slate-800 text-slate-300 font-mono text-[10px] tabular-nums">
                  {t.count}
                </span>
              )}
              {t.badge && (
                <span className="px-1.5 py-0.2 rounded-full bg-amber-500/20 text-amber-300 font-mono text-[10px]">
                  {t.badge}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* Main Content Body */}
      <div className="flex-1 p-6 max-w-[1440px] w-full mx-auto space-y-5">
        {/* TAB 1: Overview & Findings */}
        {tab === 'overview' && (
          <>
            {/* KPI Row */}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
              {[
                {
                  label: '分析主机数',
                  val: activeHosts.length,
                  sub: activeHosts.map((h) => h.metadata.os).join(' / '),
                  color: 'text-cyan-300',
                },
                {
                  label: '严重告警',
                  val: criticalCount,
                  sub: '需立即隔离处置',
                  color: criticalCount > 0 ? 'text-rose-400' : 'text-emerald-400',
                },
                {
                  label: '高危告警',
                  val: highCount,
                  sub: '疑似横向 / 持久化',
                  color: highCount > 0 ? 'text-orange-400' : 'text-emerald-400',
                },
                {
                  label: '采集进程总数',
                  val: activeHosts.reduce((s, h) => s + h.processes.length, 0),
                  sub: '含父子进程树',
                  color: 'text-slate-100',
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
                  color: 'text-amber-300',
                },
                {
                  label: '持久化条目',
                  val: activeHosts.reduce((s, h) => s + h.persistence.length, 0),
                  sub: 'Cron/服务/Run/WMI/SSH',
                  color: 'text-purple-300',
                },
              ].map((k) => (
                <div key={k.label} className="panel-card rounded-xl p-4">
                  <div className="text-xs text-slate-400">{k.label}</div>
                  <div className={`text-2xl font-bold mt-1 tabular-nums ${k.color}`}>{k.val}</div>
                  <div className="text-[11px] text-slate-500 mt-1 truncate">{k.sub}</div>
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
                  return (
                    <div
                      key={h.id}
                      onClick={() => setSelectedHostId(h.id)}
                      className="panel-card rounded-2xl p-5 hover:border-cyan-500/40 transition cursor-pointer space-y-3"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div>
                          <div className="flex items-center gap-2">
                            <Server className="w-4 h-4 text-cyan-400" />
                            <span className="font-bold text-white">{h.metadata.hostname}</span>
                          </div>
                          <div className="text-[11px] text-slate-400 mt-0.5">
                            {h.metadata.osVersion} · {h.metadata.ips.join(', ')}
                          </div>
                        </div>
                        <span
                          className={`px-2.5 py-1 rounded-lg font-mono text-sm font-bold ${
                            score < 50
                              ? 'bg-rose-500/20 text-rose-300 border border-rose-500/35'
                              : 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                          }`}
                        >
                          {score}分
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-xs pt-2 border-t border-slate-800">
                        <span className="text-slate-400">
                          进程 {h.processes.length} · 持久化 {h.persistence.length} · 事件 {h.events.length}
                        </span>
                        <span className={crit > 0 ? 'text-rose-400 font-semibold' : 'text-emerald-400'}>
                          {crit > 0 ? `${crit} 项严重失陷特征` : '未发现明显异常'}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Findings List */}
            <div className="panel-card rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <AlertTriangle className="w-4 h-4 text-rose-400" />
                  自动化应急威胁研判清单 ({activeFindings.length})
                </h3>
                {hosts.length >= 2 && (
                  <button
                    onClick={() => setTab('stacking')}
                    className="text-xs text-amber-300 hover:text-amber-200 cursor-pointer"
                  >
                    切换到多机稀有度对比 (Stacking) →
                  </button>
                )}
              </div>

              {activeFindings.length === 0 ? (
                <div className="p-8 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-center text-emerald-300 text-sm">
                  当前主机未命中已知恶意进程、异常外联、可疑持久化或反取证规则。
                </div>
              ) : (
                <div className="space-y-3">
                  {activeFindings.map((f) => {
                    const hasEnc = /(-enc|base64|[A-Za-z0-9+/]{40,}={0,2})/i.test(f.evidence);
                    return (
                      <div
                        key={f.id}
                        className="rounded-xl bg-slate-900/80 border border-slate-800 hover:border-slate-700 p-4 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="flex items-center gap-2 flex-wrap">
                            <SeverityBadge severity={f.severity} />
                            <span className="font-mono text-[11px] text-slate-500">{f.ruleId}</span>
                            <span className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 text-[11px] font-medium">
                              {f.hostname}
                            </span>
                            <span className="text-sm font-semibold text-slate-100">{f.title}</span>
                          </div>
                          <div className="flex items-center gap-1.5 shrink-0">
                            {hasEnc && (
                              <button
                                onClick={() => onOpenDecoder(f.evidence)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/35 text-purple-200 text-[11px] cursor-pointer"
                              >
                                <Code2 className="w-3 h-3" />
                                解码载荷
                              </button>
                            )}
                            {f.remoteIp && (
                              <button
                                onClick={() => onHuntIoc(f.remoteIp!)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-200 text-[11px] cursor-pointer"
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
                              className="inline-flex items-center gap-1 px-2 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 text-[11px] cursor-pointer"
                            >
                              <Pin className="w-3 h-3" />
                              钉到案情线
                            </button>
                          </div>
                        </div>

                        <div className="p-2.5 rounded-lg bg-[#070b13] border border-slate-800/90 font-mono text-[11px] text-slate-300 break-all">
                          {f.evidence}
                        </div>
                        <div className="text-xs text-emerald-300/90">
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
            <div className="panel-card rounded-2xl p-4 flex flex-wrap items-center gap-3">
              <div className="relative flex-1 min-w-[240px] max-w-md">
                <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={procSearch}
                  onChange={(e) => setProcSearch(e.target.value)}
                  placeholder="检索进程名、PID、命令行、路径或运行用户..."
                  className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <button
                onClick={() => setOnlySuspProcs((v) => !v)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition cursor-pointer ${
                  onlySuspProcs
                    ? 'bg-rose-500/20 text-rose-200 border-rose-500/45'
                    : 'bg-slate-900 text-slate-300 border-slate-800 hover:text-white'
                }`}
              >
                仅看异常进程及其父子链
              </button>
            </div>

            {activeHosts.map((host) => {
              const rows = buildProcessRows(host);
              return (
                <div key={host.id} className="panel-card rounded-2xl overflow-hidden">
                  <div className="px-4 py-3 bg-slate-900/90 border-b border-slate-800 flex items-center justify-between text-xs">
                    <span className="font-bold text-white flex items-center gap-2">
                      <Cpu className="w-4 h-4 text-cyan-400" />
                      {host.metadata.hostname} — 进程树 ({rows.length} / {host.processes.length})
                    </span>
                    <span className="text-slate-400">{host.metadata.osVersion}</span>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left">
                      <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
                        <tr>
                          <th className="py-2.5 px-4 font-medium">进程树 (Name)</th>
                          <th className="py-2.5 px-2 font-medium">PID / PPID</th>
                          <th className="py-2.5 px-2 font-medium">用户</th>
                          <th className="py-2.5 px-2 font-medium">网络</th>
                          <th className="py-2.5 px-3 font-medium">完整命令行与路径</th>
                          <th className="py-2.5 px-3 font-medium text-right">操作</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {rows.map(({ proc, depth, hasChildren, isSusp }) => {
                          const key = `${host.id}:${proc.pid}`;
                          const isCol = collapsedPids.has(key);
                          const netCnt = connCountByHostPid.get(key) || 0;
                          const hasEnc = /(-enc|base64|[A-Za-z0-9+/]{32,}={0,2})/i.test(proc.cmdline);
                          return (
                            <tr
                              key={key}
                              className={
                                isSusp
                                  ? 'bg-rose-950/25 hover:bg-rose-950/40'
                                  : 'hover:bg-slate-800/40'
                              }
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
                                      className="text-slate-500 hover:text-white cursor-pointer"
                                    >
                                      {isCol ? (
                                        <ChevronRight className="w-3.5 h-3.5" />
                                      ) : (
                                        <ChevronDown className="w-3.5 h-3.5" />
                                      )}
                                    </button>
                                  ) : (
                                    <span className="w-3.5 inline-block text-slate-700">└</span>
                                  )}
                                  <span
                                    className={`font-semibold ${
                                      isSusp ? 'text-rose-300' : 'text-slate-100'
                                    }`}
                                  >
                                    {proc.name}
                                  </span>
                                  {proc.deleted && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-500/25 text-rose-200 border border-rose-500/40 font-mono">
                                      DELETED
                                    </span>
                                  )}
                                  {isSusp && !proc.deleted && (
                                    <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-500/20 text-rose-300">
                                      可疑
                                    </span>
                                  )}
                                </div>
                              </td>
                              <td className="py-2.5 px-2 font-mono text-slate-400 whitespace-nowrap">
                                {proc.pid} <span className="text-slate-600">/ {proc.ppid}</span>
                              </td>
                              <td className="py-2.5 px-2 text-slate-300 whitespace-nowrap">
                                {proc.user || '-'}
                              </td>
                              <td className="py-2.5 px-2 font-mono">
                                {netCnt > 0 ? (
                                  <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300">
                                    {netCnt} 连接
                                  </span>
                                ) : (
                                  <span className="text-slate-600">-</span>
                                )}
                              </td>
                              <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 max-w-xl break-all">
                                <div>{proc.cmdline}</div>
                                {proc.exe && proc.exe !== proc.cmdline && (
                                  <div className="text-[10px] text-slate-500 mt-0.5">
                                    exe: {proc.exe}
                                  </div>
                                )}
                              </td>
                              <td className="py-2.5 px-3 text-right whitespace-nowrap">
                                <div className="inline-flex items-center gap-1">
                                  {hasEnc && (
                                    <button
                                      onClick={() => onOpenDecoder(proc.cmdline)}
                                      className="px-2 py-1 rounded bg-purple-500/20 hover:bg-purple-500/30 text-purple-200 text-[11px] cursor-pointer"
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
                                    className="px-2 py-1 rounded bg-slate-800 hover:bg-cyan-500/20 text-slate-300 hover:text-cyan-200 text-[11px] cursor-pointer inline-flex items-center gap-1"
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
            <div className="panel-card rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                    <Globe className="w-4 h-4 text-cyan-400" />
                    主机 ↔ 进程 ↔ 远端 IP 通信拓扑图
                  </h3>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    红色菱形为公网外联目标，琥珀色为内网连接；点击任意远端 IP 节点立即跨全部证据反查。
                  </p>
                </div>
              </div>
              <HostNetworkGraph
                hosts={activeHosts}
                suspiciousPidsByHost={audit.suspiciousPidsByHost}
                onSelectIp={onHuntIoc}
              />
            </div>

            <div className="panel-card rounded-2xl overflow-hidden">
              <div className="px-4 py-3 bg-slate-900/90 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-white">网络连接与监听明细</span>
                <div className="flex items-center gap-1.5">
                  {[
                    { id: 'all', label: '全部' },
                    { id: 'external', label: '仅公网外联' },
                    { id: 'internal', label: '仅内网出站' },
                    { id: 'listen', label: '仅监听端口' },
                  ].map((f) => (
                    <button
                      key={f.id}
                      onClick={() => setNetFilter(f.id as typeof netFilter)}
                      className={`px-2.5 py-1 rounded-md border cursor-pointer ${
                        netFilter === f.id
                          ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
                          : 'bg-slate-900 text-slate-400 border-slate-800'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2.5 px-4">主机</th>
                      <th className="py-2.5 px-3">协议 / 状态</th>
                      <th className="py-2.5 px-3">进程 (PID)</th>
                      <th className="py-2.5 px-3">本地地址</th>
                      <th className="py-2.5 px-3">远端地址</th>
                      <th className="py-2.5 px-4 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono">
                    {activeHosts.flatMap((h) =>
                      h.connections
                        .filter((c) => {
                          const isListen = c.state === 'LISTEN' || !c.remoteIp || c.remoteIp === '0.0.0.0' || c.remoteIp === '::';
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
                              className={isExt ? 'bg-rose-950/20 hover:bg-rose-950/35' : 'hover:bg-slate-800/40'}
                            >
                              <td className="py-2.5 px-4 font-sans font-medium text-slate-200">
                                {h.metadata.hostname}
                              </td>
                              <td className="py-2.5 px-3">
                                <span className="text-slate-300">{c.proto.toUpperCase()}</span>{' '}
                                <span className="text-slate-500">{c.state}</span>
                              </td>
                              <td className="py-2.5 px-3 text-cyan-300">
                                {c.processName || '-'} <span className="text-slate-500">({c.pid})</span>
                              </td>
                              <td className="py-2.5 px-3 text-slate-300">
                                {c.localIp}:{c.localPort}
                              </td>
                              <td className="py-2.5 px-3">
                                <span className={isExt ? 'text-rose-300 font-bold' : 'text-slate-300'}>
                                  {c.remoteIp}:{c.remotePort}
                                </span>
                                {isExt && (
                                  <span className="ml-2 px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 font-sans text-[10px]">
                                    公网
                                  </span>
                                )}
                              </td>
                              <td className="py-2.5 px-4 text-right font-sans">
                                {c.remoteIp && c.remoteIp !== '0.0.0.0' && c.remoteIp !== '::' && (
                                  <button
                                    onClick={() => onHuntIoc(c.remoteIp)}
                                    className="px-2 py-1 rounded bg-slate-800 hover:bg-amber-500/20 text-amber-300 text-[11px] cursor-pointer"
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
            {/* Persistence entries */}
            <div className="panel-card rounded-2xl overflow-hidden">
              <div className="px-4 py-3 bg-slate-900/90 border-b border-slate-800 text-xs font-semibold text-white flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-amber-400" />
                持久化自启动机制体检 (Cron / Systemd / 计划任务 / 服务 / 注册表 / WMI / SSH Keys / Preload)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2.5 px-4">主机</th>
                      <th className="py-2.5 px-3">类型</th>
                      <th className="py-2.5 px-3">名称 / 用户</th>
                      <th className="py-2.5 px-3">路径与执行载荷</th>
                      <th className="py-2.5 px-4 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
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
                            className={isRisky ? 'bg-rose-950/25' : 'hover:bg-slate-800/40'}
                          >
                            <td className="py-2.5 px-4 font-medium text-slate-200">
                              {h.metadata.hostname}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap">
                              <span
                                className={`px-2 py-0.5 rounded border text-[11px] ${
                                  isRisky
                                    ? 'bg-rose-500/20 text-rose-200 border-rose-500/40'
                                    : 'bg-slate-800 text-slate-300 border-slate-700'
                                }`}
                              >
                                {PERSIST_LABELS[p.category] || p.category}
                              </span>
                            </td>
                            <td className="py-2.5 px-3">
                              <div className="font-semibold text-slate-100">{p.name}</div>
                              <div className="text-[11px] text-slate-500">{p.user}</div>
                            </td>
                            <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 max-w-xl break-all">
                              <div>{p.command}</div>
                              <div className="text-[10px] text-slate-500 mt-0.5">{p.path}</div>
                            </td>
                            <td className="py-2.5 px-4 text-right whitespace-nowrap">
                              <div className="inline-flex gap-1">
                                {/-enc/i.test(p.command) && (
                                  <button
                                    onClick={() => onOpenDecoder(p.command)}
                                    className="px-2 py-1 rounded bg-purple-500/20 text-purple-200 text-[11px] cursor-pointer"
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
                                  className="px-2 py-1 rounded bg-slate-800 hover:bg-cyan-500/20 text-cyan-300 text-[11px] cursor-pointer inline-flex items-center gap-1"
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
              <div className="panel-card rounded-2xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">本地特权与可登录账号</h3>
                <div className="divide-y divide-slate-800/70 text-xs">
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
                            <div className="flex items-center gap-2">
                              <span className="font-semibold text-slate-100">{u.username}</span>
                              <span className="text-[11px] text-slate-500">{h.metadata.hostname}</span>
                              {isShadowRoot && (
                                <span className="px-1.5 py-0.5 rounded bg-rose-500/25 text-rose-200 text-[10px] font-bold">
                                  UID=0 影子后门!
                                </span>
                              )}
                              {u.isPrivileged && !isShadowRoot && (
                                <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 text-[10px]">
                                  特权账号
                                </span>
                              )}
                            </div>
                            <div className="font-mono text-[11px] text-slate-400 mt-0.5">
                              UID/SID: {u.uid} · Shell: {u.shell} · 组: {u.groups.join(', ') || '-'}
                            </div>
                          </div>
                        </div>
                      );
                    }),
                  )}
                </div>
              </div>

              <div className="panel-card rounded-2xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                  <FileWarning className="w-4 h-4 text-amber-400" />
                  临时 / 上传 / 公共目录可疑落地文件
                </h3>
                <div className="divide-y divide-slate-800/70 text-xs">
                  {activeHosts.flatMap((h) =>
                    h.suspiciousFiles.map((f, idx) => (
                      <div key={`${h.id}_f_${idx}`} className="py-2.5 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-rose-300 break-all">{f.path}</span>
                          <span className="text-[11px] text-slate-500 shrink-0">
                            {h.metadata.hostname}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 flex flex-wrap gap-3">
                          <span>{f.reason}</span>
                          <span className="font-mono">{(f.size / 1024).toFixed(1)} KB</span>
                          <span className="font-mono">{formatTs(f.modifiedAt)}</span>
                        </div>
                      </div>
                    )),
                  )}
                  {activeHosts.every((h) => h.suspiciousFiles.length === 0) && (
                    <div className="py-6 text-center text-slate-500">未发现临时目录可疑文件。</div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB 5: Unified Chronological Attack Timeline */}
        {tab === 'timeline' && (
          <div className="panel-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                统一攻击时间线 ({activeTimeline.length} 条记录，按时间正序还原入侵经过)
              </h3>
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                {[
                  { id: 'all', label: '全部' },
                  { id: 'process', label: '进程' },
                  { id: 'login', label: '登录' },
                  { id: 'command', label: '命令历史' },
                  { id: 'persistence', label: '持久化' },
                  { id: 'event', label: '安全事件' },
                  { id: 'file', label: '文件落地' },
                ].map((k) => (
                  <button
                    key={k.id}
                    onClick={() => setTlKind(k.id)}
                    className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                      tlKind === k.id
                        ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
                        : 'bg-slate-900 text-slate-400 border-slate-800'
                    }`}
                  >
                    {k.label}
                  </button>
                ))}
                <button
                  onClick={() => setTlHighOnly((v) => !v)}
                  className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                    tlHighOnly
                      ? 'bg-rose-500/20 text-rose-200 border-rose-500/40'
                      : 'bg-slate-900 text-slate-400 border-slate-800'
                  }`}
                >
                  仅严重/高危
                </button>
              </div>
            </div>

            <div className="relative pl-5 border-l-2 border-slate-800 space-y-3">
              {activeTimeline.map((ev) => {
                const dotColor =
                  ev.severity === 'critical'
                    ? 'bg-rose-500'
                    : ev.severity === 'high'
                      ? 'bg-orange-500'
                      : ev.severity === 'medium'
                        ? 'bg-amber-400'
                        : 'bg-cyan-400';
                return (
                  <div
                    key={ev.id}
                    className="relative rounded-xl bg-slate-900/75 border border-slate-800 p-3.5 space-y-1.5"
                  >
                    <span
                      className={`w-3 h-3 rounded-full ${dotColor} ring-4 ring-[#090d16] absolute -left-[27px] top-4`}
                    />
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-[11px] text-cyan-300">
                          {formatTs(ev.timestamp)}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px]">
                          {ev.hostname}
                        </span>
                        {ev.severity !== 'info' && <SeverityBadge severity={ev.severity} />}
                        <span className="font-semibold text-slate-100">{ev.title}</span>
                      </div>
                      <button
                        onClick={() =>
                          onPinToStoryboard({
                            eventTime: ev.timestamp,
                            sourceModule: 'HOST',
                            sourceHostOrDomain: ev.hostname,
                            tactic: ev.kind === 'login' ? '内网横向' : ev.kind === 'persistence' ? '持久化驻留' : '命令执行',
                            severity: ev.severity === 'info' ? 'medium' : ev.severity,
                            title: `[${ev.hostname}] ${ev.title}`,
                            evidence: ev.detail,
                          })
                        }
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-cyan-500/20 text-cyan-300 text-[11px] cursor-pointer inline-flex items-center gap-1"
                      >
                        <Pin className="w-3 h-3" />
                        钉入案情
                      </button>
                    </div>
                    <div className="font-mono text-[11px] text-slate-400 break-all">
                      {ev.detail}
                    </div>
                    {(ev.actor || ev.sourceIp) && (
                      <div className="text-[11px] text-slate-500 flex items-center gap-3">
                        {ev.actor && <span>主体: {ev.actor}</span>}
                        {ev.sourceIp && (
                          <button
                            onClick={() => onHuntIoc(ev.sourceIp!)}
                            className="text-amber-300 hover:underline cursor-pointer"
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
          <div className="panel-card rounded-2xl p-5 space-y-4">
            {hosts.length < 2 ? (
              <div className="py-12 text-center space-y-3">
                <HardDrive className="w-10 h-10 text-cyan-500/50 mx-auto" />
                <h3 className="text-base font-semibold text-white">
                  多机稀有度对比 (Fleet Stacking) 需要至少 2 台主机取证包
                </h3>
                <p className="text-xs text-slate-400 max-w-md mx-auto">
                  应急排查时，点击右上角「+ 追加主机取证包」再拖入 1 台或几台同网段正常业务机器的 .zip，系统将自动折叠所有机器共有的正常基线，把只在 1 台机器上冒出来的异常进程、计划任务、外联 IP 和后门账号直接置顶标红！
                </p>
                <button
                  onClick={() => addInputRef.current?.click()}
                  className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer"
                >
                  + 追加主机 .zip 进行多机对比
                </button>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <h3 className="text-sm font-semibold text-white">
                      多机稀有度对比 (Stacking · 共 {hosts.length} 台主机)
                    </h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      只在 1 台机器上出现的孤立进程/持久化/公网外联/特权账号自动置顶，同业务机器共有基线自动降噪。
                    </p>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-xs">
                    {[
                      { id: 'all', label: '全部维度' },
                      { id: 'process', label: '进程' },
                      { id: 'persistence', label: '持久化' },
                      { id: 'outbound', label: '网络外联' },
                      { id: 'listener', label: '监听端口' },
                      { id: 'user', label: '特权账号' },
                    ].map((c) => (
                      <button
                        key={c.id}
                        onClick={() => setStackCat(c.id as typeof stackCat)}
                        className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                          stackCat === c.id
                            ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
                            : 'bg-slate-900 text-slate-400 border-slate-800'
                        }`}
                      >
                        {c.label}
                      </button>
                    ))}
                    <button
                      onClick={() => setRareOnly((v) => !v)}
                      className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                        rareOnly
                          ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
                          : 'bg-slate-900 text-slate-400 border-slate-800'
                      }`}
                    >
                      仅看稀有/可疑项 (过滤共性基线)
                    </button>
                  </div>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-950/60 text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-2.5 px-4">出现频次 (稀有度)</th>
                        <th className="py-2.5 px-3">维度</th>
                        <th className="py-2.5 px-3">资产项</th>
                        <th className="py-2.5 px-3">详情 / 命令</th>
                        <th className="py-2.5 px-4">所在主机</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {filteredStacking.map((s) => (
                        <tr
                          key={s.key}
                          className={
                            s.suspicious
                              ? 'bg-rose-950/25'
                              : s.isRare
                                ? 'bg-amber-950/15'
                                : 'hover:bg-slate-800/35'
                          }
                        >
                          <td className="py-2.5 px-4 whitespace-nowrap">
                            <span
                              className={`px-2 py-0.5 rounded font-mono text-[11px] font-bold border ${
                                s.suspicious
                                  ? 'bg-rose-500/20 text-rose-200 border-rose-500/40'
                                  : s.isRare
                                    ? 'bg-amber-500/15 text-amber-200 border-amber-500/35'
                                    : 'bg-slate-800 text-slate-400 border-slate-700'
                              }`}
                            >
                              {s.hostCount} / {s.totalHosts} 台
                              {s.isRare ? ' · 独有' : ''}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                            {s.category}
                          </td>
                          <td className="py-2.5 px-3 font-semibold text-slate-100">
                            {s.label}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400 max-w-md break-all">
                            {s.detail}
                          </td>
                          <td className="py-2.5 px-4">
                            <div className="flex flex-wrap gap-1">
                              {s.hosts.map((hn) => (
                                <span
                                  key={hn}
                                  className="px-2 py-0.5 rounded bg-slate-800 text-cyan-300 text-[11px]"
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
