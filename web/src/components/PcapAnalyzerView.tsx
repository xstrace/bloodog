import React, { useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Crosshair,
  Download,
  FileSearch,
  FileUp,
  Focus,
  Globe,
  Grid3x3,
  Layers,
  Lock,
  Network,
  Play,
  Plus,
  Radio,
  Search,
  Server,
  ShieldAlert,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import {
  analyzePcapBytes,
  createDemoAptExfilPcap,
  createDemoLateralScanPcap,
  createDemoMegaScanPcap,
  type PcapAnalysisResult,
  type PcapFlow,
} from '../engine/pcapAnalyzer';
import { PcapFlowTopology } from './PcapFlowTopology';
import { PcapSankeyChart } from './PcapSankeyChart';
import { PcapTimelineChart } from './PcapTimelineChart';
import { PcapTrafficMatrix } from './PcapTrafficMatrix';
import { SeverityBadge, type ThemeMode } from './uiTheme';

interface PcapAnalyzerViewProps {
  captures: PcapAnalysisResult[];
  activeId: string | null;
  theme: ThemeMode;
  onSelectCapture: (id: string) => void;
  onUploadFiles: (files: FileList) => Promise<void>;
  onAddCapture: (capture: PcapAnalysisResult) => void;
  onRemoveCapture: (id: string) => void;
  onInspectCarvedFile: (name: string, bytes: Uint8Array) => void;
  onHuntIoc: (ioc: string) => void;
}

type PcapTab = 'visual' | 'alerts' | 'flows' | 'intel' | 'carved';

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  const mins = Math.floor(ms / 60000);
  const secs = Math.round((ms % 60000) / 1000);
  return `${mins}m ${secs}s`;
}

function buildPcapMarkdown(cap: PcapAnalysisResult): string {
  const lines = [
    `# BloodDog 离线网络流量流向分析报告`,
    ``,
    `- **流量包**: \`${cap.fileName}\` (${cap.containerFormat} · ${cap.linkTypeLabel})`,
    `- **研判结论**: ${cap.verdictLabel}（风险指数 ${cap.riskScore}/100）`,
    `- **流量规模**: ${fmtBytes(cap.totalBytes)} · ${cap.totalPackets.toLocaleString()} 数据包 · ${cap.flows.length} 条双向会话 · ${cap.hosts.length} 活跃主机 · 时长 ${fmtDuration(cap.durationMs)}`,
    `- **SHA-256**: \`${cap.sha256}\``,
  ];
  if (cap.findings.length > 0) {
    lines.push(``, `## NDR 威胁流研判 (${cap.findings.length})`);
    for (const f of cap.findings) {
      lines.push(`- [${f.severity.toUpperCase()}]${f.mitre ? ` (${f.mitre})` : ''} **${f.title}** — ${f.detail}`);
    }
  }
  if (cap.edges.length > 0) {
    lines.push(``, `## 核心定向通信流向 (Top 10)`);
    for (const e of cap.edges.slice(0, 10)) {
      lines.push(
        `- \`${e.srcIp}\` → \`${e.dstIp}\`${e.dstDomain ? ` (${e.dstDomain})` : ''} · ${e.protocols.join('/')} · ${fmtBytes(e.totalBytes)} (${e.flowCount} 流)${e.suspicious ? ' **[异常]**' : ''}`,
      );
    }
  }
  return lines.join('\n');
}

function downloadPcapJsonReport(cap: PcapAnalysisResult) {
  const { carvedPayloads, ...rest } = cap;
  const safe = {
    ...rest,
    carvedPayloads: carvedPayloads.map(({ bytes: _b, ...meta }) => meta),
  };
  const blob = new Blob([JSON.stringify(safe, null, 2)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${cap.fileName.replace(/[^A-Za-z0-9._-]/g, '_')}_flow_report.json`;
  a.click();
  URL.revokeObjectURL(url);
}

const DIR_META: Record<PcapFlow['direction'], { label: string; bg: string; fg: string }> = {
  outbound: { label: '公网出站', bg: 'var(--red-soft)', fg: 'var(--red)' },
  inbound: { label: '公网入站', bg: 'var(--orange-soft)', fg: 'var(--orange)' },
  internal: { label: '内网横向', bg: 'var(--accent-soft)', fg: 'var(--accent)' },
  external: { label: '公网互通', bg: 'var(--purple-soft)', fg: 'var(--purple)' },
  local: { label: '本地回环', bg: 'var(--bg-subtle)', fg: 'var(--text-tertiary)' },
};

const CAPTURE_COMMANDS = [
  {
    id: 'linux_mac',
    title: 'Linux / macOS — tcpdump 限流抓包（安全防爆盘）',
    cmd: 'sudo tcpdump -i any -nn -s 0 -c 50000 -w triage_capture.pcap',
    note: '自动限制最多抓取 50,000 包（通常 15–40 MB），随时 Ctrl+C 停止后直接拖入页面即可分析。',
  },
  {
    id: 'host_filter',
    title: '仅抓指定可疑主机或排除 SSH 管理流量',
    cmd: 'sudo tcpdump -i any -nn -c 50000 "host 10.10.20.15 and not port 22" -w suspect_host.pcap',
    note: '使用 BPF 过滤表达式精准聚焦单个失陷 IP，避开自身 SSH 远程连接的噪声。',
  },
  {
    id: 'windows',
    title: 'Windows — 原生 pktmon（无需安装 Wireshark）或 tshark',
    cmd: 'pktmon start --capture --pkt-size 0 -f capture.etl  # 停止: pktmon stop && pktmon etl2pcap capture.etl -o capture.pcapng',
    note: 'Windows 10/11 & Server 2019+ 内置 pktmon，停止后一键转为标准 .pcapng 直接拖入本工具。',
  },
];

export function PcapAnalyzerView({
  captures,
  activeId,
  theme,
  onSelectCapture,
  onUploadFiles,
  onAddCapture,
  onRemoveCapture,
  onInspectCarvedFile,
  onHuntIoc,
}: PcapAnalyzerViewProps) {
  const [tab, setTab] = useState<PcapTab>('visual');
  const [visualMode, setVisualMode] = useState<'topology' | 'sankey' | 'matrix'>('topology');
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [flowQuery, setFlowQuery] = useState('');
  const [flowDir, setFlowDir] = useState<'all' | 'outbound' | 'internal' | 'suspicious'>('all');
  const [flowsLimit, setFlowsLimit] = useState(100);
  const [hostQuery, setHostQuery] = useState('');
  const [hostsLimit, setHostsLimit] = useState(60);
  const [dnsQuery, setDnsQuery] = useState('');
  const [dnsLimit, setDnsLimit] = useState(60);
  const [tlsLimit, setTlsLimit] = useState(60);
  const [httpLimit, setHttpLimit] = useState(60);
  const [findingsLimit, setFindingsLimit] = useState(60);
  const [expandedFlowId, setExpandedFlowId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const active = useMemo(
    () => captures.find((c) => c.id === activeId) || captures[0] || null,
    [captures, activeId],
  );

  const selectedHostInfo = useMemo(() => {
    if (!active || !selectedIp) return null;
    return active.hosts.find((h) => h.ip === selectedIp) || null;
  }, [active, selectedIp]);

  const filteredFlows = useMemo(() => {
    if (!active) return [];
    const q = flowQuery.trim().toLowerCase();
    return active.flows.filter((fl) => {
      if (selectedIp && fl.srcIp !== selectedIp && fl.dstIp !== selectedIp) return false;
      if (flowDir === 'outbound' && fl.direction !== 'outbound' && fl.direction !== 'inbound') return false;
      if (flowDir === 'internal' && fl.direction !== 'internal') return false;
      if (flowDir === 'suspicious' && fl.suspiciousReasons.length === 0) return false;
      if (q) {
        const hay = `${fl.srcIp}:${fl.srcPort} ${fl.dstIp}:${fl.dstPort} ${fl.appProtocol} ${fl.proto} ${fl.tlsSni || ''} ${fl.ja3 || ''} ${fl.httpHost || ''} ${fl.httpUris?.join(' ') || ''} ${fl.dnsDomains?.join(' ') || ''} ${fl.resolvedTargetDomain || ''} ${fl.suspiciousReasons.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [active, selectedIp, flowDir, flowQuery]);

  const filteredHosts = useMemo(() => {
    if (!active) return [];
    const q = hostQuery.trim().toLowerCase();
    if (!q) return active.hosts;
    return active.hosts.filter((h) =>
      `${h.ip} ${h.role} ${h.domains.join(' ')} ${h.protocols.join(' ')} ${h.ja3Hashes.join(' ')}`.toLowerCase().includes(q),
    );
  }, [active, hostQuery]);

  const filteredDns = useMemo(() => {
    if (!active) return [];
    const q = dnsQuery.trim().toLowerCase();
    if (!q) return active.dnsRecords;
    return active.dnsRecords.filter((d) =>
      `${d.domain} ${d.resolvedIps.join(' ')} ${d.clients.join(' ')} ${d.suspicious || ''}`.toLowerCase().includes(q),
    );
  }, [active, dnsQuery]);

  const copyText = (key: string, val: string) => {
    navigator.clipboard?.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const loadDemo = (kind: 'apt' | 'scan' | 'mega') => {
    const sample =
      kind === 'apt'
        ? createDemoAptExfilPcap()
        : kind === 'scan'
          ? createDemoLateralScanPcap()
          : createDemoMegaScanPcap();
    const res = analyzePcapBytes(sample.name, sample.bytes);
    setSelectedIp(null);
    setFlowsLimit(100);
    setHostsLimit(60);
    setDnsLimit(60);
    setTlsLimit(60);
    setHttpLimit(60);
    setTab('visual');
    onAddCapture(res);
  };

  const focusIpInVisual = (ip: string) => {
    setSelectedIp((prev) => (prev === ip ? null : ip));
    setTab('visual');
  };

  const hiddenInput = (
    <input
      ref={fileRef}
      type="file"
      multiple
      accept=".pcap,.pcapng,.cap,.gz,.pcap.gz,.pcapng.gz"
      className="hidden"
      onChange={(e) => {
        if (e.target.files?.length) onUploadFiles(e.target.files);
        e.target.value = '';
      }}
    />
  );

  // EMPTY STATE: Spacious centered upload + capture commands + realistic binary PCAP demos
  if (!active) {
    return (
      <div className="min-h-[calc(100vh-24px)] flex items-center justify-center p-6 lg:p-8">
        {hiddenInput}
        <div className="w-full max-w-4xl space-y-5">
          <div className="apple-card rounded-2xl p-7 lg:p-8 space-y-6">
            <div className="text-center space-y-2">
              <div
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11.5px] font-medium"
                style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
              >
                <Lock className="w-3 h-3" />
                纯浏览器离线解析 PCAP / PCAPNG · 零上传 · 聚焦流量流向与 NDR 威胁态势
              </div>
              <h1
                className="text-[22px] font-bold tracking-tight flex items-center justify-center gap-2"
                style={{ color: 'var(--text-primary)' }}
              >
                <Activity className="w-5 h-5" style={{ color: 'var(--accent)' }} />
                可视化网络流量流向分析 (PCAP / PCAPNG)
              </h1>
              <p className="text-[13px] max-w-2xl mx-auto" style={{ color: 'var(--text-secondary)' }}>
                告别逐包翻看！自动将成千上万数据包聚合为 <strong>桑基流向图（源 → 协议 → 目标/域名）</strong>、
                <strong>定向通信拓扑图</strong>、<strong>时序波峰图</strong>，并内置 C2 心跳、上行外泄、DNS 隧道、端口扫描、TLS JA3 指纹与明文文件载荷还原。
              </p>
            </div>

            {/* Centered Upload Zone (drag-and-drop handled globally by App.tsx) */}
            <div
              onClick={() => fileRef.current?.click()}
              className="rounded-2xl px-8 py-12 text-center cursor-pointer transition space-y-3 hover:opacity-95"
              style={{
                border: '2px dashed var(--border-strong)',
                backgroundColor: 'var(--bg-surface-alt)',
              }}
            >
              <div
                className="w-14 h-14 mx-auto rounded-2xl flex items-center justify-center"
                style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
              >
                <FileUp className="w-7 h-7" />
              </div>
              <div className="text-[16px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                拖入 .pcap / .pcapng / .cap / .pcap.gz 至屏幕任意位置，或点击选择文件
              </div>
              <div className="flex flex-wrap items-center justify-center gap-1.5 pt-1 max-w-2xl mx-auto">
                {[
                  'PCAP & PCAPNG (含 .gz)',
                  'Ethernet / VLAN / Linux SLL / Raw IP',
                  '桑基流向图 & 定向拓扑图',
                  'C2 心跳抖动检测',
                  '上行外泄比例分析',
                  'DNS 隧道 & 域名反哺',
                  'TLS SNI + JA3 指纹',
                  'HTTP 载荷还原 → 文件分析',
                ].map((tag) => (
                  <span
                    key={tag}
                    className="px-2.5 py-0.5 rounded-full text-[11px] font-medium"
                    style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
                  >
                    {tag}
                  </span>
                ))}
              </div>
            </div>

            {/* 1-Click Demo Scenarios */}
            <div
              className="flex flex-wrap items-center justify-center gap-2 pt-2"
              style={{ borderTop: '1px solid var(--border-subtle)' }}
            >
              <span className="text-[12px]" style={{ color: 'var(--text-tertiary)' }}>
                快速体验真实二进制演练包：
              </span>
              <button
                onClick={() => loadDemo('apt')}
                className="apple-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px]"
              >
                <Play className="w-3.5 h-3.5" />
                APT 心跳外联 + 数据外泄 + DNS 隧道 (.pcap)
              </button>
              <button
                onClick={() => loadDemo('scan')}
                className="apple-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px]"
              >
                <Play className="w-3.5 h-3.5" style={{ color: 'var(--orange)' }} />
                内网端口扫描 + SQLi + ICMP 隧道 (.pcap)
              </button>
              <button
                onClick={() => loadDemo('mega')}
                className="apple-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px]"
              >
                <Layers className="w-3.5 h-3.5" style={{ color: 'var(--indigo)' }} />
                260+ 主机大规模扫描风暴演练包 (.pcap)
              </button>
            </div>
          </div>

          {/* Safe Capture Command Reference */}
          <div className="apple-card rounded-2xl p-5 space-y-3">
            <div className="flex items-center gap-2 text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              <Terminal className="w-4 h-4" style={{ color: 'var(--accent)' }} />
              现场安全抓包命令速查（一键复制，已带防爆盘限流参数）
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {CAPTURE_COMMANDS.map((c) => (
                <div
                  key={c.id}
                  className="rounded-xl p-3.5 space-y-2 flex flex-col justify-between"
                  style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                >
                  <div className="space-y-1.5">
                    <div className="text-[12px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {c.title}
                    </div>
                    <pre
                      className="p-2 rounded-lg font-mono text-[10.5px] overflow-x-auto whitespace-pre-wrap break-all"
                      style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                    >
                      {c.cmd}
                    </pre>
                    <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                      {c.note}
                    </div>
                  </div>
                  <button
                    onClick={() => copyText(c.id, c.cmd)}
                    className="apple-btn-secondary self-start inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                  >
                    {copiedKey === c.id ? (
                      <>
                        <Check className="w-3 h-3" style={{ color: 'var(--green)' }} />
                        已复制命令
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" />
                        复制抓包命令
                      </>
                    )}
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    );
  }

  const verdictColor =
    active.verdict === 'malicious'
      ? { bg: 'var(--red-soft)', fg: 'var(--red)', ring: 'var(--red-solid)' }
      : active.verdict === 'suspicious'
        ? { bg: 'var(--orange-soft)', fg: 'var(--orange)', ring: 'var(--orange-solid)' }
        : active.verdict === 'caution'
          ? { bg: 'var(--amber-soft)', fg: 'var(--amber)', ring: 'var(--amber-solid)' }
          : { bg: 'var(--green-soft)', fg: 'var(--green)', ring: 'var(--green-solid)' };

  return (
    <div className="min-h-screen flex flex-col">
      {hiddenInput}

      {/* Sticky Top Capture Bar & Sub-Tabs */}
      <div className="sticky top-0 z-20 apple-glass-bar">
        <div
          className="px-6 py-2.5 flex flex-wrap items-center gap-2"
          style={{ borderBottom: '1px solid var(--border-subtle)' }}
        >
          <div className="flex items-center gap-1.5 flex-wrap flex-1 min-w-0">
            {captures.map((cap) => {
              const isSel = cap.id === active.id;
              const vRing =
                cap.verdict === 'malicious'
                  ? 'var(--red-solid)'
                  : cap.verdict === 'suspicious'
                    ? 'var(--orange-solid)'
                    : 'var(--green-solid)';
              return (
                <div
                  key={cap.id}
                  onClick={() => {
                    onSelectCapture(cap.id);
                    setSelectedIp(null);
                  }}
                  className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-[12px] cursor-pointer"
                  style={
                    isSel
                      ? {
                          backgroundColor: 'var(--bg-surface)',
                          border: '1.5px solid var(--accent)',
                          boxShadow: 'var(--shadow-pill)',
                          color: 'var(--text-primary)',
                        }
                      : {
                          backgroundColor: 'var(--bg-subtle)',
                          border: '1px solid transparent',
                          color: 'var(--text-secondary)',
                        }
                  }
                >
                  <span className="w-2 h-2 rounded-full" style={{ backgroundColor: vRing }} />
                  <span
                    className="font-mono text-[10px] font-semibold px-1.5 rounded"
                    style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                  >
                    {cap.containerFormat}
                  </span>
                  <span className="font-medium max-w-[180px] truncate">{cap.fileName}</span>
                  <span className="font-mono text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                    {fmtBytes(cap.totalBytes)}
                  </span>
                  {cap.findings.length > 0 && (
                    <span className="font-mono text-[10.5px] font-bold" style={{ color: 'var(--red)' }}>
                      {cap.findings.length}告警
                    </span>
                  )}
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onRemoveCapture(cap.id);
                    }}
                    className="p-0.5 rounded hover:bg-[var(--red-soft)] cursor-pointer"
                    style={{ color: 'var(--text-tertiary)' }}
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              );
            })}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              onClick={() => copyText('pcap_md', buildPcapMarkdown(active))}
              className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11.5px]"
            >
              {copiedKey === 'pcap_md' ? (
                <>
                  <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
                  已复制摘要
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  复制摘要
                </>
              )}
            </button>
            <button
              onClick={() => downloadPcapJsonReport(active)}
              className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11.5px]"
            >
              <Download className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
              导出 JSON
            </button>
            <button
              onClick={() => fileRef.current?.click()}
              className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
            >
              <Plus className="w-3.5 h-3.5" />
              上传 PCAP
            </button>
          </div>
        </div>

        {/* Sub-Tabs */}
        <div
          className="px-6 py-2 flex flex-wrap items-center justify-between gap-2"
          style={{ borderBottom: '1px solid var(--border)' }}
        >
          <div className="apple-segmented">
            {[
              { id: 'visual', label: '流量流向全景', icon: Activity },
              { id: 'alerts', label: 'NDR 威胁研判', icon: ShieldAlert, count: active.findings.length },
              { id: 'flows', label: '会话流聚合', icon: Layers, count: active.flows.length },
              { id: 'intel', label: '主机与 DNS/TLS/HTTP', icon: Globe, count: active.hosts.length },
              { id: 'carved', label: '还原文件载荷', icon: FileSearch, count: active.carvedPayloads.length },
            ].map((t) => {
              const Icon = t.icon;
              const isAct = tab === t.id;
              return (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id as PcapTab)}
                  data-active={isAct}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] whitespace-nowrap"
                >
                  <Icon className="w-3.5 h-3.5" />
                  {t.label}
                  {t.count !== undefined && (
                    <span
                      className="px-1.5 rounded-full font-mono text-[10px] font-semibold"
                      style={{
                        backgroundColor: isAct ? 'var(--accent-soft)' : 'var(--bg-hover)',
                        color: isAct ? 'var(--accent)' : 'var(--text-secondary)',
                      }}
                    >
                      {t.count}
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-1.5 text-[11.5px]">
            <span style={{ color: 'var(--text-tertiary)' }}>演练切换：</span>
            <button onClick={() => loadDemo('apt')} className="apple-btn-secondary px-2 py-0.5 text-[11px]">
              APT 外泄包
            </button>
            <button onClick={() => loadDemo('scan')} className="apple-btn-secondary px-2 py-0.5 text-[11px]">
              扫描入侵包
            </button>
            <button onClick={() => loadDemo('mega')} className="apple-btn-secondary px-2 py-0.5 text-[11px]">
              260+ 主机风暴
            </button>
          </div>
        </div>
      </div>

      {/* Main Workspace */}
      <div className="flex-1 p-6 lg:p-7 max-w-[1440px] w-full mx-auto space-y-5">
        {/* Transparent Scale / Truncation Warnings Banner for Extreme Captures */}
        {active.scaleWarnings && active.scaleWarnings.length > 0 && (
          <div
            className="rounded-2xl px-4 py-3 text-[12px] space-y-1"
            style={{
              backgroundColor: active.truncatedFlows ? 'var(--amber-soft)' : 'var(--indigo-soft)',
              border: `1px solid ${active.truncatedFlows ? 'var(--amber-border)' : 'var(--indigo-border)'}`,
              color: active.truncatedFlows ? 'var(--amber)' : 'var(--indigo)',
            }}
          >
            {active.scaleWarnings.map((w, idx) => (
              <div key={idx} className="flex items-start gap-2">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>{w}</span>
              </div>
            ))}
          </div>
        )}
        {/* Focused Host Drill-Down Banner (appears whenever an IP is clicked!) */}
        {selectedHostInfo && (
          <div
            className="apple-card rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3"
            style={{ border: '1.5px solid var(--accent)' }}
          >
            <div className="space-y-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <Focus className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                <span className="font-mono text-[15px] font-bold" style={{ color: 'var(--text-primary)' }}>
                  已聚焦主机：{selectedHostInfo.ip}
                </span>
                <span
                  className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                  style={{
                    backgroundColor: selectedHostInfo.zone === 'public' ? 'var(--red-soft)' : 'var(--accent-soft)',
                    color: selectedHostInfo.zone === 'public' ? 'var(--red)' : 'var(--accent)',
                  }}
                >
                  {selectedHostInfo.role}
                </span>
                {selectedHostInfo.domains.slice(0, 3).map((d) => (
                  <span key={d} className="px-2 py-0.5 rounded-full font-mono text-[11px]" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                    {d}
                  </span>
                ))}
                {selectedHostInfo.alertCount > 0 && (
                  <span className="px-2 py-0.5 rounded-full text-[11px] font-bold" style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}>
                    {selectedHostInfo.alertCount} 项告警关联
                  </span>
                )}
              </div>
              <div className="text-[12px] font-mono flex flex-wrap gap-x-4 gap-y-1" style={{ color: 'var(--text-secondary)' }}>
                <span>发送 {fmtBytes(selectedHostInfo.bytesSent)} · 接收 {fmtBytes(selectedHostInfo.bytesRecv)} (上行比 {selectedHostInfo.uploadRatio}x)</span>
                <span>关联对端 {selectedHostInfo.uniquePeers} 台 · 目标端口 {selectedHostInfo.uniqueDstPorts} 个</span>
                {selectedHostInfo.macs.length > 0 && <span>MAC {selectedHostInfo.macs.join(', ')}</span>}
                {selectedHostInfo.ja3Hashes.length > 0 && <span>JA3 {selectedHostInfo.ja3Hashes[0]}</span>}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                onClick={() => onHuntIoc(selectedHostInfo.ip)}
                className="apple-btn-secondary inline-flex items-center gap-1 px-3 py-1.5 text-[12px]"
              >
                <Crosshair className="w-3.5 h-3.5" style={{ color: 'var(--orange)' }} />
                跨全库反查 IOC
              </button>
              <button
                onClick={() => setSelectedIp(null)}
                className="apple-btn-primary inline-flex items-center gap-1 px-3 py-1.5 text-[12px]"
              >
                <X className="w-3.5 h-3.5" />
                清除聚焦
              </button>
            </div>
          </div>
        )}

        {/* TAB 1: VISUAL TRAFFIC FLOW PANORAMA */}
        {tab === 'visual' && (
          <>
            {/* Compact KPI Strip */}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
              {[
                {
                  label: '研判结论',
                  val: `${active.riskScore}`,
                  sub: active.verdictLabel,
                  color: verdictColor.fg,
                },
                {
                  label: '总流量大小',
                  val: fmtBytes(active.totalBytes),
                  sub: `${active.totalPackets.toLocaleString()} 包 · ${active.linkTypeLabel.split(' ')[0]}`,
                  color: 'var(--accent)',
                },
                {
                  label: '双向会话流',
                  val: active.flows.length,
                  sub: `${active.edges.length} 条定向主机边`,
                  color: 'var(--text-primary)',
                },
                {
                  label: '活跃通信主机',
                  val: active.hosts.length,
                  sub: `公网 ${active.hosts.filter((h) => h.zone === 'public').length} · 内网 ${active.hosts.filter((h) => h.zone === 'private').length}`,
                  color: 'var(--indigo)',
                },
                {
                  label: 'NDR 威胁告警',
                  val: active.findings.length,
                  sub: active.findings.length > 0 ? '心跳/外泄/隧道/扫描' : '未触发异常流规则',
                  color: active.findings.length > 0 ? 'var(--red)' : 'var(--green)',
                },
                {
                  label: '抓包时间跨度',
                  val: fmtDuration(active.durationMs),
                  sub: `DNS ${active.dnsRecords.length} · TLS ${active.tlsSessions.length} · HTTP ${active.httpEvents.length}`,
                  color: 'var(--purple)',
                },
              ].map((k) => (
                <div key={k.label} className="apple-card rounded-2xl p-4">
                  <div className="text-[11.5px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                    {k.label}
                  </div>
                  <div className="text-[24px] font-bold mt-1 tracking-tight tabular-nums leading-none" style={{ color: k.color }}>
                    {k.val}
                  </div>
                  <div className="text-[11px] mt-1.5 truncate" style={{ color: 'var(--text-tertiary)' }}>
                    {k.sub}
                  </div>
                </div>
              ))}
            </div>

            {/* HERO VISUAL CARD: Sankey Flow Diagram <-> Cytoscape Directed Topology */}
            <div className="apple-card rounded-2xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <h2 className="text-[16px] font-bold tracking-tight flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                    <Network className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                    流量流向可视化分析（源主机 → 协议/端口 → 目标主机/域名）
                  </h2>
                  <p className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                    自动关联 DNS 解析与 TLS SNI 域名，高亮 C2 心跳、数据外泄与横向扫描主干路径。
                  </p>
                </div>

                <div className="apple-segmented">
                  <button
                    onClick={() => setVisualMode('topology')}
                    data-active={visualMode === 'topology'}
                    className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                  >
                    <Network className="w-3.5 h-3.5" />
                    流向拓扑画布 (Flow Map)
                  </button>
                  <button
                    onClick={() => setVisualMode('sankey')}
                    data-active={visualMode === 'sankey'}
                    className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                  >
                    <Activity className="w-3.5 h-3.5" />
                    桑基流向图 (Sankey)
                  </button>
                  <button
                    onClick={() => setVisualMode('matrix')}
                    data-active={visualMode === 'matrix'}
                    className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                  >
                    <Grid3x3 className="w-3.5 h-3.5" />
                    通信热力矩阵 (Matrix)
                  </button>
                </div>
              </div>

              {visualMode === 'topology' ? (
                <PcapFlowTopology
                  edges={active.edges}
                  hosts={active.hosts}
                  flows={active.flows}
                  findings={active.findings}
                  theme={theme}
                  selectedIp={selectedIp}
                  onSelectIp={(ip) => setSelectedIp(ip)}
                  onHuntIoc={onHuntIoc}
                />
              ) : visualMode === 'sankey' ? (
                <PcapSankeyChart
                  links={active.sankeyLinks}
                  selectedIp={selectedIp}
                  onSelectIp={(ip) => setSelectedIp((prev) => (prev === ip ? null : ip))}
                />
              ) : (
                <PcapTrafficMatrix
                  edges={active.edges}
                  hosts={active.hosts}
                  onSelectIp={(ip) => {
                    setSelectedIp((prev) => (prev === ip ? null : ip));
                    setVisualMode('topology');
                  }}
                />
              )}
            </div>

            {/* Bottom Row: Time-Series Direction Chart + Protocol Distribution & Top Talkers */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
              <div className="lg:col-span-2 apple-card rounded-2xl p-5">
                <PcapTimelineChart buckets={active.timeline} />
              </div>

              <div className="apple-card rounded-2xl p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    应用协议流量占比 ({active.protocols.length})
                  </h3>
                  <button
                    onClick={() => setTab('flows')}
                    className="text-[11.5px] font-medium cursor-pointer hover:underline"
                    style={{ color: 'var(--accent)' }}
                  >
                    全部会话 →
                  </button>
                </div>
                <div className="space-y-2.5">
                  {active.protocols.slice(0, 7).map((p) => (
                    <div key={p.protocol} className="space-y-1 text-[12px]">
                      <div className="flex items-center justify-between gap-2 font-mono">
                        <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                          {p.protocol}
                        </span>
                        <span style={{ color: 'var(--text-secondary)' }}>
                          {fmtBytes(p.bytes)} · {p.percentBytes}% ({p.flows} 流)
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full overflow-hidden" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${Math.max(2, p.percentBytes)}%`,
                            backgroundColor:
                              p.protocol === 'HTTPS/TLS' || p.protocol === 'HTTPS-Alt'
                                ? 'var(--accent)'
                                : p.protocol === 'DNS'
                                  ? 'var(--purple)'
                                  : p.protocol === 'HTTP' || p.protocol === 'HTTP-Proxy'
                                    ? 'var(--orange-solid)'
                                    : p.protocol === 'SMB' || p.protocol === 'RDP'
                                      ? 'var(--red-solid)'
                                      : 'var(--indigo)',
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </>
        )}

        {/* TAB 2: NDR AUTOMATED THREAT ALERTS */}
        {tab === 'alerts' && (
          <div className="apple-card rounded-2xl p-6 space-y-4">
            <h2 className="text-[16px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <AlertTriangle className="w-4 h-4" style={{ color: 'var(--red-solid)' }} />
              NDR 流行为自动化威胁研判 ({active.findings.length})
            </h2>
            {active.findings.length === 0 ? (
              <div className="p-8 rounded-xl text-center text-[13px] font-medium" style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}>
                未检测到 C2 心跳、异常大流量外泄、DNS/ICMP 隧道、端口扫描或明文凭据泄露特征。
              </div>
            ) : (
              <div className="space-y-3">
                {active.findings.slice(0, findingsLimit).map((f) => (
                  <div
                    key={f.id}
                    className="rounded-xl p-4 space-y-2.5"
                    style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                          {f.ruleId}
                        </span>
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-medium" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                          {f.category}
                        </span>
                        {f.mitre && (
                          <span className="px-2 py-0.5 rounded-full font-mono text-[10.5px] font-semibold" style={{ backgroundColor: 'var(--indigo-soft)', color: 'var(--indigo)' }}>
                            {f.mitre}
                          </span>
                        )}
                        <span className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                          {f.title}
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {f.focusIp && (
                          <button
                            onClick={() => focusIpInVisual(f.focusIp!)}
                            className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
                          >
                            <Focus className="w-3 h-3" style={{ color: 'var(--accent)' }} />
                            流向图聚焦 {f.focusIp}
                          </button>
                        )}
                        {(f.dstIp || f.srcIp) && (
                          <button
                            onClick={() => onHuntIoc(f.dstIp || f.srcIp!)}
                            className="px-2.5 py-1 rounded-lg text-[11.5px] font-semibold inline-flex items-center gap-1 cursor-pointer"
                            style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                          >
                            <Crosshair className="w-3 h-3" />
                            反查 IOC
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="p-3 rounded-lg font-mono text-[12px] break-all" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}>
                      {f.detail}
                    </div>
                  </div>
                ))}
                {active.findings.length > findingsLimit && (
                  <div className="text-center pt-1">
                    <button
                      onClick={() => setFindingsLimit((n) => n + 60)}
                      className="apple-btn-secondary px-4 py-1.5 text-[12px]"
                    >
                      加载更多告警（已显示 {findingsLimit} / {active.findings.length}）
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: BIDIRECTIONAL CONVERSATIONS TABLE */}
        {tab === 'flows' && (
          <div className="apple-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="apple-segmented">
                {(
                  [
                    { id: 'all', label: `全部会话 (${active.flows.length})` },
                    { id: 'outbound', label: '公网出/入站' },
                    { id: 'internal', label: '内网横向' },
                    { id: 'suspicious', label: `仅异常 (${active.flows.filter((f) => f.suspiciousReasons.length > 0).length})` },
                  ] as const
                ).map((d) => (
                  <button
                    key={d.id}
                    onClick={() => setFlowDir(d.id)}
                    data-active={flowDir === d.id}
                    className="apple-segmented-item px-3 py-1 text-[12px]"
                  >
                    {d.label}
                  </button>
                ))}
              </div>

              <div className="relative w-72">
                <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
                <input
                  type="text"
                  value={flowQuery}
                  onChange={(e) => setFlowQuery(e.target.value)}
                  placeholder="过滤 IP / 端口 / 域名 / SNI / JA3 / URI..."
                  className="apple-input w-full pl-8 pr-3 py-1.5 text-[12px]"
                />
              </div>
            </div>

            <div className="rounded-xl overflow-hidden overflow-x-auto" style={{ border: '1px solid var(--border)' }}>
              <table className="w-full text-[12px] text-left">
                <thead style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border)' }}>
                  <tr>
                    <th className="py-2.5 px-3 w-8"></th>
                    <th className="py-2.5 px-3">方向</th>
                    <th className="py-2.5 px-3">源主机 → 目标主机 (域名/SNI)</th>
                    <th className="py-2.5 px-3">协议</th>
                    <th className="py-2.5 px-3 text-right">上行 / 下行</th>
                    <th className="py-2.5 px-3 text-right">包数 / 时长</th>
                    <th className="py-2.5 px-3">特征 / 告警</th>
                  </tr>
                </thead>
                <tbody className="font-mono">
                  {filteredFlows.slice(0, flowsLimit).map((fl) => {
                    const dm = DIR_META[fl.direction];
                    const isOpen = expandedFlowId === fl.id;
                    const susp = fl.suspiciousReasons.length > 0;
                    return (
                      <React.Fragment key={fl.id}>
                        <tr
                          onClick={() => setExpandedFlowId(isOpen ? null : fl.id)}
                          className="cursor-pointer hover:bg-[var(--bg-hover)]"
                          style={{
                            borderBottom: '1px solid var(--border-subtle)',
                            backgroundColor: susp ? 'var(--red-soft)' : undefined,
                          }}
                        >
                          <td className="py-2 px-3" style={{ color: 'var(--text-tertiary)' }}>
                            {isOpen ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                          </td>
                          <td className="py-2 px-3 font-sans">
                            <span className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold" style={{ backgroundColor: dm.bg, color: dm.fg }}>
                              {dm.label}
                            </span>
                          </td>
                          <td className="py-2 px-3">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  focusIpInVisual(fl.srcIp);
                                }}
                                className="font-semibold hover:underline cursor-pointer"
                                style={{ color: 'var(--text-primary)' }}
                              >
                                {fl.srcIp}:{fl.srcPort}
                              </button>
                              <ArrowRight className="w-3 h-3 shrink-0" style={{ color: 'var(--text-tertiary)' }} />
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  focusIpInVisual(fl.dstIp);
                                }}
                                className="font-semibold hover:underline cursor-pointer"
                                style={{ color: fl.dstZone === 'public' ? 'var(--red)' : 'var(--accent)' }}
                              >
                                {fl.dstIp}:{fl.dstPort}
                              </button>
                              {fl.resolvedTargetDomain && (
                                <span className="text-[11px] font-sans px-1.5 rounded" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                                  {fl.resolvedTargetDomain}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-2 px-3 font-semibold">{fl.appProtocol}</td>
                          <td className="py-2 px-3 text-right whitespace-nowrap">
                            <span style={{ color: fl.bytesOut > fl.bytesIn * 3 && fl.bytesOut > 10000 ? 'var(--red)' : 'var(--text-primary)' }}>
                              ↑ {fmtBytes(fl.bytesOut)}
                            </span>
                            <span className="mx-1" style={{ color: 'var(--text-tertiary)' }}>/</span>
                            <span style={{ color: 'var(--text-secondary)' }}>↓ {fmtBytes(fl.bytesIn)}</span>
                          </td>
                          <td className="py-2 px-3 text-right whitespace-nowrap" style={{ color: 'var(--text-secondary)' }}>
                            {fl.totalPackets} 包 · {fmtDuration(fl.durationMs)}
                          </td>
                          <td className="py-2 px-3 font-sans max-w-[260px] truncate">
                            {susp ? (
                              <span className="font-semibold" style={{ color: 'var(--red)' }}>
                                ⚠ {fl.suspiciousReasons[0]}
                              </span>
                            ) : fl.httpUris?.[0] ? (
                              <span className="font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                                {fl.httpMethods?.[0]} {fl.httpUris[0]}
                              </span>
                            ) : fl.ja3 ? (
                              <span className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                                {fl.tlsVersion} · JA3 {fl.ja3.slice(0, 12)}…
                              </span>
                            ) : (
                              <span style={{ color: 'var(--text-tertiary)' }}>
                                {fl.tcpFlags.join('/') || fl.proto}
                              </span>
                            )}
                          </td>
                        </tr>
                        {isOpen && (
                          <tr style={{ backgroundColor: 'var(--bg-surface-alt)', borderBottom: '1px solid var(--border)' }}>
                            <td colSpan={7} className="p-4 space-y-2.5 font-sans">
                              <div className="flex flex-wrap gap-3 text-[11.5px] font-mono">
                                <span>TCP Flags: <strong>{fl.tcpFlags.join(' ') || '—'}</strong></span>
                                {fl.tlsSni && <span>TLS SNI: <strong>{fl.tlsSni}</strong></span>}
                                {fl.ja3 && <span>JA3: <strong>{fl.ja3}</strong></span>}
                                {fl.httpUserAgents?.[0] && <span>UA: <strong>{fl.httpUserAgents[0]}</strong></span>}
                                {fl.dnsDomains && <span>DNS: <strong>{fl.dnsDomains.slice(0, 4).join(', ')}</strong></span>}
                              </div>
                              {fl.suspiciousReasons.length > 0 && (
                                <div className="flex flex-wrap gap-1.5">
                                  {fl.suspiciousReasons.map((r, i) => (
                                    <span key={i} className="px-2 py-0.5 rounded-full text-[11px] font-semibold" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                                      ⚠ {r}
                                    </span>
                                  ))}
                                </div>
                              )}
                              {fl.streamPreview && (
                                <pre className="p-3 rounded-lg font-mono text-[11px] whitespace-pre-wrap break-all max-h-48 overflow-y-auto" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}>
                                  {fl.streamPreview}
                                </pre>
                              )}
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {filteredFlows.length > flowsLimit && (
              <div className="flex items-center justify-between text-[12px] px-1" style={{ color: 'var(--text-secondary)' }}>
                <span>已显示前 {flowsLimit.toLocaleString()} 条，共匹配 {filteredFlows.length.toLocaleString()} 条双向会话</span>
                <button
                  onClick={() => setFlowsLimit((n) => n + 150)}
                  className="apple-btn-secondary px-3.5 py-1.5 text-[12px]"
                >
                  再加载 150 条会话
                </button>
              </div>
            )}
          </div>
        )}

        {/* TAB 4: HOSTS, DNS, TLS (SNI+JA3) & HTTP INTELLIGENCE */}
        {tab === 'intel' && (
          <div className="space-y-5">
            {/* Hosts Top Talkers & Upload Asymmetry */}
            <div className="apple-card rounded-2xl overflow-hidden">
              <div className="px-5 py-3.5 text-[14.5px] font-semibold flex flex-wrap items-center justify-between gap-3" style={{ backgroundColor: 'var(--bg-surface-alt)', borderBottom: '1px solid var(--border)' }}>
                <span className="flex items-center gap-2">
                  <Server className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                  通信主机画像与上下行失衡排行 ({filteredHosts.length} / {active.hosts.length} 台 · 点击 IP 聚焦流向图)
                </span>
                <div className="relative w-64 font-normal">
                  <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
                  <input
                    type="text"
                    value={hostQuery}
                    onChange={(e) => {
                      setHostQuery(e.target.value);
                      setHostsLimit(60);
                    }}
                    placeholder="检索 IP / 域名 / 协议 / JA3..."
                    className="apple-input w-full pl-8 pr-3 py-1 text-[12px]"
                  />
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-[12px] text-left">
                  <thead style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)', borderBottom: '1px solid var(--border)' }}>
                    <tr>
                      <th className="py-2 px-4">IP 地址 / 关联域名</th>
                      <th className="py-2 px-3">角色</th>
                      <th className="py-2 px-3 text-right">发送 (上行)</th>
                      <th className="py-2 px-3 text-right">接收 (下行)</th>
                      <th className="py-2 px-3 text-right">上行比</th>
                      <th className="py-2 px-3 text-right">对端 / 端口</th>
                      <th className="py-2 px-3">协议</th>
                      <th className="py-2 px-4 text-right">风险</th>
                    </tr>
                  </thead>
                  <tbody className="font-mono">
                    {filteredHosts.slice(0, hostsLimit).map((h) => (
                      <tr
                        key={h.ip}
                        onClick={() => focusIpInVisual(h.ip)}
                        className="cursor-pointer hover:bg-[var(--bg-hover)]"
                        style={{ borderBottom: '1px solid var(--border-subtle)' }}
                      >
                        <td className="py-2 px-4">
                          <div className="font-semibold" style={{ color: h.alertCount > 0 ? 'var(--red)' : 'var(--accent)' }}>
                            {h.ip}
                          </div>
                          {h.domains.length > 0 && (
                            <div className="text-[11px] font-sans truncate max-w-[240px]" style={{ color: 'var(--text-tertiary)' }}>
                              {h.domains.slice(0, 2).join(', ')}
                            </div>
                          )}
                        </td>
                        <td className="py-2 px-3 font-sans">{h.role}</td>
                        <td className="py-2 px-3 text-right">{fmtBytes(h.bytesSent)}</td>
                        <td className="py-2 px-3 text-right">{fmtBytes(h.bytesRecv)}</td>
                        <td className="py-2 px-3 text-right" style={{ color: h.zone === 'private' && h.uploadRatio >= 3.5 && h.bytesSent > 50000 ? 'var(--red)' : 'var(--text-secondary)' }}>
                          {h.uploadRatio}x
                        </td>
                        <td className="py-2 px-3 text-right">{h.uniquePeers} 台 / {h.uniqueDstPorts} 端口</td>
                        <td className="py-2 px-3 font-sans text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                          {h.protocols.slice(0, 4).join(', ')}
                        </td>
                        <td className="py-2 px-4 text-right font-sans">
                          {h.alertCount > 0 ? (
                            <span className="px-2 py-0.5 rounded-full text-[10.5px] font-bold" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                              {h.alertCount} 告警
                            </span>
                          ) : (
                            <span style={{ color: 'var(--green)' }}>正常</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {filteredHosts.length > hostsLimit && (
                <div className="px-5 py-3 flex items-center justify-between text-[12px]" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                  <span>当前展示 {hostsLimit} / 共 {filteredHosts.length} 台活跃主机</span>
                  <button
                    onClick={() => setHostsLimit((n) => n + 100)}
                    className="apple-btn-secondary px-3.5 py-1 text-[12px]"
                  >
                    再加载 100 台主机
                  </button>
                </div>
              )}
            </div>

            {/* DNS & TLS JA3 side-by-side */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="apple-card rounded-2xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-[14.5px] font-semibold flex items-center gap-2">
                    <Radio className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                    DNS 域名解析与隧道检测 ({filteredDns.length})
                  </h3>
                  {active.dnsRecords.length > 10 && (
                    <input
                      type="text"
                      value={dnsQuery}
                      onChange={(e) => {
                        setDnsQuery(e.target.value);
                        setDnsLimit(60);
                      }}
                      placeholder="过滤域名/IP..."
                      className="apple-input px-2.5 py-1 text-[11.5px] w-40"
                    />
                  )}
                </div>
                {filteredDns.length === 0 ? (
                  <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>未捕获匹配 DNS 流量。</div>
                ) : (
                  <div className="space-y-2 max-h-80 overflow-y-auto text-[12px]">
                    {filteredDns.slice(0, dnsLimit).map((d) => (
                      <div
                        key={d.domain}
                        className="p-3 rounded-xl space-y-1"
                        style={{
                          backgroundColor: d.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                          border: `1px solid ${d.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold break-all" style={{ color: d.suspicious ? 'var(--red)' : 'var(--text-primary)' }}>
                            {d.domain}
                          </span>
                          <span className="font-mono text-[11px] shrink-0" style={{ color: 'var(--text-tertiary)' }}>
                            {d.types.join('/')} · ×{d.queryCount} · 熵 {d.entropy}
                          </span>
                        </div>
                        {d.resolvedIps.length > 0 && (
                          <div className="font-mono text-[11px]" style={{ color: 'var(--accent)' }}>
                            → {d.resolvedIps.join(', ')}
                          </div>
                        )}
                        {d.suspicious && (
                          <div className="text-[11px] font-semibold" style={{ color: 'var(--red)' }}>
                            ⚠ {d.suspicious}
                          </div>
                        )}
                      </div>
                    ))}
                    {filteredDns.length > dnsLimit && (
                      <button
                        onClick={() => setDnsLimit((n) => n + 80)}
                        className="w-full apple-btn-secondary py-1.5 text-[11.5px]"
                      >
                        加载更多 DNS 记录（已显示 {dnsLimit} / {filteredDns.length}）
                      </button>
                    )}
                  </div>
                )}
              </div>

              <div className="apple-card rounded-2xl p-5 space-y-3">
                <h3 className="text-[14.5px] font-semibold flex items-center gap-2">
                  <Lock className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                  TLS SNI 与 JA3 客户端指纹聚类 ({active.tlsSessions.length})
                </h3>
                {active.tlsSessions.length === 0 ? (
                  <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>未捕获 TLS ClientHello 握手。</div>
                ) : (
                  <div className="space-y-2 max-h-80 overflow-y-auto text-[12px]">
                    {active.tlsSessions.slice(0, tlsLimit).map((t, idx) => (
                      <div
                        key={`${t.sni}_${t.ja3}_${idx}`}
                        className="p-3 rounded-xl space-y-1"
                        style={{
                          backgroundColor: t.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                          border: `1px solid ${t.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold" style={{ color: t.suspicious ? 'var(--red)' : 'var(--text-primary)' }}>
                            {t.sni}
                          </span>
                          <span className="font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                            {t.tlsVersion} · {t.sessionCount} 会话 · {fmtBytes(t.totalBytes)}
                          </span>
                        </div>
                        <div className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                          JA3: <strong style={{ color: 'var(--text-primary)' }}>{t.ja3}</strong> · 源 {t.clients.join(', ')} → {t.servers.join(', ')}
                        </div>
                        {t.suspicious && (
                          <div className="text-[11px] font-semibold" style={{ color: 'var(--red)' }}>
                            ⚠ {t.suspicious}
                          </div>
                        )}
                      </div>
                    ))}
                    {active.tlsSessions.length > tlsLimit && (
                      <button
                        onClick={() => setTlsLimit((n) => n + 80)}
                        className="w-full apple-btn-secondary py-1.5 text-[11.5px]"
                      >
                        加载更多 TLS 指纹（已显示 {tlsLimit} / {active.tlsSessions.length}）
                      </button>
                    )}
                  </div>
                )}
              </div>
            </div>

            {/* HTTP Events */}
            {active.httpEvents.length > 0 && (
              <div className="apple-card rounded-2xl p-5 space-y-3">
                <h3 className="text-[14.5px] font-semibold">HTTP 明文请求流与凭据审计 ({active.httpEvents.length})</h3>
                <div className="space-y-2 max-h-72 overflow-y-auto text-[12px] font-mono">
                  {active.httpEvents.slice(0, httpLimit).map((h, i) => (
                    <div
                      key={i}
                      className="p-3 rounded-xl space-y-1"
                      style={{
                        backgroundColor: h.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                        border: `1px solid ${h.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
                      }}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-bold" style={{ color: h.suspicious ? 'var(--red)' : 'var(--accent)' }}>
                          {h.method} http://{h.host}{h.uri}
                        </span>
                        <span style={{ color: 'var(--text-tertiary)' }}>
                          {h.srcIp} → {h.dstIp}:{h.dstPort} {h.status ? `[${h.status}]` : ''}
                        </span>
                      </div>
                      {h.userAgent && <div className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>UA: {h.userAgent}</div>}
                      {h.suspicious && <div className="font-sans text-[11.5px] font-semibold" style={{ color: 'var(--red)' }}>⚠ {h.suspicious}</div>}
                    </div>
                  ))}
                  {active.httpEvents.length > httpLimit && (
                    <button
                      onClick={() => setHttpLimit((n) => n + 80)}
                      className="w-full apple-btn-secondary py-1.5 font-sans text-[11.5px]"
                    >
                      加载更多 HTTP 请求（已显示 {httpLimit} / {active.httpEvents.length}）
                    </button>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 5: CARVED PAYLOADS -> 1-CLICK FILE ANALYZER */}
        {tab === 'carved' && (
          <div className="apple-card rounded-2xl p-6 space-y-4">
            <h2 className="text-[16px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <FileSearch className="w-4 h-4" style={{ color: 'var(--accent)' }} />
              流量中自动还原的文件 / 可执行载荷 ({active.carvedPayloads.length})
            </h2>
            {active.carvedPayloads.length === 0 ? (
              <div className="p-8 rounded-xl text-center text-[13px]" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                当前流量包未检测到明文传输的 PE / ELF / ZIP / PDF / 脚本载荷（HTTPS 加密流量需先解密）。
              </div>
            ) : (
              <div className="space-y-3">
                {active.carvedPayloads.map((c) => (
                  <div
                    key={c.id}
                    className="p-4 rounded-xl flex flex-wrap items-center justify-between gap-3"
                    style={{ backgroundColor: 'var(--red-soft)', border: '1px solid var(--red-border)' }}
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-mono text-[14px] font-bold" style={{ color: 'var(--text-primary)' }}>
                          {c.fileName}
                        </span>
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold" style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}>
                          {c.detectedType}
                        </span>
                        <span className="font-mono text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                          {fmtBytes(c.size)}
                        </span>
                      </div>
                      <div className="font-mono text-[11.5px] break-all" style={{ color: 'var(--text-secondary)' }}>
                        来源：{c.sourceFlow} · {c.urlOrHint}
                      </div>
                      <div className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                        SHA-256: {c.sha256}
                      </div>
                    </div>
                    <button
                      onClick={() => onInspectCarvedFile(c.fileName, c.bytes)}
                      className="apple-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-[12px] shrink-0"
                    >
                      <ArrowUpRight className="w-3.5 h-3.5" />
                      送入「文件分析」深度解剖
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
