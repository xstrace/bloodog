import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Binary,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  Crosshair,
  FileCode2,
  FileSearch,
  FileUp,
  Fingerprint,
  FolderArchive,
  KeyRound,
  Layers,
  Lock,
  Pin,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  Terminal,
  Trash2,
  Wand2,
} from 'lucide-react';
import {
  analyzeBinaryOrFile,
  analyzePastedText,
  bruteforceSingleByteXor,
  createDemoMacOSMachO,
  createDemoObfuscatedPowerShell,
  createDemoWindowsPE,
  type ArtifactAnalysisResult,
  type XorCandidate,
} from '../engine/artifactAnalyzer';
import type { HostSeverity, MitreTactic } from '../types/triage';
import { SeverityBadge } from './uiTheme';

interface ArtifactAnalyzerViewProps {
  artifacts: ArtifactAnalysisResult[];
  activeId: string | null;
  onSelectArtifact: (id: string) => void;
  onAddArtifacts: (items: ArtifactAnalysisResult[]) => void;
  onRemoveArtifact: (id: string) => void;
  onHuntIoc: (ioc: string) => void;
  onPinToStoryboard: (item: {
    eventTime: string;
    sourceModule: 'ARTIFACT';
    sourceHostOrDomain: string;
    tactic: MitreTactic;
    severity: HostSeverity;
    title: string;
    evidence: string;
  }) => void;
}

type DetailTab = 'overview' | 'structure' | 'deobf' | 'strings' | 'hex';

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function buildHexLines(bytes: Uint8Array, startOffset: number, rows = 32): string[] {
  const lines: string[] = [];
  const end = Math.min(bytes.length, startOffset + rows * 16);
  for (let off = startOffset; off < end; off += 16) {
    let hexPart = '';
    let ascPart = '';
    for (let i = 0; i < 16; i++) {
      if (off + i < bytes.length) {
        const b = bytes[off + i];
        hexPart += b.toString(16).padStart(2, '0').toUpperCase() + (i === 7 ? '  ' : ' ');
        ascPart += b >= 32 && b <= 126 ? String.fromCharCode(b) : '.';
      } else {
        hexPart += i === 7 ? '    ' : '   ';
        ascPart += ' ';
      }
    }
    lines.push(`${off.toString(16).padStart(8, '0').toUpperCase()}  ${hexPart} |${ascPart}|`);
  }
  return lines;
}

export function ArtifactAnalyzerView({
  artifacts,
  activeId,
  onSelectArtifact,
  onAddArtifacts,
  onRemoveArtifact,
  onHuntIoc,
  onPinToStoryboard,
}: ArtifactAnalyzerViewProps) {
  const [inputMode, setInputMode] = useState<'file' | 'text'>('file');
  const [dragging, setDragging] = useState(false);
  const [pasteText, setPasteText] = useState('');
  const [pasteLabel, setPasteLabel] = useState('');
  const [detailTab, setDetailTab] = useState<DetailTab>('overview');
  const [stringQuery, setStringQuery] = useState('');
  const [stringCat, setStringCat] = useState<'all' | 'urls' | 'ips' | 'paths' | 'registry' | 'commands'>('all');
  const [hexPage, setHexPage] = useState(0);
  const [xorResults, setXorResults] = useState<XorCandidate[] | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const active = useMemo(
    () => artifacts.find((a) => a.id === activeId) || artifacts[0] || null,
    [artifacts, activeId],
  );

  const copyText = (key: string, value: string) => {
    navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const handleFilesUpload = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const parsed: ArtifactAnalysisResult[] = [];
    for (const file of Array.from(fileList)) {
      const buf = await file.arrayBuffer();
      parsed.push(analyzeBinaryOrFile(file.name, new Uint8Array(buf), 'file'));
    }
    onAddArtifacts(parsed);
    setHexPage(0);
    setXorResults(null);
    setDetailTab('overview');
  };

  const handleAnalyzePaste = () => {
    if (!pasteText.trim()) return;
    const label = pasteLabel.trim() || `粘贴载荷_${new Date().toTimeString().slice(0, 8)}`;
    const res = analyzePastedText(pasteText, label);
    onAddArtifacts([res]);
    setHexPage(0);
    setXorResults(null);
    setDetailTab(res.deobfuscation.layers.length > 0 ? 'deobf' : 'overview');
  };

  const loadDemoPE = () => {
    const sample = createDemoWindowsPE();
    const res = analyzeBinaryOrFile(sample.name, sample.bytes, 'file');
    onAddArtifacts([res]);
    setHexPage(0);
    setXorResults(null);
    setDetailTab('overview');
  };

  const loadDemoMachO = () => {
    const sample = createDemoMacOSMachO();
    const res = analyzeBinaryOrFile(sample.name, sample.bytes, 'file');
    onAddArtifacts([res]);
    setHexPage(0);
    setXorResults(null);
    setDetailTab('overview');
  };

  const loadDemoPS = () => {
    const ps = createDemoObfuscatedPowerShell();
    setInputMode('text');
    setPasteLabel('powershell_obfuscated_demo.ps1');
    setPasteText(ps);
    const res = analyzePastedText(ps, 'powershell_obfuscated_demo.ps1');
    onAddArtifacts([res]);
    setHexPage(0);
    setXorResults(null);
    setDetailTab('deobf');
  };

  const verdictStyle = (v: ArtifactAnalysisResult['verdict']) => {
    if (v === 'malicious') return { bg: 'var(--red-soft)', fg: 'var(--red)', ring: 'var(--red-solid)' };
    if (v === 'suspicious') return { bg: 'var(--orange-soft)', fg: 'var(--orange)', ring: 'var(--orange-solid)' };
    if (v === 'caution') return { bg: 'var(--amber-soft)', fg: 'var(--amber)', ring: 'var(--amber-solid)' };
    return { bg: 'var(--green-soft)', fg: 'var(--green)', ring: 'var(--green-solid)' };
  };

  const filteredStrings = useMemo(() => {
    if (!active) return [];
    const q = stringQuery.trim().toLowerCase();
    if (stringCat !== 'all') {
      const list = active.strings[stringCat] || [];
      return list
        .filter((s) => !q || s.toLowerCase().includes(q))
        .map((value, idx) => ({ offset: `#${idx + 1}`, encoding: 'MATCH' as const, value }));
    }
    return active.strings.interesting.filter(
      (s) => !q || s.value.toLowerCase().includes(q) || s.offset.toLowerCase().includes(q),
    );
  }, [active, stringQuery, stringCat]);

  const hexLines = useMemo(() => {
    if (!active) return [];
    return buildHexLines(active.rawBytes, hexPage * 512, 32);
  }, [active, hexPage]);

  const totalHexPages = active ? Math.max(1, Math.ceil(active.rawBytes.length / 512)) : 1;

  return (
    <div className="min-h-[calc(100vh-54px)] flex flex-col">
      {/* Top Input & Session Strip */}
      <div className="p-6 lg:px-8 max-w-[1440px] w-full mx-auto space-y-5">
        {/* Privacy Guarantee + Mode Bar */}
        <div className="apple-card rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 flex-wrap">
              <div className="apple-segmented">
                <button
                  onClick={() => setInputMode('file')}
                  data-active={inputMode === 'file'}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  <FileUp className="w-3.5 h-3.5" />
                  上传文件 / 二进制程序
                </button>
                <button
                  onClick={() => setInputMode('text')}
                  data-active={inputMode === 'text'}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  <Terminal className="w-3.5 h-3.5" />
                  粘贴命令 / 混淆脚本 / 长文本
                </button>
              </div>

              <span
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11.5px] font-medium"
                style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
              >
                <Lock className="w-3 h-3" />
                100% 纯浏览器本地解析 · CSP 禁用外联 · 数据零外发
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
              <span style={{ color: 'var(--text-tertiary)' }}>快速演示样本：</span>
              <button
                onClick={loadDemoPE}
                className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
              >
                Windows PE64
              </button>
              <button
                onClick={loadDemoMachO}
                className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
              >
                macOS Mach-O
              </button>
              <button
                onClick={loadDemoPS}
                className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
              >
                多层混淆 PowerShell
              </button>
            </div>
          </div>

          {/* Input Area: File Upload OR Long Text Paste */}
          {inputMode === 'file' ? (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                handleFilesUpload(e.dataTransfer.files);
              }}
              onClick={() => fileInputRef.current?.click()}
              className="rounded-xl p-6 text-center cursor-pointer transition"
              style={{
                border: `1.5px dashed ${dragging ? 'var(--accent)' : 'var(--border-strong)'}`,
                backgroundColor: dragging ? 'var(--accent-soft)' : 'var(--bg-surface-alt)',
              }}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  handleFilesUpload(e.target.files);
                  e.target.value = '';
                }}
              />
              <div className="flex flex-col sm:flex-row items-center justify-center gap-3">
                <div
                  className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                >
                  <FileSearch className="w-5 h-5" />
                </div>
                <div className="text-center sm:text-left">
                  <div
                    className="text-[14px] font-semibold"
                    style={{ color: 'var(--text-primary)' }}
                  >
                    拖入任意可疑文件，或点击从本地选取（支持批量多选）
                  </div>
                  <div className="text-[12px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                    自动解析 Windows PE (.exe/.dll/.sys)、Linux ELF、macOS Mach-O/Fat 与代码签名/Entitlements、ZIP/Office/JAR/PDF、以及各类脚本
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="text"
                  value={pasteLabel}
                  onChange={(e) => setPasteLabel(e.target.value)}
                  placeholder="可选备注名（如：web-01 捕获的反弹脚本）"
                  className="apple-input px-3 py-1.5 text-[12.5px] w-72"
                />
                <button
                  onClick={handleAnalyzePaste}
                  disabled={!pasteText.trim()}
                  className="apple-btn-primary inline-flex items-center gap-1.5 px-4 py-1.5 text-[12.5px] disabled:opacity-40"
                >
                  <Wand2 className="w-3.5 h-3.5" />
                  立即解混淆与威胁分析
                </button>
              </div>
              <textarea
                rows={5}
                value={pasteText}
                onChange={(e) => setPasteText(e.target.value)}
                placeholder="在此粘贴任意长度的可疑命令行、混淆 PowerShell (-enc / 反引号 / -f / Gzip)、Bash ($'\x..' / ${IFS} / base64)、Python、JS/VBS、PHP Webshell 或原始告警日志..."
                className="apple-input w-full p-3.5 font-mono text-[12px]"
              />
            </div>
          )}

          {/* Session History Pills */}
          {artifacts.length > 0 && (
            <div
              className="flex flex-wrap items-center gap-2 pt-3"
              style={{ borderTop: '1px solid var(--border-subtle)' }}
            >
              <span className="text-[11.5px] font-medium" style={{ color: 'var(--text-tertiary)' }}>
                本次已分析 ({artifacts.length})：
              </span>
              {artifacts.map((art) => {
                const isSel = active?.id === art.id;
                const vs = verdictStyle(art.verdict);
                return (
                  <div
                    key={art.id}
                    onClick={() => {
                      onSelectArtifact(art.id);
                      setHexPage(0);
                      setXorResults(null);
                    }}
                    className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-[12px] cursor-pointer transition"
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
                    <span
                      className="w-2 h-2 rounded-full"
                      style={{ backgroundColor: vs.ring }}
                    />
                    <span
                      className="font-mono text-[10.5px] font-semibold px-1.5 py-0.2 rounded"
                      style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                    >
                      {art.format}
                    </span>
                    <span className="font-medium max-w-[180px] truncate">{art.fileName}</span>
                    <span className="font-mono text-[11px] font-bold" style={{ color: vs.fg }}>
                      {art.riskScore}
                    </span>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        onRemoveArtifact(art.id);
                      }}
                      className="p-0.5 rounded hover:bg-[var(--red-soft)] cursor-pointer"
                      style={{ color: 'var(--text-tertiary)' }}
                      title="移除"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Active Analysis Report */}
        {!active ? (
          <div className="apple-card rounded-3xl p-12 text-center space-y-4">
            <div
              className="w-14 h-14 mx-auto rounded-2xl flex items-center justify-center"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              <Binary className="w-7 h-7" />
            </div>
            <h2
              className="text-[20px] font-semibold tracking-tight"
              style={{ color: 'var(--text-primary)' }}
            >
              全平台二进制与脚本静态分析实验室
            </h2>
            <p
              className="text-[13.5px] max-w-xl mx-auto leading-relaxed"
              style={{ color: 'var(--text-secondary)' }}
            >
              上传任意 Windows PE / Linux ELF / macOS Mach-O 二进制、压缩包或脚本，或粘贴一段混淆命令。系统将在您的浏览器内存中完成哈希计算、信息熵分布、代码签名/证书解析、导入表与高危 API 研判、多层自动解混淆及 IOC 提取。
            </p>
            <div className="flex flex-wrap justify-center gap-2.5 pt-2">
              <button onClick={loadDemoPE} className="apple-btn-primary px-4 py-2 text-[13px]">
                体验 Windows PE64 解析
              </button>
              <button onClick={loadDemoMachO} className="apple-btn-secondary px-4 py-2 text-[13px]">
                体验 macOS Mach-O 签名解析
              </button>
              <button onClick={loadDemoPS} className="apple-btn-secondary px-4 py-2 text-[13px]">
                体验多层混淆 PowerShell 解码
              </button>
            </div>
          </div>
        ) : (
          <>
            {/* Executive Summary & Fingerprint Card */}
            <div className="apple-card rounded-2xl p-6 space-y-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1.5 min-w-0 flex-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span
                      className="px-2.5 py-0.5 rounded-full text-[11.5px] font-semibold"
                      style={{
                        backgroundColor: verdictStyle(active.verdict).bg,
                        color: verdictStyle(active.verdict).fg,
                      }}
                    >
                      {active.verdictLabel} · 风险指数 {active.riskScore}/100
                    </span>
                    <span
                      className="px-2.5 py-0.5 rounded-full text-[11.5px] font-mono font-semibold"
                      style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                    >
                      {active.binary ? `${active.binary.platform} · ${active.binary.formatLabel}` : active.format}
                    </span>
                    {active.binary?.architecture && (
                      <span
                        className="px-2.5 py-0.5 rounded-full text-[11.5px] font-medium"
                        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
                      >
                        {active.binary.architecture}
                      </span>
                    )}
                    {active.scriptLanguage && (
                      <span
                        className="px-2.5 py-0.5 rounded-full text-[11.5px] font-medium"
                        style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
                      >
                        {active.scriptLanguage}
                      </span>
                    )}
                  </div>

                  <h2
                    className="text-[22px] font-bold tracking-tight break-all"
                    style={{ color: 'var(--text-primary)' }}
                  >
                    {active.fileName}
                  </h2>
                  <p className="text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
                    {active.binary ? active.binary.subType : active.formatDescription} · 大小{' '}
                    <strong className="font-mono">{formatBytes(active.size)}</strong> · 信息熵{' '}
                    <strong
                      className="font-mono"
                      style={{ color: active.entropy >= 7.1 ? 'var(--red)' : 'var(--text-primary)' }}
                    >
                      {active.entropy} / 8.00
                    </strong>
                    {active.binary?.compileTime && (
                      <>
                        {' '}
                        · 编译时间 <strong className="font-mono">{active.binary.compileTime}</strong>
                      </>
                    )}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() =>
                      onPinToStoryboard({
                        eventTime: active.analyzedAt,
                        sourceModule: 'ARTIFACT',
                        sourceHostOrDomain: active.fileName,
                        tactic: active.format === 'Script' || active.sourceKind === 'text' ? '命令执行' : '防御规避',
                        severity:
                          active.verdict === 'malicious'
                            ? 'critical'
                            : active.verdict === 'suspicious'
                              ? 'high'
                              : 'medium',
                        title: `[静态分析] ${active.fileName} (${active.verdictLabel}, 风险 ${active.riskScore})`,
                        evidence: `SHA256=${active.hashes.sha256}\n格式=${active.binary ? `${active.binary.platform} ${active.binary.formatLabel}` : active.format}\n命中规则=${active.findings.slice(0, 4).map((f) => f.title).join('; ')}`,
                      })
                    }
                    className="apple-btn-primary inline-flex items-center gap-1.5 px-3.5 py-2 text-[12.5px]"
                  >
                    <Pin className="w-3.5 h-3.5" />
                    钉入案情故事板
                  </button>
                </div>
              </div>

              {/* Hash Strip + Entropy Sparkline */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                <div
                  className="lg:col-span-2 rounded-xl p-3.5 space-y-2 text-[11.5px]"
                  style={{
                    backgroundColor: 'var(--bg-surface-alt)',
                    border: '1px solid var(--border)',
                  }}
                >
                  {(
                    [
                      { label: 'SHA-256', val: active.hashes.sha256 },
                      { label: 'SHA-1', val: active.hashes.sha1 },
                      { label: 'MD5', val: active.hashes.md5 },
                      { label: 'Magic', val: active.magicHex || '—' },
                    ] as const
                  ).map((row) => (
                    <div key={row.label} className="flex items-center gap-2.5">
                      <span
                        className="w-16 shrink-0 font-semibold"
                        style={{ color: 'var(--text-tertiary)' }}
                      >
                        {row.label}
                      </span>
                      <code
                        className="font-mono flex-1 truncate"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        {row.val}
                      </code>
                      <button
                        onClick={() => copyText(row.label, row.val)}
                        className="p-1 rounded hover:bg-[var(--bg-hover)] cursor-pointer shrink-0"
                        style={{ color: 'var(--text-tertiary)' }}
                        title={`复制 ${row.label}`}
                      >
                        {copiedKey === row.label ? (
                          <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  ))}
                </div>

                {/* Shannon Entropy Sliding Window Distribution */}
                <div
                  className="rounded-xl p-3.5 flex flex-col justify-between"
                  style={{
                    backgroundColor: 'var(--bg-surface-alt)',
                    border: '1px solid var(--border)',
                  }}
                >
                  <div className="flex items-center justify-between text-[11.5px]">
                    <span className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      分块信息熵分布 (加壳/加密热图)
                    </span>
                    <span
                      className="font-mono font-bold"
                      style={{ color: active.entropy >= 7.1 ? 'var(--red)' : 'var(--accent)' }}
                    >
                      {active.entropy} / 8.0
                    </span>
                  </div>
                  <div className="h-14 flex items-end gap-[2px] pt-2">
                    {active.entropyProfile.map((bin, idx) => {
                      const pct = Math.max(6, Math.round((bin.entropy / 8) * 100));
                      const barColor =
                        bin.entropy >= 7.1
                          ? 'var(--red-solid)'
                          : bin.entropy >= 6.2
                            ? 'var(--orange-solid)'
                            : 'var(--accent)';
                      return (
                        <div
                          key={idx}
                          className="flex-1 rounded-t-sm transition-all"
                          style={{ height: `${pct}%`, backgroundColor: barColor, opacity: 0.85 }}
                          title={`偏移 0x${bin.offset.toString(16)}: 熵值 ${bin.entropy}`}
                        />
                      );
                    })}
                  </div>
                  <div
                    className="flex items-center justify-between text-[10px] pt-1"
                    style={{ color: 'var(--text-tertiary)' }}
                  >
                    <span>0x0</span>
                    <span>红色区块 (&ge;7.1) 提示压缩加壳或加密载荷</span>
                    <span>EOF</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Sub-Navigation Apple Segmented Control */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="apple-segmented">
                <button
                  onClick={() => setDetailTab('overview')}
                  data-active={detailTab === 'overview'}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  研判概览与签名 ({active.findings.length})
                </button>
                {(active.binary || active.archiveEntries || active.pdfIndicators) && (
                  <button
                    onClick={() => setDetailTab('structure')}
                    data-active={detailTab === 'structure'}
                    className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                  >
                    {active.archiveEntries ? (
                      <FolderArchive className="w-3.5 h-3.5" />
                    ) : (
                      <Layers className="w-3.5 h-3.5" />
                    )}
                    {active.binary
                      ? `${active.binary.platform} 二进制结构`
                      : active.archiveEntries
                        ? `归档内嵌文件 (${active.archiveEntries.length})`
                        : 'PDF 结构指标'}
                  </button>
                )}
                <button
                  onClick={() => setDetailTab('deobf')}
                  data-active={detailTab === 'deobf'}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  <Code2 className="w-3.5 h-3.5" />
                  解混淆与 XOR 破译
                  {active.deobfuscation.layers.length > 0 && (
                    <span
                      className="px-1.5 rounded-full text-[10px] font-mono font-semibold"
                      style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
                    >
                      {active.deobfuscation.layers.length}层
                    </span>
                  )}
                </button>
                <button
                  onClick={() => setDetailTab('strings')}
                  data-active={detailTab === 'strings'}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  <FileCode2 className="w-3.5 h-3.5" />
                  关键字符串 ({active.strings.totalExtracted})
                </button>
                <button
                  onClick={() => setDetailTab('hex')}
                  data-active={detailTab === 'hex'}
                  className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                >
                  <Binary className="w-3.5 h-3.5" />
                  Hex 视图
                </button>
              </div>
            </div>

            {/* SUB-TAB 1: Overview, Findings, Signature & IOCs */}
            {detailTab === 'overview' && (
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                {/* Left 2 Cols: Threat Findings */}
                <div className="lg:col-span-2 apple-card rounded-2xl p-5 space-y-4">
                  <h3
                    className="text-[15px] font-semibold flex items-center gap-2"
                    style={{ color: 'var(--text-primary)' }}
                  >
                    <AlertTriangle className="w-4 h-4" style={{ color: 'var(--red-solid)' }} />
                    自动化威胁检测结论 ({active.findings.length})
                  </h3>

                  {active.findings.length === 0 ? (
                    <div
                      className="p-8 rounded-xl text-center text-[13px] font-medium"
                      style={{
                        backgroundColor: 'var(--green-soft)',
                        color: 'var(--green)',
                      }}
                    >
                      未命中高危恶意静态规则、异常加壳、伪装或混淆特征。
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {active.findings.map((f) => (
                        <div
                          key={f.id}
                          className="rounded-xl p-4 space-y-2"
                          style={{
                            backgroundColor: 'var(--bg-surface-alt)',
                            border: '1px solid var(--border)',
                          }}
                        >
                          <div className="flex items-center gap-2 flex-wrap">
                            <SeverityBadge severity={f.severity} />
                            <span
                              className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                              style={{
                                backgroundColor: 'var(--bg-subtle)',
                                color: 'var(--text-secondary)',
                              }}
                            >
                              {f.category}
                            </span>
                            {f.mitre && (
                              <span
                                className="px-2 py-0.5 rounded-full text-[10.5px] font-mono font-semibold"
                                style={{
                                  backgroundColor: 'var(--indigo-soft)',
                                  color: 'var(--indigo)',
                                }}
                              >
                                {f.mitre}
                              </span>
                            )}
                            <span
                              className="text-[13.5px] font-semibold"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              {f.title}
                            </span>
                          </div>
                          <div
                            className="p-2.5 rounded-lg font-mono text-[11.5px] break-all"
                            style={{
                              backgroundColor: 'var(--bg-code)',
                              color: 'var(--text-secondary)',
                            }}
                          >
                            {f.detail}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Right Col: Digital Signature + IOCs + Compiler Hints */}
                <div className="space-y-5">
                  {/* Digital Signature Card */}
                  {active.binary && (
                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3
                        className="text-[14.5px] font-semibold flex items-center gap-2"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        <Fingerprint className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                        代码签名与证书信息
                      </h3>
                      <div
                        className="p-3 rounded-xl text-[12.5px] font-medium"
                        style={
                          active.binary.signature.signed &&
                          !active.binary.signature.flags?.includes('Ad-Hoc 临时自签')
                            ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                            : { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }
                        }
                      >
                        {active.binary.signature.statusLabel}
                      </div>

                      {active.binary.signature.identifier && (
                        <div className="text-[12px] space-y-1">
                          <div>
                            <span style={{ color: 'var(--text-tertiary)' }}>Identifier：</span>
                            <code className="font-mono" style={{ color: 'var(--text-primary)' }}>
                              {active.binary.signature.identifier}
                            </code>
                          </div>
                          {active.binary.signature.teamId && (
                            <div>
                              <span style={{ color: 'var(--text-tertiary)' }}>Team ID：</span>
                              <code className="font-mono" style={{ color: 'var(--text-primary)' }}>
                                {active.binary.signature.teamId}
                              </code>
                            </div>
                          )}
                        </div>
                      )}

                      {active.binary.signature.flags && active.binary.signature.flags.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {active.binary.signature.flags.map((fl) => (
                            <span
                              key={fl}
                              className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                              style={{
                                backgroundColor: fl.includes('Ad-Hoc')
                                  ? 'var(--red-soft)'
                                  : 'var(--accent-soft)',
                                color: fl.includes('Ad-Hoc') ? 'var(--red)' : 'var(--accent)',
                              }}
                            >
                              {fl}
                            </span>
                          ))}
                        </div>
                      )}

                      {active.binary.signature.subjects.length > 0 && (
                        <div className="space-y-1 text-[11.5px]">
                          <div className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                            证书主体 / 颁发者 (DER 解析)
                          </div>
                          <div className="flex flex-wrap gap-1">
                            {active.binary.signature.subjects.map((s) => (
                              <span
                                key={s}
                                className="px-2 py-0.5 rounded bg-[var(--bg-code)] font-mono text-[11px]"
                                style={{ color: 'var(--text-primary)' }}
                              >
                                {s}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {active.binary.signature.dates.length > 0 && (
                        <div className="text-[11px] font-mono" style={{ color: 'var(--text-tertiary)' }}>
                          证书时间：{active.binary.signature.dates.slice(0, 4).join(' · ')}
                        </div>
                      )}

                      {active.binary.pdbPath && (
                        <div
                          className="p-2.5 rounded-lg text-[11px] font-mono break-all"
                          style={{
                            backgroundColor: 'var(--bg-code)',
                            color: 'var(--text-secondary)',
                          }}
                        >
                          <strong style={{ color: 'var(--text-primary)' }}>PDB 调试路径：</strong>
                          {active.binary.pdbPath}
                        </div>
                      )}

                      {active.binary.buildId && (
                        <div
                          className="p-2.5 rounded-lg text-[11px] font-mono break-all"
                          style={{
                            backgroundColor: 'var(--bg-code)',
                            color: 'var(--text-secondary)',
                          }}
                        >
                          <strong style={{ color: 'var(--text-primary)' }}>UUID / Build-ID：</strong>
                          {active.binary.buildId}
                        </div>
                      )}

                      {active.binary.compilerHints.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pt-1">
                          {active.binary.compilerHints.map((h) => (
                            <span
                              key={h}
                              className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                              style={{
                                backgroundColor: 'var(--purple-soft)',
                                color: 'var(--purple)',
                              }}
                            >
                              {h}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Extracted IOCs Card with Cross-Evidence Hunt */}
                  <div className="apple-card rounded-2xl p-5 space-y-3">
                    <h3
                      className="text-[14.5px] font-semibold flex items-center gap-2"
                      style={{ color: 'var(--text-primary)' }}
                    >
                      <Crosshair className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
                      自动提取 IOC（点击跨全库反查）
                    </h3>
                    {[
                      { label: '公网 IP', list: active.iocs.publicIps, bg: 'var(--red-soft)', fg: 'var(--red)' },
                      { label: 'URL', list: active.iocs.urls, bg: 'var(--orange-soft)', fg: 'var(--orange)' },
                      { label: '域名', list: active.iocs.domains, bg: 'var(--amber-soft)', fg: 'var(--amber)' },
                      { label: '内网 IP', list: active.iocs.privateIps, bg: 'var(--accent-soft)', fg: 'var(--accent)' },
                      { label: '内嵌 Hash', list: active.iocs.hashes, bg: 'var(--purple-soft)', fg: 'var(--purple)' },
                    ].map(
                      (grp) =>
                        grp.list.length > 0 && (
                          <div key={grp.label} className="space-y-1.5">
                            <div className="text-[11.5px] font-medium" style={{ color: 'var(--text-secondary)' }}>
                              {grp.label} ({grp.list.length})
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {grp.list.slice(0, 20).map((val) => (
                                <button
                                  key={val}
                                  onClick={() => onHuntIoc(val)}
                                  className="px-2.5 py-0.5 rounded-full font-mono text-[11px] font-medium cursor-pointer break-all text-left"
                                  style={{ backgroundColor: grp.bg, color: grp.fg }}
                                  title="点击立即在已导入的 AD / 主机取证证据中反查"
                                >
                                  {val}
                                </button>
                              ))}
                            </div>
                          </div>
                        ),
                    )}
                    {active.iocs.publicIps.length === 0 &&
                      active.iocs.urls.length === 0 &&
                      active.iocs.domains.length === 0 &&
                      active.iocs.privateIps.length === 0 &&
                      active.iocs.hashes.length === 0 && (
                        <div className="text-[12.5px] py-2" style={{ color: 'var(--text-tertiary)' }}>
                          未从该对象中提取到网络 IOC。
                        </div>
                      )}
                  </div>
                </div>
              </div>
            )}

            {/* SUB-TAB 2: Binary Structure / Archive / PDF */}
            {detailTab === 'structure' && (
              <div className="space-y-5">
                {active.binary && (
                  <>
                    {/* Mitigations Strip */}
                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3
                        className="text-[14.5px] font-semibold flex items-center gap-2"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        <Shield className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                        二进制编译安全缓解特性 ({active.binary.platform})
                      </h3>
                      <div className="flex flex-wrap gap-2">
                        {active.binary.mitigations.map((m) => (
                          <div
                            key={m.name}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-[12px] font-medium"
                            style={
                              m.enabled
                                ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                                : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                            }
                          >
                            {m.enabled ? (
                              <CheckCircle2 className="w-3.5 h-3.5" />
                            ) : (
                              <AlertTriangle className="w-3.5 h-3.5" />
                            )}
                            {m.name}: {m.enabled ? '已开启' : '未开启'}
                          </div>
                        ))}
                      </div>
                      {active.binary.overlay && (
                        <div
                          className="p-3 rounded-xl text-[12.5px]"
                          style={{
                            backgroundColor: 'var(--orange-soft)',
                            color: 'var(--orange)',
                            border: '1px solid var(--orange-border)',
                          }}
                        >
                          <strong>Overlay 尾部附加数据：</strong>偏移 0x
                          {active.binary.overlay.offset.toString(16)} · 大小{' '}
                          {formatBytes(active.binary.overlay.size)} · 熵值{' '}
                          {active.binary.overlay.entropy} — {active.binary.overlay.hint}
                        </div>
                      )}
                    </div>

                    {/* Sections Table */}
                    <div className="apple-card rounded-2xl overflow-hidden">
                      <div
                        className="px-5 py-3.5 text-[14px] font-semibold"
                        style={{
                          backgroundColor: 'var(--bg-surface-alt)',
                          borderBottom: '1px solid var(--border)',
                          color: 'var(--text-primary)',
                        }}
                      >
                        节区 / 段表结构 (Sections / Segments · {active.binary.sections.length})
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
                              <th className="py-2.5 px-4 font-semibold">名称</th>
                              <th className="py-2.5 px-3 font-semibold">虚拟地址 (VA)</th>
                              <th className="py-2.5 px-3 font-semibold">文件偏移 / 原始大小</th>
                              <th className="py-2.5 px-3 font-semibold">权限</th>
                              <th className="py-2.5 px-3 font-semibold">信息熵</th>
                              <th className="py-2.5 px-4 font-semibold">异常标注</th>
                            </tr>
                          </thead>
                          <tbody className="font-mono">
                            {active.binary.sections.map((s, idx) => (
                              <tr
                                key={`${s.name}_${idx}`}
                                className="hover:bg-[var(--bg-hover)]"
                                style={{ borderBottom: '1px solid var(--border-subtle)' }}
                              >
                                <td
                                  className="py-2.5 px-4 font-semibold"
                                  style={{ color: 'var(--text-primary)' }}
                                >
                                  {s.name}
                                </td>
                                <td className="py-2.5 px-3" style={{ color: 'var(--text-secondary)' }}>
                                  {s.virtualAddr}
                                </td>
                                <td className="py-2.5 px-3" style={{ color: 'var(--text-secondary)' }}>
                                  0x{s.rawOffset.toString(16)} · {formatBytes(s.rawSize)}
                                </td>
                                <td className="py-2.5 px-3">
                                  <span
                                    className="px-2 py-0.5 rounded-full text-[11px] font-bold"
                                    style={
                                      s.permissions.includes('W') && s.permissions.includes('X')
                                        ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                                        : {
                                            backgroundColor: 'var(--bg-subtle)',
                                            color: 'var(--text-primary)',
                                          }
                                    }
                                  >
                                    {s.permissions}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3">
                                  <div className="flex items-center gap-2">
                                    <div
                                      className="w-20 h-2 rounded-full overflow-hidden"
                                      style={{ backgroundColor: 'var(--bg-subtle)' }}
                                    >
                                      <div
                                        className="h-full rounded-full"
                                        style={{
                                          width: `${Math.min(100, (s.entropy / 8) * 100)}%`,
                                          backgroundColor:
                                            s.entropy >= 7.1
                                              ? 'var(--red-solid)'
                                              : s.entropy >= 6.2
                                                ? 'var(--orange-solid)'
                                                : 'var(--accent)',
                                        }}
                                      />
                                    </div>
                                    <span
                                      style={{
                                        color: s.entropy >= 7.1 ? 'var(--red)' : 'var(--text-secondary)',
                                      }}
                                    >
                                      {s.entropy.toFixed(2)}
                                    </span>
                                  </div>
                                </td>
                                <td className="py-2.5 px-4 font-sans">
                                  <div className="flex flex-wrap gap-1">
                                    {s.flags.map((fl) => (
                                      <span
                                        key={fl}
                                        className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                                        style={{
                                          backgroundColor: 'var(--red-soft)',
                                          color: 'var(--red)',
                                        }}
                                      >
                                        {fl}
                                      </span>
                                    ))}
                                    {s.flags.length === 0 && (
                                      <span style={{ color: 'var(--text-tertiary)' }}>正常</span>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>

                    {/* macOS Entitlements XML if present */}
                    {active.binary.signature.entitlementsXml && (
                      <div className="apple-card rounded-2xl p-5 space-y-3">
                        <h3
                          className="text-[14.5px] font-semibold flex items-center gap-2"
                          style={{ color: 'var(--text-primary)' }}
                        >
                          <KeyRound className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                          macOS 内嵌 Entitlements 权限清单 (LC_CODE_SIGNATURE)
                        </h3>
                        <pre
                          className="p-3.5 rounded-xl font-mono text-[11.5px] overflow-x-auto"
                          style={{
                            backgroundColor: 'var(--bg-code)',
                            color: 'var(--text-primary)',
                            border: '1px solid var(--border-subtle)',
                          }}
                        >
                          {active.binary.signature.entitlementsXml}
                        </pre>
                      </div>
                    )}

                    {/* Imported Libraries & Suspicious APIs */}
                    <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                      <div className="apple-card rounded-2xl p-5 space-y-3">
                        <h3
                          className="text-[14.5px] font-semibold"
                          style={{ color: 'var(--text-primary)' }}
                        >
                          依赖库与导入表 ({active.binary.libraries.length})
                        </h3>
                        {active.binary.libraries.length === 0 ? (
                          <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                            未解析到动态导入表（可能是静态编译或加壳隐藏 IAT）。
                          </div>
                        ) : (
                          <div className="space-y-2.5 max-h-[380px] overflow-y-auto pr-1">
                            {active.binary.libraries.map((lib, idx) => (
                              <div
                                key={`${lib.name}_${idx}`}
                                className="p-3 rounded-xl space-y-1.5"
                                style={{
                                  backgroundColor: 'var(--bg-surface-alt)',
                                  border: '1px solid var(--border)',
                                }}
                              >
                                <div
                                  className="font-mono text-[12.5px] font-semibold break-all"
                                  style={{ color: 'var(--accent)' }}
                                >
                                  {lib.name}
                                </div>
                                {lib.functions.length > 0 && (
                                  <div className="flex flex-wrap gap-1">
                                    {lib.functions.slice(0, 40).map((fn) => (
                                      <span
                                        key={fn}
                                        className="px-2 py-0.5 rounded font-mono text-[10.5px]"
                                        style={{
                                          backgroundColor: 'var(--bg-code)',
                                          color: 'var(--text-secondary)',
                                        }}
                                      >
                                        {fn}
                                      </span>
                                    ))}
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      <div className="apple-card rounded-2xl p-5 space-y-3">
                        <h3
                          className="text-[14.5px] font-semibold"
                          style={{ color: 'var(--text-primary)' }}
                        >
                          敏感高危 API 命中 ({active.binary.suspiciousApis.length})
                        </h3>
                        {active.binary.suspiciousApis.length === 0 ? (
                          <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                            导入表中未命中已知高危系统调用或 API。
                          </div>
                        ) : (
                          <div className="space-y-2 max-h-[380px] overflow-y-auto">
                            {active.binary.suspiciousApis.map((hit, idx) => (
                              <div
                                key={`${hit.api}_${idx}`}
                                className="p-3 rounded-xl flex items-center justify-between gap-2 text-[12px]"
                                style={{
                                  backgroundColor: 'var(--bg-surface-alt)',
                                  border: '1px solid var(--border)',
                                }}
                              >
                                <div className="min-w-0">
                                  <div
                                    className="font-mono font-semibold"
                                    style={{ color: 'var(--red)' }}
                                  >
                                    {hit.library}!{hit.api}
                                  </div>
                                  <div
                                    className="text-[11px]"
                                    style={{ color: 'var(--text-secondary)' }}
                                  >
                                    {hit.category}
                                  </div>
                                </div>
                                <SeverityBadge severity={hit.severity} />
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </>
                )}

                {/* Archive Entries */}
                {active.archiveEntries && (
                  <div className="apple-card rounded-2xl overflow-hidden">
                    <div
                      className="px-5 py-3.5 text-[14px] font-semibold"
                      style={{
                        backgroundColor: 'var(--bg-surface-alt)',
                        borderBottom: '1px solid var(--border)',
                        color: 'var(--text-primary)',
                      }}
                    >
                      归档容器内部文件列表 ({active.archiveEntries.length})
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
                            <th className="py-2.5 px-4 font-semibold">内部路径</th>
                            <th className="py-2.5 px-3 font-semibold">解压大小</th>
                            <th className="py-2.5 px-4 font-semibold">安全状态</th>
                          </tr>
                        </thead>
                        <tbody>
                          {active.archiveEntries.map((ent) => (
                            <tr
                              key={ent.name}
                              style={{
                                backgroundColor: ent.suspicious ? 'var(--red-soft)' : undefined,
                                borderBottom: '1px solid var(--border-subtle)',
                              }}
                            >
                              <td
                                className="py-2 px-4 font-mono text-[12px]"
                                style={{ color: 'var(--text-primary)' }}
                              >
                                {ent.name}
                              </td>
                              <td
                                className="py-2 px-3 font-mono"
                                style={{ color: 'var(--text-secondary)' }}
                              >
                                {formatBytes(ent.size)}
                              </td>
                              <td className="py-2 px-4">
                                {ent.suspicious ? (
                                  <span
                                    className="px-2 py-0.5 rounded-full text-[11px] font-semibold"
                                    style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                  >
                                    {ent.suspicious}
                                  </span>
                                ) : (
                                  <span style={{ color: 'var(--text-tertiary)' }}>常规文件</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* SUB-TAB 3: Multi-Layer De-obfuscation & XOR Bruteforce */}
            {detailTab === 'deobf' && (
              <div className="space-y-5">
                <div className="apple-card rounded-2xl p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3
                        className="text-[15px] font-semibold flex items-center gap-2"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        <Sparkles className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                        自动化多层解混淆与解码瀑布流 ({active.deobfuscation.layers.length} 层还原)
                      </h3>
                      <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-secondary)' }}>
                        自动递归处理 PowerShell 反引号 / -f 格式化 / 字符串拼接 / -enc UTF-16LE / Gzip / Deflate / Bash ANSI-C / Hex / URL / Base64。
                      </p>
                    </div>
                    {active.deobfuscation.finalText && (
                      <button
                        onClick={() => copyText('final_deobf', active.deobfuscation.finalText)}
                        className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                      >
                        {copiedKey === 'final_deobf' ? (
                          <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                        复制最终明文
                      </button>
                    )}
                  </div>

                  {active.deobfuscation.layers.length === 0 ? (
                    <div
                      className="p-5 rounded-xl text-[13px]"
                      style={{
                        backgroundColor: 'var(--bg-surface-alt)',
                        color: 'var(--text-secondary)',
                        border: '1px solid var(--border)',
                      }}
                    >
                      当前内容未触发自动化多层解码器（若是二进制加密或单字节 XOR 混淆载荷，可点击下方「单字节 XOR 爆破」尝试破译）。
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {active.deobfuscation.layers.map((layer, idx) => {
                        const isLast = idx === active.deobfuscation.layers.length - 1;
                        return (
                          <div
                            key={layer.step}
                            className="rounded-xl p-4 space-y-2"
                            style={
                              isLast
                                ? {
                                    backgroundColor: 'var(--green-soft)',
                                    border: '1px solid var(--green-border)',
                                  }
                                : {
                                    backgroundColor: 'var(--bg-surface-alt)',
                                    border: '1px solid var(--border)',
                                  }
                            }
                          >
                            <div className="flex items-center justify-between gap-2 flex-wrap">
                              <div className="flex items-center gap-2">
                                <span
                                  className="px-2 py-0.5 rounded-full font-mono text-[11px] font-bold"
                                  style={
                                    isLast
                                      ? { backgroundColor: 'var(--green-solid)', color: '#fff' }
                                      : { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }
                                  }
                                >
                                  Layer {layer.step}
                                </span>
                                <span
                                  className="text-[13px] font-semibold"
                                  style={{ color: 'var(--text-primary)' }}
                                >
                                  {layer.technique}
                                </span>
                                <span
                                  className="text-[12px]"
                                  style={{ color: 'var(--text-secondary)' }}
                                >
                                  — {layer.description}
                                </span>
                              </div>
                              <button
                                onClick={() => copyText(`layer_${layer.step}`, layer.output)}
                                className="text-[11.5px] font-medium hover:underline cursor-pointer"
                                style={{ color: 'var(--accent)' }}
                              >
                                {copiedKey === `layer_${layer.step}` ? '已复制' : '复制此层'}
                              </button>
                            </div>
                            <pre
                              className="p-3 rounded-lg font-mono text-[12px] whitespace-pre-wrap break-all max-h-60 overflow-y-auto"
                              style={{
                                backgroundColor: 'var(--bg-surface)',
                                color: 'var(--text-primary)',
                                border: '1px solid var(--border)',
                              }}
                            >
                              {layer.output}
                            </pre>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Single-Byte XOR Brute-forcer */}
                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h3
                        className="text-[14.5px] font-semibold"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        单字节 XOR 密钥自动爆破 (0x01 – 0xFF)
                      </h3>
                      <p className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                        对 Shellcode、异或加密配置或未知二进制片段枚举全部 255 个单字节密钥，按可读率与恶意关键字自动排序。
                      </p>
                    </div>
                    <button
                      onClick={() => setXorResults(bruteforceSingleByteXor(active.rawBytes, 8))}
                      className="apple-btn-primary px-3.5 py-1.5 text-[12px]"
                    >
                      开始离线 XOR 爆破
                    </button>
                  </div>

                  {xorResults && (
                    <div className="space-y-2 pt-2">
                      {xorResults.length === 0 ? (
                        <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                          未发现高可读性单字节 XOR 明文候选。
                        </div>
                      ) : (
                        xorResults.map((cand) => (
                          <div
                            key={cand.keyHex}
                            className="p-3 rounded-xl space-y-1.5"
                            style={{
                              backgroundColor: 'var(--bg-surface-alt)',
                              border: '1px solid var(--border)',
                            }}
                          >
                            <div className="flex items-center gap-2 text-[12px]">
                              <span
                                className="px-2 py-0.5 rounded-full font-mono font-bold"
                                style={{
                                  backgroundColor: 'var(--purple-soft)',
                                  color: 'var(--purple)',
                                }}
                              >
                                Key {cand.keyHex} ({cand.keyDec})
                              </span>
                              <span style={{ color: 'var(--text-secondary)' }}>
                                匹配得分 {cand.score}
                              </span>
                              {cand.matchedKeywords.map((kw) => (
                                <span
                                  key={kw}
                                  className="px-2 py-0.5 rounded-full font-mono text-[10.5px]"
                                  style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                                >
                                  命中: {kw}
                                </span>
                              ))}
                            </div>
                            <div
                              className="font-mono text-[11.5px] break-all"
                              style={{ color: 'var(--text-primary)' }}
                            >
                              {cand.preview}
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* SUB-TAB 4: Categorized Strings (ASCII + UTF-16LE) */}
            {detailTab === 'strings' && (
              <div className="apple-card rounded-2xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="apple-segmented">
                    {[
                      { id: 'all', label: `全部 (${active.strings.interesting.length})` },
                      { id: 'urls', label: `URL (${active.strings.urls.length})` },
                      { id: 'ips', label: `IP (${active.strings.ips.length})` },
                      { id: 'paths', label: `路径 (${active.strings.paths.length})` },
                      { id: 'registry', label: `注册表 (${active.strings.registry.length})` },
                      { id: 'commands', label: `敏感命令 (${active.strings.commands.length})` },
                    ].map((c) => (
                      <button
                        key={c.id}
                        onClick={() => setStringCat(c.id as typeof stringCat)}
                        data-active={stringCat === c.id}
                        className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
                      >
                        {c.label}
                      </button>
                    ))}
                  </div>

                  <div className="relative w-64">
                    <Search
                      className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2"
                      style={{ color: 'var(--text-tertiary)' }}
                    />
                    <input
                      type="text"
                      value={stringQuery}
                      onChange={(e) => setStringQuery(e.target.value)}
                      placeholder="过滤字符串或偏移..."
                      className="apple-input w-full pl-8 pr-3 py-1.5 text-[12px]"
                    />
                  </div>
                </div>

                <div
                  className="rounded-xl overflow-hidden max-h-[480px] overflow-y-auto"
                  style={{ border: '1px solid var(--border)' }}
                >
                  <table className="w-full text-[12px] text-left font-mono">
                    <thead
                      className="sticky top-0"
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        borderBottom: '1px solid var(--border)',
                      }}
                    >
                      <tr>
                        <th className="py-2 px-3.5 w-24">偏移</th>
                        <th className="py-2 px-2.5 w-24">编码</th>
                        <th className="py-2 px-3.5">提取字符串内容</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredStrings.slice(0, 250).map((row, idx) => (
                        <tr
                          key={`${row.offset}_${idx}`}
                          className="hover:bg-[var(--bg-hover)]"
                          style={{ borderBottom: '1px solid var(--border-subtle)' }}
                        >
                          <td className="py-1.5 px-3.5" style={{ color: 'var(--text-tertiary)' }}>
                            {row.offset}
                          </td>
                          <td className="py-1.5 px-2.5">
                            <span
                              className="px-1.5 py-0.2 rounded text-[10px]"
                              style={{
                                backgroundColor: 'var(--accent-soft)',
                                color: 'var(--accent)',
                              }}
                            >
                              {row.encoding}
                            </span>
                          </td>
                          <td
                            className="py-1.5 px-3.5 break-all"
                            style={{ color: 'var(--text-primary)' }}
                          >
                            {row.value}
                          </td>
                        </tr>
                      ))}
                      {filteredStrings.length === 0 && (
                        <tr>
                          <td
                            colSpan={3}
                            className="py-8 text-center font-sans"
                            style={{ color: 'var(--text-tertiary)' }}
                          >
                            当前筛选条件下无匹配字符串。
                          </td>
                        </tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            )}

            {/* SUB-TAB 5: Paginated Hex Dump */}
            {detailTab === 'hex' && (
              <div className="apple-card rounded-2xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    十六进制原始字节检视器（偏移 0x{(hexPage * 512).toString(16).toUpperCase()} – 0x
                    {Math.min(active.rawBytes.length, (hexPage + 1) * 512)
                      .toString(16)
                      .toUpperCase()}
                    ）
                  </div>
                  <div className="flex items-center gap-2 text-[12px]">
                    <button
                      onClick={() => setHexPage((p) => Math.max(0, p - 1))}
                      disabled={hexPage === 0}
                      className="apple-btn-secondary px-3 py-1 disabled:opacity-40"
                    >
                      上一页
                    </button>
                    <span className="font-mono" style={{ color: 'var(--text-secondary)' }}>
                      {hexPage + 1} / {totalHexPages}
                    </span>
                    <button
                      onClick={() => setHexPage((p) => Math.min(totalHexPages - 1, p + 1))}
                      disabled={hexPage >= totalHexPages - 1}
                      className="apple-btn-secondary px-3 py-1 disabled:opacity-40"
                    >
                      下一页
                    </button>
                  </div>
                </div>
                <pre
                  className="p-4 rounded-xl font-mono text-[12px] overflow-x-auto leading-relaxed"
                  style={{
                    backgroundColor: 'var(--bg-code)',
                    color: 'var(--text-primary)',
                    border: '1px solid var(--border)',
                  }}
                >
                  {hexLines.join('\n')}
                </pre>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
