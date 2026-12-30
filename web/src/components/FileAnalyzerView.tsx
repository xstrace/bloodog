import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Binary,
  Check,
  Code2,
  Copy,
  Crosshair,
  Download,
  FileCode2,
  FileSearch,
  FileSpreadsheet,
  FileText,
  FileUp,
  Fingerprint,
  FolderArchive,
  Image,
  Info,
  Link2,
  Lock,
  Mail,
  Plus,
  Search,
  ShieldAlert,
  Sparkles,
  Tag,
  Trash2,
} from 'lucide-react';
import {
  analyzeBinaryOrFile,
  analyzeFileWithProgress,
  bruteforceSingleByteXor,
  createDemoMacOSMachO,
  createDemoMaliciousLnk,
  createDemoOfficeDocm,
  createDemoPhishingEml,
  createDemoSignedPE,
  createDemoWindowsPE,
  type AnalysisProgress,
  type ArtifactAnalysisResult,
  type XorCandidate,
} from '../engine/artifactAnalyzer';
import { FileBasicDetailsPanel } from './FileBasicDetailsPanel';
import { LoadingProgressOverlay } from './LoadingProgressOverlay';
import { SeverityBadge } from './uiTheme';

interface FileAnalyzerViewProps {
  artifacts: ArtifactAnalysisResult[];
  activeId: string | null;
  onSelectArtifact: (id: string) => void;
  onAddArtifacts: (items: ArtifactAnalysisResult[]) => void;
  onRemoveArtifact: (id: string) => void;
  onHuntIoc: (ioc: string) => void;
}

type DetailTab = 'overview' | 'details' | 'deep' | 'deobf' | 'strings' | 'hex';

function buildArtifactMarkdown(art: ArtifactAnalysisResult): string {
  const lines: string[] = [
    `# BloodDog 离线文件静态分析报告`,
    ``,
    `- **文件名**: \`${art.fileName}\``,
    `- **研判结论**: ${art.verdictLabel}（风险指数 ${art.riskScore}/100）`,
    `- **类型 / MIME**: ${art.format} (${art.formatDescription}) · \`${art.mimeType}\``,
    `- **大小 / 信息熵**: ${formatBytes(art.size)} (${art.size} bytes) · 熵值 ${art.entropy}/8.00`,
    `- **SHA-256**: \`${art.hashes.sha256}\``,
    `- **SHA-1**: \`${art.hashes.sha1}\``,
    `- **MD5**: \`${art.hashes.md5}\``,
    `- **SHA-512**: \`${art.hashes.sha512}\``,
  ];
  if (art.binary?.extended?.imphash) lines.push(`- **Imphash**: \`${art.binary.extended.imphash}\``);
  if (art.binary?.extended?.authentihash) lines.push(`- **Authentihash**: \`${art.binary.extended.authentihash}\``);
  if (art.binary?.extended?.cdHash) lines.push(`- **CDHash**: \`${art.binary.extended.cdHash}\``);
  if (art.fileDescription.fields.length > 0) {
    lines.push(``, `## 文件描述与元信息`);
    for (const f of art.fileDescription.fields) {
      lines.push(`- **${f.label}**: ${f.value}`);
    }
  }
  if (art.findings.length > 0) {
    lines.push(``, `## 静态威胁命中 (${art.findings.length})`);
    for (const f of art.findings) {
      lines.push(`- [${f.severity.toUpperCase()}]${f.mitre ? ` (${f.mitre})` : ''} **${f.title}** — ${f.detail}`);
    }
  }
  if (art.iocs.publicIps.length > 0 || art.iocs.urls.length > 0 || art.iocs.domains.length > 0) {
    lines.push(``, `## 内嵌 IOC`);
    if (art.iocs.publicIps.length) lines.push(`- **公网 IP**: ${art.iocs.publicIps.join(', ')}`);
    if (art.iocs.urls.length) lines.push(`- **URL**: ${art.iocs.urls.slice(0, 10).join(', ')}`);
    if (art.iocs.domains.length) lines.push(`- **域名**: ${art.iocs.domains.slice(0, 10).join(', ')}`);
  }
  return lines.join('\n');
}

function downloadArtifactJsonReport(art: ArtifactAnalysisResult) {
  const { rawBytes: _omitRaw, archiveChildren: _omitChildren, ...safe } = art;
  const blob = new Blob([JSON.stringify(safe, null, 2)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${art.fileName.replace(/[^A-Za-z0-9._-]/g, '_')}_bloodog_report.json`;
  a.click();
  URL.revokeObjectURL(url);
}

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

export function FileAnalyzerView({
  artifacts,
  activeId,
  onSelectArtifact,
  onAddArtifacts,
  onRemoveArtifact,
  onHuntIoc,
}: FileAnalyzerViewProps) {
  const [detailTab, setDetailTab] = useState<DetailTab>('overview');
  const [stringQuery, setStringQuery] = useState('');
  const [stringCat, setStringCat] = useState<'all' | 'urls' | 'ips' | 'paths' | 'registry' | 'commands'>('all');
  const [hexPage, setHexPage] = useState(0);
  const [xorResults, setXorResults] = useState<XorCandidate[] | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [progress, setProgress] = useState<AnalysisProgress | null>(null);
  const [uploadAlert, setUploadAlert] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const active = useMemo(
    () => artifacts.find((a) => a.id === activeId) || artifacts[0] || null,
    [artifacts, activeId],
  );

  // Support Ctrl/Cmd+V pasting files directly into File Analysis
  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA')) return;
      const files = e.clipboardData?.files;
      if (files && files.length > 0) {
        e.preventDefault();
        handleFilesUpload(files);
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  });

  const copyText = (key: string, value: string) => {
    navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1400);
  };

  const pushAndInspect = (res: ArtifactAnalysisResult, preferDeep = true) => {
    onAddArtifacts([res]);
    setHexPage(0);
    setXorResults(null);
    const hasDeep = Boolean(
      res.email ||
        res.office ||
        res.pdf ||
        res.lnk ||
        res.archiveEntries ||
        res.imagePolyglot ||
        res.certificate,
    );
    setDetailTab(preferDeep && hasDeep ? 'deep' : 'overview');
  };

  const handleFilesUpload = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setUploadAlert(null);
    const parsed: ArtifactAnalysisResult[] = [];
    const errors: string[] = [];
    try {
      for (const file of Array.from(fileList)) {
        try {
          const res = await analyzeFileWithProgress(file, (p) => setProgress(p));
          parsed.push(res);
        } catch (err) {
          errors.push(err instanceof Error ? err.message : `${file.name} 解析失败`);
        }
      }
      if (parsed.length > 0) {
        onAddArtifacts(parsed);
        setHexPage(0);
        setXorResults(null);
        setDetailTab('overview');
      }
      if (errors.length > 0) {
        setUploadAlert(errors.join('；'));
      }
    } finally {
      setProgress(null);
    }
  };

  const inspectChildBytes = (name: string, bytes: Uint8Array) => {
    const res = analyzeBinaryOrFile(name, bytes, 'file');
    pushAndInspect(res, false);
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

  const deepTabMeta = useMemo(() => {
    if (!active) return null;
    if (active.email) return { label: `邮件深度取证 (${active.email.format.split(' ')[0]})`, icon: Mail };
    if (active.office) return { label: `Office / 文档剖析 (${active.office.suite})`, icon: FileSpreadsheet };
    if (active.pdf) return { label: `PDF 结构与脚本审计`, icon: FileText };
    if (active.lnk) return { label: `LNK 快捷方式溯源`, icon: Link2 };
    if (active.imagePolyglot) return { label: `图片尾部隐写/图种检测`, icon: Image };
    if (active.certificate) return { label: `X.509 证书详情`, icon: Fingerprint };
    if (active.archiveEntries) return { label: `压缩包内嵌文件 (${active.archiveEntries.length})`, icon: FolderArchive };
    return null;
  }, [active]);

  useEffect(() => {
    setHexPage(0);
    setXorResults(null);
    if (!deepTabMeta && detailTab === 'deep') {
      setDetailTab('overview');
    }
  }, [activeId, deepTabMeta]);

  const demoButtons = (
    <div className="flex flex-wrap items-center justify-center gap-1.5 text-[11.5px]">
      <span style={{ color: 'var(--text-tertiary)' }}>演示样本：</span>
      <button
        onClick={() => {
          const s = createDemoPhishingEml();
          pushAndInspect(analyzeBinaryOrFile(s.name, s.bytes, 'file'), true);
        }}
        className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
      >
        钓鱼邮件 (.eml)
      </button>
      <button
        onClick={() => {
          const s = createDemoOfficeDocm();
          pushAndInspect(analyzeBinaryOrFile(s.name, s.bytes, 'file'), true);
        }}
        className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
      >
        宏病毒 Word (.docm)
      </button>
      <button
        onClick={() => {
          const s = createDemoMaliciousLnk();
          pushAndInspect(analyzeBinaryOrFile(s.name, s.bytes, 'file'), true);
        }}
        className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
      >
        恶意快捷方式 (.lnk)
      </button>
      <button
        onClick={() => {
          const s = createDemoWindowsPE();
          pushAndInspect(analyzeBinaryOrFile(s.name, s.bytes, 'file'), false);
        }}
        className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
      >
        Windows PE64
      </button>
      <button
        onClick={() => {
          const s = createDemoSignedPE();
          pushAndInspect(analyzeBinaryOrFile(s.name, s.bytes, 'file'), false);
        }}
        className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
      >
        已签名 PE (验签)
      </button>
      <button
        onClick={() => {
          const s = createDemoMacOSMachO();
          pushAndInspect(analyzeBinaryOrFile(s.name, s.bytes, 'file'), false);
        }}
        className="apple-btn-secondary px-2.5 py-1 text-[11.5px]"
      >
        macOS Mach-O (验签)
      </button>
    </div>
  );

  const hiddenFileInput = (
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
  );

  // EMPTY STATE: Spacious vertically & horizontally centered upload workspace!
  if (!active) {
    return (
      <div className="min-h-[calc(100vh-24px)] flex items-center justify-center p-6 lg:p-8">
        {hiddenFileInput}
        <div className="w-full max-w-3xl apple-card rounded-2xl p-7 lg:p-8 space-y-6">
          <div className="text-center space-y-2">
            <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-[11.5px] font-medium" style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}>
              <Lock className="w-3 h-3" />
              纯浏览器内存静态解析 · 零上传 · 支持递归剥离附件
            </div>
            <h1 className="text-[22px] font-bold tracking-tight flex items-center justify-center gap-2" style={{ color: 'var(--text-primary)' }}>
              <FileSearch className="w-5 h-5" style={{ color: 'var(--accent)' }} />
              全格式文件深度静态分析
            </h1>
            <p className="text-[13px]" style={{ color: 'var(--text-secondary)' }}>
              拖入屏幕任意位置、点击下方上传区，或直接按 <kbd className="px-1.5 py-0.5 rounded font-mono text-[11px]" style={{ backgroundColor: 'var(--bg-subtle)', border: '1px solid var(--border)' }}>⌘/Ctrl + V</kbd> 粘贴文件
            </p>
          </div>

          <div
            onClick={() => fileInputRef.current?.click()}
            className="rounded-2xl px-8 py-14 text-center cursor-pointer transition space-y-3 hover:opacity-95"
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
              拖入任意待分析文件，或点击从本地选取（支持批量多选）
            </div>
            <div className="flex flex-wrap items-center justify-center gap-1.5 pt-1 max-w-xl mx-auto">
              {[
                '邮件 (.eml/.msg)',
                'Office 宏 (.docx/.docm/.xlsx/.pptx/.doc/.rtf)',
                'PDF 脚本/对象',
                'Windows .lnk',
                'PE / ELF / Mach-O + 验签',
                'ZIP / JAR / APK',
                'PNG/JPEG 图种',
                'X.509 证书',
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
            <div className="text-[11.5px] pt-1" style={{ color: 'var(--text-tertiary)' }}>
              单文件安全上限 80 MB · 支持邮件/压缩包/Office 内嵌附件一键递归解剖
            </div>
          </div>

          {uploadAlert && (
            <div
              className="rounded-xl px-4 py-3 text-[12.5px] flex items-start justify-between gap-3"
              style={{
                backgroundColor: 'var(--red-soft)',
                color: 'var(--red)',
                border: '1px solid var(--red-border)',
              }}
            >
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{uploadAlert}</span>
              </div>
              <button
                onClick={() => setUploadAlert(null)}
                className="text-[11.5px] font-semibold underline shrink-0 cursor-pointer"
              >
                关闭
              </button>
            </div>
          )}

          <div className="pt-2" style={{ borderTop: '1px solid var(--border-subtle)' }}>
            {demoButtons}
          </div>
        </div>

        <LoadingProgressOverlay
          visible={Boolean(progress)}
          title="正在本地静态深度解析文件"
          fileName={progress?.fileName}
          fileSize={progress?.fileSize}
          stage={progress?.stage || '解析中...'}
          percent={progress?.percent}
        />
      </div>
    );
  }

  return (
    <div className="min-h-screen flex flex-col">
      {hiddenFileInput}

      {/* Sticky Compact Top File Bar (always accessible at any scroll depth!) */}
      <div className="sticky top-0 z-20 apple-glass-bar px-6 py-2.5 flex flex-wrap items-center gap-2">
        <div className="flex items-center gap-1.5 flex-wrap flex-1 min-w-0">
          {artifacts.map((art) => {
            const isSel = active.id === art.id;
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
                <span className="w-2 h-2 rounded-full" style={{ backgroundColor: vs.ring }} />
                <span
                  className="font-mono text-[10.5px] font-semibold px-1.5 rounded"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                >
                  {art.format}
                </span>
                <span className="font-medium max-w-[160px] truncate">{art.fileName}</span>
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
                >
                  <Trash2 className="w-3 h-3" />
                </button>
              </div>
            );
          })}
        </div>

        <button
          onClick={() => fileInputRef.current?.click()}
          className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] shrink-0"
          title="或直接将文件拖入屏幕任意位置 / ⌘+V 粘贴"
        >
          <Plus className="w-3.5 h-3.5" />
          继续上传文件
        </button>
      </div>

      <div className="p-6 lg:p-7 max-w-[1440px] w-full mx-auto space-y-5">
        {uploadAlert && (
          <div
            className="rounded-xl px-4 py-3 text-[12.5px] flex items-start justify-between gap-3"
            style={{
              backgroundColor: 'var(--red-soft)',
              color: 'var(--red)',
              border: '1px solid var(--red-border)',
            }}
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{uploadAlert}</span>
            </div>
            <button
              onClick={() => setUploadAlert(null)}
              className="text-[11.5px] font-semibold underline shrink-0 cursor-pointer"
            >
              关闭
            </button>
          </div>
        )}

        {/* Quick Demo Samples Switcher (compact, never blocks content) */}
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px]">
          <span style={{ color: 'var(--text-tertiary)' }}>
            提示：随时将新文件拖到屏幕任意位置，或按 ⌘/Ctrl + V 直接粘贴分析
          </span>
          {demoButtons}
        </div>

      {active && (
        <>
          {/* File Identity, Description, Hashes & Entropy Summary Card */}
          <div className="apple-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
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
                  <span
                    className="px-2.5 py-0.5 rounded-full text-[11px] font-mono"
                    style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }}
                  >
                    {active.mimeType}
                  </span>
                  {active.extensionMismatch && (
                    <span
                      className="px-2.5 py-0.5 rounded-full text-[11px] font-semibold"
                      style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}
                    >
                      ⚠ 扩展名伪装
                    </span>
                  )}
                </div>

                <h2 className="text-[20px] font-bold tracking-tight break-all" style={{ color: 'var(--text-primary)' }}>
                  {active.fileName}
                </h2>

                {/* Immediate File Description & Provenance Line (VirusTotal / Sigcheck style!) */}
                {(active.fileDescription.headline || active.fileDescription.vendorOrAuthor || active.fileDescription.originalName) && (
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px]">
                    {active.fileDescription.headline && (
                      <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                        {active.fileDescription.headline}
                      </span>
                    )}
                    {active.fileDescription.vendorOrAuthor && (
                      <span style={{ color: 'var(--text-secondary)' }}>
                        厂商/来源: <strong>{active.fileDescription.vendorOrAuthor}</strong>
                      </span>
                    )}
                    {active.fileDescription.version && (
                      <span className="font-mono text-[11.5px] px-2 py-0.5 rounded-full" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                        v{active.fileDescription.version}
                      </span>
                    )}
                    {active.fileDescription.originalName && (
                      <span
                        className="font-mono text-[11.5px] px-2 py-0.5 rounded-full font-semibold"
                        style={
                          active.findings.some((f) => f.id === 'pe_orig_name_mismatch')
                            ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                            : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                        }
                      >
                        原始名: {active.fileDescription.originalName}
                      </span>
                    )}
                  </div>
                )}

                <p className="text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                  {active.binary ? active.binary.subType : active.formatDescription} · 大小{' '}
                  <strong className="font-mono">{formatBytes(active.size)}</strong> ({active.size.toLocaleString()} B) · 信息熵{' '}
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
                  {active.fileLastModified && (
                    <>
                      {' '}
                      · 修改时间 <strong className="font-mono">{active.fileLastModified}</strong>
                    </>
                  )}
                </p>
              </div>

              {/* 100% Offline Report Export Actions */}
              <div className="flex items-center gap-1.5 shrink-0">
                <button
                  onClick={() => copyText('md_report', buildArtifactMarkdown(active))}
                  className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[11.5px]"
                  title="复制 Markdown 格式情报研判摘要（纯本地）"
                >
                  {copiedKey === 'md_report' ? (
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
                  onClick={() => downloadArtifactJsonReport(active)}
                  className="apple-btn-secondary inline-flex items-center gap-1.5 px-3 py-1.5 text-[11.5px]"
                  title="离线导出结构化 JSON 分析报告"
                >
                  <Download className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
                  导出 JSON
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
              <div
                className="lg:col-span-2 rounded-xl p-3.5 space-y-1.5 text-[11.5px]"
                style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
              >
                {[
                  { label: 'SHA-256', val: active.hashes.sha256 },
                  { label: 'SHA-1', val: active.hashes.sha1 },
                  { label: 'MD5', val: active.hashes.md5 },
                  ...(active.binary?.extended?.imphash
                    ? [{ label: 'Imphash', val: active.binary.extended.imphash }]
                    : active.binary?.extended?.cdHash
                      ? [{ label: 'CDHash', val: active.binary.extended.cdHash }]
                      : [{ label: 'Magic', val: active.magicHex || '—' }]),
                ].map((row) => (
                  <div key={row.label} className="flex items-center gap-2.5">
                    <span className="w-16 shrink-0 font-semibold" style={{ color: 'var(--text-tertiary)' }}>
                      {row.label}
                    </span>
                    <code className="font-mono flex-1 truncate" style={{ color: 'var(--text-primary)' }}>
                      {row.val}
                    </code>
                    <button
                      onClick={() => copyText(row.label, row.val)}
                      className="p-1 rounded hover:bg-[var(--bg-hover)] cursor-pointer shrink-0"
                      style={{ color: 'var(--text-tertiary)' }}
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

              <div
                className="rounded-xl p-3.5 flex flex-col justify-between"
                style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
              >
                <div className="flex items-center justify-between text-[11.5px]">
                  <span className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    分块信息熵热图
                  </span>
                  <span
                    className="font-mono font-bold"
                    style={{ color: active.entropy >= 7.1 ? 'var(--red)' : 'var(--accent)' }}
                  >
                    {active.entropy} / 8.0
                  </span>
                </div>
                <div className="h-12 flex items-end gap-[2px] pt-2">
                  {active.entropyProfile.map((bin, idx) => (
                    <div
                      key={idx}
                      className="flex-1 rounded-t-sm"
                      style={{
                        height: `${Math.max(6, Math.round((bin.entropy / 8) * 100))}%`,
                        backgroundColor:
                          bin.entropy >= 7.1
                            ? 'var(--red-solid)'
                            : bin.entropy >= 6.2
                              ? 'var(--orange-solid)'
                              : 'var(--accent)',
                        opacity: 0.85,
                      }}
                      title={`偏移 0x${bin.offset.toString(16)}: 熵值 ${bin.entropy}`}
                    />
                  ))}
                </div>
                <div className="flex justify-between text-[10px] pt-1 font-mono" style={{ color: 'var(--text-tertiary)' }}>
                  <span>ASCII {active.byteStats.printableRatio}%</span>
                  <span>NULL {active.byteStats.nullRatio}%</span>
                  <span>高字节 {active.byteStats.highByteRatio}%</span>
                </div>
              </div>
            </div>
          </div>

          {/* Detail Sub-tabs (VirusTotal-style: Detection / Details / Format-Deep / Deobf / Strings / Hex) */}
          <div className="apple-segmented flex-wrap">
            <button
              onClick={() => setDetailTab('overview')}
              data-active={detailTab === 'overview'}
              className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              检测研判与能力 ({active.findings.length})
            </button>
            <button
              onClick={() => setDetailTab('details')}
              data-active={detailTab === 'details'}
              className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
            >
              <Info className="w-3.5 h-3.5" />
              基础属性与元信息
              {active.binary ? ` (${active.binary.platform} 结构)` : ` (${active.fileDescription.fields.length})`}
            </button>
            {deepTabMeta && (
              <button
                onClick={() => setDetailTab('deep')}
                data-active={detailTab === 'deep'}
                className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
              >
                <deepTabMeta.icon className="w-3.5 h-3.5" />
                {deepTabMeta.label}
              </button>
            )}
            <button
              onClick={() => setDetailTab('deobf')}
              data-active={detailTab === 'deobf'}
              className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
            >
              <Code2 className="w-3.5 h-3.5" />
              解混淆与 XOR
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
              字符串 ({active.strings.totalExtracted})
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

          {/* TAB 1: Overview, MITRE Capabilities, Findings, Quick Description & IOCs */}
          {detailTab === 'overview' && (
            <div className="space-y-5">
              {/* MITRE ATT&CK Capabilities Strip (when capabilities hit) */}
              {active.capabilities.length > 0 && (
                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <div className="flex items-center justify-between gap-2 flex-wrap">
                    <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                      <Crosshair className="w-4 h-4" style={{ color: 'var(--indigo)' }} />
                      MITRE ATT&CK 行为能力画像 ({active.capabilities.length} 项战术特征)
                    </h3>
                    <button
                      onClick={() => setDetailTab('details')}
                      className="text-[12px] font-medium cursor-pointer hover:underline"
                      style={{ color: 'var(--accent)' }}
                    >
                      查看基础属性、描述与结构详情 →
                    </button>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
                    {active.capabilities.slice(0, 9).map((cap, idx) => (
                      <div
                        key={idx}
                        className="rounded-xl p-3 space-y-1 text-[12px]"
                        style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                      >
                        <div className="flex items-center justify-between gap-1.5">
                          <span className="text-[10.5px] font-semibold truncate" style={{ color: 'var(--text-secondary)' }}>
                            {cap.tactic}
                          </span>
                          <span
                            className="px-1.5 py-0.2 rounded font-mono text-[10px] font-bold shrink-0"
                            style={{ backgroundColor: 'var(--indigo-soft)', color: 'var(--indigo)' }}
                          >
                            {cap.techniqueId}
                          </span>
                        </div>
                        <div className="font-semibold leading-snug" style={{ color: 'var(--text-primary)' }}>
                          {cap.label}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                <div className="lg:col-span-2 apple-card rounded-2xl p-5 space-y-3.5">
                  <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                    <AlertTriangle className="w-4 h-4" style={{ color: 'var(--red-solid)' }} />
                    自动化静态威胁研判 ({active.findings.length})
                  </h3>
                  {active.findings.length === 0 ? (
                    <div className="p-8 rounded-xl text-center text-[13px] font-medium" style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}>
                      未命中恶意二进制、宏、钓鱼伪装或高危脚本规则。
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {active.findings.map((f) => (
                        <div
                          key={f.id}
                          className="rounded-xl p-3.5 space-y-2"
                          style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                        >
                          <div className="flex items-center gap-2 flex-wrap">
                            <SeverityBadge severity={f.severity} />
                            <span className="px-2 py-0.5 rounded-full text-[11px] font-medium" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                              {f.category}
                            </span>
                            {f.mitre && (
                              <span className="px-2 py-0.5 rounded-full text-[10.5px] font-mono font-semibold" style={{ backgroundColor: 'var(--indigo-soft)', color: 'var(--indigo)' }}>
                                {f.mitre}
                              </span>
                            )}
                            <span className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                              {f.title}
                            </span>
                          </div>
                          <div className="p-2.5 rounded-lg font-mono text-[11.5px] break-all" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}>
                            {f.detail}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="space-y-5">
                  {/* File Description & Metadata Quick Card (right column) */}
                  {active.fileDescription.fields.length > 0 && (
                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                          <Tag className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                          文件描述与元信息
                        </h3>
                        <button
                          onClick={() => setDetailTab('details')}
                          className="text-[11.5px] font-medium cursor-pointer hover:underline"
                          style={{ color: 'var(--accent)' }}
                        >
                          全部 ({active.fileDescription.fields.length}) →
                        </button>
                      </div>
                      <div className="space-y-1.5 text-[12px]">
                        {active.fileDescription.fields.slice(0, 7).map((f) => (
                          <div
                            key={f.label}
                            className="p-2 rounded-lg flex flex-col gap-0.5"
                            style={{
                              backgroundColor: f.alert ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                              border: `1px solid ${f.alert ? 'var(--red-border)' : 'var(--border)'}`,
                            }}
                          >
                            <span className="text-[10.5px]" style={{ color: f.alert ? 'var(--red)' : 'var(--text-tertiary)' }}>
                              {f.label}
                            </span>
                            <span
                              className={`${f.mono ? 'font-mono text-[11.5px]' : ''} font-medium break-all`}
                              style={{ color: f.alert ? 'var(--red)' : 'var(--text-primary)' }}
                            >
                              {f.value}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {active.binary && (
                  <div className="apple-card rounded-2xl p-5 space-y-3">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                        <Fingerprint className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                        数字签名与防篡改校验
                      </h3>
                      {active.binary.signature.verification && (
                        <span
                          className="px-2 py-0.5 rounded-full text-[10.5px] font-semibold"
                          style={
                            active.binary.signature.verification.integrityStatus === 'valid'
                              ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                              : active.binary.signature.verification.integrityStatus === 'tampered'
                                ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                                : active.binary.signature.verification.integrityStatus === 'adhoc_valid'
                                  ? { backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }
                                  : { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }
                          }
                        >
                          {active.binary.signature.verification.integrityStatus === 'valid'
                            ? '完整性校验通过'
                            : active.binary.signature.verification.integrityStatus === 'tampered'
                              ? '签名后已被篡改!'
                              : active.binary.signature.verification.integrityStatus === 'adhoc_valid'
                                ? '页哈希完好 · Ad-Hoc'
                                : active.binary.signature.verification.integrityStatus === 'unsigned'
                                  ? '未签名'
                                  : '结构未识别'}
                        </span>
                      )}
                    </div>

                    <div
                      className="p-3 rounded-xl text-[12px] font-medium leading-relaxed"
                      style={
                        active.binary.signature.verification?.integrityStatus === 'tampered'
                          ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)', border: '1px solid var(--red-border)' }
                          : active.binary.signature.verification?.integrityStatus === 'valid'
                            ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                            : active.binary.signature.verification?.integrityStatus === 'adhoc_valid'
                              ? { backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }
                              : { backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }
                      }
                    >
                      {active.binary.signature.verification?.summary || active.binary.signature.statusLabel}
                    </div>

                    {/* Cryptographic Proof Details (PE Digest / Mach-O CodeDirectory Pages + Entitlements) */}
                    {active.binary.signature.verification && (
                      <div
                        className="rounded-xl p-3 space-y-2 text-[11px]"
                        style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
                      >
                        {active.binary.signature.verification.algorithm && (
                          <div className="flex items-center justify-between gap-2">
                            <span style={{ color: 'var(--text-tertiary)' }}>校验算法</span>
                            <span className="font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>
                              {active.binary.signature.verification.algorithm}
                            </span>
                          </div>
                        )}
                        {active.binary.signature.verification.expectedDigest && (
                          <div className="space-y-1">
                            <div style={{ color: 'var(--text-tertiary)' }}>签名声明摘要 (Signed)</div>
                            <code className="block font-mono text-[10.5px] break-all p-1.5 rounded" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}>
                              {active.binary.signature.verification.expectedDigest}
                            </code>
                            <div style={{ color: 'var(--text-tertiary)' }}>实际映像计算摘要 (Computed)</div>
                            <code
                              className="block font-mono text-[10.5px] break-all p-1.5 rounded"
                              style={{
                                backgroundColor: 'var(--bg-code)',
                                color:
                                  active.binary.signature.verification.integrityStatus === 'valid'
                                    ? 'var(--green)'
                                    : 'var(--red)',
                              }}
                            >
                              {active.binary.signature.verification.computedDigest}
                            </code>
                          </div>
                        )}
                        {typeof active.binary.signature.verification.totalPages === 'number' && (
                          <div className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span style={{ color: 'var(--text-tertiary)' }}>CodeDirectory 代码页校验</span>
                              <span
                                className="font-mono font-semibold"
                                style={{
                                  color:
                                    (active.binary.signature.verification.tamperedPages?.length || 0) === 0
                                      ? 'var(--green)'
                                      : 'var(--red)',
                                }}
                              >
                                {active.binary.signature.verification.verifiedPages} / {active.binary.signature.verification.totalPages} 页匹配
                              </span>
                            </div>
                            {active.binary.signature.verification.entitlementsVerified !== null &&
                              active.binary.signature.verification.entitlementsVerified !== undefined && (
                                <div className="flex items-center justify-between gap-2">
                                  <span style={{ color: 'var(--text-tertiary)' }}>Entitlements 槽 (-5) 校验</span>
                                  <span
                                    className="font-mono font-semibold"
                                    style={{
                                      color: active.binary.signature.verification.entitlementsVerified
                                        ? 'var(--green)'
                                        : 'var(--red)',
                                    }}
                                  >
                                    {active.binary.signature.verification.entitlementsVerified ? 'SHA 完好匹配' : '已被篡改!'}
                                  </span>
                                </div>
                              )}
                          </div>
                        )}
                        <div className="pt-1.5 space-y-1.5" style={{ borderTop: '1px solid var(--border-subtle)' }}>
                          <div className="text-[10.5px] leading-relaxed" style={{ color: 'var(--text-tertiary)' }}>
                            {active.binary.signature.verification.trustCaveat}
                          </div>
                          <div className="flex items-center gap-1.5">
                            <code
                              className="flex-1 font-mono text-[10.5px] truncate px-2 py-1 rounded"
                              style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}
                              title={active.binary.signature.verification.cliVerifyCommand}
                            >
                              {active.binary.signature.verification.cliVerifyCommand}
                            </code>
                            <button
                              onClick={() => copyText('sig_cli', active.binary!.signature.verification!.cliVerifyCommand)}
                              className="p-1 rounded hover:bg-[var(--bg-hover)] cursor-pointer shrink-0"
                              style={{ color: 'var(--text-tertiary)' }}
                              title="复制本机完整证书链复核命令"
                            >
                              {copiedKey === 'sig_cli' ? (
                                <Check className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {active.binary.signature.identifier && (
                      <div className="text-[12px]">
                        <span style={{ color: 'var(--text-tertiary)' }}>Identifier: </span>
                        <code className="font-mono">{active.binary.signature.identifier}</code>
                      </div>
                    )}
                    {active.binary.signature.subjects.length > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {active.binary.signature.subjects.map((s) => (
                          <span key={s} className="px-2 py-0.5 rounded bg-[var(--bg-code)] font-mono text-[11px]">
                            {s}
                          </span>
                        ))}
                      </div>
                    )}
                    {active.binary.signature.dates.length > 0 && (
                      <div className="font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                        证书时间：{active.binary.signature.dates.join(' → ')}
                      </div>
                    )}
                    {active.binary.pdbPath && (
                      <div className="p-2.5 rounded-lg font-mono text-[11px] break-all" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-secondary)' }}>
                        <strong style={{ color: 'var(--text-primary)' }}>PDB: </strong>
                        {active.binary.pdbPath}
                      </div>
                    )}
                  </div>
                )}

                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <h3 className="text-[14.5px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                    <Crosshair className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
                    内嵌 IOC（点击跨全库反查）
                  </h3>
                  {[
                    { label: '公网 IP', list: active.iocs.publicIps, bg: 'var(--red-soft)', fg: 'var(--red)' },
                    { label: 'URL', list: active.iocs.urls, bg: 'var(--orange-soft)', fg: 'var(--orange)' },
                    { label: '域名', list: active.iocs.domains, bg: 'var(--amber-soft)', fg: 'var(--amber)' },
                    { label: '内网 IP', list: active.iocs.privateIps, bg: 'var(--accent-soft)', fg: 'var(--accent)' },
                  ].map(
                    (g) =>
                      g.list.length > 0 && (
                        <div key={g.label} className="space-y-1.5">
                          <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                            {g.label} ({g.list.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {g.list.slice(0, 16).map((v) => (
                              <button
                                key={v}
                                onClick={() => onHuntIoc(v)}
                                className="px-2 py-0.5 rounded-full font-mono text-[11px] cursor-pointer break-all text-left"
                                style={{ backgroundColor: g.bg, color: g.fg }}
                              >
                                {v}
                              </button>
                            ))}
                          </div>
                        </div>
                      ),
                  )}
                  {active.iocs.publicIps.length === 0 && active.iocs.urls.length === 0 && active.iocs.domains.length === 0 && (
                    <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                      未检出硬编码网络 IOC。
                    </div>
                  )}
                </div>
              </div>
              </div>
            </div>
          )}

          {/* TAB 1.5: VirusTotal-Style Basic Properties, File Description & Binary Structure Details */}
          {detailTab === 'details' && <FileBasicDetailsPanel artifact={active} />}

          {/* TAB 2: Format-Specific Deep Forensic Inspector */}
          {detailTab === 'deep' && (
            <div className="space-y-5">
              {/* 2A. EMAIL (.eml / .msg) DEEP FORENSICS */}
              {active.email && (
                <>
                  <div className="apple-card rounded-2xl p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                        <Mail className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                        邮件头身份认证与发件溯源 ({active.email.format})
                      </h3>
                      <div className="flex items-center gap-1.5 font-mono text-[11.5px] font-semibold">
                        {(['spf', 'dkim', 'dmarc'] as const).map((k) => {
                          const v = active.email?.headers[k];
                          if (!v) return null;
                          const ok = v === 'PASS';
                          return (
                            <span
                              key={k}
                              className="px-2.5 py-0.5 rounded-full"
                              style={{
                                backgroundColor: ok ? 'var(--green-soft)' : 'var(--red-soft)',
                                color: ok ? 'var(--green)' : 'var(--red)',
                              }}
                            >
                              {k.toUpperCase()}: {v}
                            </span>
                          );
                        })}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-[12.5px]">
                      {[
                        ['主题 (Subject)', active.email.headers.subject],
                        ['发件人 (From)', active.email.headers.from],
                        ['退信路径 (Return-Path)', active.email.headers.returnPath],
                        ['回复地址 (Reply-To)', active.email.headers.replyTo],
                        ['收件人 (To)', active.email.headers.to],
                        ['时间 / 发信客户端', [active.email.headers.date, active.email.xMailer].filter(Boolean).join(' · ')],
                      ]
                        .filter(([, v]) => Boolean(v))
                        .map(([k, v]) => (
                          <div key={k} className="p-3 rounded-xl" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                            <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                              {k}
                            </div>
                            <div className="font-mono font-medium break-all mt-0.5" style={{ color: 'var(--text-primary)' }}>
                              {v}
                            </div>
                          </div>
                        ))}
                    </div>

                    {active.email.headers.hops.length > 0 && (
                      <div className="space-y-1.5 text-[12px]">
                        <div className="font-semibold" style={{ color: 'var(--text-secondary)' }}>
                          Received 中继路由链路 (发信源 → 收件箱)
                        </div>
                        {active.email.headers.hops.map((h) => (
                          <div key={h.index} className="p-2.5 rounded-lg font-mono flex flex-wrap items-center gap-2" style={{ backgroundColor: 'var(--bg-code)' }}>
                            <span style={{ color: 'var(--accent)' }}>#{h.index}</span>
                            <span>{h.fromHost}</span>
                            <span style={{ color: 'var(--text-tertiary)' }}>→</span>
                            <span>{h.byHost}</span>
                            {h.ip !== '—' && (
                              <button
                                onClick={() => onHuntIoc(h.ip)}
                                className="ml-auto px-2 py-0.5 rounded-full text-[11px] font-semibold cursor-pointer"
                                style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                              >
                                {h.ip} (反查)
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Email Attachments with 1-Click Recursive Analysis! */}
                  <div className="apple-card rounded-2xl p-5 space-y-3">
                    <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                      邮件内嵌附件 ({active.email.attachments.length} 个 · 支持一键递归深度解剖)
                    </h3>
                    {active.email.attachments.length === 0 ? (
                      <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                        该邮件未携带附件。
                      </div>
                    ) : (
                      <div className="space-y-2">
                        {active.email.attachments.map((att) => (
                          <div
                            key={att.id}
                            className="p-3.5 rounded-xl flex flex-wrap items-center justify-between gap-3"
                            style={{
                              backgroundColor: att.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                              border: `1px solid ${att.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
                            }}
                          >
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex items-center gap-2 flex-wrap">
                                <span className="font-mono font-semibold text-[13px]" style={{ color: 'var(--text-primary)' }}>
                                  {att.name}
                                </span>
                                <span className="text-[11.5px] font-mono" style={{ color: 'var(--text-secondary)' }}>
                                  {formatBytes(att.size)}
                                </span>
                                {att.suspicious && (
                                  <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold" style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}>
                                    {att.suspicious}
                                  </span>
                                )}
                              </div>
                              <div className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                                SHA-256: {att.sha256}
                              </div>
                            </div>
                            <button
                              onClick={() => inspectChildBytes(att.name, att.bytes)}
                              className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] shrink-0"
                            >
                              <ArrowUpRight className="w-3.5 h-3.5" />
                              深度递归剖析附件
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Email Links & Safe Body Preview */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        正文超链接与钓鱼伪装审计 ({active.email.links.length})
                      </h3>
                      {active.email.links.length === 0 ? (
                        <div className="text-[12.5px]" style={{ color: 'var(--text-tertiary)' }}>
                          正文未提取到 HTML 超链接。
                        </div>
                      ) : (
                        <div className="space-y-2 text-[12px]">
                          {active.email.links.map((l, idx) => (
                            <div
                              key={idx}
                              className="p-3 rounded-xl space-y-1"
                              style={{
                                backgroundColor: l.mismatch || l.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                                border: `1px solid ${l.mismatch || l.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
                              }}
                            >
                              <div className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                                显示文本：{l.displayText}
                              </div>
                              <div className="font-mono break-all" style={{ color: 'var(--accent)' }}>
                                实际跳转：{l.href}
                              </div>
                              {l.suspicious && (
                                <div className="text-[11.5px] font-semibold" style={{ color: 'var(--red)' }}>
                                  ⚠ {l.suspicious}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        安全纯文本正文预览（禁止渲染远程 HTML/图片）
                      </h3>
                      <pre
                        className="p-3.5 rounded-xl font-mono text-[11.5px] whitespace-pre-wrap break-all max-h-72 overflow-y-auto"
                        style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                      >
                        {active.email.textBody || active.email.htmlBody.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim() || '（空正文）'}
                      </pre>
                    </div>
                  </div>
                </>
              )}

              {/* 2B. OFFICE (Word/Excel/PowerPoint/OLE2/RTF) DEEP FORENSICS */}
              {active.office && (
                <>
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        文档元数据溯源 ({active.office.suite})
                      </h3>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[12px]">
                        {Object.entries(active.office.metadata).map(([k, v]) => (
                          <div key={k} className="p-2.5 rounded-xl" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                            <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                              {k}
                            </div>
                            <div className="font-mono font-medium break-all mt-0.5">{v}</div>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        VBA 宏 / 外部模板注入 / 隐藏表审计
                      </h3>
                      <div className="space-y-2 text-[12px]">
                        {active.office.macroIndicators.map((ind, i) => (
                          <div key={i} className="p-2.5 rounded-xl font-medium" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                            • {ind}
                          </div>
                        ))}
                        {active.office.externalRelations.map((r, i) => (
                          <div
                            key={i}
                            className="p-2.5 rounded-xl font-mono break-all"
                            style={{
                              backgroundColor: r.risky ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
                              color: r.risky ? 'var(--red)' : 'var(--text-primary)',
                            }}
                          >
                            [{r.type}] {r.target}
                          </div>
                        ))}
                        {active.office.hiddenSheets.map((s, i) => (
                          <div key={i} className="p-2.5 rounded-xl font-medium" style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}>
                            隐藏工作表：{s.name} ({s.state})
                          </div>
                        ))}
                        {active.office.macroIndicators.length === 0 &&
                          active.office.externalRelations.length === 0 &&
                          active.office.hiddenSheets.length === 0 && (
                            <div style={{ color: 'var(--green)' }}>未检测到 VBA 宏、外部远程模板或隐藏工作表。</div>
                          )}
                      </div>
                    </div>
                  </div>

                  {active.office.macroCodeSnippets.length > 0 && (
                    <div className="apple-card rounded-2xl p-5 space-y-2.5">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--red)' }}>
                        提取到的可疑宏代码 / OLE 载荷片段
                      </h3>
                      {active.office.macroCodeSnippets.map((snip, idx) => (
                        <pre key={idx} className="p-3 rounded-xl font-mono text-[11.5px] whitespace-pre-wrap break-all" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}>
                          {snip}
                        </pre>
                      ))}
                    </div>
                  )}

                  {active.office.embeddedFiles.length > 0 && (
                    <div className="apple-card rounded-2xl p-5 space-y-3">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        内嵌对象 (embeddings/) — 支持递归剖析
                      </h3>
                      <div className="space-y-2">
                        {active.office.embeddedFiles.map((emb) => (
                          <div key={emb.id} className="p-3 rounded-xl flex items-center justify-between gap-2" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                            <div className="font-mono text-[12px]">
                              <strong>{emb.name}</strong> ({formatBytes(emb.size)})
                            </div>
                            <button
                              onClick={() => inspectChildBytes(emb.name, emb.bytes)}
                              className="apple-btn-primary px-3 py-1 text-[11.5px]"
                            >
                              递归剖析
                            </button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {active.office.textPreview && (
                    <div className="apple-card rounded-2xl p-5 space-y-2">
                      <h3 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        文档正文文本提取预览
                      </h3>
                      <pre className="p-3.5 rounded-xl font-mono text-[12px] whitespace-pre-wrap break-all max-h-60 overflow-y-auto" style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}>
                        {active.office.textPreview}
                      </pre>
                    </div>
                  )}
                </>
              )}

              {/* 2C. PDF DEEP FORENSICS */}
              {active.pdf && (
                <div className="apple-card rounded-2xl p-5 space-y-4">
                  <div className="flex flex-wrap items-center gap-3 text-[13px]">
                    <span className="font-semibold">PDF v{active.pdf.version}</span>
                    <span style={{ color: 'var(--text-secondary)' }}>页数: {active.pdf.pageCount}</span>
                    <span style={{ color: 'var(--text-secondary)' }}>对象数: {active.pdf.objectCount}</span>
                    <span style={{ color: active.pdf.encrypted ? 'var(--orange)' : 'var(--green)' }}>
                      {active.pdf.encrypted ? '已加密 (/Encrypt)' : '未加密'}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(active.pdf.tagCounts).map(([tag, cnt]) => {
                      const high = ['/JavaScript', '/JS', '/OpenAction', '/Launch', '/EmbeddedFile', '/AA'].includes(tag);
                      return (
                        <span
                          key={tag}
                          className="px-2.5 py-1 rounded-full font-mono text-[11.5px] font-semibold"
                          style={{
                            backgroundColor: high ? 'var(--red-soft)' : 'var(--bg-subtle)',
                            color: high ? 'var(--red)' : 'var(--text-secondary)',
                          }}
                        >
                          {tag} × {cnt}
                        </span>
                      );
                    })}
                  </div>
                  {Object.keys(active.pdf.metadata).length > 0 && (
                    <div className="grid grid-cols-2 md:grid-cols-3 gap-2 text-[12px]">
                      {Object.entries(active.pdf.metadata).map(([k, v]) => (
                        <div key={k} className="p-2.5 rounded-xl" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                          <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>{k}</div>
                          <div className="font-mono break-all mt-0.5">{v}</div>
                        </div>
                      ))}
                    </div>
                  )}
                  {active.pdf.uris.length > 0 && (
                    <div className="space-y-1.5 text-[12px]">
                      <div className="font-semibold">提取到的 /URI 外部链接 ({active.pdf.uris.length})</div>
                      <div className="flex flex-wrap gap-1.5">
                        {active.pdf.uris.map((u) => (
                          <button key={u} onClick={() => onHuntIoc(u)} className="px-2.5 py-0.5 rounded-full font-mono text-[11px] cursor-pointer" style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}>
                            {u}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                  {[...active.pdf.jsSnippets, ...active.pdf.decompressedStreamHits].map((js, i) => (
                    <pre key={i} className="p-3 rounded-xl font-mono text-[11.5px] whitespace-pre-wrap break-all" style={{ backgroundColor: 'var(--bg-code)' }}>
                      {js}
                    </pre>
                  ))}
                </div>
              )}

              {/* 2D. WINDOWS LNK FORENSICS */}
              {active.lnk && (
                <div className="apple-card rounded-2xl p-5 space-y-4">
                  <h3 className="text-[15px] font-semibold flex items-center gap-2" style={{ color: 'var(--text-primary)' }}>
                    <Link2 className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                    Windows 快捷方式 (MS-SHLLINK) 二进制溯源解析
                  </h3>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12.5px]">
                    {[
                      ['指向目标 (Target / RelativePath)', active.lnk.targetPath],
                      ['运行窗口模式 (ShowCommand)', active.lnk.showCommand],
                      ['工作目录 (WorkingDir)', active.lnk.workingDir || '—'],
                      ['图标来源 (IconLocation)', active.lnk.iconLocation || '—'],
                      ['攻击者制作主机名 (MachineID)', active.lnk.machineId || '未包含 TrackerDataBlock'],
                      ['时间属性 (Create / Write)', `${active.lnk.creationTime} · ${active.lnk.writeTime}`],
                    ].map(([k, v]) => (
                      <div key={k} className="p-3 rounded-xl" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                        <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>{k}</div>
                        <div className="font-mono font-semibold break-all mt-0.5" style={{ color: k.includes('MachineID') && active.lnk?.machineId ? 'var(--red)' : 'var(--text-primary)' }}>
                          {v}
                        </div>
                      </div>
                    ))}
                  </div>
                  {active.lnk.arguments && (
                    <div className="space-y-1.5">
                      <div className="text-[12px] font-semibold" style={{ color: 'var(--red)' }}>
                        完整命令行参数 (CommandLineArguments)
                      </div>
                      <pre className="p-3.5 rounded-xl font-mono text-[12px] whitespace-pre-wrap break-all" style={{ backgroundColor: 'var(--bg-code)' }}>
                        {active.lnk.arguments}
                      </pre>
                    </div>
                  )}
                </div>
              )}

              {/* 2E. IMAGE POLYGLOT DETECTOR */}
              {active.imagePolyglot && (
                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    图片尾部隐写 / 图种审计 ({active.imagePolyglot.imageType})
                  </h3>
                  <div
                    className="p-3.5 rounded-xl text-[13px] font-medium flex flex-wrap items-center justify-between gap-3"
                    style={{
                      backgroundColor: active.imagePolyglot.trailingSize > 0 ? 'var(--red-soft)' : 'var(--green-soft)',
                      color: active.imagePolyglot.trailingSize > 0 ? 'var(--red)' : 'var(--green)',
                    }}
                  >
                    <span>{active.imagePolyglot.hint}（尾部多余字节：{formatBytes(active.imagePolyglot.trailingSize)}）</span>
                    {active.imagePolyglot.trailingBytes && active.imagePolyglot.trailingBytes.length > 0 && (
                      <button
                        onClick={() => inspectChildBytes(`${active.fileName}_trailing.bin`, active.imagePolyglot!.trailingBytes!)}
                        className="apple-btn-primary px-3 py-1.5 text-[12px]"
                      >
                        提取并深度剖析尾部载荷
                      </button>
                    )}
                  </div>
                </div>
              )}

              {/* 2F. X.509 CERTIFICATE */}
              {active.certificate && (
                <div className="apple-card rounded-2xl p-5 space-y-3">
                  <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    X.509 数字证书解析 ({active.certificate.format})
                  </h3>
                  <div className="flex flex-wrap gap-1.5">
                    {[...active.certificate.subjects, ...active.certificate.issuers].map((s) => (
                      <span key={s} className="px-2.5 py-1 rounded-lg font-mono text-[12px]" style={{ backgroundColor: 'var(--bg-code)' }}>
                        {s}
                      </span>
                    ))}
                  </div>
                  {active.certificate.dates.length > 0 && (
                    <div className="font-mono text-[12px]" style={{ color: 'var(--text-secondary)' }}>
                      有效期节点：{active.certificate.dates.join('  →  ')}
                    </div>
                  )}
                </div>
              )}

              {/* 2H. ZIP ARCHIVE ENTRIES WITH RECURSIVE DRILL-DOWN */}
              {active.archiveChildren && active.archiveChildren.length > 0 && !active.office && (
                <div className="apple-card rounded-2xl overflow-hidden">
                  <div className="px-5 py-3 text-[14px] font-semibold" style={{ backgroundColor: 'var(--bg-surface-alt)', borderBottom: '1px solid var(--border)' }}>
                    压缩包内嵌文件 ({active.archiveChildren.length} · 点击任意子文件递归深度分析)
                  </div>
                  <div className="divide-y divide-[var(--border-subtle)]">
                    {active.archiveChildren.map((ch) => (
                      <div key={ch.id} className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
                        <div className="min-w-0">
                          <span className="font-mono font-semibold">{ch.name}</span>
                          <span className="ml-2 font-mono text-[11.5px]" style={{ color: 'var(--text-tertiary)' }}>
                            {formatBytes(ch.size)}
                          </span>
                          {ch.suspicious && (
                            <span className="ml-2 px-2 py-0.5 rounded-full text-[10.5px] font-semibold" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                              {ch.suspicious}
                            </span>
                          )}
                        </div>
                        <button
                          onClick={() => inspectChildBytes(ch.name, ch.bytes)}
                          className="apple-btn-secondary px-3 py-1 text-[11.5px]"
                        >
                          递归分析
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 3: De-obfuscation & XOR */}
          {detailTab === 'deobf' && (
            <div className="space-y-4">
              <div className="apple-card rounded-2xl p-5 space-y-3">
                <h3 className="text-[15px] font-semibold flex items-center gap-2">
                  <Sparkles className="w-4 h-4" style={{ color: 'var(--purple)' }} />
                  内嵌脚本 / 参数自动解混淆 ({active.deobfuscation.layers.length} 层)
                </h3>
                {active.deobfuscation.layers.length === 0 ? (
                  <div className="text-[13px]" style={{ color: 'var(--text-secondary)' }}>
                    当前文件未自动触发多层脚本解混淆。
                  </div>
                ) : (
                  active.deobfuscation.layers.map((l) => (
                    <div key={l.step} className="p-3.5 rounded-xl space-y-1.5" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                      <div className="text-[12px] font-semibold">
                        Layer {l.step} · {l.technique}
                      </div>
                      <pre className="p-2.5 rounded-lg font-mono text-[12px] whitespace-pre-wrap break-all" style={{ backgroundColor: 'var(--bg-code)' }}>
                        {l.output}
                      </pre>
                    </div>
                  ))
                )}
              </div>

              <div className="apple-card rounded-2xl p-5 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-[14.5px] font-semibold">单字节 XOR 离线爆破 (0x01 – 0xFF)</div>
                  <button
                    onClick={() => setXorResults(bruteforceSingleByteXor(active.rawBytes, 8))}
                    className="apple-btn-primary px-3.5 py-1.5 text-[12px]"
                  >
                    开始爆破
                  </button>
                </div>
                {xorResults &&
                  xorResults.map((c) => (
                    <div key={c.keyHex} className="p-3 rounded-xl font-mono text-[11.5px]" style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}>
                      <strong style={{ color: 'var(--purple)' }}>{c.keyHex}</strong> (得分 {c.score}): {c.preview}
                    </div>
                  ))}
              </div>
            </div>
          )}

          {/* TAB 4: Strings */}
          {detailTab === 'strings' && (
            <div className="apple-card rounded-2xl p-5 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2.5">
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
                <div className="relative w-60">
                  <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
                  <input
                    type="text"
                    value={stringQuery}
                    onChange={(e) => setStringQuery(e.target.value)}
                    placeholder="过滤字符串..."
                    className="apple-input w-full pl-8 pr-3 py-1.5 text-[12px]"
                  />
                </div>
              </div>
              <div className="rounded-xl overflow-hidden max-h-[440px] overflow-y-auto" style={{ border: '1px solid var(--border)' }}>
                <table className="w-full text-[12px] text-left font-mono">
                  <tbody>
                    {filteredStrings.slice(0, 250).map((row, idx) => (
                      <tr key={idx} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                        <td className="py-1.5 px-3 w-24" style={{ color: 'var(--text-tertiary)' }}>{row.offset}</td>
                        <td className="py-1.5 px-2 w-20" style={{ color: 'var(--accent)' }}>{row.encoding}</td>
                        <td className="py-1.5 px-3 break-all">{row.value}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* TAB 5: Hex Dump */}
          {detailTab === 'hex' && (
            <div className="apple-card rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between gap-2 text-[12.5px]">
                <span className="font-semibold">
                  十六进制检视器 (0x{(hexPage * 512).toString(16).toUpperCase()} – 0x
                  {Math.min(active.rawBytes.length, (hexPage + 1) * 512).toString(16).toUpperCase()})
                </span>
                <div className="flex items-center gap-2">
                  <button onClick={() => setHexPage((p) => Math.max(0, p - 1))} disabled={hexPage === 0} className="apple-btn-secondary px-3 py-1 disabled:opacity-40">
                    上一页
                  </button>
                  <span className="font-mono">{hexPage + 1} / {totalHexPages}</span>
                  <button onClick={() => setHexPage((p) => Math.min(totalHexPages - 1, p + 1))} disabled={hexPage >= totalHexPages - 1} className="apple-btn-secondary px-3 py-1 disabled:opacity-40">
                    下一页
                  </button>
                </div>
              </div>
              <pre className="p-4 rounded-xl font-mono text-[12px] overflow-x-auto leading-relaxed" style={{ backgroundColor: 'var(--bg-code)' }}>
                {hexLines.join('\n')}
              </pre>
            </div>
          )}
        </>
      )}
      </div>
      <LoadingProgressOverlay
        visible={Boolean(progress)}
        title="正在本地深度分析文件"
        fileName={progress?.fileName}
        fileSize={progress?.fileSize}
        stage={progress?.stage || '处理中...'}
        percent={progress?.percent}
      />
    </div>
  );
}
