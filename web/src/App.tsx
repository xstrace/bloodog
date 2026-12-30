import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowUp,
  Compass,
  Database,
  Download,
  FileSearch,
  FileUp,
  GitCompareArrows,
  LayoutDashboard,
  Lock,
  Moon,
  Network,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
  Sun,
  Terminal,
  Wrench,
} from 'lucide-react';
import type {
  ADSnapshot,
  AppView,
  GraphFocusRequest,
  RiskSeverity,
} from './types/snapshot';
import type { HostTriageSnapshot, WorkspaceModule } from './types/triage';
import { validateSnapshot } from './engine/loader';
import { parseAnyEvidenceFile, validateHostTriage } from './engine/evidenceLoader';
import { ADGraphEngine } from './engine/graphEngine';
import { runSecurityAudit } from './engine/riskRules';
import { downloadHtmlReport } from './engine/reportExport';
import { downloadStandaloneOfflineApp } from './engine/offlineSelfExport';
import {
  analyzeBinaryOrFile,
  analyzeFileWithProgress,
  MAX_BROWSER_FILE_BYTES,
  type AnalysisProgress,
  type ArtifactAnalysisResult,
} from './engine/artifactAnalyzer';
import {
  analyzePcapFileWithProgress,
  isPcapMagicBytes,
  looksLikePcapFileName,
  type PcapAnalysisResult,
} from './engine/pcapAnalyzer';
import demoSnapshotRaw from './engine/demoSnapshot.json';
import demoTriageFleetRaw from './engine/demoTriageFleet.json';
import { TextAnalyzerView } from './components/TextAnalyzerView';
import { FileAnalyzerView } from './components/FileAnalyzerView';
import { PcapAnalyzerView } from './components/PcapAnalyzerView';
import { CollectorGuidePanel } from './components/CollectorGuidePanel';
import { DashboardView } from './components/DashboardView';
import { GlobalExplorerView } from './components/GlobalExplorerView';
import { GraphView } from './components/GraphView';
import { RisksView } from './components/RisksView';
import { AssetsView } from './components/AssetsView';
import { ADDiffView } from './components/ADDiffView';
import { HostTriageView } from './components/HostTriageView';
import { IRToolboxDrawer, type ToolboxTab } from './components/IRToolboxDrawer';
import { LoadingProgressOverlay } from './components/LoadingProgressOverlay';
import { NodeInspector } from './components/NodeInspector';
import { NODE_STYLE_META, type ThemeMode } from './components/uiTheme';

function mergeArtifacts(
  prev: ArtifactAnalysisResult[],
  incoming: ArtifactAnalysisResult[],
): ArtifactAnalysisResult[] {
  const seen = new Set<string>();
  const dedupedIncoming: ArtifactAnalysisResult[] = [];
  for (const item of incoming) {
    const key = `${item.fileName}::${item.hashes.sha256}`;
    if (seen.has(key)) continue;
    seen.add(key);
    dedupedIncoming.push(item);
  }
  return [
    ...dedupedIncoming,
    ...prev.filter((a) => !seen.has(`${a.fileName}::${a.hashes.sha256}`)),
  ];
}

function mergePcapCaptures(
  prev: PcapAnalysisResult[],
  incoming: PcapAnalysisResult[],
): PcapAnalysisResult[] {
  const seen = new Set<string>();
  const dedupedIncoming: PcapAnalysisResult[] = [];
  for (const item of incoming) {
    const key = `${item.fileName}::${item.sha256}`;
    if (seen.has(key)) continue;
    seen.add(key);
    dedupedIncoming.push(item);
  }
  return [
    ...dedupedIncoming,
    ...prev.filter((c) => !seen.has(`${c.fileName}::${c.sha256}`)),
  ];
}

function getInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem('bloodog-theme');
    if (saved === 'dark') return 'dark';
  } catch {
    // Ignore in restricted storage environments
  }
  return 'light';
}

export function App() {
  // Appearance Theme: Apple Light default, toggleable to macOS Dark
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark');
    try {
      window.localStorage.setItem('bloodog-theme', theme);
    } catch {
      // ignore
    }
  }, [theme]);

  const toggleTheme = () => setTheme((t) => (t === 'light' ? 'dark' : 'light'));

  // Primary Left-Sidebar Navigation (Default: 1st item = Text Analysis!)
  const [module, setModule] = useState<WorkspaceModule>('text');

  // Module Data States
  const [artifacts, setArtifacts] = useState<ArtifactAnalysisResult[]>([]);
  const [activeArtifactId, setActiveArtifactId] = useState<string | null>(null);
  const [pcapCaptures, setPcapCaptures] = useState<PcapAnalysisResult[]>([]);
  const [activePcapId, setActivePcapId] = useState<string | null>(null);
  const [hosts, setHosts] = useState<HostTriageSnapshot[]>([]);
  const [adSnapshot, setAdSnapshot] = useState<ADSnapshot | null>(null);
  const [adBaseline, setAdBaseline] = useState<ADSnapshot | null>(null);

  // AD Sub-navigation & Focus State
  const [adView, setAdView] = useState<AppView>('dashboard');
  const [focusRequest, setFocusRequest] = useState<GraphFocusRequest | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [riskSeverityFilter, setRiskSeverityFilter] = useState<RiskSeverity | 'all'>('all');
  const [drawerNodeId, setDrawerNodeId] = useState<string | null>(null);

  // Collector Guide Modal (on-demand download when data is already loaded)
  const [collectorModal, setCollectorModal] = useState<'host' | 'ad' | null>(null);

  // Global Quick Tools Drawer (IOC Cross-Evidence Hunter + Event ID / Port Cheatsheet)
  const [toolboxOpen, setToolboxOpen] = useState(false);
  const [toolboxTab, setToolboxTab] = useState<ToolboxTab>('ioc');
  const [toolboxText, setToolboxText] = useState('');

  // AD Spotlight Search & Feedback Toast
  const [globalQuery, setGlobalQuery] = useState('');
  const [globalSearchOpen, setGlobalSearchOpen] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const [uploadProgress, setUploadProgress] = useState<AnalysisProgress | null>(null);
  const [globalDragging, setGlobalDragging] = useState(false);
  const [showBackToTop, setShowBackToTop] = useState(false);
  const dragDepthRef = useRef(0);
  const globalSearchRef = useRef<HTMLInputElement>(null);
  const adFileInputRef = useRef<HTMLInputElement>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((curr) => (curr === msg ? null : curr)), 2800);
  };

  const engine = useMemo(
    () => (adSnapshot ? new ADGraphEngine(adSnapshot) : null),
    [adSnapshot],
  );
  const audit = useMemo(
    () => (engine ? runSecurityAudit(engine) : null),
    [engine],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (module === 'ad' && adSnapshot) {
          globalSearchRef.current?.focus();
          setGlobalSearchOpen(true);
        } else {
          setToolboxTab('ioc');
          setToolboxOpen(true);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [module, adSnapshot]);

  // Global scroll listener for Back-to-Top pill
  useEffect(() => {
    const onScroll = () => setShowBackToTop(window.scrollY > 360);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const handlePcapUpload = async (files: FileList) => {
    if (!files || files.length === 0) return;
    const newCaps: PcapAnalysisResult[] = [];
    const errors: string[] = [];
    try {
      for (const f of Array.from(files)) {
        try {
          const cap = await analyzePcapFileWithProgress(f, (p) => setUploadProgress(p));
          newCaps.push(cap);
        } catch (err) {
          errors.push(err instanceof Error ? err.message : `${f.name} 解析失败`);
        }
      }
      if (newCaps.length > 0) {
        setPcapCaptures((prev) => mergePcapCaptures(prev, newCaps));
        setActivePcapId(newCaps[0].id);
        setModule('pcap');
        showToast(`已完成 ${newCaps.length} 个流量包的流向与 NDR 分析`);
      }
      if (errors.length > 0) showToast(errors[0]);
    } finally {
      setUploadProgress(null);
    }
  };

  // Global full-window Drag & Drop (single source of truth across all modules so drops never fire twice!)
  const handleGlobalFileDrop = async (files: FileList) => {
    if (!files || files.length === 0) return;
    setCollectorModal(null);
    if (module === 'pcap') {
      await handlePcapUpload(files);
      return;
    }
    // Auto-route .pcap / .pcapng / .cap dropped from any module straight into Traffic Flow Analyzer!
    const allPcap = Array.from(files).every((f) => looksLikePcapFileName(f.name));
    if (allPcap) {
      await handlePcapUpload(files);
      return;
    }
    if (module === 'file') {
      const newFiles: ArtifactAnalysisResult[] = [];
      const errors: string[] = [];
      try {
        for (const f of Array.from(files)) {
          if (f.size > MAX_BROWSER_FILE_BYTES) {
            errors.push(`「${f.name}」超过浏览器 80 MB 分析上限`);
            continue;
          }
          try {
            const art = await analyzeFileWithProgress(f, (p) => setUploadProgress(p));
            newFiles.push(art);
          } catch (err) {
            errors.push(err instanceof Error ? err.message : `${f.name} 解析失败`);
          }
        }
        if (newFiles.length > 0) {
          setArtifacts((prev) => mergeArtifacts(prev, newFiles));
          setActiveArtifactId(newFiles[0].id);
          showToast(`已完成 ${newFiles.length} 个文件的深度分析`);
        }
        if (errors.length > 0) showToast(errors[0]);
      } finally {
        setUploadProgress(null);
      }
      return;
    }
    await handleEvidenceUpload(files, module === 'host' ? 'host' : module === 'ad' ? 'ad' : undefined);
  };

  const globalDropHandlerRef = useRef(handleGlobalFileDrop);
  globalDropHandlerRef.current = handleGlobalFileDrop;

  useEffect(() => {
    const hasFiles = (e: DragEvent) =>
      Boolean(e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files'));

    const onDragEnter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      dragDepthRef.current += 1;
      setGlobalDragging(true);
    };
    const onDragOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
    };
    const onDragLeave = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
      if (dragDepthRef.current === 0) setGlobalDragging(false);
    };
    const onDrop = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      dragDepthRef.current = 0;
      setGlobalDragging(false);
      if (e.dataTransfer?.files?.length) {
        globalDropHandlerRef.current(e.dataTransfer.files);
      }
    };

    window.addEventListener('dragenter', onDragEnter);
    window.addEventListener('dragover', onDragOver);
    window.addEventListener('dragleave', onDragLeave);
    window.addEventListener('drop', onDrop);
    return () => {
      window.removeEventListener('dragenter', onDragEnter);
      window.removeEventListener('dragover', onDragOver);
      window.removeEventListener('dragleave', onDragLeave);
      window.removeEventListener('drop', onDrop);
    };
  }, []);

  const globalResults = useMemo(() => {
    if (!engine || !globalQuery.trim()) return [];
    return engine.searchNodes(globalQuery, 10);
  }, [engine, globalQuery]);

  const handleEvidenceUpload = async (files: FileList, preferredTarget?: 'host' | 'ad') => {
    let loadedAd = 0;
    const newHosts: HostTriageSnapshot[] = [];
    const newPcaps: PcapAnalysisResult[] = [];
    const newFiles: ArtifactAnalysisResult[] = [];
    const errors: string[] = [];

    try {
      for (const file of Array.from(files)) {
        if (file.size > MAX_BROWSER_FILE_BYTES) {
          const mb = (file.size / (1024 * 1024)).toFixed(1);
          errors.push(`「${file.name}」(${mb} MB) 超过浏览器 80 MB 分析上限，已跳过`);
          continue;
        }
        setUploadProgress({
          fileName: file.name,
          fileSize: file.size,
          stage: '正在本地解压并校验证据格式...',
          percent: 30,
        });
        await new Promise((r) => setTimeout(r, 20));

        let handled = false;
        const lower = file.name.toLowerCase();
        // Sniff PCAP/PCAPNG by extension or first 4 magic bytes
        const headBuf = new Uint8Array(await file.slice(0, 8).arrayBuffer());
        if (looksLikePcapFileName(file.name) || isPcapMagicBytes(headBuf)) {
          try {
            const cap = await analyzePcapFileWithProgress(file, (p) => setUploadProgress(p));
            newPcaps.push(cap);
            handled = true;
          } catch {
            // Fall through if not actually PCAP
          }
        }
        if (!handled && (lower.endsWith('.json') || lower.endsWith('.gz') || lower.endsWith('.zip'))) {
          try {
            const res = await parseAnyEvidenceFile(file);
            if (res.kind === 'ad') {
              setAdSnapshot(res.snapshot);
              loadedAd++;
            } else {
              newHosts.push(...res.snapshots);
            }
            handled = true;
          } catch {
            // Fall back to universal file analyzer
          }
        }
        if (!handled) {
          try {
            const art = await analyzeFileWithProgress(file, (p) => setUploadProgress(p));
            newFiles.push(art);
          } catch (err) {
            errors.push(err instanceof Error ? err.message : `${file.name} 解析失败`);
          }
        }
      }

      if (newHosts.length > 0) {
        setHosts((prev) => {
          const map = new Map(prev.map((h) => [h.id, h]));
          newHosts.forEach((h) => map.set(h.id, h));
          return Array.from(map.values());
        });
      }
      if (newPcaps.length > 0) {
        setPcapCaptures((prev) => mergePcapCaptures(prev, newPcaps));
        setActivePcapId(newPcaps[0].id);
      }
      if (newFiles.length > 0) {
        setArtifacts((prev) => mergeArtifacts(prev, newFiles));
        setActiveArtifactId(newFiles[0].id);
      }

      if (loadedAd > 0) {
        setModule('ad');
        setAdView('dashboard');
        setDrawerNodeId(null);
        setCollectorModal(null);
        showToast('已导入 AD 域安全快照');
      } else if (newPcaps.length > 0) {
        setModule('pcap');
        setCollectorModal(null);
        showToast(`已导入 ${newPcaps.length} 个 PCAP 流量包并完成流向分析`);
      } else if (newHosts.length > 0) {
        setModule('host');
        setCollectorModal(null);
        showToast(`已导入 ${newHosts.length} 台主机取证快照`);
      } else if (newFiles.length > 0) {
        setModule('file');
        showToast(
          preferredTarget
            ? `未识别为标准采集包，已自动转入「文件分析」完成深度解析`
            : `已完成 ${newFiles.length} 个文件的深度分析`,
        );
      }
      if (errors.length > 0) {
        showToast(errors[0]);
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : '文件解析失败');
    } finally {
      setUploadProgress(null);
    }
  };

  const handleUploadAdBaseline = async (file: File) => {
    try {
      const res = await parseAnyEvidenceFile(file);
      if (res.kind !== 'ad') {
        showToast('请上传 AD 域快照 (.json/.json.gz) 作为对比基线');
        return;
      }
      setAdBaseline(res.snapshot);
      showToast(`已加载历史基线：${res.snapshot.metadata.domain}`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : '基线快照解析失败');
    }
  };

  const handleLoadAdDemo = () => {
    setAdSnapshot(validateSnapshot(demoSnapshotRaw));
    setModule('ad');
    setAdView('dashboard');
    setCollectorModal(null);
    showToast('已加载模拟企业域 CORP.LOCAL 演练数据');
  };

  const handleLoadHostDemo = () => {
    const fleet = (demoTriageFleetRaw as any[]).map((h, i) =>
      validateHostTriage(h, `demo_host_${i}`),
    );
    setHosts(fleet);
    setModule('host');
    setCollectorModal(null);
    showToast('已加载 3 台主机入侵演练包');
  };

  const handleFocusGraph = (req: GraphFocusRequest) => {
    setDrawerNodeId(null);
    setFocusRequest(req);
    setModule('ad');
    setAdView('graph');
  };

  const handleSelectFinding = (findingId: string) => {
    setSelectedFindingId(findingId);
    setRiskSeverityFilter('all');
    setDrawerNodeId(null);
    setModule('ad');
    setAdView('risks');
  };

  const handleSelectSeverityFilter = (sev: RiskSeverity) => {
    setRiskSeverityFilter(sev);
    setSelectedFindingId(null);
    setDrawerNodeId(null);
    setModule('ad');
    setAdView('risks');
  };

  const openDecoderWith = (text: string) => {
    setToolboxTab('decoder');
    setToolboxText(text);
    setToolboxOpen(true);
  };

  const openIocHunterWith = (ioc: string) => {
    setToolboxTab('ioc');
    setToolboxText(ioc);
    setToolboxOpen(true);
  };

  const adCritHigh = audit
    ? audit.posture.countsBySeverity.critical + audit.posture.countsBySeverity.high
    : 0;

  const navItems: Array<{
    id: WorkspaceModule;
    label: string;
    subtitle: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: string | number;
    badgeTone?: 'accent' | 'green' | 'purple';
  }> = [
    {
      id: 'text',
      label: '文本分析',
      subtitle: '混淆命令 · 邮件头 · JWT',
      icon: Terminal,
    },
    {
      id: 'file',
      label: '文件分析',
      subtitle: 'EML · Office · PDF · 二进制',
      icon: FileSearch,
      badge: artifacts.length > 0 ? artifacts.length : undefined,
      badgeTone: 'purple',
    },
    {
      id: 'pcap',
      label: '流量分析',
      subtitle: 'PCAP · 流向图 · NDR',
      icon: Activity,
      badge: pcapCaptures.length > 0 ? pcapCaptures.length : undefined,
      badgeTone: 'accent',
    },
    {
      id: 'host',
      label: '主机取证',
      subtitle: 'Linux · Win · macOS 多机',
      icon: Server,
      badge: hosts.length > 0 ? hosts.length : undefined,
      badgeTone: 'green',
    },
    {
      id: 'ad',
      label: 'AD 域安全',
      subtitle: adSnapshot ? adSnapshot.metadata.domain : '权限路径 · ACL · 基线 Diff',
      icon: Network,
      badge: adSnapshot ? (adCritHigh > 0 ? adCritHigh : '已载') : undefined,
      badgeTone: 'accent',
    },
  ];

  return (
    <div
      className="min-h-screen flex"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      {/* Fixed macOS Sequoia Left Sidebar Navigation */}
      <aside
        className="w-[228px] shrink-0 h-screen sticky top-0 flex flex-col justify-between select-none z-30"
        style={{
          backgroundColor: 'var(--bg-surface-alt)',
          borderRight: '1px solid var(--border)',
        }}
      >
        {/* Top Brand + Primary Nav */}
        <div className="p-3.5 space-y-5 overflow-y-auto">
          {/* Minimal Apple Brand Header */}
          <div className="px-2 pt-1 flex items-center gap-2.5">
            <div
              className="w-8 h-8 rounded-[9px] flex items-center justify-center shadow-sm shrink-0"
              style={{ background: 'linear-gradient(145deg, #007AFF 0%, #5856D6 100%)' }}
            >
              <Network className="w-4 h-4 text-white" />
            </div>
            <div className="min-w-0">
              <div
                className="text-[14.5px] font-semibold leading-tight tracking-tight"
                style={{ color: 'var(--text-primary)' }}
              >
                BloodDog
              </div>
              <div className="text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                离线安全分析工作台
              </div>
            </div>
          </div>

          {/* Primary Module List (Exact Requested Order) */}
          <nav className="space-y-1">
            <div
              className="px-2.5 pb-1 text-[10.5px] font-semibold uppercase tracking-wider"
              style={{ color: 'var(--text-tertiary)' }}
            >
              分析模块
            </div>
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = module === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setModule(item.id);
                    setDrawerNodeId(null);
                  }}
                  className="w-full px-2.5 py-2 rounded-[10px] text-left flex items-center gap-2.5 transition cursor-pointer"
                  style={
                    active
                      ? {
                          backgroundColor: 'var(--accent)',
                          color: '#ffffff',
                          boxShadow: '0 2px 8px rgba(0, 122, 255, 0.25)',
                        }
                      : {
                          color: 'var(--text-primary)',
                        }
                  }
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <div className="text-[13px] font-semibold leading-tight">{item.label}</div>
                    <div
                      className="text-[10.5px] truncate mt-0.5"
                      style={{ color: active ? 'rgba(255,255,255,0.82)' : 'var(--text-tertiary)' }}
                    >
                      {item.subtitle}
                    </div>
                  </div>
                  {item.badge !== undefined && (
                    <span
                      className="px-1.5 py-0.2 rounded-full font-mono text-[10px] font-bold shrink-0"
                      style={
                        active
                          ? { backgroundColor: 'rgba(255,255,255,0.22)', color: '#ffffff' }
                          : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                      }
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Indented AD Sub-Views when AD is active & loaded */}
          {module === 'ad' && adSnapshot && (
            <div
              className="space-y-0.5 pt-2"
              style={{ borderTop: '1px solid var(--border-subtle)' }}
            >
              <div
                className="px-2.5 pb-1 text-[10.5px] font-semibold uppercase tracking-wider"
                style={{ color: 'var(--text-tertiary)' }}
              >
                AD 域视图
              </div>
              {[
                { id: 'dashboard', label: '态势总览', icon: LayoutDashboard },
                { id: 'global', label: '全局纵览', icon: Compass },
                { id: 'graph', label: '关系图谱', icon: Network },
                {
                  id: 'risks',
                  label: '安全风险',
                  icon: ShieldAlert,
                  badge: adCritHigh > 0 ? adCritHigh : undefined,
                },
                { id: 'assets', label: '身份资产', icon: Database },
                { id: 'diff', label: '快照对比 Diff', icon: GitCompareArrows },
              ].map((sub) => {
                const SIcon = sub.icon;
                const active = adView === sub.id;
                return (
                  <button
                    key={sub.id}
                    onClick={() => {
                      setAdView(sub.id as AppView);
                      setDrawerNodeId(null);
                    }}
                    className="w-full px-2.5 py-1.5 rounded-lg text-[12.5px] flex items-center gap-2 transition cursor-pointer hover:bg-[var(--bg-hover)]"
                    style={
                      active
                        ? { backgroundColor: 'var(--accent-soft)', color: 'var(--accent)', fontWeight: 600 }
                        : { color: 'var(--text-secondary)', fontWeight: 500 }
                    }
                  >
                    <SIcon className="w-3.5 h-3.5 shrink-0" />
                    <span className="flex-1 text-left">{sub.label}</span>
                    {sub.badge !== undefined && (
                      <span
                        className="px-1.5 rounded-full font-mono text-[10px] font-semibold"
                        style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                      >
                        {sub.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Bottom Sidebar Utilities */}
        <div
          className="p-3 space-y-1.5"
          style={{ borderTop: '1px solid var(--border)' }}
        >
          <button
            onClick={() => {
              setToolboxTab('cheatsheet');
              setToolboxOpen(true);
            }}
            className="w-full px-2.5 py-1.5 rounded-lg text-[12px] font-medium flex items-center gap-2 transition cursor-pointer hover:bg-[var(--bg-hover)]"
            style={{ color: 'var(--text-secondary)' }}
          >
            <Wrench className="w-3.5 h-3.5" style={{ color: 'var(--orange-solid)' }} />
            <span>速查手册与全局反查</span>
          </button>

          <button
            onClick={() => {
              const res = downloadStandaloneOfflineApp('bloodog.html');
              if (res.ok) {
                const mb = ((res.sizeBytes || 0) / (1024 * 1024)).toFixed(2);
                showToast(`已导出纯净离线版 bloodog.html (${mb} MB)，断网双击即可本地使用（不含当前分析数据）`);
              } else {
                showToast(res.reason || '无法导出离线单文件版');
              }
            }}
            title="将当前完整工具保存为独立 HTML，断网双击即可本地使用（不含任何已上传的隐私数据）"
            className="w-full px-2.5 py-1.5 rounded-lg text-[12px] font-medium flex items-center gap-2 transition cursor-pointer hover:bg-[var(--bg-hover)]"
            style={{ color: 'var(--text-secondary)' }}
          >
            <Download className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
            <span>下载离线单文件版 (.html)</span>
          </button>

          <button
            onClick={toggleTheme}
            aria-label="切换浅色/深色主题"
            className="w-full px-2.5 py-1.5 rounded-lg text-[12px] font-medium flex items-center justify-between transition cursor-pointer hover:bg-[var(--bg-hover)]"
            style={{ color: 'var(--text-secondary)' }}
          >
            <span className="inline-flex items-center gap-2">
              {theme === 'light' ? (
                <Moon className="w-3.5 h-3.5" style={{ color: 'var(--indigo)' }} />
              ) : (
                <Sun className="w-3.5 h-3.5" style={{ color: 'var(--orange-solid)' }} />
              )}
              <span>{theme === 'light' ? '切换深色外观' : '切换浅色外观'}</span>
            </span>
          </button>

          <div
            className="px-2.5 pt-1.5 flex items-center gap-1.5 text-[10.5px]"
            style={{ color: 'var(--text-tertiary)' }}
          >
            <Lock className="w-3 h-3" style={{ color: 'var(--green)' }} />
            <span>100% 本地运行 · 零外发</span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Contextual Slim Top Bar ONLY for AD when snapshot is loaded */}
        {module === 'ad' && adSnapshot && engine && audit && (
          <header className="h-[52px] sticky top-0 z-20 apple-glass-bar px-5 flex items-center gap-3">
            <div className="flex items-center gap-2 min-w-0">
              <span className="text-[13.5px] font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                {adSnapshot.metadata.domain}
              </span>
              <span
                className="text-[11px] font-mono px-2 py-0.5 rounded-full hidden sm:inline"
                style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
              >
                {adSnapshot.nodes.length} 对象 · {adSnapshot.edges.length} 边
              </span>
            </div>

            {/* AD Quick Spotlight Search */}
            <div className="relative ml-auto w-56 xl:w-72">
              <Search
                className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2"
                style={{ color: 'var(--text-tertiary)' }}
              />
              <input
                ref={globalSearchRef}
                type="text"
                value={globalQuery}
                onFocus={() => setGlobalSearchOpen(true)}
                onBlur={() => setTimeout(() => setGlobalSearchOpen(false), 180)}
                onChange={(e) => {
                  setGlobalQuery(e.target.value);
                  setGlobalSearchOpen(true);
                }}
                placeholder="检索 AD 用户/组/主机... (⌘K)"
                className="apple-input w-full pl-8 pr-3 py-1.5 text-[12px]"
              />
              {globalSearchOpen && globalResults.length > 0 && (
                <div
                  className="absolute right-0 left-0 top-full mt-1.5 z-50 rounded-2xl max-h-72 overflow-y-auto py-1"
                  style={{
                    backgroundColor: 'var(--bg-surface)',
                    border: '1px solid var(--border-strong)',
                    boxShadow: 'var(--shadow-elevated)',
                  }}
                >
                  {globalResults.map((n) => (
                    <button
                      key={n.id}
                      onMouseDown={() => {
                        setGlobalQuery('');
                        setGlobalSearchOpen(false);
                        handleFocusGraph({ mode: 'node', nodeId: n.id });
                      }}
                      className="w-full px-3.5 py-2 text-left hover:bg-[var(--bg-hover)] flex items-center justify-between gap-2 text-[12px] cursor-pointer"
                    >
                      <span className="truncate font-medium">{n.name}</span>
                      <span
                        className="text-[10px] px-2 py-0.5 rounded-full font-medium shrink-0"
                        style={{
                          backgroundColor: NODE_STYLE_META[n.type].softVar,
                          color: NODE_STYLE_META[n.type].textVar,
                        }}
                      >
                        {n.type}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            <button
              onClick={() => setCollectorModal('ad')}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12px] shrink-0"
            >
              <Download className="w-3.5 h-3.5" style={{ color: 'var(--green)' }} />
              采集脚本
            </button>

            <button
              onClick={() => downloadHtmlReport(adSnapshot, engine, audit)}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12px] shrink-0"
            >
              <Download className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
              导出报告
            </button>

            <input
              ref={adFileInputRef}
              type="file"
              accept=".json,.gz,.json.gz"
              className="hidden"
              onChange={(e) => {
                if (e.target.files?.length) handleEvidenceUpload(e.target.files, 'ad');
                e.target.value = '';
              }}
            />
            <button
              onClick={() => adFileInputRef.current?.click()}
              className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px] shrink-0"
            >
              <FileUp className="w-3.5 h-3.5" />
              更换快照
            </button>
          </header>
        )}

        {/* Active Module Workspace */}
        <main className="flex-1 min-h-0">
          {/* MODULE 1 (DEFAULT): Deep Text & Command Analysis */}
          {module === 'text' && <TextAnalyzerView onHuntIoc={openIocHunterWith} />}

          {/* MODULE 2: Deep Universal File Analysis */}
          {module === 'file' && (
            <FileAnalyzerView
              artifacts={artifacts}
              activeId={activeArtifactId}
              onSelectArtifact={setActiveArtifactId}
              onAddArtifacts={(items) => {
                setArtifacts((prev) => mergeArtifacts(prev, items));
                if (items[0]) setActiveArtifactId(items[0].id);
              }}
              onRemoveArtifact={(id) => {
                setArtifacts((prev) => {
                  const next = prev.filter((a) => a.id !== id);
                  if (activeArtifactId === id) setActiveArtifactId(next[0]?.id || null);
                  return next;
                });
              }}
              onHuntIoc={openIocHunterWith}
            />
          )}

          {/* MODULE 3: Visual PCAP / PCAPNG Traffic Flow Analyzer */}
          {module === 'pcap' && (
            <PcapAnalyzerView
              captures={pcapCaptures}
              activeId={activePcapId}
              theme={theme}
              onSelectCapture={setActivePcapId}
              onUploadFiles={handlePcapUpload}
              onAddCapture={(cap) => {
                setPcapCaptures((prev) => mergePcapCaptures(prev, [cap]));
                setActivePcapId(cap.id);
              }}
              onRemoveCapture={(id) => {
                setPcapCaptures((prev) => {
                  const next = prev.filter((c) => c.id !== id);
                  if (activePcapId === id) setActivePcapId(next[0]?.id || null);
                  return next;
                });
              }}
              onInspectCarvedFile={(name, bytes) => {
                const art = analyzeBinaryOrFile(name, bytes, 'file');
                setArtifacts((prev) => mergeArtifacts(prev, [art]));
                setActiveArtifactId(art.id);
                setModule('file');
                showToast(`已将流量还原文件「${name}」送入文件分析深度解剖`);
              }}
              onHuntIoc={openIocHunterWith}
            />
          )}

          {/* MODULE 4: Host & Multi-Host Triage */}
          {module === 'host' &&
            (hosts.length === 0 ? (
              <CollectorGuidePanel
                mode="host"
                onUploadFiles={(files) => handleEvidenceUpload(files, 'host')}
                onLoadDemo={handleLoadHostDemo}
              />
            ) : (
              <HostTriageView
                hosts={hosts}
                theme={theme}
                onAddHostFiles={(files) => handleEvidenceUpload(files, 'host')}
                onRemoveHost={(hid) => setHosts((prev) => prev.filter((h) => h.id !== hid))}
                onOpenCollectorGuide={() => setCollectorModal('host')}
                onOpenDecoder={openDecoderWith}
                onHuntIoc={openIocHunterWith}
              />
            ))}

          {/* MODULE 4: AD Domain Security */}
          {module === 'ad' &&
            (!adSnapshot || !engine || !audit ? (
              <CollectorGuidePanel
                mode="ad"
                onUploadFiles={(files) => handleEvidenceUpload(files, 'ad')}
                onLoadDemo={handleLoadAdDemo}
              />
            ) : (
              <>
                {adView === 'dashboard' && (
                  <DashboardView
                    snapshot={adSnapshot}
                    engine={engine}
                    audit={audit}
                    onNavigate={setAdView}
                    onFocusGraph={handleFocusGraph}
                    onSelectFinding={handleSelectFinding}
                    onSelectSeverityFilter={handleSelectSeverityFilter}
                  />
                )}
                {adView === 'global' && (
                  <GlobalExplorerView
                    engine={engine}
                    nodeRiskMap={audit.nodeRiskMap}
                    theme={theme}
                    onFocusGraph={handleFocusGraph}
                  />
                )}
                {adView === 'graph' && (
                  <GraphView
                    engine={engine}
                    nodeRiskMap={audit.nodeRiskMap}
                    theme={theme}
                    focusRequest={focusRequest}
                    onFocusHandled={() => setFocusRequest(null)}
                  />
                )}
                {adView === 'risks' && (
                  <RisksView
                    findings={audit.findings}
                    engine={engine}
                    initialFindingId={selectedFindingId}
                    initialSeverity={riskSeverityFilter}
                    onFocusGraph={handleFocusGraph}
                    onInspectNode={(nid) => setDrawerNodeId(nid)}
                  />
                )}
                {adView === 'assets' && (
                  <AssetsView
                    nodes={adSnapshot.nodes}
                    engine={engine}
                    nodeRiskMap={audit.nodeRiskMap}
                    collectedAt={adSnapshot.metadata.collectedAt}
                    onInspectNode={(nid) => setDrawerNodeId(nid)}
                    onFocusGraph={handleFocusGraph}
                  />
                )}
                {adView === 'diff' && (
                  <ADDiffView
                    currentSnapshot={adSnapshot}
                    baselineSnapshot={adBaseline}
                    onSetBaseline={setAdBaseline}
                    onUploadBaseline={handleUploadAdBaseline}
                    onFocusGraph={handleFocusGraph}
                  />
                )}
              </>
            ))}
        </main>
      </div>

      {/* On-Demand Collector Script Download Sheet (when data is already loaded) */}
      {collectorModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-[4px]"
          style={{ backgroundColor: 'rgba(0, 0, 0, 0.3)' }}
          onClick={() => setCollectorModal(null)}
        >
          <div className="w-full max-w-3xl" onClick={(e) => e.stopPropagation()}>
            <CollectorGuidePanel
              mode={collectorModal}
              compact
              onClose={() => setCollectorModal(null)}
            />
          </div>
        </div>
      )}

      {/* Global Slide-over Inspector for AD Risks / Assets */}
      {module === 'ad' &&
        drawerNodeId &&
        adView !== 'graph' &&
        adView !== 'global' &&
        engine &&
        audit && (
          <NodeInspector
            engine={engine}
            nodeRiskMap={audit.nodeRiskMap}
            selectedNodeId={drawerNodeId}
            selectedEdgeId={null}
            onClose={() => setDrawerNodeId(null)}
            onSelectNode={(nid) => setDrawerNodeId(nid)}
            onFocusGraph={handleFocusGraph}
          />
        )}

      {/* Global Offline Quick Tools & Cross-Evidence IOC Hunter Drawer */}
      <IRToolboxDrawer
        open={toolboxOpen}
        initialTab={toolboxTab}
        initialText={toolboxText}
        adSnapshot={adSnapshot}
        hosts={hosts}
        onClose={() => setToolboxOpen(false)}
      />

      <LoadingProgressOverlay
        visible={Boolean(uploadProgress)}
        title="正在本地读取与解析证据包"
        fileName={uploadProgress?.fileName}
        fileSize={uploadProgress?.fileSize}
        stage={uploadProgress?.stage || '处理中...'}
        percent={uploadProgress?.percent}
      />

      {/* Global Full-Window Drag-and-Drop Overlay (drop anywhere without scrolling to top!) */}
      {globalDragging && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-6 pointer-events-none backdrop-blur-[6px]"
          style={{ backgroundColor: 'rgba(0, 122, 255, 0.08)' }}
        >
          <div
            className="apple-card rounded-3xl px-12 py-10 text-center space-y-3 max-w-md"
            style={{
              border: '2px dashed var(--accent)',
              boxShadow: '0 24px 64px rgba(0,0,0,0.18)',
            }}
          >
            <div
              className="w-16 h-16 mx-auto rounded-2xl flex items-center justify-center"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              <FileUp className="w-8 h-8" />
            </div>
            <div className="text-[18px] font-bold" style={{ color: 'var(--text-primary)' }}>
              松开鼠标，立即离线本地分析
            </div>
            <div className="text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
              {module === 'file'
                ? '将作为待分析样本导入「文件分析」（支持二进制 / 邮件 / Office / PDF / ZIP / LNK；.pcap 自动转入流量分析）'
                : module === 'pcap'
                  ? '将作为网络数据包导入「流量分析」（支持 .pcap / .pcapng / .cap / .pcap.gz）'
                  : '自动识别流量包 (.pcap/.pcapng) · 主机取证包 (.zip) · AD 快照 (.json.gz) · 或任意可疑样本'}
            </div>
          </div>
        </div>
      )}

      {/* Floating Back-to-Top Button */}
      {showBackToTop && (
        <button
          onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
          aria-label="回到顶部"
          className="fixed bottom-5 right-5 z-30 apple-glass-bar inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full text-[12px] font-semibold cursor-pointer transition hover:scale-105"
          style={{
            color: 'var(--text-primary)',
            border: '1px solid var(--border-strong)',
            boxShadow: '0 8px 24px rgba(0,0,0,0.12)',
          }}
        >
          <ArrowUp className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
          回到顶部
        </button>
      )}

      {/* Apple Floating Toast Feedback */}
      {toast && (
        <div
          className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-full apple-glass text-[12.5px] font-medium flex items-center gap-2"
          style={{
            color: 'var(--text-primary)',
            boxShadow: 'var(--shadow-elevated)',
          }}
        >
          <Sparkles className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
          {toast}
        </div>
      )}
    </div>
  );
}

export default App;
