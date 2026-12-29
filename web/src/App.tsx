import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Compass,
  Database,
  Download,
  FileSearch,
  FileUp,
  GitCompareArrows,
  LayoutDashboard,
  Moon,
  Network,
  Pin,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
  Sun,
  Wrench,
} from 'lucide-react';
import type {
  ADSnapshot,
  AppView,
  GraphFocusRequest,
  RiskFinding,
  RiskSeverity,
} from './types/snapshot';
import type {
  HostSeverity,
  HostTriageSnapshot,
  MitreTactic,
  StoryboardItem,
  WorkspaceModule,
} from './types/triage';
import { validateSnapshot } from './engine/loader';
import { parseAnyEvidenceFile, validateHostTriage } from './engine/evidenceLoader';
import { ADGraphEngine } from './engine/graphEngine';
import { runSecurityAudit } from './engine/riskRules';
import { downloadHtmlReport } from './engine/reportExport';
import { analyzeHostFleet } from './engine/hostRules';
import demoSnapshotRaw from './engine/demoSnapshot.json';
import demoTriageFleetRaw from './engine/demoTriageFleet.json';
import { UploadLanding } from './components/UploadLanding';
import { DashboardView } from './components/DashboardView';
import { GlobalExplorerView } from './components/GlobalExplorerView';
import { GraphView } from './components/GraphView';
import { RisksView } from './components/RisksView';
import { AssetsView } from './components/AssetsView';
import { ADDiffView } from './components/ADDiffView';
import { HostTriageView } from './components/HostTriageView';
import { ArtifactAnalyzerView } from './components/ArtifactAnalyzerView';
import { StoryboardView } from './components/StoryboardView';
import { IRToolboxDrawer, type ToolboxTab } from './components/IRToolboxDrawer';
import { NodeInspector } from './components/NodeInspector';
import { NODE_STYLE_META, type ThemeMode } from './components/uiTheme';
import {
  analyzeBinaryOrFile,
  type ArtifactAnalysisResult,
} from './engine/artifactAnalyzer';

function getInitialTheme(): ThemeMode {
  try {
    const saved = window.localStorage.getItem('bloodog-theme');
    if (saved === 'dark') return 'dark';
  } catch {
    // Ignore storage errors in sandboxed/private mode
  }
  return 'light';
}

export function App() {
  // Appearance Theme (Default: Apple Crisp Light Mode, toggleable to macOS Dark Mode)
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

  // Multi-module Evidence State
  const [adSnapshot, setAdSnapshot] = useState<ADSnapshot | null>(null);
  const [adBaseline, setAdBaseline] = useState<ADSnapshot | null>(null);
  const [hosts, setHosts] = useState<HostTriageSnapshot[]>([]);
  const [artifacts, setArtifacts] = useState<ArtifactAnalysisResult[]>([]);
  const [activeArtifactId, setActiveArtifactId] = useState<string | null>(null);
  const [enteredWorkspace, setEnteredWorkspace] = useState(false);
  const [storyboard, setStoryboard] = useState<StoryboardItem[]>([]);

  // Active Navigation State
  const [module, setModule] = useState<WorkspaceModule>('ad');
  const [adView, setAdView] = useState<AppView>('dashboard');
  const [loading, setLoading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  // AD Sub-state
  const [focusRequest, setFocusRequest] = useState<GraphFocusRequest | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [riskSeverityFilter, setRiskSeverityFilter] = useState<RiskSeverity | 'all'>('all');
  const [drawerNodeId, setDrawerNodeId] = useState<string | null>(null);

  // Toolbox Drawer State
  const [toolboxOpen, setToolboxOpen] = useState(false);
  const [toolboxTab, setToolboxTab] = useState<ToolboxTab>('decoder');
  const [toolboxText, setToolboxText] = useState('');

  // Global AD Search
  const [globalQuery, setGlobalQuery] = useState('');
  const [globalSearchOpen, setGlobalSearchOpen] = useState(false);
  const globalSearchRef = useRef<HTMLInputElement>(null);
  const hiddenFileInputRef = useRef<HTMLInputElement>(null);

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

  const globalResults = useMemo(() => {
    if (!engine || !globalQuery.trim()) return [];
    return engine.searchNodes(globalQuery, 10);
  }, [engine, globalQuery]);

  const handleFilesSelected = async (files: FileList) => {
    setLoading(true);
    setUploadError(null);
    let loadedAdCount = 0;
    const newHosts: HostTriageSnapshot[] = [];
    const newArtifacts: ArtifactAnalysisResult[] = [];

    try {
      for (const file of Array.from(files)) {
        const lower = file.name.toLowerCase();
        const maybeEvidence =
          lower.endsWith('.json') || lower.endsWith('.gz') || lower.endsWith('.zip');
        let handledAsEvidence = false;

        if (maybeEvidence) {
          try {
            const res = await parseAnyEvidenceFile(file);
            if (res.kind === 'ad') {
              setAdSnapshot(res.snapshot);
              loadedAdCount++;
            } else {
              newHosts.push(...res.snapshots);
            }
            handledAsEvidence = true;
          } catch {
            // Not an AD or Host Triage package — fall through to Universal File Analyzer!
          }
        }

        if (!handledAsEvidence) {
          const buf = await file.arrayBuffer();
          newArtifacts.push(analyzeBinaryOrFile(file.name, new Uint8Array(buf), 'file'));
        }
      }

      if (newHosts.length > 0) {
        setHosts((prev) => {
          const map = new Map(prev.map((h) => [h.id, h]));
          newHosts.forEach((h) => map.set(h.id, h));
          return Array.from(map.values());
        });
      }

      if (newArtifacts.length > 0) {
        setArtifacts((prev) => [...newArtifacts, ...prev]);
        setActiveArtifactId(newArtifacts[0].id);
      }

      if (newArtifacts.length > 0 && loadedAdCount === 0 && newHosts.length === 0) {
        setModule('artifact');
        setEnteredWorkspace(true);
        showToast(`已在本地完成 ${newArtifacts.length} 个文件的静态分析`);
      } else if (newHosts.length > 0 && loadedAdCount === 0) {
        setModule('host');
        showToast(`已导入 ${newHosts.length} 台主机取证快照`);
      } else if (loadedAdCount > 0 && newHosts.length === 0) {
        setModule('ad');
        setAdView('dashboard');
        setDrawerNodeId(null);
        showToast('已导入 AD 域安全快照');
      } else if (loadedAdCount > 0 || newHosts.length > 0) {
        setModule('host');
        showToast(`已联合导入多源证据`);
      }
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : '证据文件解析失败');
    } finally {
      setLoading(false);
    }
  };

  const handleUploadAdBaseline = async (file: File) => {
    try {
      const res = await parseAnyEvidenceFile(file);
      if (res.kind !== 'ad') {
        showToast('请上传 AD 域快照文件 (.json/.json.gz) 作为对比基线');
        return;
      }
      setAdBaseline(res.snapshot);
      showToast(`已加载历史基线：${res.snapshot.metadata.domain}`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : '基线快照解析失败');
    }
  };

  const loadAdDemoData = () => {
    const parsed = validateSnapshot(demoSnapshotRaw);
    setAdSnapshot(parsed);
    return parsed;
  };

  const loadHostDemoData = () => {
    const fleet = (demoTriageFleetRaw as any[]).map((h, i) =>
      validateHostTriage(h, `demo_host_${i}`),
    );
    setHosts(fleet);
    return fleet;
  };

  const handleLoadFullDemo = () => {
    setUploadError(null);
    loadAdDemoData();
    loadHostDemoData();
    setModule('host');
    showToast('已加载全场景联合演练：AD 域 CORP.LOCAL + 3 台内网主机');
  };

  const handleLoadAdDemo = () => {
    setUploadError(null);
    loadAdDemoData();
    setModule('ad');
    setAdView('dashboard');
  };

  const handleLoadHostDemo = () => {
    setUploadError(null);
    loadHostDemoData();
    setModule('host');
  };

  const pinToStoryboard = (
    item: Omit<StoryboardItem, 'id' | 'pinnedAt' | 'note'> & { note?: string },
  ) => {
    const next: StoryboardItem = {
      id: `sb_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
      pinnedAt: new Date().toISOString(),
      note: item.note || '',
      ...item,
    };
    setStoryboard((prev) => [...prev, next]);
    showToast('已钉入「案情故事板」');
  };

  const handlePinAdFinding = (finding: RiskFinding) => {
    pinToStoryboard({
      eventTime: adSnapshot?.metadata.collectedAt || new Date().toISOString(),
      sourceModule: 'AD',
      sourceHostOrDomain: adSnapshot?.metadata.domain || 'AD',
      tactic:
        finding.category === 'privilege_path' || finding.category === 'acl'
          ? '权限提升'
          : finding.category === 'kerberos'
            ? '凭证窃取'
            : '内网横向',
      severity: finding.severity as HostSeverity,
      title: `[${finding.ruleId}] ${finding.title}`,
      evidence: finding.summary,
    });
  };

  const handleAutoPopulateStoryboard = () => {
    const generated: StoryboardItem[] = [];
    if (hosts.length > 0) {
      const hAudit = analyzeHostFleet(hosts);
      for (const f of hAudit.findings.filter((x) => x.severity === 'critical').slice(0, 5)) {
        generated.push({
          id: `sb_auto_${generated.length + 1}`,
          pinnedAt: new Date().toISOString(),
          eventTime: f.timestamp || new Date().toISOString(),
          sourceModule: 'HOST',
          sourceHostOrDomain: f.hostname,
          tactic:
            f.category === 'network'
              ? '命令控制 (C2)'
              : f.category === 'persistence'
                ? '持久化驻留'
                : f.category === 'event'
                  ? '防御规避'
                  : '命令执行',
          severity: f.severity,
          title: `[${f.hostname}] ${f.title}`,
          evidence: f.evidence,
          note: '',
        });
      }
    }
    if (audit && adSnapshot) {
      for (const f of audit.findings.filter((x) => x.severity === 'critical').slice(0, 2)) {
        generated.push({
          id: `sb_auto_ad_${generated.length + 1}`,
          pinnedAt: new Date().toISOString(),
          eventTime: adSnapshot.metadata.collectedAt,
          sourceModule: 'AD',
          sourceHostOrDomain: adSnapshot.metadata.domain,
          tactic: '权限提升',
          severity: 'critical',
          title: `[AD ${f.ruleId}] ${f.title}`,
          evidence: f.summary,
          note: '',
        });
      }
    }
    generated.sort((a, b) => Date.parse(a.eventTime) - Date.parse(b.eventTime));
    setStoryboard(generated);
    showToast(`已自动归集 ${generated.length} 条关键证据至案情故事板`);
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

  const hasAnyEvidence =
    enteredWorkspace ||
    Boolean(adSnapshot) ||
    hosts.length > 0 ||
    artifacts.length > 0 ||
    storyboard.length > 0;

  if (!hasAnyEvidence) {
    return (
      <>
        <UploadLanding
          theme={theme}
          onToggleTheme={toggleTheme}
          onFilesSelected={handleFilesSelected}
          onLoadFullDemo={handleLoadFullDemo}
          onLoadAdDemo={handleLoadAdDemo}
          onLoadHostDemo={handleLoadHostDemo}
          onOpenArtifactAnalyzer={() => {
            setEnteredWorkspace(true);
            setModule('artifact');
          }}
          onOpenToolbox={() => {
            setToolboxTab('decoder');
            setToolboxOpen(true);
          }}
          error={uploadError}
          loading={loading}
        />
        <IRToolboxDrawer
          open={toolboxOpen}
          initialTab={toolboxTab}
          initialText={toolboxText}
          adSnapshot={adSnapshot}
          hosts={hosts}
          onClose={() => setToolboxOpen(false)}
        />
      </>
    );
  }

  const adCritHigh = audit
    ? audit.posture.countsBySeverity.critical + audit.posture.countsBySeverity.high
    : 0;

  return (
    <div
      className="min-h-screen flex flex-col"
      style={{ backgroundColor: 'var(--bg-canvas)', color: 'var(--text-primary)' }}
    >
      {/* Persistent Apple macOS Translucent Top Toolbar */}
      <header className="h-[54px] sticky top-0 z-30 apple-glass-bar px-4 lg:px-5 flex items-center gap-3">
        {/* Brand */}
        <button
          onClick={() => (module === 'ad' ? setAdView('dashboard') : setModule('host'))}
          className="flex items-center gap-2.5 shrink-0 cursor-pointer group"
        >
          <div
            className="w-8 h-8 rounded-[9px] flex items-center justify-center shadow-sm"
            style={{
              background: 'linear-gradient(145deg, #007AFF 0%, #5856D6 100%)',
            }}
          >
            <Network className="w-4 h-4 text-white" />
          </div>
          <div className="text-left hidden sm:block">
            <div
              className="text-[14px] font-semibold leading-none tracking-tight"
              style={{ color: 'var(--text-primary)' }}
            >
              BloodDog IR
            </div>
            <div
              className="text-[10.5px] font-mono mt-0.5"
              style={{ color: 'var(--text-tertiary)' }}
            >
              {adSnapshot ? adSnapshot.metadata.domain : `${hosts.length} 台主机取证`}
            </div>
          </div>
        </button>

        {/* Primary Apple Segmented Control Module Switcher */}
        <nav className="apple-segmented">
          <button
            onClick={() => {
              setModule('ad');
              setDrawerNodeId(null);
            }}
            data-active={module === 'ad'}
            className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
          >
            <Network className="w-3.5 h-3.5" />
            AD 域安全
            {adSnapshot && (
              <span
                className="px-1.5 rounded-full text-[10px] font-mono font-semibold"
                style={{
                  backgroundColor: 'var(--accent-soft)',
                  color: 'var(--accent)',
                }}
              >
                1
              </span>
            )}
          </button>

          <button
            onClick={() => {
              setModule('host');
              setDrawerNodeId(null);
            }}
            data-active={module === 'host'}
            className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
          >
            <Server className="w-3.5 h-3.5" />
            主机取证
            {hosts.length > 0 && (
              <span
                className="px-1.5 rounded-full text-[10px] font-mono font-semibold"
                style={{
                  backgroundColor: 'var(--green-soft)',
                  color: 'var(--green)',
                }}
              >
                {hosts.length}
              </span>
            )}
          </button>

          <button
            onClick={() => {
              setModule('artifact');
              setDrawerNodeId(null);
            }}
            data-active={module === 'artifact'}
            className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
          >
            <FileSearch className="w-3.5 h-3.5" />
            文件与载荷
            {artifacts.length > 0 && (
              <span
                className="px-1.5 rounded-full text-[10px] font-mono font-semibold"
                style={{
                  backgroundColor: 'var(--purple-soft)',
                  color: 'var(--purple)',
                }}
              >
                {artifacts.length}
              </span>
            )}
          </button>

          <button
            onClick={() => {
              setModule('storyboard');
              setDrawerNodeId(null);
            }}
            data-active={module === 'storyboard'}
            className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
          >
            <Pin className="w-3.5 h-3.5" />
            案情故事板
            {storyboard.length > 0 && (
              <span
                className="px-1.5 rounded-full text-[10px] font-mono font-semibold"
                style={{
                  backgroundColor: 'var(--orange-soft)',
                  color: 'var(--orange)',
                }}
              >
                {storyboard.length}
              </span>
            )}
          </button>
        </nav>

        {/* Global Spotlight Search (when in AD mode) */}
        {module === 'ad' && adSnapshot ? (
          <div className="relative ml-auto hidden lg:block w-56 xl:w-68">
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
              placeholder="搜索用户/组/主机... (⌘K)"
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
                    className="w-full px-3.5 py-2 text-left hover:bg-[var(--bg-hover)] flex items-center justify-between gap-2 text-[12px] cursor-pointer transition"
                  >
                    <div className="min-w-0">
                      <div
                        className="truncate font-medium"
                        style={{ color: 'var(--text-primary)' }}
                      >
                        {n.name}
                      </div>
                      <div
                        className="text-[10.5px] truncate"
                        style={{ color: 'var(--text-tertiary)' }}
                      >
                        {n.properties.description || n.sid || n.distinguishedName}
                      </div>
                    </div>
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
        ) : (
          <div className="ml-auto" />
        )}

        {/* Right macOS Toolbar Actions */}
        <div className="flex items-center gap-2 shrink-0">
          {/* Light / Dark Appearance Switcher */}
          <button
            onClick={toggleTheme}
            className="apple-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12px]"
            title={theme === 'light' ? '切换至深色外观' : '切换至浅色外观'}
            aria-label="切换浅色/深色主题"
          >
            {theme === 'light' ? (
              <>
                <Moon className="w-3.5 h-3.5" style={{ color: 'var(--indigo)' }} />
                <span className="hidden xl:inline">深色</span>
              </>
            ) : (
              <>
                <Sun className="w-3.5 h-3.5" style={{ color: 'var(--orange-solid)' }} />
                <span className="hidden xl:inline">浅色</span>
              </>
            )}
          </button>

          <button
            onClick={() => {
              setToolboxTab('ioc');
              setToolboxOpen(true);
            }}
            className="apple-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12px]"
            title="打开离线解码 / 跨证据 IOC 反查 / Event ID 速查工具箱"
          >
            <Wrench className="w-3.5 h-3.5" style={{ color: 'var(--orange-solid)' }} />
            <span className="hidden md:inline">工具箱</span>
          </button>

          {module === 'ad' && adSnapshot && engine && audit && (
            <button
              onClick={() => downloadHtmlReport(adSnapshot, engine, audit)}
              className="apple-btn-secondary inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[12px]"
              title="导出 AD 域 HTML 评估报告"
            >
              <Download className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
              <span className="hidden xl:inline">导出报告</span>
            </button>
          )}

          <input
            ref={hiddenFileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.length) handleFilesSelected(e.target.files);
              e.target.value = '';
            }}
          />
          <button
            onClick={() => hiddenFileInputRef.current?.click()}
            className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
            title="导入 AD 快照或主机取证 .zip（自动识别）"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">导入证据</span>
          </button>
        </div>
      </header>

      {/* AD Secondary Navigation Ribbon */}
      {module === 'ad' && adSnapshot && (
        <div
          className="px-4 lg:px-5 py-1.5 flex flex-wrap items-center gap-1 text-[12.5px] z-20"
          style={{
            backgroundColor: 'var(--bg-surface-alt)',
            borderBottom: '1px solid var(--border)',
          }}
        >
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
          ].map((item) => {
            const Icon = item.icon;
            const active = adView === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setAdView(item.id as AppView);
                  setDrawerNodeId(null);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition cursor-pointer"
                style={
                  active
                    ? {
                        backgroundColor: 'var(--accent-soft)',
                        color: 'var(--accent)',
                        fontWeight: 600,
                      }
                    : {
                        color: 'var(--text-secondary)',
                      }
                }
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span
                    className="px-1.5 rounded-full text-[10.5px] font-mono font-semibold tabular-nums"
                    style={{
                      backgroundColor: 'var(--red-soft)',
                      color: 'var(--red)',
                    }}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      )}

      {/* Main Module View */}
      <main className="flex-1 min-h-0">
        {/* MODULE 1: AD Domain Security */}
        {module === 'ad' &&
          (!adSnapshot || !engine || !audit ? (
            <div className="p-8 max-w-xl mx-auto mt-10">
              <div className="apple-card rounded-3xl p-10 text-center space-y-4">
                <div
                  className="w-12 h-12 rounded-2xl mx-auto flex items-center justify-center"
                  style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
                >
                  <Network className="w-6 h-6" />
                </div>
                <h2
                  className="text-[19px] font-semibold tracking-tight"
                  style={{ color: 'var(--text-primary)' }}
                >
                  尚未导入 AD 域快照
                </h2>
                <p
                  className="text-[13px] leading-relaxed"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  点击右上角「导入证据」上传{' '}
                  <code className="font-mono" style={{ color: 'var(--accent)' }}>
                    ad_collect.py
                  </code>{' '}
                  导出的{' '}
                  <code className="font-mono" style={{ color: 'var(--accent)' }}>
                    .json.gz
                  </code>
                  ，或加载模拟企业域演练。
                </p>
                <div className="flex justify-center gap-2.5 pt-2">
                  <button
                    onClick={() => hiddenFileInputRef.current?.click()}
                    className="apple-btn-secondary px-4 py-2 text-[13px]"
                  >
                    上传 AD 快照
                  </button>
                  <button
                    onClick={handleLoadAdDemo}
                    className="apple-btn-primary px-4 py-2 text-[13px]"
                  >
                    加载模拟 AD 域数据
                  </button>
                </div>
              </div>
            </div>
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
                  onPinFinding={handlePinAdFinding}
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
                  onPinToStoryboard={pinToStoryboard}
                />
              )}
            </>
          ))}

        {/* MODULE 2: Host & Fleet Triage */}
        {module === 'host' &&
          (hosts.length === 0 ? (
            <div className="p-8 max-w-xl mx-auto mt-10">
              <div className="apple-card rounded-3xl p-10 text-center space-y-4">
                <div
                  className="w-12 h-12 rounded-2xl mx-auto flex items-center justify-center"
                  style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
                >
                  <Server className="w-6 h-6" />
                </div>
                <h2
                  className="text-[19px] font-semibold tracking-tight"
                  style={{ color: 'var(--text-primary)' }}
                >
                  尚未导入主机应急取证包
                </h2>
                <p
                  className="text-[13px] leading-relaxed"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  在 Linux / macOS / Windows 目标机上运行单文件采集脚本生成{' '}
                  <code className="font-mono" style={{ color: 'var(--green)' }}>
                    triage_*.zip
                  </code>
                  ，支持一次拖入多台主机自动做稀有度对比 (Stacking)。
                </p>
                <div className="flex justify-center gap-2.5 pt-2">
                  <button
                    onClick={() => hiddenFileInputRef.current?.click()}
                    className="apple-btn-secondary px-4 py-2 text-[13px]"
                  >
                    上传主机 .zip 包
                  </button>
                  <button
                    onClick={handleLoadHostDemo}
                    className="apple-btn-primary px-4 py-2 text-[13px]"
                  >
                    加载 3 台主机入侵演练包
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <HostTriageView
              hosts={hosts}
              theme={theme}
              onAddHostFiles={handleFilesSelected}
              onRemoveHost={(hid) => setHosts((prev) => prev.filter((h) => h.id !== hid))}
              onPinToStoryboard={pinToStoryboard}
              onOpenDecoder={openDecoderWith}
              onHuntIoc={openIocHunterWith}
            />
          ))}

        {/* MODULE 3: Universal Binary, File & Payload Static Analyzer */}
        {module === 'artifact' && (
          <ArtifactAnalyzerView
            artifacts={artifacts}
            activeId={activeArtifactId}
            onSelectArtifact={setActiveArtifactId}
            onAddArtifacts={(items) => {
              setArtifacts((prev) => [...items, ...prev]);
              if (items[0]) setActiveArtifactId(items[0].id);
            }}
            onRemoveArtifact={(id) => {
              setArtifacts((prev) => {
                const next = prev.filter((a) => a.id !== id);
                if (activeArtifactId === id) {
                  setActiveArtifactId(next[0]?.id || null);
                }
                return next;
              });
            }}
            onHuntIoc={openIocHunterWith}
            onPinToStoryboard={pinToStoryboard}
          />
        )}

        {/* MODULE 4: Cross-Module Investigation Storyboard */}
        {module === 'storyboard' && (
          <StoryboardView
            items={storyboard}
            onUpdateItem={(id, patch) =>
              setStoryboard((prev) =>
                prev.map((it) => (it.id === id ? { ...it, ...patch } : it)),
              )
            }
            onRemoveItem={(id) => setStoryboard((prev) => prev.filter((it) => it.id !== id))}
            onMoveItem={(id, dir) =>
              setStoryboard((prev) => {
                const idx = prev.findIndex((x) => x.id === id);
                if (idx < 0) return prev;
                const target = idx + dir;
                if (target < 0 || target >= prev.length) return prev;
                const copy = [...prev];
                const [moved] = copy.splice(idx, 1);
                copy.splice(target, 0, moved);
                return copy;
              })
            }
            onAddManual={(it) => pinToStoryboard(it)}
            onAutoPopulateDemo={
              adSnapshot || hosts.length > 0 ? handleAutoPopulateStoryboard : undefined
            }
          />
        )}
      </main>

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

      {/* Global Offline IR Quick Tools Drawer */}
      <IRToolboxDrawer
        open={toolboxOpen}
        initialTab={toolboxTab}
        initialText={toolboxText}
        adSnapshot={adSnapshot}
        hosts={hosts}
        onClose={() => setToolboxOpen(false)}
      />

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
