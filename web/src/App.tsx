import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Compass,
  Database,
  Download,
  FileUp,
  GitCompareArrows,
  LayoutDashboard,
  Network,
  Pin,
  Search,
  Server,
  ShieldAlert,
  Sparkles,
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
import { StoryboardView } from './components/StoryboardView';
import { IRToolboxDrawer, type ToolboxTab } from './components/IRToolboxDrawer';
import { NodeInspector } from './components/NodeInspector';
import { NODE_STYLE_META } from './components/uiTheme';

export function App() {
  // Multi-module Evidence State
  const [adSnapshot, setAdSnapshot] = useState<ADSnapshot | null>(null);
  const [adBaseline, setAdBaseline] = useState<ADSnapshot | null>(null);
  const [hosts, setHosts] = useState<HostTriageSnapshot[]>([]);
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

    try {
      for (const file of Array.from(files)) {
        const res = await parseAnyEvidenceFile(file);
        if (res.kind === 'ad') {
          setAdSnapshot(res.snapshot);
          loadedAdCount++;
        } else {
          newHosts.push(...res.snapshots);
        }
      }

      if (newHosts.length > 0) {
        setHosts((prev) => {
          const map = new Map(prev.map((h) => [h.id, h]));
          newHosts.forEach((h) => map.set(h.id, h));
          return Array.from(map.values());
        });
      }

      if (newHosts.length > 0 && loadedAdCount === 0) {
        setModule('host');
        showToast(`已导入 ${newHosts.length} 台主机取证快照`);
      } else if (loadedAdCount > 0 && newHosts.length === 0) {
        setModule('ad');
        setAdView('dashboard');
        setDrawerNodeId(null);
        showToast('已导入 AD 域安全快照');
      } else if (loadedAdCount > 0 && newHosts.length > 0) {
        setModule('host');
        showToast(`已联合导入 AD 快照与 ${newHosts.length} 台主机取证包`);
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

  const pinToStoryboard = (item: Omit<StoryboardItem, 'id' | 'pinnedAt' | 'note'> & { note?: string }) => {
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

  const hasAnyEvidence = Boolean(adSnapshot) || hosts.length > 0 || storyboard.length > 0;

  if (!hasAnyEvidence) {
    return (
      <>
        <UploadLanding
          onFilesSelected={handleFilesSelected}
          onLoadFullDemo={handleLoadFullDemo}
          onLoadAdDemo={handleLoadAdDemo}
          onLoadHostDemo={handleLoadHostDemo}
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
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex flex-col">
      {/* Persistent Top Module Shell */}
      <header className="h-[57px] sticky top-0 z-30 bg-[#0b1120]/95 backdrop-blur-md border-b border-slate-800/90 px-4 flex items-center gap-3">
        {/* Brand */}
        <button
          onClick={() => (module === 'ad' ? setAdView('dashboard') : setModule('host'))}
          className="flex items-center gap-2.5 shrink-0 cursor-pointer group"
        >
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-500 to-indigo-600 flex items-center justify-center shadow shadow-cyan-500/20">
            <Network className="w-4 h-4 text-white" />
          </div>
          <div className="text-left hidden sm:block">
            <div className="text-sm font-bold text-white leading-none group-hover:text-cyan-300 transition">
              BloodDog IR
            </div>
            <div className="text-[10px] font-mono text-cyan-400/90 mt-0.5">
              {adSnapshot ? adSnapshot.metadata.domain : `${hosts.length} 台主机取证`}
            </div>
          </div>
        </button>

        {/* Primary Module Switcher */}
        <nav className="flex items-center gap-1 bg-slate-900/90 p-1 rounded-xl border border-slate-800">
          <button
            onClick={() => {
              setModule('ad');
              setDrawerNodeId(null);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer ${
              module === 'ad'
                ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/35'
                : 'text-slate-400 hover:text-slate-100 border border-transparent'
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            AD 域安全
            {adSnapshot && (
              <span className="px-1.5 rounded-full bg-slate-800 text-[10px] font-mono text-cyan-300">
                1
              </span>
            )}
          </button>

          <button
            onClick={() => {
              setModule('host');
              setDrawerNodeId(null);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer ${
              module === 'host'
                ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-500/35'
                : 'text-slate-400 hover:text-slate-100 border border-transparent'
            }`}
          >
            <Server className="w-3.5 h-3.5" />
            主机应急取证
            {hosts.length > 0 && (
              <span className="px-1.5 rounded-full bg-emerald-500/20 text-[10px] font-mono text-emerald-300">
                {hosts.length}
              </span>
            )}
          </button>

          <button
            onClick={() => {
              setModule('storyboard');
              setDrawerNodeId(null);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold transition cursor-pointer ${
              module === 'storyboard'
                ? 'bg-amber-500/20 text-amber-200 border border-amber-500/35'
                : 'text-slate-400 hover:text-slate-100 border border-transparent'
            }`}
          >
            <Pin className="w-3.5 h-3.5" />
            案情故事板
            {storyboard.length > 0 && (
              <span className="px-1.5 rounded-full bg-amber-500/25 text-[10px] font-mono text-amber-200">
                {storyboard.length}
              </span>
            )}
          </button>
        </nav>

        {/* Global Search (AD quick search when in AD mode, else IOC hunt trigger) */}
        {module === 'ad' && adSnapshot ? (
          <div className="relative ml-auto hidden lg:block w-60 xl:w-72">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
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
              placeholder="检索 AD 用户/组/主机/SID... (Ctrl+K)"
              className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-900/90 border border-slate-700/80 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
            />
            {globalSearchOpen && globalResults.length > 0 && (
              <div className="absolute right-0 left-0 top-full mt-1.5 z-50 rounded-xl bg-[#0e1628] border border-slate-700 shadow-2xl divide-y divide-slate-800/70 max-h-72 overflow-y-auto">
                {globalResults.map((n) => (
                  <button
                    key={n.id}
                    onMouseDown={() => {
                      setGlobalQuery('');
                      setGlobalSearchOpen(false);
                      handleFocusGraph({ mode: 'node', nodeId: n.id });
                    }}
                    className="w-full px-3 py-2 text-left hover:bg-slate-800 flex items-center justify-between gap-2 text-xs cursor-pointer"
                  >
                    <div className="min-w-0">
                      <div className="text-slate-100 truncate font-medium">{n.name}</div>
                      <div className="text-[10px] text-slate-500 truncate">
                        {n.properties.description || n.sid || n.distinguishedName}
                      </div>
                    </div>
                    <span
                      className="text-[10px] px-1.5 py-0.5 rounded shrink-0"
                      style={{
                        backgroundColor: `${NODE_STYLE_META[n.type].color}22`,
                        color: NODE_STYLE_META[n.type].color,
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

        {/* Right Utility Buttons */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={() => {
              setToolboxTab('ioc');
              setToolboxOpen(true);
            }}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 transition cursor-pointer"
            title="打开离线解码 / 跨证据 IOC 反查 / Event ID 速查工具箱"
          >
            <Wrench className="w-3.5 h-3.5 text-amber-400" />
            <span className="hidden md:inline">应急工具箱</span>
          </button>

          {module === 'ad' && adSnapshot && engine && audit && (
            <button
              onClick={() => downloadHtmlReport(adSnapshot, engine, audit)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 transition cursor-pointer"
              title="导出 AD 域 HTML 评估报告"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span className="hidden xl:inline">AD 报告</span>
            </button>
          )}

          <input
            ref={hiddenFileInputRef}
            type="file"
            multiple
            accept=".zip,.json,.gz,.json.gz"
            className="hidden"
            onChange={(e) => {
              if (e.target.files?.length) handleFilesSelected(e.target.files);
              e.target.value = '';
            }}
          />
          <button
            onClick={() => hiddenFileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-xs text-cyan-200 font-medium transition cursor-pointer"
            title="导入 AD 快照或主机取证 .zip（自动识别）"
          >
            <FileUp className="w-3.5 h-3.5" />
            <span className="hidden sm:inline">导入证据</span>
          </button>
        </div>
      </header>

      {/* AD Secondary Navigation Bar */}
      {module === 'ad' && adSnapshot && (
        <div className="px-4 py-1.5 bg-[#0d1424] border-b border-slate-800/80 flex flex-wrap items-center gap-1 text-xs z-20">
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
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg font-medium transition cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/35'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span className="px-1.5 rounded-full bg-rose-500/25 text-rose-300 text-[10px] font-mono font-semibold tabular-nums">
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
        {module === 'ad' && (
          !adSnapshot || !engine || !audit ? (
            <div className="p-10 max-w-2xl mx-auto mt-10 panel-card rounded-2xl text-center space-y-4">
              <Network className="w-10 h-10 text-cyan-400 mx-auto" />
              <h2 className="text-lg font-bold text-white">尚未导入 AD 域快照</h2>
              <p className="text-xs text-slate-400">
                点击右上角「导入证据」上传 <code className="text-cyan-300">ad_collect.py</code> 导出的 <code className="text-cyan-300">.json.gz</code>，或加载模拟企业域演练。
              </p>
              <div className="flex justify-center gap-2.5 pt-2">
                <button
                  onClick={() => hiddenFileInputRef.current?.click()}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
                >
                  上传 AD 快照
                </button>
                <button
                  onClick={handleLoadAdDemo}
                  className="px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer"
                >
                  加载模拟 AD 域数据
                </button>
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
                  onFocusGraph={handleFocusGraph}
                />
              )}
              {adView === 'graph' && (
                <GraphView
                  engine={engine}
                  nodeRiskMap={audit.nodeRiskMap}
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
          )
        )}

        {/* MODULE 2: Host & Fleet Triage */}
        {module === 'host' && (
          hosts.length === 0 ? (
            <div className="p-10 max-w-2xl mx-auto mt-10 panel-card rounded-2xl text-center space-y-4">
              <Server className="w-10 h-10 text-emerald-400 mx-auto" />
              <h2 className="text-lg font-bold text-white">尚未导入主机应急取证包</h2>
              <p className="text-xs text-slate-400">
                在 Linux / macOS / Windows 目标机上运行单文件采集脚本生成 <code className="text-emerald-300">triage_*.zip</code>，支持一次拖入多台主机自动做稀有度对比 (Stacking)。
              </p>
              <div className="flex justify-center gap-2.5 pt-2">
                <button
                  onClick={() => hiddenFileInputRef.current?.click()}
                  className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
                >
                  上传主机 .zip 包
                </button>
                <button
                  onClick={handleLoadHostDemo}
                  className="px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs cursor-pointer"
                >
                  加载 3 台主机入侵演练包
                </button>
              </div>
            </div>
          ) : (
            <HostTriageView
              hosts={hosts}
              onAddHostFiles={handleFilesSelected}
              onRemoveHost={(hid) => setHosts((prev) => prev.filter((h) => h.id !== hid))}
              onPinToStoryboard={pinToStoryboard}
              onOpenDecoder={openDecoderWith}
              onHuntIoc={openIocHunterWith}
            />
          )
        )}

        {/* MODULE 3: Cross-Module Investigation Storyboard */}
        {module === 'storyboard' && (
          <StoryboardView
            items={storyboard}
            onUpdateItem={(id, patch) =>
              setStoryboard((prev) =>
                prev.map((it) => (it.id === id ? { ...it, ...patch } : it)),
              )
            }
            onRemoveItem={(id) =>
              setStoryboard((prev) => prev.filter((it) => it.id !== id))
            }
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
      {module === 'ad' && drawerNodeId && adView !== 'graph' && adView !== 'global' && engine && audit && (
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

      {/* Toast Feedback */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl glass-toolbar border-cyan-500/40 text-xs font-medium text-cyan-200 shadow-2xl flex items-center gap-2">
          <Sparkles className="w-3.5 h-3.5 text-cyan-400" />
          {toast}
        </div>
      )}
    </div>
  );
}

export default App;
