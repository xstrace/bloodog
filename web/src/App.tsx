import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Compass,
  Database,
  Download,
  FileUp,
  LayoutDashboard,
  Network,
  Search,
  ShieldAlert,
} from 'lucide-react';
import type {
  ADSnapshot,
  AppView,
  GraphFocusRequest,
  RiskSeverity,
} from './types/snapshot';
import { parseSnapshotFile, validateSnapshot } from './engine/loader';
import { ADGraphEngine } from './engine/graphEngine';
import { runSecurityAudit } from './engine/riskRules';
import { downloadHtmlReport } from './engine/reportExport';
import demoSnapshotRaw from './engine/demoSnapshot.json';
import { UploadLanding } from './components/UploadLanding';
import { DashboardView } from './components/DashboardView';
import { GlobalExplorerView } from './components/GlobalExplorerView';
import { GraphView } from './components/GraphView';
import { RisksView } from './components/RisksView';
import { AssetsView } from './components/AssetsView';
import { NodeInspector } from './components/NodeInspector';
import { NODE_STYLE_META } from './components/uiTheme';

export function App() {
  const [snapshot, setSnapshot] = useState<ADSnapshot | null>(null);
  const [loading, setLoading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);

  const [view, setView] = useState<AppView>('dashboard');
  const [focusRequest, setFocusRequest] = useState<GraphFocusRequest | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [riskSeverityFilter, setRiskSeverityFilter] = useState<RiskSeverity | 'all'>('all');
  const [drawerNodeId, setDrawerNodeId] = useState<string | null>(null);

  // Global Quick Search
  const [globalQuery, setGlobalQuery] = useState('');
  const [globalSearchOpen, setGlobalSearchOpen] = useState(false);
  const globalSearchRef = useRef<HTMLInputElement>(null);
  const hiddenFileInputRef = useRef<HTMLInputElement>(null);

  // Build graph index & audit result whenever snapshot updates
  const engine = useMemo(
    () => (snapshot ? new ADGraphEngine(snapshot) : null),
    [snapshot],
  );
  const audit = useMemo(
    () => (engine ? runSecurityAudit(engine) : null),
    [engine],
  );

  // Keyboard shortcut Ctrl/Cmd + K for quick search
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        globalSearchRef.current?.focus();
        setGlobalSearchOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const globalResults = useMemo(() => {
    if (!engine || !globalQuery.trim()) return [];
    return engine.searchNodes(globalQuery, 10);
  }, [engine, globalQuery]);

  const handleFileSelected = async (file: File) => {
    setLoading(true);
    setUploadError(null);
    try {
      const parsed = await parseSnapshotFile(file);
      setSnapshot(parsed);
      setView('dashboard');
      setDrawerNodeId(null);
      setSelectedFindingId(null);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : '快照解析失败');
    } finally {
      setLoading(false);
    }
  };

  const handleLoadDemo = () => {
    setLoading(true);
    setUploadError(null);
    try {
      const parsed = validateSnapshot(demoSnapshotRaw);
      setSnapshot(parsed);
      setView('dashboard');
      setDrawerNodeId(null);
      setSelectedFindingId(null);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : '加载演示数据失败');
    } finally {
      setLoading(false);
    }
  };

  const handleFocusGraph = (req: GraphFocusRequest) => {
    setDrawerNodeId(null);
    setFocusRequest(req);
    setView('graph');
  };

  const handleSelectFinding = (findingId: string) => {
    setSelectedFindingId(findingId);
    setRiskSeverityFilter('all');
    setDrawerNodeId(null);
    setView('risks');
  };

  const handleSelectSeverityFilter = (sev: RiskSeverity) => {
    setRiskSeverityFilter(sev);
    setSelectedFindingId(null);
    setDrawerNodeId(null);
    setView('risks');
  };

  if (!snapshot || !engine || !audit) {
    return (
      <UploadLanding
        onFileSelected={handleFileSelected}
        onLoadDemo={handleLoadDemo}
        error={uploadError}
        loading={loading}
      />
    );
  }

  const criticalAndHighCount =
    audit.posture.countsBySeverity.critical + audit.posture.countsBySeverity.high;

  return (
    <div className="min-h-screen bg-[#090d16] text-slate-100 flex flex-col">
      {/* Persistent Top Navigation Shell */}
      <header className="h-[57px] sticky top-0 z-30 bg-[#0b1120]/95 backdrop-blur-md border-b border-slate-800/90 px-4 flex items-center gap-4">
        {/* Brand + Active Domain */}
        <button
          onClick={() => setView('dashboard')}
          className="flex items-center gap-2.5 shrink-0 cursor-pointer group"
        >
          <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-500 to-indigo-600 flex items-center justify-center shadow shadow-cyan-500/20">
            <Network className="w-4 h-4 text-white" />
          </div>
          <div className="text-left hidden sm:block">
            <div className="text-sm font-bold text-white leading-none group-hover:text-cyan-300 transition">
              BloodDog
            </div>
            <div className="text-[10px] font-mono text-cyan-400/90 mt-0.5">
              {snapshot.metadata.domain}
            </div>
          </div>
        </button>

        {/* Main View Tabs */}
        <nav className="flex items-center gap-1 ml-1">
          {[
            { id: 'dashboard', label: '态势总览', icon: LayoutDashboard },
            { id: 'global', label: '全局纵览', icon: Compass },
            { id: 'graph', label: '关系图谱', icon: Network },
            {
              id: 'risks',
              label: '安全风险',
              icon: ShieldAlert,
              badge: criticalAndHighCount > 0 ? criticalAndHighCount : undefined,
            },
            { id: 'assets', label: '身份资产', icon: Database },
          ].map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                onClick={() => {
                  setView(item.id as AppView);
                  setDrawerNodeId(null);
                }}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition cursor-pointer ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-200 border border-cyan-500/35'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 border border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
                {item.badge !== undefined && (
                  <span className="px-1.5 py-0.2 rounded-full bg-rose-500/25 text-rose-300 text-[10px] font-mono font-semibold tabular-nums">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Global Instant Search */}
        <div className="relative ml-auto hidden md:block w-64 lg:w-72">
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
            placeholder="全局检索用户 / 组 / 主机 / SID... (Ctrl+K)"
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

        {/* Utility Actions */}
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={() => downloadHtmlReport(snapshot, engine, audit)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 transition cursor-pointer"
            title="导出独立 HTML 安全评估报告"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span className="hidden lg:inline">导出报告</span>
          </button>

          <input
            ref={hiddenFileInputRef}
            type="file"
            accept=".json,.gz,.json.gz"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) handleFileSelected(file);
              e.target.value = '';
            }}
          />
          <button
            onClick={() => hiddenFileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 transition cursor-pointer"
            title="导入新的 AD 快照文件"
          >
            <FileUp className="w-3.5 h-3.5 text-amber-400" />
            <span className="hidden lg:inline">导入快照</span>
          </button>
        </div>
      </header>

      {/* Active View Body */}
      <main className="flex-1 min-h-0">
        {view === 'dashboard' && (
          <DashboardView
            snapshot={snapshot}
            engine={engine}
            audit={audit}
            onNavigate={setView}
            onFocusGraph={handleFocusGraph}
            onSelectFinding={handleSelectFinding}
            onSelectSeverityFilter={handleSelectSeverityFilter}
          />
        )}

        {view === 'global' && (
          <GlobalExplorerView
            engine={engine}
            nodeRiskMap={audit.nodeRiskMap}
            onFocusGraph={handleFocusGraph}
          />
        )}

        {view === 'graph' && (
          <GraphView
            engine={engine}
            nodeRiskMap={audit.nodeRiskMap}
            focusRequest={focusRequest}
            onFocusHandled={() => setFocusRequest(null)}
          />
        )}

        {view === 'risks' && (
          <RisksView
            findings={audit.findings}
            engine={engine}
            initialFindingId={selectedFindingId}
            initialSeverity={riskSeverityFilter}
            onFocusGraph={handleFocusGraph}
            onInspectNode={(nid) => setDrawerNodeId(nid)}
          />
        )}

        {view === 'assets' && (
          <AssetsView
            nodes={snapshot.nodes}
            engine={engine}
            nodeRiskMap={audit.nodeRiskMap}
            collectedAt={snapshot.metadata.collectedAt}
            onInspectNode={(nid) => setDrawerNodeId(nid)}
            onFocusGraph={handleFocusGraph}
          />
        )}
      </main>

      {/* Global Slide-over Inspector Drawer for Risks/Assets views */}
      {drawerNodeId && view !== 'graph' && view !== 'global' && (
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
    </div>
  );
}

export default App;
