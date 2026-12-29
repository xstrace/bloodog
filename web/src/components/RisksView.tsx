import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Network,
  Pin,
  Search,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import type {
  GraphFocusRequest,
  RiskCategory,
  RiskFinding,
  RiskSeverity,
} from '../types/snapshot';
import type { ADGraphEngine } from '../engine/graphEngine';
import {
  CATEGORY_LABELS,
  NodeTypeBadge,
  SEVERITY_META,
  SeverityBadge,
  shortNodeName,
} from './uiTheme';

interface RisksViewProps {
  findings: RiskFinding[];
  engine: ADGraphEngine;
  initialFindingId: string | null;
  initialSeverity: RiskSeverity | 'all';
  onFocusGraph: (req: GraphFocusRequest) => void;
  onInspectNode: (nodeId: string) => void;
  onPinFinding?: (finding: RiskFinding) => void;
}

export function RisksView({
  findings,
  engine,
  initialFindingId,
  initialSeverity,
  onFocusGraph,
  onInspectNode,
  onPinFinding,
}: RisksViewProps) {
  const [severityFilter, setSeverityFilter] = useState<RiskSeverity | 'all'>(initialSeverity);
  const [categoryFilter, setCategoryFilter] = useState<RiskCategory | 'all'>('all');
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(
    initialFindingId || findings[0]?.id || null,
  );

  useEffect(() => {
    setSeverityFilter(initialSeverity);
  }, [initialSeverity]);

  useEffect(() => {
    if (initialFindingId) {
      setSelectedId(initialFindingId);
    }
  }, [initialFindingId]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== 'all' && f.severity !== severityFilter) return false;
      if (categoryFilter !== 'all' && f.category !== categoryFilter) return false;
      if (q) {
        const hay = `${f.ruleId} ${f.title} ${f.summary}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, severityFilter, categoryFilter, search]);

  const activeFinding =
    filtered.find((f) => f.id === selectedId) || filtered[0] || null;

  return (
    <div className="h-[calc(100vh-102px)] flex flex-col overflow-hidden">
      {/* Filter Toolbar */}
      <div className="px-6 py-3.5 border-b border-slate-800/80 bg-[#0b1120] flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索风险标题、规则编号 (如 BD-001)..."
            className="w-full pl-9 pr-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        {/* Severity pills */}
        <div className="flex items-center gap-1.5">
          {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => {
            const active = severityFilter === sev;
            return (
              <button
                key={sev}
                onClick={() => setSeverityFilter(sev)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition cursor-pointer border ${
                  active
                    ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
                    : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                }`}
              >
                {sev === 'all' ? `全部 (${findings.length})` : SEVERITY_META[sev].label}
              </button>
            );
          })}
        </div>

        {/* Category select */}
        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value as RiskCategory | 'all')}
          className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700/80 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
        >
          <option value="all">全部风险分类</option>
          {(Object.keys(CATEGORY_LABELS) as RiskCategory[]).map((cat) => (
            <option key={cat} value={cat}>
              {CATEGORY_LABELS[cat]}
            </option>
          ))}
        </select>
      </div>

      {/* Master-Detail Split */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0">
        {/* Left List */}
        <div className="lg:col-span-5 xl:col-span-4 border-r border-slate-800/80 overflow-y-auto divide-y divide-slate-800/60 bg-[#0a101d]">
          {filtered.length === 0 ? (
            <div className="p-10 text-center text-slate-500 text-sm">
              没有匹配筛选条件的风险项。
            </div>
          ) : (
            filtered.map((f) => {
              const selected = activeFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  onClick={() => setSelectedId(f.id)}
                  className={`w-full text-left p-4 transition cursor-pointer border-l-2 ${
                    selected
                      ? 'bg-slate-800/70 border-l-cyan-400'
                      : 'border-l-transparent hover:bg-slate-900/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-[11px] text-slate-500">
                        {f.ruleId}
                      </span>
                    </div>
                    <span className="text-[11px] text-slate-400 bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                      {CATEGORY_LABELS[f.category]}
                    </span>
                  </div>
                  <div className="text-sm font-medium text-slate-100 leading-snug">
                    {f.title}
                  </div>
                  <div className="text-xs text-slate-400 mt-1 line-clamp-2">
                    {f.summary}
                  </div>
                  <div className="mt-2 text-[11px] text-slate-500">
                    关联对象：{f.affectedNodeIds.length} 个
                    {f.paths ? ` · ${f.paths.length} 条链路` : ''}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right Detail Panel */}
        <div className="lg:col-span-7 xl:col-span-8 overflow-y-auto p-6 space-y-6 bg-[#090d16]">
          {!activeFinding ? (
            <div className="h-full flex flex-col items-center justify-center text-slate-500 gap-2">
              <CheckCircle2 className="w-10 h-10 text-emerald-500/60" />
              <p className="text-sm">选择左侧任意风险项查看详细分析与修复建议</p>
            </div>
          ) : (
            <>
              {/* Header */}
              <div className="panel-card rounded-2xl p-6 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-2">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={activeFinding.severity} />
                      <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                        {activeFinding.ruleId}
                      </span>
                      <span className="text-xs text-slate-400">
                        {CATEGORY_LABELS[activeFinding.category]}
                      </span>
                    </div>
                    <h2 className="text-xl font-bold text-white">
                      {activeFinding.title}
                    </h2>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {onPinFinding && (
                      <button
                        onClick={() => onPinFinding(activeFinding)}
                        className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 font-medium text-xs transition cursor-pointer"
                      >
                        <Pin className="w-3.5 h-3.5" />
                        钉到案情线
                      </button>
                    )}
                    <button
                      onClick={() =>
                        onFocusGraph({
                          mode: 'finding',
                          findingId: activeFinding.id,
                          nodeIds: activeFinding.affectedNodeIds,
                          edgeIds: activeFinding.highlightEdgeIds,
                          label: `${activeFinding.ruleId}: ${activeFinding.title}`,
                        })
                      }
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition shadow-lg shadow-cyan-500/20 cursor-pointer"
                    >
                      <Network className="w-4 h-4" />
                      在关系图谱中查看全部关联
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2">
                  <div className="rounded-xl bg-slate-900/75 border border-slate-800 p-4 space-y-1.5">
                    <div className="text-xs font-semibold text-slate-300 flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 text-cyan-400" />
                      检测发现
                    </div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {activeFinding.summary}
                    </p>
                  </div>
                  <div className="rounded-xl bg-rose-950/25 border border-rose-500/25 p-4 space-y-1.5">
                    <div className="text-xs font-semibold text-rose-300">安全影响</div>
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {activeFinding.impact}
                    </p>
                  </div>
                </div>
              </div>

              {/* Remediation Checklist */}
              <div className="panel-card rounded-2xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-emerald-300 flex items-center gap-2">
                  <Wrench className="w-4 h-4" />
                  防御加固与修复建议
                </h3>
                <ul className="space-y-2">
                  {activeFinding.remediation.map((step, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-2.5 text-xs text-slate-200 bg-slate-900/70 border border-slate-800/80 rounded-xl p-3 leading-relaxed"
                    >
                      <span className="w-5 h-5 rounded-full bg-emerald-500/15 text-emerald-300 font-mono text-[11px] flex items-center justify-center shrink-0 mt-0.5">
                        {i + 1}
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Escalation Paths (if present) */}
              {activeFinding.paths && activeFinding.paths.length > 0 && (
                <div className="panel-card rounded-2xl p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white">
                    提权链路明细 ({activeFinding.paths.length} 条)
                  </h3>
                  <div className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
                    {activeFinding.paths.map((p) => {
                      const src = engine.getNode(p.sourceId);
                      const dst = engine.getNode(p.targetId);
                      return (
                        <div
                          key={p.id}
                          className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                        >
                          <div className="flex flex-wrap items-center gap-1.5 text-xs">
                            {p.nodeIds.map((nid, idx) => {
                              const node = engine.getNode(nid);
                              const edge = idx < p.edgeIds.length ? engine.getEdge(p.edgeIds[idx]) : null;
                              return (
                                <React.Fragment key={`${p.id}_${nid}_${idx}`}>
                                  <button
                                    onClick={() => onInspectNode(nid)}
                                    className={`px-2 py-0.5 rounded font-medium cursor-pointer transition ${
                                      node?.tier0
                                        ? 'bg-amber-500/20 text-amber-200 border border-amber-500/35'
                                        : 'bg-slate-800 text-cyan-200 hover:bg-slate-700'
                                    }`}
                                  >
                                    {shortNodeName(node)}
                                  </button>
                                  {edge && (
                                    <span className="font-mono text-[11px] text-rose-400">
                                      —[{edge.type}]→
                                    </span>
                                  )}
                                </React.Fragment>
                              );
                            })}
                          </div>
                          <button
                            onClick={() =>
                              onFocusGraph({
                                mode: 'custom_subgraph',
                                nodeIds: p.nodeIds,
                                edgeIds: p.edgeIds,
                                label: `提权路径：${shortNodeName(src)} → ${shortNodeName(dst)}`,
                              })
                            }
                            className="shrink-0 px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/30 text-cyan-300 text-xs cursor-pointer"
                          >
                            高亮该路径
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Affected Nodes Table */}
              <div className="panel-card rounded-2xl p-5 space-y-3">
                <h3 className="text-sm font-semibold text-white">
                  关联受影响资产 ({activeFinding.affectedNodeIds.length})
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="py-2 pr-3 font-medium">对象名称</th>
                        <th className="py-2 px-3 font-medium">类型</th>
                        <th className="py-2 px-3 font-medium">状态</th>
                        <th className="py-2 px-3 font-medium">描述 / 关键特征</th>
                        <th className="py-2 pl-3 font-medium text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {activeFinding.affectedNodeIds.map((nid) => {
                        const node = engine.getNode(nid);
                        if (!node) return null;
                        return (
                          <tr key={nid} className="hover:bg-slate-800/40">
                            <td className="py-2.5 pr-3 font-medium text-slate-100">
                              <button
                                onClick={() => onInspectNode(nid)}
                                className="hover:text-cyan-300 cursor-pointer text-left"
                              >
                                {node.name}
                              </button>
                              {node.tier0 && (
                                <span className="ml-2 px-1.5 py-0.5 text-[10px] rounded bg-amber-500/20 text-amber-300 border border-amber-500/30">
                                  Tier-0
                                </span>
                              )}
                            </td>
                            <td className="py-2.5 px-3">
                              <NodeTypeBadge node={node} />
                            </td>
                            <td className="py-2.5 px-3">
                              <span
                                className={
                                  node.enabled ? 'text-emerald-400' : 'text-slate-500'
                                }
                              >
                                {node.enabled ? '启用' : '已禁用'}
                              </span>
                            </td>
                            <td className="py-2.5 px-3 text-slate-400 max-w-xs truncate">
                              {node.properties.description ||
                                node.properties.operatingSystem ||
                                node.distinguishedName ||
                                '-'}
                            </td>
                            <td className="py-2.5 pl-3 text-right">
                              <button
                                onClick={() =>
                                  onFocusGraph({ mode: 'node', nodeId: node.id })
                                }
                                className="px-2 py-1 rounded bg-slate-800 hover:bg-cyan-500/20 text-cyan-300 cursor-pointer"
                              >
                                图谱定位
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
