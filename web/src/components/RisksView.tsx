import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Network,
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
}

export function RisksView({
  findings,
  engine,
  initialFindingId,
  initialSeverity,
  onFocusGraph,
  onInspectNode,
}: RisksViewProps) {
  const [severityFilter, setSeverityFilter] = useState<RiskSeverity | 'all'>(initialSeverity);
  const [categoryFilter, setCategoryFilter] = useState<RiskCategory | 'all'>('all');
  const [search, setSearch] = useState('');
  const [affectedLimit, setAffectedLimit] = useState(60);
  const [selectedId, setSelectedId] = useState<string | null>(
    initialFindingId || findings[0]?.id || null,
  );

  useEffect(() => {
    setAffectedLimit(60);
  }, [selectedId]);

  useEffect(() => {
    setSeverityFilter(initialSeverity);
  }, [initialSeverity]);

  useEffect(() => {
    if (initialFindingId) setSelectedId(initialFindingId);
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
    <div className="h-[calc(100vh-100px)] flex flex-col overflow-hidden bg-[var(--bg-canvas)]">
      {/* Clean Filter Toolbar */}
      <div className="px-6 py-3 border-b border-[var(--border)] bg-[var(--bg-surface)] flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px] max-w-sm">
          <Search className="w-3.5 h-3.5 text-[var(--text-tertiary)] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索风险标题或规则编号 (如 BD-001)..."
            className="apple-input w-full pl-8 pr-3 py-1.5 text-xs"
          />
        </div>

        <div className="apple-segmented">
          {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
            <button
              key={sev}
              data-active={severityFilter === sev}
              onClick={() => setSeverityFilter(sev)}
              className="apple-segmented-item px-2.5 py-1 text-xs"
            >
              {sev === 'all' ? `全部 (${findings.length})` : SEVERITY_META[sev].label}
            </button>
          ))}
        </div>

        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value as RiskCategory | 'all')}
          className="apple-input px-3 py-1.5 text-xs"
        >
          <option value="all">全部风险分类</option>
          {(Object.keys(CATEGORY_LABELS) as RiskCategory[]).map((cat) => (
            <option key={cat} value={cat}>
              {CATEGORY_LABELS[cat]}
            </option>
          ))}
        </select>
      </div>

      {/* macOS Mail Style Master-Detail */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-12 min-h-0">
        {/* Left List */}
        <div className="lg:col-span-5 xl:col-span-4 border-r border-[var(--border)] overflow-y-auto p-3 space-y-1.5 bg-[var(--bg-surface-alt)]">
          {filtered.length === 0 ? (
            <div className="p-10 text-center text-[var(--text-tertiary)] text-xs">
              没有匹配筛选条件的风险项。
            </div>
          ) : (
            filtered.map((f) => {
              const selected = activeFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  onClick={() => setSelectedId(f.id)}
                  className="w-full text-left p-3.5 rounded-xl transition cursor-pointer border"
                  style={{
                    backgroundColor: selected ? 'var(--bg-surface)' : 'transparent',
                    borderColor: selected ? 'var(--accent-border)' : 'transparent',
                    boxShadow: selected ? 'var(--shadow-card)' : 'none',
                  }}
                >
                  <div className="flex items-center justify-between gap-2 mb-1.5">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} />
                      <span className="font-mono text-[11px] text-[var(--text-tertiary)]">
                        {f.ruleId}
                      </span>
                    </div>
                    <span className="text-[11px] text-[var(--text-secondary)]">
                      {CATEGORY_LABELS[f.category]}
                    </span>
                  </div>
                  <div className="text-[13px] font-semibold text-[var(--text-primary)] leading-snug">
                    {f.title}
                  </div>
                  <div className="text-xs text-[var(--text-secondary)] mt-1 line-clamp-2">
                    {f.summary}
                  </div>
                  <div className="mt-2 text-[11px] text-[var(--text-tertiary)]">
                    关联对象 {f.affectedNodeIds.length} 个
                    {f.paths ? ` · ${f.paths.length} 条链路` : ''}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right Detail Canvas */}
        <div className="lg:col-span-7 xl:col-span-8 overflow-y-auto p-6 space-y-5 bg-[var(--bg-canvas)]">
          {!activeFinding ? (
            <div className="h-full flex flex-col items-center justify-center text-[var(--text-tertiary)] gap-2">
              <CheckCircle2 className="w-10 h-10 text-[var(--green-solid)] opacity-60" />
              <p className="text-sm">选择左侧任意风险项查看详情</p>
            </div>
          ) : (
            <>
              <div className="apple-card rounded-2xl p-6 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-2">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={activeFinding.severity} />
                      <span className="font-mono text-xs px-2 py-0.5 rounded-md bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                        {activeFinding.ruleId}
                      </span>
                      <span className="text-xs text-[var(--text-secondary)]">
                        {CATEGORY_LABELS[activeFinding.category]}
                      </span>
                    </div>
                    <h2 className="text-xl font-semibold tracking-tight text-[var(--text-primary)]">
                      {activeFinding.title}
                    </h2>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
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
                      className="apple-btn-primary px-4 py-2 text-xs inline-flex items-center gap-1.5"
                    >
                      <Network className="w-3.5 h-3.5" />
                      在关系图谱查看
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
                  <div className="rounded-xl bg-[var(--bg-surface-alt)] border border-[var(--border)] p-4 space-y-1.5">
                    <div className="text-xs font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5 text-[var(--accent)]" />
                      检测发现
                    </div>
                    <p className="text-xs text-[var(--text-secondary)] leading-relaxed">
                      {activeFinding.summary}
                    </p>
                  </div>
                  <div
                    className="rounded-xl p-4 space-y-1.5"
                    style={{
                      backgroundColor: 'var(--red-soft)',
                      border: '1px solid var(--red-border)',
                    }}
                  >
                    <div className="text-xs font-semibold" style={{ color: 'var(--red)' }}>
                      安全影响
                    </div>
                    <p className="text-xs text-[var(--text-primary)] leading-relaxed">
                      {activeFinding.impact}
                    </p>
                  </div>
                </div>
              </div>

              {/* Remediation */}
              <div className="apple-card rounded-2xl p-6 space-y-3">
                <h3
                  className="text-sm font-semibold flex items-center gap-2"
                  style={{ color: 'var(--green)' }}
                >
                  <Wrench className="w-4 h-4" />
                  防御加固与修复建议
                </h3>
                <ul className="space-y-2">
                  {activeFinding.remediation.map((step, i) => (
                    <li
                      key={i}
                      className="flex items-start gap-3 text-xs text-[var(--text-primary)] bg-[var(--bg-surface-alt)] border border-[var(--border)] rounded-xl p-3.5 leading-relaxed"
                    >
                      <span
                        className="w-5 h-5 rounded-full font-mono text-[11px] font-semibold flex items-center justify-center shrink-0 mt-0.5"
                        style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
                      >
                        {i + 1}
                      </span>
                      <span>{step}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Paths */}
              {activeFinding.paths && activeFinding.paths.length > 0 && (
                <div className="apple-card rounded-2xl p-6 space-y-3">
                  <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                    提权链路明细 ({activeFinding.paths.length} 条)
                  </h3>
                  <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
                    {activeFinding.paths.map((p) => {
                      const src = engine.getNode(p.sourceId);
                      const dst = engine.getNode(p.targetId);
                      return (
                        <div
                          key={p.id}
                          className="p-3.5 rounded-xl bg-[var(--bg-surface-alt)] border border-[var(--border)] flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                        >
                          <div className="flex flex-wrap items-center gap-1.5 text-xs">
                            {p.nodeIds.map((nid, idx) => {
                              const node = engine.getNode(nid);
                              const edge = idx < p.edgeIds.length ? engine.getEdge(p.edgeIds[idx]) : null;
                              return (
                                <React.Fragment key={`${p.id}_${nid}_${idx}`}>
                                  <button
                                    onClick={() => onInspectNode(nid)}
                                    className="px-2.5 py-0.5 rounded-md font-medium cursor-pointer transition"
                                    style={
                                      node?.tier0
                                        ? {
                                            backgroundColor: 'var(--orange-soft)',
                                            color: 'var(--orange)',
                                          }
                                        : {
                                            backgroundColor: 'var(--accent-soft)',
                                            color: 'var(--accent)',
                                          }
                                    }
                                  >
                                    {shortNodeName(node)}
                                  </button>
                                  {edge && (
                                    <span className="font-mono text-[11px] text-[var(--red)]">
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
                            className="shrink-0 apple-btn-secondary px-2.5 py-1 text-xs"
                          >
                            高亮路径
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Affected Assets */}
              <div className="apple-card rounded-2xl p-6 space-y-3">
                <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                  受影响资产 ({activeFinding.affectedNodeIds.length})
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="text-[var(--text-tertiary)] border-b border-[var(--border)]">
                      <tr>
                        <th className="py-2.5 pr-3 font-medium">对象名称</th>
                        <th className="py-2.5 px-3 font-medium">类型</th>
                        <th className="py-2.5 px-3 font-medium">状态</th>
                        <th className="py-2.5 px-3 font-medium">描述 / 特征</th>
                        <th className="py-2.5 pl-3 font-medium text-right">操作</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)]">
                      {activeFinding.affectedNodeIds.slice(0, affectedLimit).map((nid) => {
                        const node = engine.getNode(nid);
                        if (!node) return null;
                        return (
                          <tr key={nid} className="hover:bg-[var(--bg-hover)]">
                            <td className="py-3 pr-3 font-medium text-[var(--text-primary)]">
                              <button
                                onClick={() => onInspectNode(nid)}
                                className="hover:text-[var(--accent)] cursor-pointer text-left"
                              >
                                {node.name}
                              </button>
                              {node.tier0 && (
                                <span
                                  className="ml-2 px-1.5 py-0.5 text-[10px] font-semibold rounded-full"
                                  style={{
                                    backgroundColor: 'var(--amber-soft)',
                                    color: 'var(--amber)',
                                  }}
                                >
                                  Tier-0
                                </span>
                              )}
                            </td>
                            <td className="py-3 px-3">
                              <NodeTypeBadge node={node} />
                            </td>
                            <td className="py-3 px-3">
                              <span
                                style={{
                                  color: node.enabled ? 'var(--green)' : 'var(--text-tertiary)',
                                }}
                              >
                                {node.enabled ? '启用' : '已禁用'}
                              </span>
                            </td>
                            <td className="py-3 px-3 text-[var(--text-secondary)] max-w-xs truncate">
                              {node.properties.description ||
                                node.properties.operatingSystem ||
                                node.distinguishedName ||
                                '—'}
                            </td>
                            <td className="py-3 pl-3 text-right">
                              <button
                                onClick={() =>
                                  onFocusGraph({ mode: 'node', nodeId: node.id })
                                }
                                className="text-xs font-medium text-[var(--accent)] hover:underline cursor-pointer"
                              >
                                定位
                              </button>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {activeFinding.affectedNodeIds.length > affectedLimit && (
                  <div className="pt-2 flex items-center justify-between text-xs text-[var(--text-secondary)]">
                    <span>
                      已展示 {affectedLimit} / 共 {activeFinding.affectedNodeIds.length.toLocaleString()} 个受影响对象
                    </span>
                    <button
                      onClick={() => setAffectedLimit((n) => n + 100)}
                      className="apple-btn-secondary px-3 py-1 text-xs"
                    >
                      再加载 100 个对象
                    </button>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
