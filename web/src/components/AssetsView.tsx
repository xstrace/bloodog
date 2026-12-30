import React, { useMemo, useState } from 'react';
import { Download, Network, Search } from 'lucide-react';
import type {
  ADNode,
  GraphFocusRequest,
  NodeType,
  RiskFinding,
} from '../types/snapshot';
import type { ADGraphEngine } from '../engine/graphEngine';
import { formatIsoShort, NODE_STYLE_META, NodeTypeBadge } from './uiTheme';

interface AssetsViewProps {
  nodes: ADNode[];
  engine: ADGraphEngine;
  nodeRiskMap: Map<string, RiskFinding[]>;
  collectedAt: string;
  onInspectNode: (nodeId: string) => void;
  onFocusGraph: (req: GraphFocusRequest) => void;
}

type QuickTag =
  | 'tier0'
  | 'has_risk'
  | 'disabled'
  | 'has_spn'
  | 'delegation'
  | 'pwd_never_expires'
  | 'stale';

export function AssetsView({
  nodes,
  engine,
  nodeRiskMap,
  collectedAt,
  onInspectNode,
  onFocusGraph,
}: AssetsViewProps) {
  const [typeFilter, setTypeFilter] = useState<NodeType | 'All'>('All');
  const [search, setSearch] = useState('');
  const [tags, setTags] = useState<Set<QuickTag>>(new Set());
  const [sortBy, setSortBy] = useState<'risks' | 'name' | 'inbound'>('risks');
  const [displayLimit, setDisplayLimit] = useState(120);

  const refMs = Date.parse(collectedAt) || Date.now();

  const toggleTag = (t: QuickTag) => {
    setTags((prev) => {
      const next = new Set(prev);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const res = nodes.filter((n) => {
      if (typeFilter !== 'All' && n.type !== typeFilter) return false;
      if (tags.has('tier0') && !n.tier0) return false;
      if (tags.has('has_risk') && (nodeRiskMap.get(n.id)?.length || 0) === 0) return false;
      if (tags.has('disabled') && n.enabled) return false;
      if (tags.has('has_spn') && !n.properties.hasSpn) return false;
      if (
        tags.has('delegation') &&
        !n.properties.unconstrainedDelegation &&
        !n.properties.trustedToAuthForDelegation &&
        !(Array.isArray(n.properties.allowedToDelegateTo) && n.properties.allowedToDelegateTo.length > 0)
      ) {
        return false;
      }
      if (tags.has('pwd_never_expires') && !n.properties.passwordNeverExpires) return false;
      if (tags.has('stale')) {
        const ts = n.properties.lastLogon ? Date.parse(n.properties.lastLogon) : NaN;
        if (Number.isNaN(ts) || (refMs - ts) / 86400000 <= 90) return false;
      }
      if (q) {
        const hay = `${n.name} ${n.sid || ''} ${n.distinguishedName} ${n.properties.description || ''} ${n.properties.operatingSystem || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    res.sort((a, b) => {
      if (sortBy === 'risks') {
        const diff = (nodeRiskMap.get(b.id)?.length || 0) - (nodeRiskMap.get(a.id)?.length || 0);
        if (diff !== 0) return diff;
        if (a.tier0 !== b.tier0) return a.tier0 ? -1 : 1;
      }
      if (sortBy === 'inbound') {
        const diff = engine.getInEdges(b.id).length - engine.getInEdges(a.id).length;
        if (diff !== 0) return diff;
      }
      return a.name.localeCompare(b.name);
    });

    return res;
  }, [nodes, typeFilter, search, tags, sortBy, nodeRiskMap, engine, refMs]);

  const exportCsv = () => {
    const header = ['Name', 'Type', 'Enabled', 'Tier0', 'RiskCount', 'SID', 'LastLogon', 'Description'];
    const rows = filtered.map((n) => [
      n.name,
      n.type,
      String(n.enabled),
      String(n.tier0),
      String(nodeRiskMap.get(n.id)?.length || 0),
      n.sid || '',
      formatIsoShort(n.properties.lastLogon),
      String(n.properties.description || n.properties.operatingSystem || '').replaceAll('"', '""'),
    ]);
    const csv = [header, ...rows].map((r) => r.map((v) => `"${v}"`).join(',')).join('\n');
    const blob = new Blob(['\ufeff' + csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `bloodog_assets_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const nodeTypes: Array<NodeType | 'All'> = [
    'All',
    'User',
    'Group',
    'Computer',
    'OU',
    'GPO',
    'Domain',
    'Trust',
  ];

  const quickTagDefs: Array<{ id: QuickTag; label: string }> = [
    { id: 'tier0', label: 'Tier-0 核心' },
    { id: 'has_risk', label: '存在安全风险' },
    { id: 'has_spn', label: '含 SPN' },
    { id: 'delegation', label: '含委派' },
    { id: 'pwd_never_expires', label: '密码永不过期' },
    { id: 'stale', label: '超 90 天未登录' },
    { id: 'disabled', label: '已禁用' },
  ];

  return (
    <div className="p-6 max-w-[1400px] mx-auto space-y-5">
      <div className="apple-card rounded-2xl p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="apple-segmented flex-wrap">
            {nodeTypes.map((t) => {
              const count =
                t === 'All' ? nodes.length : nodes.filter((n) => n.type === t).length;
              return (
                <button
                  key={t}
                  data-active={typeFilter === t}
                  onClick={() => setTypeFilter(t)}
                  className="apple-segmented-item px-3 py-1 text-xs"
                >
                  {t === 'All' ? '全部' : NODE_STYLE_META[t].label.replace(/ \(.*\)/, '')}
                  <span className="ml-1 text-[11px] opacity-60 tabular-nums">{count}</span>
                </button>
              );
            })}
          </div>

          <button
            onClick={exportCsv}
            className="apple-btn-secondary px-3 py-1.5 text-xs inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5 text-[var(--text-secondary)]" />
            导出 CSV ({filtered.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[240px] max-w-md">
            <Search className="w-3.5 h-3.5 text-[var(--text-tertiary)] absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="按名称、SID、DN、操作系统或描述检索..."
              className="apple-input w-full pl-8 pr-3 py-1.5 text-xs"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {quickTagDefs.map((tag) => {
              const active = tags.has(tag.id);
              return (
                <button
                  key={tag.id}
                  onClick={() => toggleTag(tag.id)}
                  className="px-2.5 py-1 rounded-full text-[11px] font-medium transition cursor-pointer"
                  style={
                    active
                      ? { backgroundColor: 'var(--accent)', color: '#ffffff' }
                      : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                  }
                >
                  {tag.label}
                </button>
              );
            })}
          </div>

          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as 'risks' | 'name' | 'inbound')}
            className="apple-input ml-auto px-2.5 py-1.5 text-xs"
          >
            <option value="risks">按关联风险排序</option>
            <option value="inbound">按入向关系排序</option>
            <option value="name">按名称排序</option>
          </select>
        </div>
      </div>

      {/* Table */}
      <div className="apple-card rounded-2xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-[var(--bg-surface-alt)] text-[var(--text-tertiary)] border-b border-[var(--border)]">
              <tr>
                <th className="py-3 px-5 font-medium">身份 / 资产名称</th>
                <th className="py-3 px-3 font-medium">类型</th>
                <th className="py-3 px-3 font-medium">状态</th>
                <th className="py-3 px-3 font-medium">安全标记</th>
                <th className="py-3 px-3 font-medium">风险</th>
                <th className="py-3 px-3 font-medium">入 / 出</th>
                <th className="py-3 px-3 font-medium">最近登录</th>
                <th className="py-3 px-5 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {filtered.slice(0, displayLimit).map((node) => {
                const risks = nodeRiskMap.get(node.id) || [];
                const inCount = engine.getInEdges(node.id).length;
                const outCount = engine.getOutEdges(node.id).length;
                return (
                  <tr
                    key={node.id}
                    onClick={() => onInspectNode(node.id)}
                    className="hover:bg-[var(--bg-hover)] transition cursor-pointer"
                  >
                    <td className="py-3.5 px-5">
                      <div className="font-semibold text-[var(--text-primary)] flex items-center gap-2">
                        <span>{node.name}</span>
                        {node.tier0 && (
                          <span
                            className="px-1.5 py-0.5 text-[10px] font-semibold rounded-full"
                            style={{ backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }}
                          >
                            Tier-0
                          </span>
                        )}
                      </div>
                      <div className="text-[11px] text-[var(--text-tertiary)] truncate max-w-xs mt-0.5">
                        {node.properties.description ||
                          node.properties.operatingSystem ||
                          node.sid ||
                          node.distinguishedName}
                      </div>
                    </td>
                    <td className="py-3.5 px-3">
                      <NodeTypeBadge node={node} />
                    </td>
                    <td className="py-3.5 px-3">
                      <span
                        className="inline-flex items-center gap-1.5 font-medium"
                        style={{ color: node.enabled ? 'var(--green)' : 'var(--text-tertiary)' }}
                      >
                        <span
                          className="w-1.5 h-1.5 rounded-full"
                          style={{
                            backgroundColor: node.enabled
                              ? 'var(--green-solid)'
                              : 'var(--text-tertiary)',
                          }}
                        />
                        {node.enabled ? '启用' : '禁用'}
                      </span>
                    </td>
                    <td className="py-3.5 px-3">
                      <div className="flex flex-wrap gap-1">
                        {node.properties.hasSpn && (
                          <span
                            className="px-1.5 py-0.5 text-[10px] font-medium rounded-full"
                            style={{ backgroundColor: 'var(--purple-soft)', color: 'var(--purple)' }}
                          >
                            SPN
                          </span>
                        )}
                        {node.properties.dontReqPreauth && (
                          <span
                            className="px-1.5 py-0.5 text-[10px] font-medium rounded-full"
                            style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                          >
                            AS-REP
                          </span>
                        )}
                        {node.properties.unconstrainedDelegation && !node.properties.isDC && (
                          <span
                            className="px-1.5 py-0.5 text-[10px] font-medium rounded-full"
                            style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                          >
                            无约束委派
                          </span>
                        )}
                        {node.properties.trustedToAuthForDelegation && (
                          <span
                            className="px-1.5 py-0.5 text-[10px] font-medium rounded-full"
                            style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                          >
                            协议转换
                          </span>
                        )}
                        {node.properties.passwordNeverExpires && (
                          <span
                            className="px-1.5 py-0.5 text-[10px] font-medium rounded-full"
                            style={{ backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }}
                          >
                            密码永不过期
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3.5 px-3 tabular-nums">
                      {risks.length > 0 ? (
                        <span
                          className="px-2 py-0.5 rounded-full font-semibold"
                          style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}
                        >
                          {risks.length} 项
                        </span>
                      ) : (
                        <span className="text-[var(--text-tertiary)]">0</span>
                      )}
                    </td>
                    <td className="py-3.5 px-3 font-mono text-[var(--text-secondary)] tabular-nums">
                      {inCount} / {outCount}
                    </td>
                    <td className="py-3.5 px-3 font-mono text-[var(--text-secondary)] tabular-nums">
                      {formatIsoShort(node.properties.lastLogon)}
                    </td>
                    <td className="py-3.5 px-5 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onFocusGraph({ mode: 'node', nodeId: node.id });
                        }}
                        className="apple-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
                      >
                        <Network className="w-3 h-3 text-[var(--accent)]" />
                        定位
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {filtered.length > displayLimit && (
          <div className="px-5 py-3 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--text-secondary)] border-t border-[var(--border)]">
            <span>
              当前展示前 {displayLimit.toLocaleString()} / 共 {filtered.length.toLocaleString()} 项资产（支持导出全量 CSV）
            </span>
            <button
              onClick={() => setDisplayLimit((n) => n + 150)}
              className="apple-btn-secondary px-3 py-1 text-xs"
            >
              再加载 150 项
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
