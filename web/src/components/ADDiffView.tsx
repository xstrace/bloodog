import React, { useMemo, useRef } from 'react';
import {
  ArrowRight,
  FileUp,
  GitCompareArrows,
  Network,
  Pin,
  Sparkles,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import type { ADSnapshot, GraphFocusRequest } from '../types/snapshot';
import type { HostSeverity, MitreTactic } from '../types/triage';
import { compareADSnapshots, createSimulatedBaseline } from '../engine/adDiff';
import { formatIsoShort, NodeTypeBadge } from './uiTheme';

interface ADDiffViewProps {
  currentSnapshot: ADSnapshot;
  baselineSnapshot: ADSnapshot | null;
  onSetBaseline: (snap: ADSnapshot | null) => void;
  onUploadBaseline: (file: File) => Promise<void>;
  onFocusGraph: (req: GraphFocusRequest) => void;
  onPinToStoryboard: (item: {
    eventTime: string;
    sourceModule: 'AD';
    sourceHostOrDomain: string;
    tactic: MitreTactic;
    severity: HostSeverity;
    title: string;
    evidence: string;
  }) => void;
}

export function ADDiffView({
  currentSnapshot,
  baselineSnapshot,
  onSetBaseline,
  onUploadBaseline,
  onFocusGraph,
  onPinToStoryboard,
}: ADDiffViewProps) {
  const fileRef = useRef<HTMLInputElement>(null);

  const diff = useMemo(
    () => (baselineSnapshot ? compareADSnapshots(baselineSnapshot, currentSnapshot) : null),
    [baselineSnapshot, currentSnapshot],
  );

  if (!baselineSnapshot || !diff) {
    return (
      <div className="p-6 max-w-4xl mx-auto">
        <div className="panel-card rounded-2xl p-10 text-center space-y-5">
          <div className="w-14 h-14 mx-auto rounded-2xl bg-cyan-500/15 border border-cyan-500/35 flex items-center justify-center text-cyan-300">
            <GitCompareArrows className="w-7 h-7" />
          </div>
          <div className="space-y-2">
            <h2 className="text-xl font-bold text-white">AD 域双快照基线对比 (Snapshot Diff)</h2>
            <p className="text-xs text-slate-400 max-w-lg mx-auto leading-relaxed">
              上传一份更早采集的历史基线 AD 快照，与当前快照（<strong className="text-cyan-300">{currentSnapshot.metadata.domain}</strong>）逐项比对，立即发现新增高危 ACL、特权组成员变动、委派/预认证退化以及安全评分变化。
            </p>
          </div>
          <input
            ref={fileRef}
            type="file"
            accept=".json,.gz,.json.gz"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onUploadBaseline(f);
              e.target.value = '';
            }}
          />
          <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
            <button
              onClick={() => fileRef.current?.click()}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer"
            >
              <FileUp className="w-4 h-4" />
              上传历史基线快照 (.json/.json.gz)
            </button>
            <button
              onClick={() => onSetBaseline(createSimulatedBaseline(currentSnapshot))}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium text-xs cursor-pointer"
            >
              <Sparkles className="w-4 h-4 text-amber-400" />
              模拟 7 天前历史基线体验对比
            </button>
          </div>
        </div>
      </div>
    );
  }

  const scoreImproved = diff.scoreDelta >= 0;

  return (
    <div className="p-6 max-w-[1440px] mx-auto space-y-5">
      {/* Header Banner */}
      <div className="panel-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs text-cyan-400 font-semibold">
            <GitCompareArrows className="w-4 h-4" />
            AD 域基线漂移分析 (Snapshot Diff)
          </div>
          <div className="flex items-center gap-2 text-sm text-white font-bold flex-wrap">
            <span className="font-mono text-slate-300">
              基线 {formatIsoShort(diff.baselineTime)}
            </span>
            <ArrowRight className="w-4 h-4 text-slate-500" />
            <span className="font-mono text-cyan-300">
              当前 {formatIsoShort(diff.currentTime)} ({diff.currentDomain})
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <input
            ref={fileRef}
            type="file"
            accept=".json,.gz,.json.gz"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) onUploadBaseline(f);
              e.target.value = '';
            }}
          />
          <button
            onClick={() => fileRef.current?.click()}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
          >
            更换基线文件
          </button>
          <button
            onClick={() => onSetBaseline(null)}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-400 cursor-pointer"
          >
            清除对比
          </button>
        </div>
      </div>

      {/* KPI Diff Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3.5">
        <div className="panel-card rounded-xl p-4">
          <div className="text-xs text-slate-400">安全评分变化</div>
          <div className="flex items-baseline gap-2 mt-1">
            <span className="text-2xl font-bold text-white tabular-nums">
              {diff.baselineScore} → {diff.currentScore}
            </span>
            <span
              className={`inline-flex items-center gap-0.5 text-xs font-mono font-bold ${
                scoreImproved ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {scoreImproved ? <TrendingUp className="w-3.5 h-3.5" /> : <TrendingDown className="w-3.5 h-3.5" />}
              {diff.scoreDelta >= 0 ? `+${diff.scoreDelta}` : diff.scoreDelta}
            </span>
          </div>
        </div>
        <div className="panel-card rounded-xl p-4">
          <div className="text-xs text-slate-400">Tier-0 提权路径变化</div>
          <div className="text-2xl font-bold text-white mt-1 tabular-nums">
            {diff.baselineTier0PathCount} →{' '}
            <span className={diff.currentTier0PathCount > diff.baselineTier0PathCount ? 'text-rose-400' : 'text-emerald-400'}>
              {diff.currentTier0PathCount}
            </span>
          </div>
        </div>
        <div className="panel-card rounded-xl p-4">
          <div className="text-xs text-slate-400">新增高危 ACL / 委派边</div>
          <div className="text-2xl font-bold text-rose-400 mt-1 tabular-nums">
            +{diff.addedDangerousEdges.length}
          </div>
        </div>
        <div className="panel-card rounded-xl p-4">
          <div className="text-xs text-slate-400">已收敛/移除高危边</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1 tabular-nums">
            -{diff.removedDangerousEdges.length}
          </div>
        </div>
        <div className="panel-card rounded-xl p-4">
          <div className="text-xs text-slate-400">敏感属性漂移对象</div>
          <div className="text-2xl font-bold text-amber-300 mt-1 tabular-nums">
            {diff.modifiedNodes.length}
          </div>
        </div>
      </div>

      {/* New Dangerous ACL / Delegation Edges */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="panel-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-rose-300">
              新增高危权限 / 委派边 (+{diff.addedDangerousEdges.length})
            </h3>
            {diff.addedDangerousEdges.length > 0 && (
              <button
                onClick={() =>
                  onFocusGraph({
                    mode: 'custom_subgraph',
                    nodeIds: Array.from(
                      new Set(
                        diff.addedDangerousEdges.flatMap((x) => [x.edge.source, x.edge.target]),
                      ),
                    ),
                    edgeIds: diff.addedDangerousEdges.map((x) => x.edge.id),
                    label: `基线对比新增高危权限 (${diff.addedDangerousEdges.length} 条)`,
                  })
                }
                className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                <Network className="w-3.5 h-3.5" />
                图谱高亮全部新增
              </button>
            )}
          </div>
          {diff.addedDangerousEdges.length === 0 ? (
            <div className="text-xs text-slate-500 py-4">无新增高危 ACL 或委派关系。</div>
          ) : (
            <div className="space-y-2 text-xs">
              {diff.addedDangerousEdges.map((item) => (
                <div
                  key={item.edge.id}
                  className="p-3 rounded-xl bg-rose-950/25 border border-rose-500/30 flex items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <span className="text-cyan-200 font-semibold">{item.sourceName.split('@')[0]}</span>
                    <span className="mx-1.5 font-mono text-rose-400">—[{item.edge.type}]→</span>
                    <span className="text-amber-200 font-semibold">{item.targetName.split('@')[0]}</span>
                  </div>
                  <button
                    onClick={() =>
                      onPinToStoryboard({
                        eventTime: diff.currentTime,
                        sourceModule: 'AD',
                        sourceHostOrDomain: diff.currentDomain,
                        tactic: '权限提升',
                        severity: 'critical',
                        title: `基线漂移新增权限: ${item.sourceName.split('@')[0]} --[${item.edge.type}]--> ${item.targetName.split('@')[0]}`,
                        evidence: `对比基线 (${formatIsoShort(diff.baselineTime)}) 新增高危控制边 ${item.edge.type}`,
                      })
                    }
                    className="shrink-0 px-2 py-1 rounded bg-slate-800 hover:bg-cyan-500/20 text-cyan-300 cursor-pointer inline-flex items-center gap-1"
                  >
                    <Pin className="w-3 h-3" />
                    钉入
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Security Attribute Drifts */}
        <div className="panel-card rounded-2xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-amber-300">
            关键安全属性变更 ({diff.modifiedNodes.length})
          </h3>
          {diff.modifiedNodes.length === 0 ? (
            <div className="text-xs text-slate-500 py-4">无关键安全属性变更。</div>
          ) : (
            <div className="space-y-2 text-xs">
              {diff.modifiedNodes.map((m) => (
                <div
                  key={m.node.id}
                  className="p-3 rounded-xl bg-slate-900/80 border border-slate-800 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100">{m.node.name}</span>
                    <NodeTypeBadge node={m.node} />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {m.changes.map((c, idx) => (
                      <span
                        key={idx}
                        className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-200 border border-amber-500/30 text-[11px]"
                      >
                        {c}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Added / Removed Objects & Tier-0 Membership Changes */}
      {(diff.addedNodes.length > 0 ||
        diff.removedNodes.length > 0 ||
        diff.addedTier0Members.length > 0) && (
        <div className="panel-card rounded-2xl p-5 space-y-3 text-xs">
          <h3 className="text-sm font-semibold text-white">
            对象增删与特权组成员变动 (新增对象 {diff.addedNodes.length} · 移除对象 {diff.removedNodes.length} · 新增 Tier-0 成员 {diff.addedTier0Members.length})
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {diff.addedNodes.map((n) => (
              <div key={n.id} className="p-2.5 rounded-lg bg-emerald-950/20 border border-emerald-500/25 flex items-center justify-between">
                <span className="text-emerald-300 font-medium">+ 新增 {n.name}</span>
                <NodeTypeBadge node={n} />
              </div>
            ))}
            {diff.removedNodes.map((n) => (
              <div key={n.id} className="p-2.5 rounded-lg bg-rose-950/20 border border-rose-500/25 flex items-center justify-between">
                <span className="text-rose-300 font-medium">- 移除 {n.name}</span>
                <NodeTypeBadge node={n} />
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
