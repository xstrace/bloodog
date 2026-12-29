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
      <div className="p-8 max-w-3xl mx-auto">
        <div className="apple-card rounded-3xl p-10 text-center space-y-5">
          <div
            className="w-14 h-14 mx-auto rounded-2xl flex items-center justify-center"
            style={{
              backgroundColor: 'var(--accent-soft)',
              color: 'var(--accent)',
            }}
          >
            <GitCompareArrows className="w-7 h-7" />
          </div>
          <div className="space-y-2">
            <h2
              className="text-[22px] font-semibold tracking-tight"
              style={{ color: 'var(--text-primary)' }}
            >
              AD 域双快照基线对比
            </h2>
            <p
              className="text-[13.5px] max-w-lg mx-auto leading-relaxed"
              style={{ color: 'var(--text-secondary)' }}
            >
              上传一份更早采集的历史基线 AD 快照，与当前快照（
              <strong style={{ color: 'var(--accent)' }}>{currentSnapshot.metadata.domain}</strong>
              ）逐项比对，立即发现新增高危 ACL、特权组成员变动、委派/预认证退化以及安全评分变化。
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
              className="apple-btn-primary inline-flex items-center gap-2 px-5 py-2.5 text-[13px]"
            >
              <FileUp className="w-4 h-4" />
              上传历史基线快照 (.json/.json.gz)
            </button>
            <button
              onClick={() => onSetBaseline(createSimulatedBaseline(currentSnapshot))}
              className="apple-btn-secondary inline-flex items-center gap-2 px-5 py-2.5 text-[13px]"
            >
              <Sparkles className="w-4 h-4" style={{ color: 'var(--orange-solid)' }} />
              模拟 7 天前历史基线体验对比
            </button>
          </div>
        </div>
      </div>
    );
  }

  const scoreImproved = diff.scoreDelta >= 0;

  return (
    <div className="p-6 lg:p-8 max-w-[1440px] mx-auto space-y-6">
      {/* Header Banner */}
      <div className="apple-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div
            className="flex items-center gap-2 text-[12px] font-semibold"
            style={{ color: 'var(--accent)' }}
          >
            <GitCompareArrows className="w-4 h-4" />
            AD 域基线漂移分析 (Snapshot Diff)
          </div>
          <div
            className="flex items-center gap-2 text-[15px] font-semibold flex-wrap"
            style={{ color: 'var(--text-primary)' }}
          >
            <span className="font-mono" style={{ color: 'var(--text-secondary)' }}>
              基线 {formatIsoShort(diff.baselineTime)}
            </span>
            <ArrowRight className="w-4 h-4" style={{ color: 'var(--text-tertiary)' }} />
            <span className="font-mono" style={{ color: 'var(--accent)' }}>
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
            className="apple-btn-secondary px-3.5 py-1.5 text-[12.5px]"
          >
            更换基线文件
          </button>
          <button
            onClick={() => onSetBaseline(null)}
            className="px-3.5 py-1.5 rounded-[10px] text-[12.5px] font-medium cursor-pointer transition hover:bg-[var(--bg-hover)]"
            style={{ color: 'var(--text-secondary)' }}
          >
            清除对比
          </button>
        </div>
      </div>

      {/* KPI Diff Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="apple-card rounded-2xl p-4">
          <div className="text-[12px] font-medium" style={{ color: 'var(--text-secondary)' }}>
            安全评分变化
          </div>
          <div className="flex items-baseline gap-2 mt-1.5">
            <span
              className="text-[24px] font-bold tabular-nums tracking-tight"
              style={{ color: 'var(--text-primary)' }}
            >
              {diff.baselineScore} → {diff.currentScore}
            </span>
            <span
              className="inline-flex items-center gap-0.5 text-[12px] font-mono font-bold"
              style={{ color: scoreImproved ? 'var(--green)' : 'var(--red)' }}
            >
              {scoreImproved ? (
                <TrendingUp className="w-3.5 h-3.5" />
              ) : (
                <TrendingDown className="w-3.5 h-3.5" />
              )}
              {diff.scoreDelta >= 0 ? `+${diff.scoreDelta}` : diff.scoreDelta}
            </span>
          </div>
        </div>
        <div className="apple-card rounded-2xl p-4">
          <div className="text-[12px] font-medium" style={{ color: 'var(--text-secondary)' }}>
            Tier-0 提权路径变化
          </div>
          <div
            className="text-[24px] font-bold mt-1.5 tabular-nums tracking-tight"
            style={{ color: 'var(--text-primary)' }}
          >
            {diff.baselineTier0PathCount} →{' '}
            <span
              style={{
                color:
                  diff.currentTier0PathCount > diff.baselineTier0PathCount
                    ? 'var(--red)'
                    : 'var(--green)',
              }}
            >
              {diff.currentTier0PathCount}
            </span>
          </div>
        </div>
        <div className="apple-card rounded-2xl p-4">
          <div className="text-[12px] font-medium" style={{ color: 'var(--text-secondary)' }}>
            新增高危 ACL / 委派边
          </div>
          <div
            className="text-[24px] font-bold mt-1.5 tabular-nums tracking-tight"
            style={{ color: 'var(--red)' }}
          >
            +{diff.addedDangerousEdges.length}
          </div>
        </div>
        <div className="apple-card rounded-2xl p-4">
          <div className="text-[12px] font-medium" style={{ color: 'var(--text-secondary)' }}>
            已收敛/移除高危边
          </div>
          <div
            className="text-[24px] font-bold mt-1.5 tabular-nums tracking-tight"
            style={{ color: 'var(--green)' }}
          >
            -{diff.removedDangerousEdges.length}
          </div>
        </div>
        <div className="apple-card rounded-2xl p-4">
          <div className="text-[12px] font-medium" style={{ color: 'var(--text-secondary)' }}>
            敏感属性漂移对象
          </div>
          <div
            className="text-[24px] font-bold mt-1.5 tabular-nums tracking-tight"
            style={{ color: 'var(--orange)' }}
          >
            {diff.modifiedNodes.length}
          </div>
        </div>
      </div>

      {/* New Dangerous ACL / Delegation Edges & Security Attribute Drifts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="apple-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-[15px] font-semibold" style={{ color: 'var(--red)' }}>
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
                className="inline-flex items-center gap-1 text-[12.5px] font-medium cursor-pointer hover:underline"
                style={{ color: 'var(--accent)' }}
              >
                <Network className="w-3.5 h-3.5" />
                图谱高亮全部新增
              </button>
            )}
          </div>
          {diff.addedDangerousEdges.length === 0 ? (
            <div className="text-[13px] py-4" style={{ color: 'var(--text-tertiary)' }}>
              无新增高危 ACL 或委派关系。
            </div>
          ) : (
            <div className="space-y-2 text-[12.5px]">
              {diff.addedDangerousEdges.map((item) => (
                <div
                  key={item.edge.id}
                  className="p-3 rounded-xl flex items-center justify-between gap-2"
                  style={{
                    backgroundColor: 'var(--red-soft)',
                    border: '1px solid var(--red-border)',
                  }}
                >
                  <div className="min-w-0">
                    <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {item.sourceName.split('@')[0]}
                    </span>
                    <span className="mx-1.5 font-mono font-semibold" style={{ color: 'var(--red)' }}>
                      —[{item.edge.type}]→
                    </span>
                    <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {item.targetName.split('@')[0]}
                    </span>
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
                    className="shrink-0 px-2.5 py-1 rounded-lg text-[11.5px] font-medium cursor-pointer inline-flex items-center gap-1"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      color: 'var(--accent)',
                      border: '1px solid var(--border)',
                    }}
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
        <div className="apple-card rounded-2xl p-5 space-y-3">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--orange)' }}>
            关键安全属性变更 ({diff.modifiedNodes.length})
          </h3>
          {diff.modifiedNodes.length === 0 ? (
            <div className="text-[13px] py-4" style={{ color: 'var(--text-tertiary)' }}>
              无关键安全属性变更。
            </div>
          ) : (
            <div className="space-y-2 text-[12.5px]">
              {diff.modifiedNodes.map((m) => (
                <div
                  key={m.node.id}
                  className="p-3 rounded-xl space-y-1.5"
                  style={{
                    backgroundColor: 'var(--bg-surface-alt)',
                    border: '1px solid var(--border)',
                  }}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {m.node.name}
                    </span>
                    <NodeTypeBadge node={m.node} />
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {m.changes.map((c, idx) => (
                      <span
                        key={idx}
                        className="px-2 py-0.5 rounded-full text-[11px] font-medium"
                        style={{
                          backgroundColor: 'var(--orange-soft)',
                          color: 'var(--orange)',
                        }}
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
        <div className="apple-card rounded-2xl p-5 space-y-3 text-[12.5px]">
          <h3 className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            对象增删与特权组成员变动 (新增 {diff.addedNodes.length} · 移除{' '}
            {diff.removedNodes.length} · 新增 Tier-0 成员 {diff.addedTier0Members.length})
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {diff.addedNodes.map((n) => (
              <div
                key={n.id}
                className="p-3 rounded-xl flex items-center justify-between"
                style={{
                  backgroundColor: 'var(--green-soft)',
                  border: '1px solid var(--green-border)',
                }}
              >
                <span className="font-semibold" style={{ color: 'var(--green)' }}>
                  + 新增 {n.name}
                </span>
                <NodeTypeBadge node={n} />
              </div>
            ))}
            {diff.removedNodes.map((n) => (
              <div
                key={n.id}
                className="p-3 rounded-xl flex items-center justify-between"
                style={{
                  backgroundColor: 'var(--red-soft)',
                  border: '1px solid var(--red-border)',
                }}
              >
                <span className="font-semibold" style={{ color: 'var(--red)' }}>
                  - 移除 {n.name}
                </span>
                <NodeTypeBadge node={n} />
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
