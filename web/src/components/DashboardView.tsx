import React from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Building2,
  Compass,
  FileCode2,
  KeyRound,
  Link2,
  Monitor,
  Network,
  ShieldAlert,
  ShieldCheck,
  User,
  Users,
} from 'lucide-react';
import type {
  ADSnapshot,
  AppView,
  GraphFocusRequest,
  RiskCategory,
  RiskSeverity,
} from '../types/snapshot';
import type { AuditResult } from '../engine/riskRules';
import type { ADGraphEngine } from '../engine/graphEngine';
import {
  CATEGORY_LABELS,
  SEVERITY_META,
  SeverityBadge,
  shortNodeName,
} from './uiTheme';

interface DashboardViewProps {
  snapshot: ADSnapshot;
  engine: ADGraphEngine;
  audit: AuditResult;
  onNavigate: (view: AppView) => void;
  onFocusGraph: (req: GraphFocusRequest) => void;
  onSelectFinding: (findingId: string) => void;
  onSelectSeverityFilter: (sev: RiskSeverity) => void;
}

function ScoreGauge({ score, grade }: { score: number; grade: string }) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  const colorVar =
    score >= 80
      ? 'var(--green-solid)'
      : score >= 60
        ? 'var(--amber-solid)'
        : score >= 40
          ? 'var(--orange-solid)'
          : 'var(--red-solid)';
  const softVar =
    score >= 80
      ? 'var(--green-soft)'
      : score >= 60
        ? 'var(--amber-soft)'
        : score >= 40
          ? 'var(--orange-soft)'
          : 'var(--red-soft)';
  const textVar =
    score >= 80
      ? 'var(--green)'
      : score >= 60
        ? 'var(--amber)'
        : score >= 40
          ? 'var(--orange)'
          : 'var(--red)';

  return (
    <div className="relative w-32 h-32 flex items-center justify-center shrink-0">
      <svg className="w-32 h-32 -rotate-90" viewBox="0 0 132 132">
        <circle
          cx="66"
          cy="66"
          r={radius}
          fill="none"
          stroke="var(--bg-subtle)"
          strokeWidth="9"
        />
        <circle
          cx="66"
          cy="66"
          r={radius}
          fill="none"
          stroke={colorVar}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.6s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-[30px] font-semibold tracking-tight text-[var(--text-primary)] tabular-nums leading-none">
          {score}
        </span>
        <span
          className="text-[11px] font-semibold px-2 py-0.5 rounded-full mt-1.5"
          style={{ backgroundColor: softVar, color: textVar }}
        >
          评级 {grade}
        </span>
      </div>
    </div>
  );
}

export function DashboardView({
  snapshot,
  engine,
  audit,
  onNavigate,
  onFocusGraph,
  onSelectFinding,
  onSelectSeverityFilter,
}: DashboardViewProps) {
  const { posture, findings, tier0Paths } = audit;
  const domainNode = snapshot.nodes.find((n) => n.type === 'Domain');

  const categoriesOrder: RiskCategory[] = [
    'privilege_path',
    'acl',
    'delegation',
    'kerberos',
    'trust_gpo',
    'hygiene',
  ];
  const maxCatCount = Math.max(
    1,
    ...categoriesOrder.map((c) => posture.countsByCategory[c]),
  );

  return (
    <div className="p-6 max-w-[1400px] mx-auto space-y-6">
      {/* Hero Summary Row */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 apple-card rounded-2xl p-6 flex flex-col sm:flex-row items-center gap-6">
          <ScoreGauge score={posture.score} grade={posture.grade} />

          <div className="flex-1 space-y-4 w-full">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="text-xs font-medium text-[var(--text-secondary)]">
                  Active Directory 身份安全态势
                </div>
                <h2 className="text-2xl font-semibold tracking-tight text-[var(--text-primary)] mt-0.5">
                  {snapshot.metadata.domain}
                </h2>
                <p className="text-xs text-[var(--text-secondary)] mt-1">
                  功能级别 {domainNode?.properties?.functionalLevel || '未知'} · 域控{' '}
                  <span className="font-mono text-[var(--text-primary)]">
                    {snapshot.metadata.dcHost}
                  </span>{' '}
                  · {snapshot.metadata.collectionMode === 'mock' ? '模拟演练快照' : '只读 LDAPS'}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => onNavigate('global')}
                  className="apple-btn-secondary px-3.5 py-2 text-xs inline-flex items-center gap-1.5"
                >
                  <Compass className="w-3.5 h-3.5 text-[var(--green)]" />
                  全局纵览
                </button>
                <button
                  onClick={() => onFocusGraph({ mode: 'preset', presetId: 'tier0_paths' })}
                  className="apple-btn-primary px-3.5 py-2 text-xs inline-flex items-center gap-1.5"
                >
                  <Network className="w-3.5 h-3.5" />
                  关系图谱
                </button>
              </div>
            </div>

            {/* Severity Tiles */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {(['critical', 'high', 'medium', 'low'] as RiskSeverity[]).map((sev) => {
                const m = SEVERITY_META[sev];
                const count = posture.countsBySeverity[sev];
                return (
                  <button
                    key={sev}
                    onClick={() => onSelectSeverityFilter(sev)}
                    className="rounded-xl bg-[var(--bg-surface-alt)] hover:bg-[var(--bg-subtle)] border border-[var(--border)] p-3.5 text-left transition cursor-pointer"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-medium text-[var(--text-secondary)]">
                        {m.label}风险
                      </span>
                      <span
                        className="w-2 h-2 rounded-full"
                        style={{ backgroundColor: m.dotColor }}
                      />
                    </div>
                    <div className="text-2xl font-semibold text-[var(--text-primary)] mt-1 tabular-nums">
                      {count}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Tier-0 Exposure Card */}
        <div className="apple-card rounded-2xl p-6 flex flex-col justify-between">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[var(--text-secondary)]">
                Tier-0 核心暴露面
              </span>
              <div
                className="w-8 h-8 rounded-full flex items-center justify-center"
                style={{
                  backgroundColor:
                    posture.exposedTier0Principals > 0 ? 'var(--red-soft)' : 'var(--green-soft)',
                  color: posture.exposedTier0Principals > 0 ? 'var(--red)' : 'var(--green)',
                }}
              >
                {posture.exposedTier0Principals > 0 ? (
                  <ShieldAlert className="w-4 h-4" />
                ) : (
                  <ShieldCheck className="w-4 h-4" />
                )}
              </div>
            </div>

            <div>
              <div className="flex items-baseline gap-2">
                <span className="text-4xl font-semibold tracking-tight text-[var(--text-primary)] tabular-nums">
                  {tier0Paths.length}
                </span>
                <span className="text-sm text-[var(--text-secondary)]">条可控提权链路</span>
              </div>
              <p className="text-xs text-[var(--text-secondary)] mt-2 leading-relaxed">
                有{' '}
                <strong className="text-[var(--red)] font-semibold tabular-nums">
                  {posture.exposedTier0Principals}
                </strong>{' '}
                个非特权主体可通过 ACL / GPO / 嵌套组路径触达{' '}
                <strong className="text-[var(--text-primary)] font-semibold tabular-nums">
                  {posture.tier0Count}
                </strong>{' '}
                个 Tier-0 核心资产。
              </p>
            </div>
          </div>

          <div className="pt-4 mt-4 border-t border-[var(--border)] flex items-center justify-between text-xs">
            <span className="text-[var(--text-secondary)]">
              高危 ACL <strong className="text-[var(--text-primary)] tabular-nums">{posture.aclEdgeCount}</strong> · 委派{' '}
              <strong className="text-[var(--text-primary)] tabular-nums">{posture.delegationEdgeCount}</strong>
            </span>
            <button
              onClick={() => onFocusGraph({ mode: 'preset', presetId: 'tier0_paths' })}
              className="inline-flex items-center gap-1 font-semibold text-[var(--accent)] hover:underline cursor-pointer"
            >
              查看路径
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Identity Asset Inventory Grid */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        {[
          {
            label: '域用户',
            value: posture.countsByNodeType.User,
            sub: `${posture.enabledUsers} 启用 / ${posture.disabledUsers} 禁用`,
            icon: User,
            soft: 'var(--accent-soft)',
            color: 'var(--accent)',
          },
          {
            label: '安全组',
            value: posture.countsByNodeType.Group,
            sub: '含特权与嵌套组',
            icon: Users,
            soft: 'var(--orange-soft)',
            color: 'var(--orange)',
          },
          {
            label: '计算机 / DC',
            value: posture.countsByNodeType.Computer,
            sub: `含 ${posture.dcCount} 台域控制器`,
            icon: Monitor,
            soft: 'var(--indigo-soft)',
            color: 'var(--indigo)',
          },
          {
            label: '组织单位 (OU)',
            value: posture.countsByNodeType.OU,
            sub: '目录组织层级',
            icon: Building2,
            soft: 'var(--green-soft)',
            color: 'var(--green)',
          },
          {
            label: '组策略 (GPO)',
            value: posture.countsByNodeType.GPO,
            sub: '策略下发控制面',
            icon: FileCode2,
            soft: 'var(--pink-soft)',
            color: 'var(--pink)',
          },
          {
            label: '关系边 / 信任',
            value: snapshot.edges.length,
            sub: `${posture.countsByNodeType.Trust} 条域信任关系`,
            icon: Link2,
            soft: 'var(--teal-soft)',
            color: 'var(--teal)',
          },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <button
              key={card.label}
              onClick={() => onNavigate('assets')}
              className="apple-card rounded-2xl p-4 text-left hover:border-[var(--border-strong)] transition cursor-pointer group"
            >
              <div className="flex items-center justify-between mb-3">
                <span className="text-xs font-medium text-[var(--text-secondary)]">
                  {card.label}
                </span>
                <div
                  className="w-7 h-7 rounded-lg flex items-center justify-center"
                  style={{ backgroundColor: card.soft, color: card.color }}
                >
                  <Icon className="w-4 h-4" />
                </div>
              </div>
              <div className="text-2xl font-semibold text-[var(--text-primary)] tabular-nums group-hover:text-[var(--accent)] transition">
                {card.value}
              </div>
              <div className="text-[11px] text-[var(--text-tertiary)] mt-1 truncate">
                {card.sub}
              </div>
            </button>
          );
        })}
      </div>

      {/* Findings & Distribution Split */}
      <div className="grid grid-cols-1 xl:grid-cols-5 gap-5">
        <div className="xl:col-span-3 apple-card rounded-2xl p-6 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-[var(--red-solid)]" />
              <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
                重点安全风险发现
              </h3>
              <span className="text-xs text-[var(--text-tertiary)]">共 {findings.length} 项</span>
            </div>
            <button
              onClick={() => onNavigate('risks')}
              className="text-xs font-medium text-[var(--accent)] hover:underline inline-flex items-center gap-1 cursor-pointer"
            >
              查看全部
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="divide-y divide-[var(--border)]">
            {findings.slice(0, 7).map((f) => (
              <div
                key={f.id}
                className="py-3.5 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-[11px] text-[var(--text-tertiary)]">
                      {f.ruleId}
                    </span>
                    <button
                      onClick={() => onSelectFinding(f.id)}
                      className="text-[13px] font-semibold text-[var(--text-primary)] hover:text-[var(--accent)] text-left truncate transition cursor-pointer"
                    >
                      {f.title}
                    </button>
                  </div>
                  <p className="text-xs text-[var(--text-secondary)] line-clamp-1">
                    {f.summary}
                  </p>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() =>
                      onFocusGraph({
                        mode: 'finding',
                        findingId: f.id,
                        nodeIds: f.affectedNodeIds,
                        edgeIds: f.highlightEdgeIds,
                        label: `${f.ruleId}: ${f.title}`,
                      })
                    }
                    className="apple-btn-secondary px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
                  >
                    <Network className="w-3.5 h-3.5 text-[var(--accent)]" />
                    图谱
                  </button>
                  <button
                    onClick={() => onSelectFinding(f.id)}
                    className="px-2.5 py-1.5 rounded-lg text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] transition cursor-pointer"
                  >
                    详情
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="xl:col-span-2 space-y-5">
          {/* Category Breakdown */}
          <div className="apple-card rounded-2xl p-6 space-y-4">
            <h3 className="text-[15px] font-semibold text-[var(--text-primary)] flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-[var(--accent)]" />
              风险维度分布
            </h3>
            <div className="space-y-3">
              {categoriesOrder.map((cat) => {
                const count = posture.countsByCategory[cat];
                const pct = Math.round((count / maxCatCount) * 100);
                return (
                  <div key={cat} className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-[var(--text-primary)]">
                        {CATEGORY_LABELS[cat]}
                      </span>
                      <span className="font-mono text-[var(--text-secondary)] tabular-nums">
                        {count} 项
                      </span>
                    </div>
                    <div className="h-2 rounded-full bg-[var(--bg-subtle)] overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${count > 0 ? Math.max(8, pct) : 0}%`,
                          backgroundColor: 'var(--accent)',
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Fastest Tier-0 Paths */}
          <div className="apple-card rounded-2xl p-6 space-y-3.5">
            <div className="flex items-center justify-between">
              <h3 className="text-[15px] font-semibold text-[var(--text-primary)]">
                典型高危提权路径
              </h3>
              <button
                onClick={() => onFocusGraph({ mode: 'preset', presetId: 'tier0_paths' })}
                className="text-xs font-medium text-[var(--accent)] hover:underline cursor-pointer"
              >
                全部图谱
              </button>
            </div>
            {tier0Paths.length === 0 ? (
              <div
                className="text-xs rounded-xl p-4"
                style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
              >
                未检测到非 Tier-0 主体指向核心资产的可达提权链路。
              </div>
            ) : (
              <div className="space-y-2.5">
                {tier0Paths.slice(0, 4).map((path) => {
                  const src = engine.getNode(path.sourceId);
                  const dst = engine.getNode(path.targetId);
                  const edgeLabels = path.edgeIds
                    .map((eid) => engine.getEdge(eid)?.type || '')
                    .join(' → ');
                  return (
                    <button
                      key={path.id}
                      onClick={() =>
                        onFocusGraph({
                          mode: 'custom_subgraph',
                          nodeIds: path.nodeIds,
                          edgeIds: path.edgeIds,
                          label: `提权路径：${shortNodeName(src)} → ${shortNodeName(dst)}`,
                        })
                      }
                      className="w-full text-left p-3.5 rounded-xl bg-[var(--bg-surface-alt)] hover:bg-[var(--bg-subtle)] border border-[var(--border)] transition cursor-pointer space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold text-[var(--accent)] truncate">
                          {shortNodeName(src)}
                        </span>
                        <span className="text-[var(--text-tertiary)] shrink-0">
                          {path.hops} 跳 →
                        </span>
                        <span className="font-semibold text-[var(--orange)] truncate">
                          {shortNodeName(dst)}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-[var(--red)] truncate">
                        {edgeLabels}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
