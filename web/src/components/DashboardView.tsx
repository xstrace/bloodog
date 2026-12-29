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
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (score / 100) * circumference;
  const strokeColor =
    score >= 80
      ? '#10b981'
      : score >= 60
        ? '#eab308'
        : score >= 40
          ? '#f97316'
          : '#f43f5e';

  return (
    <div className="relative w-36 h-36 flex items-center justify-center shrink-0">
      <svg className="w-36 h-36 -rotate-90" viewBox="0 0 140 140">
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          stroke="rgba(148,163,184,0.14)"
          strokeWidth="10"
        />
        <circle
          cx="70"
          cy="70"
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.7s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold text-white tabular-nums">{score}</span>
        <span
          className="text-xs font-semibold px-2 py-0.5 rounded mt-0.5"
          style={{ backgroundColor: `${strokeColor}22`, color: strokeColor }}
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
    <div className="p-6 max-w-[1440px] mx-auto space-y-6">
      {/* Top Hero Row: Posture Score + Tier-0 Exposure Alert */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        <div className="xl:col-span-2 panel-card rounded-2xl p-6 flex flex-col sm:flex-row items-center gap-6">
          <ScoreGauge score={posture.score} grade={posture.grade} />

          <div className="flex-1 space-y-4 w-full">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="text-xs uppercase tracking-wider text-cyan-400 font-semibold">
                  AD 域身份安全态势评估
                </div>
                <h2 className="text-xl font-bold text-white mt-0.5">
                  {snapshot.metadata.domain}
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  域功能级别：{domainNode?.properties?.functionalLevel || '未知'} · 域控：
                  <span className="font-mono text-slate-300">{snapshot.metadata.dcHost}</span> ·
                  采集模式：{snapshot.metadata.collectionMode === 'mock' ? '模拟演练数据' : '只读 LDAPS'}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => onNavigate('global')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800/90 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold transition cursor-pointer"
                >
                  <Compass className="w-4 h-4 text-emerald-400" />
                  全局纵览
                </button>
                <button
                  onClick={() => onFocusGraph({ mode: 'preset', presetId: 'tier0_paths' })}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-semibold transition cursor-pointer"
                >
                  <Network className="w-4 h-4" />
                  关系图谱分析
                </button>
              </div>
            </div>

            {/* Severity clickable cards */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {(['critical', 'high', 'medium', 'low'] as RiskSeverity[]).map((sev) => {
                const m = SEVERITY_META[sev];
                const count = posture.countsBySeverity[sev];
                return (
                  <button
                    key={sev}
                    onClick={() => onSelectSeverityFilter(sev)}
                    className="rounded-xl bg-slate-900/80 hover:bg-slate-800/80 border border-slate-800 hover:border-slate-700 p-3 text-left transition cursor-pointer"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs text-slate-400">{m.label}风险</span>
                      <span className={`w-2 h-2 rounded-full ${m.dotClass}`} />
                    </div>
                    <div className="text-2xl font-bold text-white mt-1 tabular-nums">
                      {count}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Tier-0 Exposure Spotlight Card */}
        <div className="panel-card rounded-2xl p-6 flex flex-col justify-between relative overflow-hidden">
          <div
            className="absolute -right-10 -top-10 w-36 h-36 rounded-full blur-3xl opacity-20 pointer-events-none"
            style={{
              backgroundColor:
                posture.exposedTier0Principals > 0 ? '#f43f5e' : '#10b981',
            }}
          />
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-amber-400">
                Tier-0 核心暴露面
              </span>
              {posture.exposedTier0Principals > 0 ? (
                <ShieldAlert className="w-5 h-5 text-rose-400" />
              ) : (
                <ShieldCheck className="w-5 h-5 text-emerald-400" />
              )}
            </div>
            <div>
              <div className="flex items-baseline gap-2">
                <span className="text-4xl font-bold text-white tabular-nums">
                  {tier0Paths.length}
                </span>
                <span className="text-sm text-slate-400">条可控提权链路</span>
              </div>
              <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
                共有{' '}
                <strong className="text-rose-300 tabular-nums">
                  {posture.exposedTier0Principals}
                </strong>{' '}
                个非 Tier-0 主体可经由 ACL / GPO / 嵌套组路径触达{' '}
                <strong className="text-amber-300 tabular-nums">
                  {posture.tier0Count}
                </strong>{' '}
                个 Tier-0 核心资产。
              </p>
            </div>
          </div>

          <div className="pt-4 mt-4 border-t border-slate-800/80 flex items-center justify-between">
            <div className="text-xs text-slate-400">
              高危 ACL 边：<span className="text-rose-300 font-semibold tabular-nums">{posture.aclEdgeCount}</span> ·
              委派边：<span className="text-orange-300 font-semibold tabular-nums">{posture.delegationEdgeCount}</span>
            </div>
            <button
              onClick={() => onFocusGraph({ mode: 'preset', presetId: 'tier0_paths' })}
              className="inline-flex items-center gap-1 text-xs font-semibold text-rose-300 hover:text-rose-200 cursor-pointer"
            >
              追踪路径
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Identity Asset Inventory KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3.5">
        {[
          {
            label: '域用户',
            value: posture.countsByNodeType.User,
            sub: `${posture.enabledUsers} 启用 / ${posture.disabledUsers} 禁用`,
            icon: User,
            color: 'text-cyan-400 bg-cyan-500/15',
          },
          {
            label: '安全组',
            value: posture.countsByNodeType.Group,
            sub: `含核心特权组`,
            icon: Users,
            color: 'text-amber-400 bg-amber-500/15',
          },
          {
            label: '计算机 / DC',
            value: posture.countsByNodeType.Computer,
            sub: `含 ${posture.dcCount} 台域控制器`,
            icon: Monitor,
            color: 'text-indigo-400 bg-indigo-500/15',
          },
          {
            label: '组织单位 (OU)',
            value: posture.countsByNodeType.OU,
            sub: `目录容器结构`,
            icon: Building2,
            color: 'text-emerald-400 bg-emerald-500/15',
          },
          {
            label: '组策略 (GPO)',
            value: posture.countsByNodeType.GPO,
            sub: `策略下发控制面`,
            icon: FileCode2,
            color: 'text-pink-400 bg-pink-500/15',
          },
          {
            label: '域信任 / 关系边',
            value: snapshot.edges.length,
            sub: `${posture.countsByNodeType.Trust} 条域信任关系`,
            icon: Link2,
            color: 'text-teal-400 bg-teal-500/15',
          },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <button
              key={card.label}
              onClick={() => onNavigate('assets')}
              className="panel-card rounded-xl p-4 text-left hover:border-slate-600/80 transition cursor-pointer group"
            >
              <div className="flex items-center justify-between mb-2.5">
                <span className="text-xs text-slate-400">{card.label}</span>
                <div className={`w-7 h-7 rounded-lg flex items-center justify-center ${card.color}`}>
                  <Icon className="w-4 h-4" />
                </div>
              </div>
              <div className="text-2xl font-bold text-white tabular-nums group-hover:text-cyan-300 transition">
                {card.value}
              </div>
              <div className="text-[11px] text-slate-500 mt-1 truncate">{card.sub}</div>
            </button>
          );
        })}
      </div>

      {/* Main Analytics Split: Top Findings + Risk Breakdown & Sample Escalation Paths */}
      <div className="grid grid-cols-1 xl:grid-cols-5 gap-5">
        {/* Top Critical & High Findings */}
        <div className="xl:col-span-3 panel-card rounded-2xl p-5 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400" />
              <h3 className="text-sm font-semibold text-white">重点安全风险发现</h3>
              <span className="text-xs text-slate-500">共 {findings.length} 项</span>
            </div>
            <button
              onClick={() => onNavigate('risks')}
              className="text-xs text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 cursor-pointer"
            >
              查看全部审计明细
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="divide-y divide-slate-800/70">
            {findings.slice(0, 7).map((f) => (
              <div
                key={f.id}
                className="py-3.5 first:pt-0 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-[11px] text-slate-500">{f.ruleId}</span>
                    <button
                      onClick={() => onSelectFinding(f.id)}
                      className="text-sm font-medium text-slate-100 hover:text-cyan-300 text-left truncate transition cursor-pointer"
                    >
                      {f.title}
                    </button>
                  </div>
                  <p className="text-xs text-slate-400 line-clamp-1">{f.summary}</p>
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
                    className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-500/20 border border-slate-700 hover:border-cyan-500/40 text-xs text-slate-200 hover:text-cyan-200 transition cursor-pointer inline-flex items-center gap-1"
                  >
                    <Network className="w-3.5 h-3.5" />
                    图谱定位
                  </button>
                  <button
                    onClick={() => onSelectFinding(f.id)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-800/60 hover:bg-slate-700 text-xs text-slate-300 transition cursor-pointer"
                  >
                    详情
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right Column: Category Distribution + Fastest Tier-0 Paths */}
        <div className="xl:col-span-2 space-y-5">
          {/* Category Breakdown */}
          <div className="panel-card rounded-2xl p-5 space-y-3.5">
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-cyan-400" />
              风险维度分布
            </h3>
            <div className="space-y-2.5">
              {categoriesOrder.map((cat) => {
                const count = posture.countsByCategory[cat];
                const pct = Math.round((count / maxCatCount) * 100);
                return (
                  <div key={cat} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-300">{CATEGORY_LABELS[cat]}</span>
                      <span className="font-mono text-slate-400 tabular-nums">{count} 项</span>
                    </div>
                    <div className="h-2 rounded-full bg-slate-800/90 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-indigo-500"
                        style={{ width: `${count > 0 ? Math.max(8, pct) : 0}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Quick Shortest Paths to Tier-0 */}
          <div className="panel-card rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">典型高危提权路径 (Top 4)</h3>
              <button
                onClick={() => onFocusGraph({ mode: 'preset', presetId: 'tier0_paths' })}
                className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                全部图谱
              </button>
            </div>
            {tier0Paths.length === 0 ? (
              <div className="text-xs text-emerald-300 bg-emerald-500/10 border border-emerald-500/25 rounded-xl p-4">
                未检测到从非 Tier-0 主体指向 Tier-0 核心资产的可达控制路径。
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
                      className="w-full text-left p-3 rounded-xl bg-slate-900/80 hover:bg-slate-800/90 border border-slate-800 hover:border-rose-500/40 transition cursor-pointer space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold text-cyan-300 truncate">
                          {shortNodeName(src)}
                        </span>
                        <span className="text-slate-500 shrink-0">{path.hops} 跳 →</span>
                        <span className="font-semibold text-amber-300 truncate">
                          {shortNodeName(dst)}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-rose-300/90 truncate">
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
