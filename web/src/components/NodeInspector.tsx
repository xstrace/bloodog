import React, { useState } from 'react';
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  Check,
  Copy,
  Crosshair,
  GitBranch,
  KeyRound,
  ShieldAlert,
  Wrench,
  X,
} from 'lucide-react';
import type {
  ADEdge,
  ADNode,
  GraphFocusRequest,
  RiskFinding,
} from '../types/snapshot';
import type { ADGraphEngine } from '../engine/graphEngine';
import { getEdgeMeta, isDangerousAclEdge, isDelegationEdge } from '../engine/edgeMeta';
import {
  formatIsoShort,
  NodeTypeBadge,
  SeverityBadge,
  shortNodeName,
} from './uiTheme';

interface NodeInspectorProps {
  engine: ADGraphEngine;
  nodeRiskMap: Map<string, RiskFinding[]>;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onClose: () => void;
  onSelectNode: (nodeId: string) => void;
  onFocusGraph: (req: GraphFocusRequest) => void;
  onExpandNode?: (nodeId: string, direction: 'in' | 'out') => void;
  onTraceToTier0?: (nodeId: string) => void;
  docked?: boolean;
}

export function NodeInspector({
  engine,
  nodeRiskMap,
  selectedNodeId,
  selectedEdgeId,
  onClose,
  onSelectNode,
  onFocusGraph,
  onExpandNode,
  onTraceToTier0,
  docked = false,
}: NodeInspectorProps) {
  const [tab, setTab] = useState<'overview' | 'relations' | 'risks'>('overview');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const node: ADNode | undefined = selectedNodeId
    ? engine.getNode(selectedNodeId)
    : undefined;
  const edge: ADEdge | undefined = selectedEdgeId
    ? engine.getEdge(selectedEdgeId)
    : undefined;

  if (!node && !edge) return null;

  const copyText = (key: string, val: string) => {
    navigator.clipboard?.writeText(val);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const containerClass = docked
    ? 'w-[380px] xl:w-[410px] shrink-0 border-l border-slate-800/90 bg-[#0b1120] flex flex-col h-full overflow-hidden'
    : 'fixed right-0 top-[57px] bottom-0 w-full max-w-[430px] z-40 border-l border-slate-700/80 bg-[#0b1120]/98 backdrop-blur-xl shadow-2xl flex flex-col overflow-hidden';

  // Edge Inspection Mode
  if (edge && !node) {
    const src = engine.getNode(edge.source);
    const dst = engine.getNode(edge.target);
    const meta = getEdgeMeta(edge.type);

    return (
      <aside className={containerClass}>
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <span
              className="w-2.5 h-2.5 rounded-full"
              style={{ backgroundColor: meta.color }}
            />
            <span className="text-sm font-semibold text-white">关系边详情</span>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {/* Visual Source -> Target Card */}
          <div className="rounded-xl bg-slate-900/90 border border-slate-800 p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-sm font-bold text-white">{meta.label}</span>
              {meta.severity !== 'info' && <SeverityBadge severity={meta.severity} />}
            </div>

            <div className="space-y-2 pt-1">
              <button
                onClick={() => src && onSelectNode(src.id)}
                className="w-full p-2.5 rounded-lg bg-slate-800/70 hover:bg-slate-800 border border-slate-700/70 flex items-center justify-between text-left cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-[10px] uppercase text-slate-500">源主体 (Source)</div>
                  <div className="text-xs font-medium text-cyan-300 truncate">
                    {src?.name || edge.source}
                  </div>
                </div>
                {src && <NodeTypeBadge node={src} />}
              </button>

              <div className="flex justify-center text-slate-500">
                <ArrowRight className="w-4 h-4 rotate-90" />
              </div>

              <button
                onClick={() => dst && onSelectNode(dst.id)}
                className="w-full p-2.5 rounded-lg bg-slate-800/70 hover:bg-slate-800 border border-slate-700/70 flex items-center justify-between text-left cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-[10px] uppercase text-slate-500">目标对象 (Target)</div>
                  <div className="text-xs font-medium text-amber-300 truncate">
                    {dst?.name || edge.target}
                  </div>
                </div>
                {dst && <NodeTypeBadge node={dst} />}
              </button>
            </div>
          </div>

          {/* Edge attributes */}
          <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-4 space-y-2 text-xs">
            <div className="text-slate-400 font-semibold mb-1">权限技术说明</div>
            <p className="text-slate-200 leading-relaxed">{meta.description}</p>
            <div className="pt-2 flex flex-wrap gap-2">
              {edge.properties.isAcl && (
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                  来源：DACL 安全描述符
                </span>
              )}
              {edge.properties.inherited !== undefined && (
                <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                  {edge.properties.inherited ? '继承权限 (Inherited)' : '显式直接授权 (Direct)'}
                </span>
              )}
              {edge.properties.spn && (
                <span className="px-2 py-0.5 rounded bg-orange-500/15 text-orange-300 font-mono">
                  SPN: {edge.properties.spn}
                </span>
              )}
              {edge.properties.enforced && (
                <span className="px-2 py-0.5 rounded bg-pink-500/15 text-pink-300">
                  强制生效 (Enforced)
                </span>
              )}
            </div>
          </div>

          <div className="rounded-xl bg-emerald-950/20 border border-emerald-500/25 p-4 space-y-1.5 text-xs">
            <div className="text-emerald-300 font-semibold flex items-center gap-1.5">
              <Wrench className="w-3.5 h-3.5" />
              防御加固建议
            </div>
            <p className="text-slate-200 leading-relaxed">{meta.remediation}</p>
          </div>
        </div>
      </aside>
    );
  }

  if (!node) return null;

  const risks = nodeRiskMap.get(node.id) || [];
  const inEdges = engine.getInEdges(node.id);
  const outEdges = engine.getOutEdges(node.id);
  const effectiveGroups =
    node.type === 'User' || node.type === 'Computer' || node.type === 'Group'
      ? engine.getEffectiveGroups(node.id)
      : [];
  const effectiveMembers =
    node.type === 'Group' ? engine.getEffectiveMembers(node.id) : [];

  const dangerousIn = inEdges.filter(
    (e) => isDangerousAclEdge(e.type) || isDelegationEdge(e.type),
  );
  const dangerousOut = outEdges.filter(
    (e) => isDangerousAclEdge(e.type) || isDelegationEdge(e.type),
  );

  return (
    <aside className={containerClass}>
      {/* Node Header */}
      <div className="px-5 py-4 border-b border-slate-800 space-y-3 bg-[#0e1526]">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 space-y-1.5">
            <div className="flex items-center gap-1.5 flex-wrap">
              <NodeTypeBadge node={node} />
              {node.tier0 && (
                <span className="px-2 py-0.5 text-[11px] font-semibold rounded bg-amber-500/20 text-amber-300 border border-amber-500/40">
                  Tier-0 核心资产
                </span>
              )}
              <span
                className={`px-2 py-0.5 text-[11px] rounded border ${
                  node.enabled
                    ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/25'
                    : 'bg-slate-800 text-slate-400 border-slate-700'
                }`}
              >
                {node.enabled ? '已启用' : '已禁用'}
              </span>
            </div>
            <h3 className="text-base font-bold text-white break-all leading-snug">
              {node.name}
            </h3>
            {node.properties.displayName &&
              node.properties.displayName !== node.properties.samAccountName && (
                <div className="text-xs text-slate-400">
                  {node.properties.displayName}
                </div>
              )}
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Quick Action Buttons */}
        <div className="flex flex-wrap gap-1.5">
          {!docked && (
            <button
              onClick={() => onFocusGraph({ mode: 'node', nodeId: node.id })}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs cursor-pointer"
            >
              <Crosshair className="w-3.5 h-3.5" />
              在图谱中定位
            </button>
          )}
          {onExpandNode && (
            <>
              <button
                onClick={() => onExpandNode(node.id, 'in')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
              >
                <ArrowDownLeft className="w-3.5 h-3.5 text-rose-400" />
                展开入向 ({inEdges.length})
              </button>
              <button
                onClick={() => onExpandNode(node.id, 'out')}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
              >
                <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                展开出向 ({outEdges.length})
              </button>
            </>
          )}
          {onTraceToTier0 && !node.tier0 && (
            <button
              onClick={() => onTraceToTier0(node.id)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-xs text-amber-200 cursor-pointer"
            >
              <GitBranch className="w-3.5 h-3.5" />
              追踪到 Tier-0
            </button>
          )}
        </div>

        {/* Tabs */}
        <div className="flex gap-1 bg-slate-900/90 p-1 rounded-lg border border-slate-800">
          {[
            { id: 'overview', label: '概览属性' },
            {
              id: 'relations',
              label: `控制关系 (${inEdges.length + outEdges.length})`,
            },
            { id: 'risks', label: `关联风险 (${risks.length})` },
          ].map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id as typeof tab)}
              className={`flex-1 py-1.5 px-2 rounded-md text-xs font-medium transition cursor-pointer ${
                tab === t.id
                  ? 'bg-slate-800 text-white shadow'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Tab Content */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
        {tab === 'overview' && (
          <>
            {/* Quick metrics */}
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 text-center">
                <div className="text-slate-500 text-[11px]">高危入向</div>
                <div className="text-lg font-bold text-rose-400 tabular-nums">
                  {dangerousIn.length}
                </div>
              </div>
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 text-center">
                <div className="text-slate-500 text-[11px]">高危出向</div>
                <div className="text-lg font-bold text-orange-400 tabular-nums">
                  {dangerousOut.length}
                </div>
              </div>
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 text-center">
                <div className="text-slate-500 text-[11px]">关联风险</div>
                <div className="text-lg font-bold text-amber-300 tabular-nums">
                  {risks.length}
                </div>
              </div>
            </div>

            {/* Key Properties Table */}
            <div className="rounded-xl bg-slate-900/70 border border-slate-800 divide-y divide-slate-800/70">
              {node.sid && (
                <div className="p-3 flex items-center justify-between gap-2">
                  <span className="text-slate-400 shrink-0">Object SID</span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono text-[11px] text-slate-200 truncate">
                      {node.sid}
                    </span>
                    <button
                      onClick={() => copyText('sid', node.sid!)}
                      className="text-slate-500 hover:text-cyan-300 cursor-pointer"
                    >
                      {copiedKey === 'sid' ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>
              )}

              {node.distinguishedName && (
                <div className="p-3 space-y-1">
                  <div className="text-slate-400">Distinguished Name</div>
                  <div className="font-mono text-[11px] text-slate-300 break-all">
                    {node.distinguishedName}
                  </div>
                </div>
              )}

              {node.properties.description && (
                <div className="p-3 space-y-1">
                  <div className="text-slate-400">描述信息</div>
                  <div className="text-slate-200">{node.properties.description}</div>
                </div>
              )}

              {node.properties.operatingSystem && (
                <div className="p-3 flex items-center justify-between gap-2">
                  <span className="text-slate-400">操作系统</span>
                  <span className="text-slate-200 text-right">
                    {node.properties.operatingSystem}
                  </span>
                </div>
              )}

              {node.properties.functionalLevel && (
                <div className="p-3 flex items-center justify-between gap-2">
                  <span className="text-slate-400">域功能级别</span>
                  <span className="text-slate-200">{node.properties.functionalLevel}</span>
                </div>
              )}

              {node.type === 'Domain' && (
                <>
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-slate-400">MachineAccountQuota</span>
                    <span className="font-mono text-amber-300">
                      {node.properties.machineAccountQuota ?? '-'}
                    </span>
                  </div>
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-slate-400">最小密码长度 / 锁定阈值</span>
                    <span className="font-mono text-slate-200">
                      {node.properties.minPwdLength ?? '-'} /{' '}
                      {node.properties.lockoutThreshold ?? '-'}
                    </span>
                  </div>
                </>
              )}

              {node.properties.lastLogon !== undefined && (
                <div className="p-3 flex items-center justify-between">
                  <span className="text-slate-400">最近登录时间</span>
                  <span className="font-mono text-slate-200">
                    {formatIsoShort(node.properties.lastLogon)}
                  </span>
                </div>
              )}

              {node.properties.pwdLastSet !== undefined && (
                <div className="p-3 flex items-center justify-between">
                  <span className="text-slate-400">密码上次设置</span>
                  <span className="font-mono text-slate-200">
                    {formatIsoShort(node.properties.pwdLastSet)}
                  </span>
                </div>
              )}

              {node.type === 'Computer' && (
                <div className="p-3 flex items-center justify-between">
                  <span className="text-slate-400">LAPS 本地密码托管</span>
                  <span
                    className={
                      node.properties.hasLaps ? 'text-emerald-400' : 'text-amber-400'
                    }
                  >
                    {node.properties.hasLaps ? '已部署' : '未检测到'}
                  </span>
                </div>
              )}

              {node.type === 'Trust' && (
                <>
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-slate-400">信任方向</span>
                    <span className="text-slate-200">{node.properties.direction}</span>
                  </div>
                  <div className="p-3 flex items-center justify-between">
                    <span className="text-slate-400">SID Filtering</span>
                    <span
                      className={
                        node.properties.sidFiltering
                          ? 'text-emerald-400'
                          : 'text-rose-400 font-semibold'
                      }
                    >
                      {node.properties.sidFiltering ? '已开启' : '未开启 (高危)'}
                    </span>
                  </div>
                </>
              )}
            </div>

            {/* UAC Flags */}
            {Array.isArray(node.properties.uacFlags) &&
              node.properties.uacFlags.length > 0 && (
                <div className="space-y-2">
                  <div className="text-slate-400 font-semibold">UAC 属性标志</div>
                  <div className="flex flex-wrap gap-1.5">
                    {node.properties.uacFlags.map((flag: string) => {
                      const risky = [
                        'DONT_REQ_PREAUTH',
                        'TRUSTED_FOR_DELEGATION',
                        'TRUSTED_TO_AUTH_FOR_DELEGATION',
                        'PASSWD_NOTREQD',
                        'USE_DES_KEY_ONLY',
                        'DONT_EXPIRE_PASSWORD',
                      ].includes(flag);
                      return (
                        <span
                          key={flag}
                          className={`px-2 py-0.5 rounded font-mono text-[11px] border ${
                            risky
                              ? 'bg-rose-500/15 text-rose-300 border-rose-500/35'
                              : 'bg-slate-800/80 text-slate-300 border-slate-700'
                          }`}
                        >
                          {flag}
                        </span>
                      );
                    })}
                  </div>
                </div>
              )}

            {/* SPNs */}
            {Array.isArray(node.properties.spns) && node.properties.spns.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-slate-400 font-semibold flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-purple-400" />
                  Service Principal Names (SPN)
                </div>
                <div className="space-y-1">
                  {node.properties.spns.map((spn: string) => (
                    <div
                      key={spn}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-purple-300 break-all"
                    >
                      {spn}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Constrained Delegation targets */}
            {Array.isArray(node.properties.allowedToDelegateTo) &&
              node.properties.allowedToDelegateTo.length > 0 && (
                <div className="space-y-1.5">
                  <div className="text-slate-400 font-semibold">约束委派目标服务</div>
                  <div className="space-y-1">
                    {node.properties.allowedToDelegateTo.map((spn: string) => (
                      <div
                        key={spn}
                        className="px-2.5 py-1.5 rounded-lg bg-orange-950/30 border border-orange-500/30 font-mono text-[11px] text-orange-300 break-all"
                      >
                        {spn}
                      </div>
                    ))}
                  </div>
                </div>
              )}
          </>
        )}

        {tab === 'relations' && (
          <div className="space-y-5">
            {/* Inbound */}
            <div className="space-y-2">
              <div className="text-slate-300 font-semibold flex items-center justify-between">
                <span>入向关系 — 谁能控制 / 属于它 ({inEdges.length})</span>
              </div>
              {inEdges.length === 0 ? (
                <p className="text-slate-500">无入向关系边</p>
              ) : (
                <div className="space-y-1.5">
                  {inEdges.map((e) => {
                    const src = engine.getNode(e.source);
                    const meta = getEdgeMeta(e.type);
                    return (
                      <button
                        key={e.id}
                        onClick={() => onSelectNode(e.source)}
                        className="w-full p-2.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-slate-800 flex items-center justify-between gap-2 text-left cursor-pointer"
                      >
                        <span className="text-slate-200 truncate font-medium">
                          {shortNodeName(src)}
                        </span>
                        <span
                          className="shrink-0 px-2 py-0.5 rounded font-mono text-[10px]"
                          style={{
                            backgroundColor: `${meta.color}22`,
                            color: meta.color,
                          }}
                        >
                          {e.type}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Outbound */}
            <div className="space-y-2">
              <div className="text-slate-300 font-semibold">
                出向关系 — 它控制 / 归属于谁 ({outEdges.length})
              </div>
              {outEdges.length === 0 ? (
                <p className="text-slate-500">无出向关系边</p>
              ) : (
                <div className="space-y-1.5">
                  {outEdges.map((e) => {
                    const dst = engine.getNode(e.target);
                    const meta = getEdgeMeta(e.type);
                    return (
                      <button
                        key={e.id}
                        onClick={() => onSelectNode(e.target)}
                        className="w-full p-2.5 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-slate-800 flex items-center justify-between gap-2 text-left cursor-pointer"
                      >
                        <span
                          className="shrink-0 px-2 py-0.5 rounded font-mono text-[10px]"
                          style={{
                            backgroundColor: `${meta.color}22`,
                            color: meta.color,
                          }}
                        >
                          {e.type}
                        </span>
                        <span className="text-slate-200 truncate font-medium">
                          {shortNodeName(dst)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Effective transitive groups */}
            {effectiveGroups.length > 0 && (
              <div className="space-y-2">
                <div className="text-slate-300 font-semibold">
                  有效安全组归属（含嵌套传递：{effectiveGroups.length}）
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {effectiveGroups.map((g) => (
                    <button
                      key={g.id}
                      onClick={() => onSelectNode(g.id)}
                      className={`px-2 py-1 rounded-md border text-[11px] cursor-pointer ${
                        g.tier0
                          ? 'bg-amber-500/20 text-amber-200 border-amber-500/35'
                          : 'bg-slate-800 text-slate-300 border-slate-700 hover:text-white'
                      }`}
                    >
                      {shortNodeName(g)}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Effective group members */}
            {effectiveMembers.length > 0 && (
              <div className="space-y-2">
                <div className="text-slate-300 font-semibold">
                  有效成员列表（含嵌套：{effectiveMembers.length}）
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {effectiveMembers.slice(0, 40).map((m) => (
                    <button
                      key={m.id}
                      onClick={() => onSelectNode(m.id)}
                      className="px-2 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] text-slate-200 cursor-pointer"
                    >
                      {shortNodeName(m)}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}

        {tab === 'risks' && (
          <div className="space-y-3">
            {risks.length === 0 ? (
              <div className="p-6 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-center text-emerald-300 space-y-1">
                <ShieldAlert className="w-6 h-6 mx-auto opacity-80" />
                <div className="font-medium">当前对象未命中直接安全风险规则</div>
              </div>
            ) : (
              risks.map((f) => (
                <div
                  key={f.id}
                  className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-[11px] text-slate-500">{f.ruleId}</span>
                  </div>
                  <div className="font-semibold text-slate-100 leading-snug">
                    {f.title}
                  </div>
                  <p className="text-slate-400 leading-relaxed">{f.summary}</p>
                  {f.remediation[0] && (
                    <div className="pt-2 border-t border-slate-800 text-[11px] text-emerald-300/90 flex items-start gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-emerald-400" />
                      <span>{f.remediation[0]}</span>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
