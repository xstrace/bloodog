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
  ShieldCheck,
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
    ? 'w-[376px] xl:w-[404px] shrink-0 border-l border-[var(--border)] bg-[var(--bg-surface)] flex flex-col h-full overflow-hidden'
    : 'fixed right-0 top-[56px] bottom-0 w-full max-w-[420px] z-40 border-l border-[var(--border)] bg-[var(--bg-surface)] shadow-2xl flex flex-col overflow-hidden';

  if (edge && !node) {
    const src = engine.getNode(edge.source);
    const dst = engine.getNode(edge.target);
    const meta = getEdgeMeta(edge.type);

    return (
      <aside className={containerClass}>
        <div className="px-5 py-4 border-b border-[var(--border)] flex items-center justify-between bg-[var(--bg-surface-alt)]">
          <div className="flex items-center gap-2">
            <span
              className="w-2.5 h-2.5 rounded-full"
              style={{ backgroundColor: meta.color }}
            />
            <span className="text-[14px] font-semibold text-[var(--text-primary)]">
              关系边详情
            </span>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
          <div className="rounded-2xl bg-[var(--bg-surface-alt)] border border-[var(--border)] p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-sm font-semibold text-[var(--text-primary)]">
                {meta.label}
              </span>
              {meta.severity !== 'info' && <SeverityBadge severity={meta.severity} />}
            </div>

            <div className="space-y-2 pt-1">
              <button
                onClick={() => src && onSelectNode(src.id)}
                className="w-full p-3 rounded-xl bg-[var(--bg-surface)] hover:bg-[var(--bg-subtle)] border border-[var(--border)] flex items-center justify-between text-left cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-[10px] text-[var(--text-tertiary)]">源主体 (Source)</div>
                  <div className="text-xs font-semibold text-[var(--accent)] truncate mt-0.5">
                    {src?.name || edge.source}
                  </div>
                </div>
                {src && <NodeTypeBadge node={src} />}
              </button>

              <div className="flex justify-center text-[var(--text-tertiary)]">
                <ArrowRight className="w-4 h-4 rotate-90" />
              </div>

              <button
                onClick={() => dst && onSelectNode(dst.id)}
                className="w-full p-3 rounded-xl bg-[var(--bg-surface)] hover:bg-[var(--bg-subtle)] border border-[var(--border)] flex items-center justify-between text-left cursor-pointer"
              >
                <div className="min-w-0">
                  <div className="text-[10px] text-[var(--text-tertiary)]">目标对象 (Target)</div>
                  <div className="text-xs font-semibold text-[var(--orange)] truncate mt-0.5">
                    {dst?.name || edge.target}
                  </div>
                </div>
                {dst && <NodeTypeBadge node={dst} />}
              </button>
            </div>
          </div>

          <div className="rounded-2xl bg-[var(--bg-surface-alt)] border border-[var(--border)] p-4 space-y-2">
            <div className="font-semibold text-[var(--text-primary)]">权限说明</div>
            <p className="text-[var(--text-secondary)] leading-relaxed">{meta.description}</p>
            <div className="pt-1 flex flex-wrap gap-1.5">
              {edge.properties.isAcl && (
                <span className="px-2 py-0.5 rounded-full bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  DACL 安全描述符
                </span>
              )}
              {edge.properties.inherited !== undefined && (
                <span className="px-2 py-0.5 rounded-full bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
                  {edge.properties.inherited ? '继承权限' : '显式直接授权'}
                </span>
              )}
              {edge.properties.spn && (
                <span
                  className="px-2 py-0.5 rounded-full font-mono"
                  style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
                >
                  {edge.properties.spn}
                </span>
              )}
            </div>
          </div>

          <div
            className="rounded-2xl p-4 space-y-1.5"
            style={{
              backgroundColor: 'var(--green-soft)',
              border: '1px solid var(--green-border)',
            }}
          >
            <div className="font-semibold flex items-center gap-1.5" style={{ color: 'var(--green)' }}>
              <Wrench className="w-3.5 h-3.5" />
              加固建议
            </div>
            <p className="text-[var(--text-primary)] leading-relaxed">{meta.remediation}</p>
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
      {/* Inspector Header */}
      <div className="px-5 py-4 border-b border-[var(--border)] space-y-3 bg-[var(--bg-surface-alt)]">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0 space-y-1.5">
            <div className="flex items-center gap-1.5 flex-wrap">
              <NodeTypeBadge node={node} />
              {node.tier0 && (
                <span
                  className="px-2 py-0.5 text-[11px] font-semibold rounded-full"
                  style={{ backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }}
                >
                  Tier-0
                </span>
              )}
              <span
                className="px-2 py-0.5 text-[11px] font-medium rounded-full"
                style={
                  node.enabled
                    ? { backgroundColor: 'var(--green-soft)', color: 'var(--green)' }
                    : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-tertiary)' }
                }
              >
                {node.enabled ? '已启用' : '已禁用'}
              </span>
            </div>
            <h3 className="text-[15px] font-semibold text-[var(--text-primary)] break-all leading-snug">
              {node.name}
            </h3>
            {node.properties.displayName &&
              node.properties.displayName !== node.properties.samAccountName && (
                <div className="text-xs text-[var(--text-secondary)]">
                  {node.properties.displayName}
                </div>
              )}
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Action Pills */}
        <div className="flex flex-wrap gap-1.5">
          {!docked && (
            <button
              onClick={() => onFocusGraph({ mode: 'node', nodeId: node.id })}
              className="apple-btn-primary px-2.5 py-1.5 text-xs inline-flex items-center gap-1"
            >
              <Crosshair className="w-3.5 h-3.5" />
              图谱定位
            </button>
          )}
          {onExpandNode && (
            <>
              <button
                onClick={() => onExpandNode(node.id, 'in')}
                className="apple-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
              >
                <ArrowDownLeft className="w-3.5 h-3.5 text-[var(--red-solid)]" />
                入向 ({inEdges.length})
              </button>
              <button
                onClick={() => onExpandNode(node.id, 'out')}
                className="apple-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
              >
                <ArrowUpRight className="w-3.5 h-3.5 text-[var(--accent)]" />
                出向 ({outEdges.length})
              </button>
            </>
          )}
          {onTraceToTier0 && !node.tier0 && (
            <button
              onClick={() => onTraceToTier0(node.id)}
              className="apple-btn-secondary px-2.5 py-1 text-xs inline-flex items-center gap-1"
            >
              <GitBranch className="w-3.5 h-3.5 text-[var(--orange-solid)]" />
              追踪 Tier-0
            </button>
          )}
        </div>

        {/* Apple Segmented Tabs */}
        <div className="apple-segmented w-full">
          {[
            { id: 'overview', label: '概览' },
            { id: 'relations', label: `关系 (${inEdges.length + outEdges.length})` },
            { id: 'risks', label: `风险 (${risks.length})` },
          ].map((t) => (
            <button
              key={t.id}
              data-active={tab === t.id}
              onClick={() => setTab(t.id as typeof tab)}
              className="apple-segmented-item flex-1 py-1.5 text-xs"
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
        {tab === 'overview' && (
          <>
            <div className="grid grid-cols-3 gap-2.5">
              <div className="rounded-xl bg-[var(--bg-surface-alt)] border border-[var(--border)] p-3 text-center">
                <div className="text-[var(--text-tertiary)] text-[11px]">高危入向</div>
                <div className="text-lg font-semibold text-[var(--red)] tabular-nums mt-0.5">
                  {dangerousIn.length}
                </div>
              </div>
              <div className="rounded-xl bg-[var(--bg-surface-alt)] border border-[var(--border)] p-3 text-center">
                <div className="text-[var(--text-tertiary)] text-[11px]">高危出向</div>
                <div className="text-lg font-semibold text-[var(--orange)] tabular-nums mt-0.5">
                  {dangerousOut.length}
                </div>
              </div>
              <div className="rounded-xl bg-[var(--bg-surface-alt)] border border-[var(--border)] p-3 text-center">
                <div className="text-[var(--text-tertiary)] text-[11px]">关联风险</div>
                <div className="text-lg font-semibold text-[var(--accent)] tabular-nums mt-0.5">
                  {risks.length}
                </div>
              </div>
            </div>

            {/* Apple Inset Grouped Property Sheet */}
            <div className="rounded-2xl bg-[var(--bg-surface-alt)] border border-[var(--border)] divide-y divide-[var(--border-subtle)]">
              {node.sid && (
                <div className="p-3 flex items-center justify-between gap-2">
                  <span className="text-[var(--text-secondary)] shrink-0">SID</span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="font-mono text-[11px] text-[var(--text-primary)] truncate">
                      {node.sid}
                    </span>
                    <button
                      onClick={() => copyText('sid', node.sid!)}
                      className="text-[var(--text-tertiary)] hover:text-[var(--accent)] cursor-pointer"
                    >
                      {copiedKey === 'sid' ? (
                        <Check className="w-3.5 h-3.5 text-[var(--green)]" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                </div>
              )}

              {node.distinguishedName && (
                <div className="p-3 space-y-1">
                  <div className="text-[var(--text-secondary)]">Distinguished Name</div>
                  <div className="font-mono text-[11px] text-[var(--text-primary)] break-all">
                    {node.distinguishedName}
                  </div>
                </div>
              )}

              {node.properties.description && (
                <div className="p-3 space-y-1">
                  <div className="text-[var(--text-secondary)]">描述</div>
                  <div className="text-[var(--text-primary)]">{node.properties.description}</div>
                </div>
              )}

              {node.properties.operatingSystem && (
                <div className="p-3 flex items-center justify-between gap-2">
                  <span className="text-[var(--text-secondary)]">操作系统</span>
                  <span className="text-[var(--text-primary)] text-right">
                    {node.properties.operatingSystem}
                  </span>
                </div>
              )}

              {node.properties.lastLogon !== undefined && (
                <div className="p-3 flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">最近登录</span>
                  <span className="font-mono text-[var(--text-primary)]">
                    {formatIsoShort(node.properties.lastLogon)}
                  </span>
                </div>
              )}

              {node.properties.pwdLastSet !== undefined && (
                <div className="p-3 flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">密码更新</span>
                  <span className="font-mono text-[var(--text-primary)]">
                    {formatIsoShort(node.properties.pwdLastSet)}
                  </span>
                </div>
              )}

              {node.type === 'Computer' && (
                <div className="p-3 flex items-center justify-between">
                  <span className="text-[var(--text-secondary)]">LAPS 密码托管</span>
                  <span
                    className="font-medium"
                    style={{ color: node.properties.hasLaps ? 'var(--green)' : 'var(--orange)' }}
                  >
                    {node.properties.hasLaps ? '已部署' : '未检测到'}
                  </span>
                </div>
              )}
            </div>

            {Array.isArray(node.properties.uacFlags) && node.properties.uacFlags.length > 0 && (
              <div className="space-y-2">
                <div className="text-[var(--text-secondary)] font-semibold">UAC 标志</div>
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
                        className="px-2 py-0.5 rounded-full font-mono text-[10px]"
                        style={
                          risky
                            ? { backgroundColor: 'var(--red-soft)', color: 'var(--red)' }
                            : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }
                        }
                      >
                        {flag}
                      </span>
                    );
                  })}
                </div>
              </div>
            )}

            {Array.isArray(node.properties.spns) && node.properties.spns.length > 0 && (
              <div className="space-y-1.5">
                <div className="text-[var(--text-secondary)] font-semibold flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-[var(--purple)]" />
                  Service Principal Names
                </div>
                <div className="space-y-1">
                  {node.properties.spns.map((spn: string) => (
                    <div
                      key={spn}
                      className="px-3 py-1.5 rounded-lg bg-[var(--bg-code)] font-mono text-[11px] text-[var(--purple)] break-all"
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
            <div className="space-y-2">
              <div className="text-[var(--text-secondary)] font-semibold">
                入向控制 ({inEdges.length})
              </div>
              {inEdges.length === 0 ? (
                <p className="text-[var(--text-tertiary)]">无入向关系</p>
              ) : (
                <div className="space-y-1.5">
                  {inEdges.map((e) => {
                    const src = engine.getNode(e.source);
                    const meta = getEdgeMeta(e.type);
                    return (
                      <button
                        key={e.id}
                        onClick={() => onSelectNode(e.source)}
                        className="w-full p-2.5 rounded-xl bg-[var(--bg-surface-alt)] hover:bg-[var(--bg-subtle)] border border-[var(--border)] flex items-center justify-between gap-2 text-left cursor-pointer"
                      >
                        <span className="text-[var(--text-primary)] truncate font-medium">
                          {shortNodeName(src)}
                        </span>
                        <span
                          className="shrink-0 px-2 py-0.5 rounded-full font-mono text-[10px] font-semibold"
                          style={{ backgroundColor: `${meta.color}18`, color: meta.color }}
                        >
                          {e.type}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="space-y-2">
              <div className="text-[var(--text-secondary)] font-semibold">
                出向权限 ({outEdges.length})
              </div>
              {outEdges.length === 0 ? (
                <p className="text-[var(--text-tertiary)]">无出向关系</p>
              ) : (
                <div className="space-y-1.5">
                  {outEdges.map((e) => {
                    const dst = engine.getNode(e.target);
                    const meta = getEdgeMeta(e.type);
                    return (
                      <button
                        key={e.id}
                        onClick={() => onSelectNode(e.target)}
                        className="w-full p-2.5 rounded-xl bg-[var(--bg-surface-alt)] hover:bg-[var(--bg-subtle)] border border-[var(--border)] flex items-center justify-between gap-2 text-left cursor-pointer"
                      >
                        <span
                          className="shrink-0 px-2 py-0.5 rounded-full font-mono text-[10px] font-semibold"
                          style={{ backgroundColor: `${meta.color}18`, color: meta.color }}
                        >
                          {e.type}
                        </span>
                        <span className="text-[var(--text-primary)] truncate font-medium">
                          {shortNodeName(dst)}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {effectiveGroups.length > 0 && (
              <div className="space-y-2">
                <div className="text-[var(--text-secondary)] font-semibold">
                  有效安全组归属（含嵌套 {effectiveGroups.length}）
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {effectiveGroups.map((g) => (
                    <button
                      key={g.id}
                      onClick={() => onSelectNode(g.id)}
                      className="px-2.5 py-1 rounded-full text-[11px] font-medium cursor-pointer"
                      style={
                        g.tier0
                          ? { backgroundColor: 'var(--amber-soft)', color: 'var(--amber)' }
                          : { backgroundColor: 'var(--bg-subtle)', color: 'var(--text-primary)' }
                      }
                    >
                      {shortNodeName(g)}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {effectiveMembers.length > 0 && (
              <div className="space-y-2">
                <div className="text-[var(--text-secondary)] font-semibold">
                  有效成员 ({effectiveMembers.length})
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {effectiveMembers.slice(0, 40).map((m) => (
                    <button
                      key={m.id}
                      onClick={() => onSelectNode(m.id)}
                      className="px-2.5 py-1 rounded-full bg-[var(--bg-subtle)] hover:bg-[var(--accent-soft)] text-[11px] text-[var(--text-primary)] cursor-pointer"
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
              <div
                className="p-6 rounded-2xl text-center space-y-1.5"
                style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
              >
                <ShieldCheck className="w-6 h-6 mx-auto" />
                <div className="font-semibold">当前对象未命中直接风险</div>
              </div>
            ) : (
              risks.map((f) => (
                <div
                  key={f.id}
                  className="p-4 rounded-2xl bg-[var(--bg-surface-alt)] border border-[var(--border)] space-y-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="font-mono text-[11px] text-[var(--text-tertiary)]">
                      {f.ruleId}
                    </span>
                  </div>
                  <div className="font-semibold text-[var(--text-primary)] leading-snug">
                    {f.title}
                  </div>
                  <p className="text-[var(--text-secondary)] leading-relaxed">{f.summary}</p>
                  {f.remediation[0] && (
                    <div
                      className="pt-2 border-t border-[var(--border-subtle)] text-[11px] flex items-start gap-1.5"
                      style={{ color: 'var(--green)' }}
                    >
                      <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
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
