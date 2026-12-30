import React, { useMemo, useState } from 'react';
import { Filter, Layers } from 'lucide-react';
import type { PcapSankeyLink } from '../engine/pcapAnalyzer';

interface PcapSankeyChartProps {
  links: PcapSankeyLink[];
  selectedIp: string | null;
  onSelectIp: (ip: string) => void;
}

type SankeyMetric = 'bytes' | 'flows' | 'packets';
type DirectionFilter = 'all' | 'outbound' | 'internal' | 'suspicious';

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtMetric(v: number, m: SankeyMetric): string {
  if (m === 'bytes') return fmtBytes(v);
  if (m === 'flows') return `${v} 流`;
  return `${v.toLocaleString()} 包`;
}

interface LayoutNode {
  id: string;
  label: string;
  subIp?: string;
  col: 0 | 1 | 2;
  total: number;
  y: number;
  h: number;
  color: string;
  suspicious: boolean;
}

interface LayoutRibbon {
  id: string;
  fromId: string;
  toId: string;
  colPair: 0 | 1; // 0: src->svc, 1: svc->dst
  srcIp: string;
  service: string;
  dstKey: string;
  dstIp: string;
  value: number;
  bytes: number;
  flows: number;
  packets: number;
  y0: number;
  y1: number;
  thickness: number;
  color: string;
  suspicious: boolean;
}

export function PcapSankeyChart({ links, selectedIp, onSelectIp }: PcapSankeyChartProps) {
  const [metric, setMetric] = useState<SankeyMetric>('bytes');
  const [dirFilter, setDirFilter] = useState<DirectionFilter>('all');
  const [hoverTarget, setHoverTarget] = useState<
    | { kind: 'node'; id: string }
    | { kind: 'ribbon'; id: string; summary: string; suspicious: boolean }
    | null
  >(null);

  const filteredLinks = useMemo(() => {
    return links.filter((l) => {
      if (selectedIp && l.srcIp !== selectedIp && l.dstIp !== selectedIp) return false;
      if (dirFilter === 'outbound') return l.direction === 'outbound' || l.direction === 'inbound';
      if (dirFilter === 'internal') return l.direction === 'internal';
      if (dirFilter === 'suspicious') return l.suspicious;
      return true;
    });
  }, [links, selectedIp, dirFilter]);

  const layout = useMemo(() => {
    const W = 1040;
    const H = 430;
    const padTop = 36;
    const padBottom = 18;
    const nodeW = 14;
    const colX: [number, number, number] = [155, 478, 792];
    const usableH = H - padTop - padBottom;

    if (filteredLinks.length === 0) {
      return { W, H, colX, nodeW, nodes: [] as LayoutNode[], ribbons: [] as LayoutRibbon[], truncatedCount: 0 };
    }

    const valOf = (l: PcapSankeyLink) =>
      metric === 'bytes' ? Math.max(1, l.bytes) : metric === 'flows' ? Math.max(1, l.flows) : Math.max(1, l.packets);

    // Keep top 28 links so Sankey stays razor-sharp & scannable
    const sorted = [...filteredLinks].sort(
      (a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || valOf(b) - valOf(a),
    );
    const MAX_LINKS = 28;
    const topLinks = sorted.slice(0, MAX_LINKS);
    const truncatedCount = Math.max(0, sorted.length - topLinks.length);

    // Aggregate column totals
    const colMaps: [
      Map<string, { label: string; ip: string; total: number; suspicious: boolean }>,
      Map<string, { label: string; total: number; suspicious: boolean }>,
      Map<string, { label: string; ip: string; total: number; suspicious: boolean }>,
    ] = [new Map(), new Map(), new Map()];

    for (const l of topLinks) {
      const v = valOf(l);
      const s = colMaps[0].get(l.srcIp) || { label: l.srcIp, ip: l.srcIp, total: 0, suspicious: false };
      s.total += v;
      if (l.suspicious) s.suspicious = true;
      colMaps[0].set(l.srcIp, s);

      const m = colMaps[1].get(l.service) || { label: l.service, total: 0, suspicious: false };
      m.total += v;
      if (l.suspicious) m.suspicious = true;
      colMaps[1].set(l.service, m);

      const d = colMaps[2].get(l.dstKey) || { label: l.dstKey, ip: l.dstIp, total: 0, suspicious: false };
      d.total += v;
      if (l.suspicious) d.suspicious = true;
      colMaps[2].set(l.dstKey, d);
    }

    const layoutColumn = (
      col: 0 | 1 | 2,
      entries: Array<{ id: string; label: string; ip?: string; total: number; suspicious: boolean }>,
    ): LayoutNode[] => {
      entries.sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.total - a.total);
      const gap = entries.length > 10 ? 6 : 10;
      const totalGap = gap * Math.max(0, entries.length - 1);
      const sumVal = entries.reduce((acc, e) => acc + e.total, 0) || 1;
      const avail = Math.max(60, usableH - totalGap);

      // Give tiny nodes a minimum 8px visual height so labels never collide
      const rawHeights = entries.map((e) => Math.max(10, (e.total / sumVal) * avail));
      const heightSum = rawHeights.reduce((a, b) => a + b, 0) || 1;
      const scale = heightSum > avail ? avail / heightSum : 1;

      let curY = padTop;
      return entries.map((e, idx) => {
        const h = Math.max(8, rawHeights[idx] * scale);
        const color = e.suspicious
          ? '#ff3b30'
          : col === 0
            ? '#007aff'
            : col === 1
              ? e.label.startsWith('DNS')
                ? '#af52de'
                : '#5856d6'
              : '#ff9500';
        const node: LayoutNode = {
          id: `${col}:${e.id}`,
          label: e.label,
          subIp: e.ip,
          col,
          total: e.total,
          y: curY,
          h,
          color,
          suspicious: e.suspicious,
        };
        curY += h + gap;
        return node;
      });
    };

    const nodes0 = layoutColumn(
      0,
      Array.from(colMaps[0].entries()).map(([id, v]) => ({ id, ...v })),
    );
    const nodes1 = layoutColumn(
      1,
      Array.from(colMaps[1].entries()).map(([id, v]) => ({ id, ...v })),
    );
    const nodes2 = layoutColumn(
      2,
      Array.from(colMaps[2].entries()).map(([id, v]) => ({ id, ...v })),
    );
    const allNodes = [...nodes0, ...nodes1, ...nodes2];
    const nodeById = new Map(allNodes.map((n) => [n.id, n]));

    // Aggregate pair flows for Column 0->1 (Src->Svc) and Column 1->2 (Svc->Dst)
    const pair01 = new Map<string, { srcIp: string; service: string; dstKey: string; dstIp: string; val: number; bytes: number; flows: number; packets: number; suspicious: boolean; direction: PcapSankeyLink['direction'] }>();
    const pair12 = new Map<string, { srcIp: string; service: string; dstKey: string; dstIp: string; val: number; bytes: number; flows: number; packets: number; suspicious: boolean; direction: PcapSankeyLink['direction'] }>();

    for (const l of topLinks) {
      const v = valOf(l);
      const k01 = `${l.srcIp}||${l.service}`;
      const p01 = pair01.get(k01) || {
        srcIp: l.srcIp,
        service: l.service,
        dstKey: l.dstKey,
        dstIp: l.dstIp,
        val: 0,
        bytes: 0,
        flows: 0,
        packets: 0,
        suspicious: false,
        direction: l.direction,
      };
      p01.val += v;
      p01.bytes += l.bytes;
      p01.flows += l.flows;
      p01.packets += l.packets;
      if (l.suspicious) p01.suspicious = true;
      pair01.set(k01, p01);

      const k12 = `${l.service}||${l.dstKey}`;
      const p12 = pair12.get(k12) || {
        srcIp: l.srcIp,
        service: l.service,
        dstKey: l.dstKey,
        dstIp: l.dstIp,
        val: 0,
        bytes: 0,
        flows: 0,
        packets: 0,
        suspicious: false,
        direction: l.direction,
      };
      p12.val += v;
      p12.bytes += l.bytes;
      p12.flows += l.flows;
      p12.packets += l.packets;
      if (l.suspicious) p12.suspicious = true;
      pair12.set(k12, p12);
    }

    const outOffset = new Map<string, number>();
    const inOffset = new Map<string, number>();
    const ribbons: LayoutRibbon[] = [];

    const buildPairRibbons = (
      colPair: 0 | 1,
      entries: Array<{ srcIp: string; service: string; dstKey: string; dstIp: string; val: number; bytes: number; flows: number; packets: number; suspicious: boolean; direction: PcapSankeyLink['direction'] }>,
    ) => {
      entries.sort((a, b) => b.val - a.val);
      entries.forEach((e, idx) => {
        const fromId = colPair === 0 ? `0:${e.srcIp}` : `1:${e.service}`;
        const toId = colPair === 0 ? `1:${e.service}` : `2:${e.dstKey}`;
        const fn = nodeById.get(fromId);
        const tn = nodeById.get(toId);
        if (!fn || !tn) return;

        const thickFrom = Math.max(2, (e.val / Math.max(1, fn.total)) * fn.h);
        const thickTo = Math.max(2, (e.val / Math.max(1, tn.total)) * tn.h);
        const thickness = Math.max(2, Math.min(thickFrom, thickTo));

        const curOut = outOffset.get(fromId) || 0;
        const curIn = inOffset.get(toId) || 0;
        const y0 = fn.y + Math.min(fn.h - thickness / 2, curOut + thickness / 2);
        const y1 = tn.y + Math.min(tn.h - thickness / 2, curIn + thickness / 2);
        outOffset.set(fromId, curOut + thickFrom);
        inOffset.set(toId, curIn + thickTo);

        const color = e.suspicious
          ? '#ff3b30'
          : e.direction === 'outbound'
            ? '#ff9500'
            : e.service.startsWith('DNS')
              ? '#af52de'
              : '#007aff';

        ribbons.push({
          id: `r_${colPair}_${idx}`,
          fromId,
          toId,
          colPair,
          srcIp: e.srcIp,
          service: e.service,
          dstKey: e.dstKey,
          dstIp: e.dstIp,
          value: e.val,
          bytes: e.bytes,
          flows: e.flows,
          packets: e.packets,
          y0,
          y1,
          thickness,
          color,
          suspicious: e.suspicious,
        });
      });
    };

    buildPairRibbons(0, Array.from(pair01.values()));
    buildPairRibbons(1, Array.from(pair12.values()));

    return { W, H, colX, nodeW, nodes: allNodes, ribbons, truncatedCount };
  }, [filteredLinks, metric]);

  // Connected highlight sets when hovering a node
  const highlightedIds = useMemo(() => {
    if (!hoverTarget) return null;
    if (hoverTarget.kind === 'ribbon') return new Set([hoverTarget.id]);
    const set = new Set<string>([hoverTarget.id]);
    for (const r of layout.ribbons) {
      if (r.fromId === hoverTarget.id || r.toId === hoverTarget.id) {
        set.add(r.id);
        set.add(r.fromId);
        set.add(r.toId);
      }
    }
    return set;
  }, [hoverTarget, layout.ribbons]);

  return (
    <div className="space-y-3">
      {/* Controls Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11.5px] font-semibold inline-flex items-center gap-1" style={{ color: 'var(--text-secondary)' }}>
            <Filter className="w-3.5 h-3.5" />
            流向筛选:
          </span>
          <div className="apple-segmented">
            {(
              [
                { id: 'all', label: '全部流量' },
                { id: 'outbound', label: '公网出/入站' },
                { id: 'internal', label: '内网横向' },
                { id: 'suspicious', label: '仅异常告警流' },
              ] as const
            ).map((f) => (
              <button
                key={f.id}
                onClick={() => setDirFilter(f.id)}
                data-active={dirFilter === f.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11.5px] font-semibold inline-flex items-center gap-1" style={{ color: 'var(--text-secondary)' }}>
            <Layers className="w-3.5 h-3.5" />
            流宽权重:
          </span>
          <div className="apple-segmented">
            {(
              [
                { id: 'bytes', label: '流量字节' },
                { id: 'flows', label: '会话次数' },
                { id: 'packets', label: '数据包数' },
              ] as const
            ).map((m) => (
              <button
                key={m.id}
                onClick={() => setMetric(m.id)}
                data-active={metric === m.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {m.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Live Hover Info Strip */}
      <div
        className="px-3.5 py-2 rounded-xl text-[12px] flex flex-wrap items-center justify-between gap-2 min-h-[36px]"
        style={{
          backgroundColor: hoverTarget?.kind === 'ribbon' && hoverTarget.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
          border: `1px solid ${hoverTarget?.kind === 'ribbon' && hoverTarget.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
          color: hoverTarget?.kind === 'ribbon' && hoverTarget.suspicious ? 'var(--red)' : 'var(--text-secondary)',
        }}
      >
        <span className="font-mono">
          {hoverTarget?.kind === 'ribbon'
            ? hoverTarget.summary
            : hoverTarget?.kind === 'node'
              ? `已高亮与「${hoverTarget.id.slice(2)}」关联的上下游流向通道（点击源/目标 IP 可聚焦排查）`
              : '悬停任意流带或节点高亮完整流向路径 · 点击任意源/目标 IP 即可隔离聚焦其全部通信与告警'}
        </span>
        <div className="flex items-center gap-3 text-[11px] shrink-0">
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff3b30' }} />异常告警</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff9500' }} />公网外联</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#007aff' }} />内网横向</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#af52de' }} />DNS</span>
        </div>
      </div>

      {layout.nodes.length === 0 ? (
        <div
          className="h-[260px] rounded-xl flex items-center justify-center text-[13px]"
          style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
        >
          当前筛选条件下暂无流向数据（可切换上方流向筛选或清除主机聚焦）。
        </div>
      ) : (
        <div
          className="rounded-xl overflow-x-auto p-2"
          style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
        >
          <svg
            viewBox={`0 0 ${layout.W} ${layout.H}`}
            className="w-full min-w-[780px] h-auto select-none"
            role="img"
            aria-label="流量流向桑基图"
          >
            {/* Column Headers */}
            <text x={layout.colX[0] + 7} y={18} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--text-secondary)">
              源主机 (Source IP)
            </text>
            <text x={layout.colX[1] + 7} y={18} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--text-secondary)">
              协议 / 目标端口 (Protocol)
            </text>
            <text x={layout.colX[2] + 7} y={18} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--text-secondary)">
              目标主机 / 域名 (Destination)
            </text>

            {/* Smooth Cubic Bézier Flow Ribbons */}
            {layout.ribbons.map((r) => {
              const x0 = layout.colX[r.colPair] + layout.nodeW;
              const x1 = layout.colX[r.colPair + 1];
              const cx = (x0 + x1) / 2;
              const d = `M ${x0} ${r.y0} C ${cx} ${r.y0}, ${cx} ${r.y1}, ${x1} ${r.y1}`;
              const active = !highlightedIds || highlightedIds.has(r.id);
              const isExact = hoverTarget?.kind === 'ribbon' && hoverTarget.id === r.id;
              const summary =
                r.colPair === 0
                  ? `${r.srcIp}  ──▶  ${r.service}  ·  ${fmtBytes(r.bytes)} · ${r.flows} 会话 · ${r.packets} 包${r.suspicious ? '  [⚠ 异常告警流]' : ''}`
                  : `${r.service}  ──▶  ${r.dstKey}  ·  ${fmtBytes(r.bytes)} · ${r.flows} 会话 · ${r.packets} 包${r.suspicious ? '  [⚠ 异常告警流]' : ''}`;
              return (
                <path
                  key={r.id}
                  d={d}
                  fill="none"
                  stroke={r.color}
                  strokeWidth={r.thickness}
                  strokeOpacity={isExact ? 0.88 : active ? (r.suspicious ? 0.56 : 0.34) : 0.06}
                  className="transition-opacity duration-150 cursor-pointer"
                  onMouseEnter={() => setHoverTarget({ kind: 'ribbon', id: r.id, summary, suspicious: r.suspicious })}
                  onMouseLeave={() => setHoverTarget(null)}
                  onClick={() => onSelectIp(r.colPair === 0 ? r.srcIp : r.dstIp)}
                />
              );
            })}

            {/* Nodes & Labels */}
            {layout.nodes.map((n) => {
              const x = layout.colX[n.col];
              const active = !highlightedIds || highlightedIds.has(n.id);
              const clickable = n.col === 0 || n.col === 2;
              const shortLabel = n.label.length > 32 ? `${n.label.slice(0, 30)}…` : n.label;
              const labelX = n.col === 0 ? x - 8 : n.col === 2 ? x + layout.nodeW + 8 : x + layout.nodeW / 2;
              const anchor = n.col === 0 ? 'end' : n.col === 2 ? 'start' : 'middle';
              const labelY = n.col === 1 ? n.y - 4 : n.y + n.h / 2 + 4;
              return (
                <g
                  key={n.id}
                  style={{ opacity: active ? 1 : 0.25 }}
                  className={clickable ? 'cursor-pointer transition-opacity duration-150' : 'transition-opacity duration-150'}
                  onMouseEnter={() => setHoverTarget({ kind: 'node', id: n.id })}
                  onMouseLeave={() => setHoverTarget(null)}
                  onClick={() => {
                    if (clickable && n.subIp) onSelectIp(n.subIp);
                  }}
                >
                  <rect x={x} y={n.y} width={layout.nodeW} height={n.h} rx={4} fill={n.color} />
                  {n.col === 1 ? (
                    <text
                      x={labelX}
                      y={n.y + n.h / 2 + 3.5}
                      textAnchor="middle"
                      fontSize="10.5"
                      fontWeight="700"
                      fontFamily='"SF Mono", ui-monospace, Menlo, monospace'
                      fill="var(--text-primary)"
                      paintOrder="stroke"
                      stroke="var(--bg-surface-alt)"
                      strokeWidth="4"
                    >
                      {shortLabel} ({fmtMetric(n.total, metric)})
                    </text>
                  ) : (
                    <text
                      x={labelX}
                      y={labelY}
                      textAnchor={anchor}
                      fontSize="11"
                      fontWeight={n.suspicious ? '700' : '600'}
                      fontFamily='"SF Mono", ui-monospace, Menlo, monospace'
                      fill={n.suspicious ? '#ff3b30' : 'var(--text-primary)'}
                    >
                      {shortLabel}
                    </text>
                  )}
                  {n.col !== 1 && n.h >= 24 && (
                    <text
                      x={labelX}
                      y={labelY + 13}
                      textAnchor={anchor}
                      fontSize="9.5"
                      fontFamily='"SF Mono", ui-monospace, Menlo, monospace'
                      fill="var(--text-tertiary)"
                    >
                      {fmtMetric(n.total, metric)}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>
          {layout.truncatedCount > 0 && (
            <div className="text-center text-[11px] pt-1 pb-1" style={{ color: 'var(--text-tertiary)' }}>
              已按风险与流量自动收敛 Top 28 条核心流向通道（其余 {layout.truncatedCount} 条低占比长尾流可在「通信会话聚合」检索）
            </div>
          )}
        </div>
      )}
    </div>
  );
}
