import React, { useMemo, useState } from 'react';
import { Filter, Layers } from 'lucide-react';
import { ipToSubnet24, type PcapSankeyLink } from '../engine/pcapAnalyzer';

interface PcapSankeyChartProps {
  links: PcapSankeyLink[];
  selectedIp: string | null;
  onSelectIp: (ip: string) => void;
}

type SankeyMetric = 'bytes' | 'flows' | 'packets';
type DirectionFilter = 'all' | 'outbound' | 'internal' | 'suspicious';
type SankeyGranularity = 'auto' | 'subnet' | 'ip';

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
  isOther?: boolean;
}

interface LayoutRibbon {
  id: string;
  fromId: string;
  toId: string;
  colPair: 0 | 1;
  fromLabel: string;
  toLabel: string;
  clickIp?: string;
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

const MAX_NODES_PER_COL = 10;

export function PcapSankeyChart({ links, selectedIp, onSelectIp }: PcapSankeyChartProps) {
  const [metric, setMetric] = useState<SankeyMetric>('bytes');
  const [dirFilter, setDirFilter] = useState<DirectionFilter>('all');
  const [granularity, setGranularity] = useState<SankeyGranularity>('auto');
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
    const W = 1060;
    const padTop = 36;
    const padBottom = 18;
    const nodeW = 14;
    const colX: [number, number, number] = [175, 495, 805];

    if (filteredLinks.length === 0) {
      return {
        W,
        H: 430,
        colX,
        nodeW,
        nodes: [] as LayoutNode[],
        ribbons: [] as LayoutRibbon[],
        usedSubnetMode: false,
        foldedSrcCount: 0,
        foldedSvcCount: 0,
        foldedDstCount: 0,
        totalUniqueSrc: 0,
        totalUniqueDst: 0,
      };
    }

    const valOf = (l: PcapSankeyLink) =>
      metric === 'bytes' ? Math.max(1, l.bytes) : metric === 'flows' ? Math.max(1, l.flows) : Math.max(1, l.packets);

    // Measure raw IP cardinality to decide automatic /24 subnet aggregation
    const uniqueSrcIps = new Set<string>();
    const uniqueDstIps = new Set<string>();
    for (const l of filteredLinks) {
      uniqueSrcIps.add(l.srcIp);
      uniqueDstIps.add(l.dstIp);
    }
    const usedSubnetMode =
      granularity === 'subnet' ||
      (granularity === 'auto' && (uniqueSrcIps.size > 14 || uniqueDstIps.size > 14));

    // Step 1: Project links to either IP or /24 Subnet keys (preserving selectedIp as solo)
    type ProjLink = {
      srcKey: string;
      srcIp?: string;
      svcKey: string;
      dstKey: string;
      dstIp?: string;
      val: number;
      bytes: number;
      flows: number;
      packets: number;
      suspicious: boolean;
      direction: PcapSankeyLink['direction'];
    };

    const projLinks: ProjLink[] = filteredLinks.map((l) => {
      const srcKey =
        usedSubnetMode && l.srcIp !== selectedIp ? ipToSubnet24(l.srcIp) : l.srcIp;
      const dstKey =
        usedSubnetMode && l.dstIp !== selectedIp ? ipToSubnet24(l.dstIp) : l.dstKey;
      return {
        srcKey,
        srcIp: usedSubnetMode && l.srcIp !== selectedIp ? undefined : l.srcIp,
        svcKey: l.service,
        dstKey,
        dstIp: usedSubnetMode && l.dstIp !== selectedIp ? undefined : l.dstIp,
        val: valOf(l),
        bytes: l.bytes,
        flows: l.flows,
        packets: l.packets,
        suspicious: l.suspicious,
        direction: l.direction,
      };
    });

    // Step 2: Score every key per column and keep Top 10 + 1 flow-conserving "其他 N 个" bucket!
    // Guarantees zero label overlap even with 5,000+ IPs while keeping total volume 100% accurate!
    const scoreCol = (getter: (p: ProjLink) => string) => {
      const m = new Map<string, { total: number; suspicious: boolean }>();
      for (const p of projLinks) {
        const k = getter(p);
        const cur = m.get(k) || { total: 0, suspicious: false };
        cur.total += p.val;
        if (p.suspicious) cur.suspicious = true;
        m.set(k, cur);
      }
      const sorted = Array.from(m.entries()).sort(
        (a, b) => (b[1].suspicious ? 1 : 0) - (a[1].suspicious ? 1 : 0) || b[1].total - a[1].total,
      );
      const keep = new Set(sorted.slice(0, MAX_NODES_PER_COL).map(([k]) => k));
      const folded = Math.max(0, sorted.length - keep.size);
      return { keep, folded };
    };

    const srcTop = scoreCol((p) => p.srcKey);
    const svcTop = scoreCol((p) => p.svcKey);
    const dstTop = scoreCol((p) => p.dstKey);

    const otherSrcLabel = `其他 ${srcTop.folded} 个源${usedSubnetMode ? '网段' : '主机'}`;
    const otherSvcLabel = `其他 ${svcTop.folded} 个协议端口`;
    const otherDstLabel = `其他 ${dstTop.folded} 个目标${usedSubnetMode ? '网段' : '主机'}`;

    const colMaps: [
      Map<string, { label: string; ip?: string; total: number; suspicious: boolean; isOther?: boolean }>,
      Map<string, { label: string; total: number; suspicious: boolean; isOther?: boolean }>,
      Map<string, { label: string; ip?: string; total: number; suspicious: boolean; isOther?: boolean }>,
    ] = [new Map(), new Map(), new Map()];

    const pair01 = new Map<
      string,
      { fromKey: string; toKey: string; clickIp?: string; val: number; bytes: number; flows: number; packets: number; suspicious: boolean; direction: PcapSankeyLink['direction'] }
    >();
    const pair12 = new Map<
      string,
      { fromKey: string; toKey: string; clickIp?: string; val: number; bytes: number; flows: number; packets: number; suspicious: boolean; direction: PcapSankeyLink['direction'] }
    >();

    for (const p of projLinks) {
      const sIsOther = !srcTop.keep.has(p.srcKey);
      const mIsOther = !svcTop.keep.has(p.svcKey);
      const dIsOther = !dstTop.keep.has(p.dstKey);

      const sKey = sIsOther ? otherSrcLabel : p.srcKey;
      const mKey = mIsOther ? otherSvcLabel : p.svcKey;
      const dKey = dIsOther ? otherDstLabel : p.dstKey;

      const s = colMaps[0].get(sKey) || { label: sKey, ip: sIsOther ? undefined : p.srcIp, total: 0, suspicious: false, isOther: sIsOther };
      s.total += p.val;
      if (p.suspicious) s.suspicious = true;
      colMaps[0].set(sKey, s);

      const m = colMaps[1].get(mKey) || { label: mKey, total: 0, suspicious: false, isOther: mIsOther };
      m.total += p.val;
      if (p.suspicious) m.suspicious = true;
      colMaps[1].set(mKey, m);

      const d = colMaps[2].get(dKey) || { label: dKey, ip: dIsOther ? undefined : p.dstIp, total: 0, suspicious: false, isOther: dIsOther };
      d.total += p.val;
      if (p.suspicious) d.suspicious = true;
      colMaps[2].set(dKey, d);

      const k01 = `${sKey}||${mKey}`;
      const r01 = pair01.get(k01) || {
        fromKey: sKey,
        toKey: mKey,
        clickIp: sIsOther ? undefined : p.srcIp,
        val: 0,
        bytes: 0,
        flows: 0,
        packets: 0,
        suspicious: false,
        direction: p.direction,
      };
      r01.val += p.val;
      r01.bytes += p.bytes;
      r01.flows += p.flows;
      r01.packets += p.packets;
      if (p.suspicious) r01.suspicious = true;
      pair01.set(k01, r01);

      const k12 = `${mKey}||${dKey}`;
      const r12 = pair12.get(k12) || {
        fromKey: mKey,
        toKey: dKey,
        clickIp: dIsOther ? undefined : p.dstIp,
        val: 0,
        bytes: 0,
        flows: 0,
        packets: 0,
        suspicious: false,
        direction: p.direction,
      };
      r12.val += p.val;
      r12.bytes += p.bytes;
      r12.flows += p.flows;
      r12.packets += p.packets;
      if (p.suspicious) r12.suspicious = true;
      pair12.set(k12, r12);
    }

    const maxNodes = Math.max(colMaps[0].size, colMaps[1].size, colMaps[2].size);
    const H = Math.max(430, padTop + padBottom + maxNodes * 34);
    const usableH = H - padTop - padBottom;

    const layoutColumn = (
      col: 0 | 1 | 2,
      entries: Array<{ id: string; label: string; ip?: string; total: number; suspicious: boolean; isOther?: boolean }>,
    ): LayoutNode[] => {
      // Keep "Other" bucket cleanly at the bottom of the column
      entries.sort(
        (a, b) =>
          (a.isOther ? 1 : 0) - (b.isOther ? 1 : 0) ||
          (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) ||
          b.total - a.total,
      );
      const gap = 10;
      const totalGap = gap * Math.max(0, entries.length - 1);
      const sumVal = entries.reduce((acc, e) => acc + e.total, 0) || 1;
      const avail = Math.max(80, usableH - totalGap);

      const rawHeights = entries.map((e) => Math.max(16, (e.total / sumVal) * avail));
      const heightSum = rawHeights.reduce((a, b) => a + b, 0) || 1;
      const scale = heightSum > avail ? avail / heightSum : 1;

      let curY = padTop;
      return entries.map((e, idx) => {
        const h = Math.max(14, rawHeights[idx] * scale);
        const color = e.isOther
          ? '#8e8e93'
          : e.suspicious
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
          isOther: e.isOther,
        };
        curY += h + gap;
        return node;
      });
    };

    const nodes0 = layoutColumn(0, Array.from(colMaps[0].entries()).map(([id, v]) => ({ id, ...v })));
    const nodes1 = layoutColumn(1, Array.from(colMaps[1].entries()).map(([id, v]) => ({ id, ...v })));
    const nodes2 = layoutColumn(2, Array.from(colMaps[2].entries()).map(([id, v]) => ({ id, ...v })));
    const allNodes = [...nodes0, ...nodes1, ...nodes2];
    const nodeById = new Map(allNodes.map((n) => [n.id, n]));

    const outOffset = new Map<string, number>();
    const inOffset = new Map<string, number>();
    const ribbons: LayoutRibbon[] = [];

    const buildPairRibbons = (
      colPair: 0 | 1,
      entries: Array<{ fromKey: string; toKey: string; clickIp?: string; val: number; bytes: number; flows: number; packets: number; suspicious: boolean; direction: PcapSankeyLink['direction'] }>,
    ) => {
      entries.sort((a, b) => b.val - a.val);
      entries.forEach((e, idx) => {
        const fromId = `${colPair}:${e.fromKey}`;
        const toId = `${colPair + 1}:${e.toKey}`;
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

        const color = fn.isOther || tn.isOther
          ? '#8e8e93'
          : e.suspicious
            ? '#ff3b30'
            : e.direction === 'outbound'
              ? '#ff9500'
              : e.toKey.startsWith('DNS') || e.fromKey.startsWith('DNS')
                ? '#af52de'
                : '#007aff';

        ribbons.push({
          id: `r_${colPair}_${idx}`,
          fromId,
          toId,
          colPair,
          fromLabel: e.fromKey,
          toLabel: e.toKey,
          clickIp: e.clickIp,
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

    return {
      W,
      H,
      colX,
      nodeW,
      nodes: allNodes,
      ribbons,
      usedSubnetMode,
      foldedSrcCount: srcTop.folded,
      foldedSvcCount: svcTop.folded,
      foldedDstCount: dstTop.folded,
      totalUniqueSrc: uniqueSrcIps.size,
      totalUniqueDst: uniqueDstIps.size,
    };
  }, [filteredLinks, metric, granularity, selectedIp]);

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

          <div className="apple-segmented">
            {(
              [
                { id: 'auto', label: '智能粒度' },
                { id: 'subnet', label: '/24 网段' },
                { id: 'ip', label: '单机 IP' },
              ] as const
            ).map((g) => (
              <button
                key={g.id}
                onClick={() => setGranularity(g.id)}
                data-active={granularity === g.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {g.label}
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
              ? `已高亮与「${hoverTarget.id.slice(2)}」关联的上下游流向通道`
              : layout.usedSubnetMode
                ? `大规模自动按 /24 网段聚合并保留 Top ${MAX_NODES_PER_COL} + 流量守恒「其他」汇总桶（共 ${layout.totalUniqueSrc} 源 → ${layout.totalUniqueDst} 目标）`
                : '悬停任意流带或节点高亮完整流向路径 · 点击任意源/目标 IP 即可隔离聚焦其全部通信与告警'}
        </span>
        <div className="flex items-center gap-3 text-[11px] shrink-0">
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff3b30' }} />异常告警</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff9500' }} />公网外联</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#007aff' }} />内网横向</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#8e8e93' }} />其余汇总</span>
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
              {layout.usedSubnetMode ? '源网段 / 主机 (Source)' : '源主机 (Source IP)'}
            </text>
            <text x={layout.colX[1] + 7} y={18} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--text-secondary)">
              协议 / 目标端口 (Protocol)
            </text>
            <text x={layout.colX[2] + 7} y={18} textAnchor="middle" fontSize="11.5" fontWeight="700" fill="var(--text-secondary)">
              {layout.usedSubnetMode ? '目标网段 / 域名 (Destination)' : '目标主机 / 域名 (Destination)'}
            </text>

            {/* Smooth Cubic Bézier Flow Ribbons */}
            {layout.ribbons.map((r) => {
              const x0 = layout.colX[r.colPair] + layout.nodeW;
              const x1 = layout.colX[r.colPair + 1];
              const cx = (x0 + x1) / 2;
              const d = `M ${x0} ${r.y0} C ${cx} ${r.y0}, ${cx} ${r.y1}, ${x1} ${r.y1}`;
              const active = !highlightedIds || highlightedIds.has(r.id);
              const isExact = hoverTarget?.kind === 'ribbon' && hoverTarget.id === r.id;
              const summary = `${r.fromLabel}  ──▶  ${r.toLabel}  ·  ${fmtBytes(r.bytes)} · ${r.flows} 会话 · ${r.packets} 包${r.suspicious ? '  [⚠ 异常告警流]' : ''}`;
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
                  onClick={() => {
                    if (r.clickIp) onSelectIp(r.clickIp);
                  }}
                />
              );
            })}

            {/* Nodes & Non-Overlapping Labels */}
            {layout.nodes.map((n) => {
              const x = layout.colX[n.col];
              const active = !highlightedIds || highlightedIds.has(n.id);
              const clickable = (n.col === 0 || n.col === 2) && Boolean(n.subIp);
              const shortLabel = n.label.length > 28 ? `${n.label.slice(0, 26)}…` : n.label;
              const labelX = n.col === 0 ? x - 8 : n.col === 2 ? x + layout.nodeW + 8 : x + layout.nodeW / 2;
              const anchor = n.col === 0 ? 'end' : n.col === 2 ? 'start' : 'middle';
              const labelY = n.y + n.h / 2 + 3.5;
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
                      y={labelY}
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
                      fontSize="10.8"
                      fontWeight={n.suspicious ? '700' : '600'}
                      fontFamily='"SF Mono", ui-monospace, Menlo, monospace'
                      fill={n.isOther ? 'var(--text-secondary)' : n.suspicious ? '#ff3b30' : 'var(--text-primary)'}
                    >
                      {shortLabel}
                    </text>
                  )}
                  {n.col !== 1 && n.h >= 28 && (
                    <text
                      x={labelX}
                      y={labelY + 13}
                      textAnchor={anchor}
                      fontSize="9.3"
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
          {(layout.foldedSrcCount > 0 || layout.foldedDstCount > 0 || layout.usedSubnetMode) && (
            <div className="text-center text-[11px] pt-1 pb-1" style={{ color: 'var(--text-tertiary)' }}>
              每列严格收敛 Top {MAX_NODES_PER_COL} + 流量守恒「其他」汇总桶，零标签重叠（全量明细可在「会话流聚合」与「主机画像」检索）
            </div>
          )}
        </div>
      )}
    </div>
  );
}
