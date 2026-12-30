import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Crosshair,
  Database,
  Filter,
  Focus,
  Globe,
  Pause,
  Play,
  Radio,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type {
  PcapDirectedEdge,
  PcapFinding,
  PcapFlow,
  PcapHostSummary,
} from '../engine/pcapAnalyzer';
import { SeverityBadge, type ThemeMode } from './uiTheme';

interface PcapFlowTopologyProps {
  edges: PcapDirectedEdge[];
  hosts: PcapHostSummary[];
  flows: PcapFlow[];
  findings: PcapFinding[];
  theme: ThemeMode;
  selectedIp: string | null;
  onSelectIp: (ip: string | null) => void;
  onHuntIoc: (ioc: string) => void;
}

type TopoFilter = 'all' | 'outbound' | 'internal' | 'suspicious';

interface PositionedHost {
  host: PcapHostSummary;
  zoneCol: 0 | 1 | 2; // 0 = Internal Assets/DNS (Left), 1 = Active Sources (Center Spotlight!), 2 = External Internet (Right)
  x: number;
  y: number;
  w: number;
  h: number;
}

// Compact, crisp 3-column hub-and-spoke layout with wide 122px open flow corridors:
// Left: Internal Assets / DNS (x=16..214)
// Left Corridor: 214..336 (122px open air!)
// Center: Active Internal Sources (x=336..534) -> fans LEFT to LAN, streams RIGHT to Internet with ZERO card crossing!
// Right Corridor: 534..656 (122px open air, Perimeter Dashed Line centered at x=595!)
// Right: External Public Targets (x=656..854)
const CARD_W = 198;
const CARD_H = 78;
const COL_X: [number, number, number] = [16, 336, 656];
const PERIMETER_X = 595;
const CANVAS_W = 870;

function compactProto(proto: string): string {
  if (proto === 'HTTPS/TLS') return 'TLS';
  if (proto === 'PostgreSQL') return 'PGSQL';
  if (proto === 'Kerberos') return 'KRB5';
  return proto;
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function cubicPointAt(
  p0: { x: number; y: number },
  p1: { x: number; y: number },
  p2: { x: number; y: number },
  p3: { x: number; y: number },
  t: number,
): { x: number; y: number } {
  const mt = 1 - t;
  const mt2 = mt * mt;
  const t2 = t * t;
  return {
    x: mt2 * mt * p0.x + 3 * mt2 * t * p1.x + 3 * mt * t2 * p2.x + t2 * t * p3.x,
    y: mt2 * mt * p0.y + 3 * mt2 * t * p1.y + 3 * mt * t2 * p2.y + t2 * t * p3.y,
  };
}

export function PcapFlowTopology({
  edges,
  hosts,
  flows,
  findings,
  theme,
  selectedIp,
  onSelectIp,
  onHuntIoc,
}: PcapFlowTopologyProps) {
  const viewportRef = useRef<HTMLDivElement>(null);
  const [viewportW, setViewportW] = useState(840);
  const [filterMode, setFilterMode] = useState<TopoFilter>('all');
  const [showAllEdges, setShowAllEdges] = useState(false);
  const [animateFlow, setAnimateFlow] = useState(true);
  const [userZoom, setUserZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragOffsets, setDragOffsets] = useState<Record<string, { dx: number; dy: number }>>({});
  const [hoveredHostIp, setHoveredHostIp] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [pinnedTarget, setPinnedTarget] = useState<
    { kind: 'host'; ip: string } | { kind: 'edge'; edgeId: string } | null
  >(null);

  // Measure canvas container width so ALL 3 zones always auto-fit cleanly with zero right clipping!
  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const update = () => {
      if (el.clientWidth > 100) setViewportW(el.clientWidth);
    };
    update();
    if (typeof ResizeObserver !== 'undefined') {
      const ro = new ResizeObserver(update);
      ro.observe(el);
      return () => ro.disconnect();
    }
    window.addEventListener('resize', update);
    return () => window.removeEventListener('resize', update);
  }, []);

  const fitScale = Math.min(1, Math.max(0.62, (viewportW - 12) / CANVAS_W));
  const effectiveZoom = Number((fitScale * userZoom).toFixed(3));

  // Dragging refs (node drag or canvas pan)
  const dragStateRef = useRef<
    | { mode: 'pan'; startX: number; startY: number; origX: number; origY: number }
    | { mode: 'node'; ip: string; startX: number; startY: number; origDx: number; origDy: number; moved: boolean }
    | null
  >(null);

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.ip, h])), [hosts]);

  // Filter & converge edges
  const { visibleEdges, totalFilteredEdges, hiddenEdgeCount } = useMemo(() => {
    const filtered = edges.filter((e) => {
      if (e.direction === 'local') return false;
      if (selectedIp && e.srcIp !== selectedIp && e.dstIp !== selectedIp) return false;
      if (filterMode === 'outbound') return e.direction === 'outbound' || e.direction === 'inbound';
      if (filterMode === 'internal') return e.direction === 'internal';
      if (filterMode === 'suspicious') return e.suspicious;
      return true;
    });
    const MAX_DEFAULT = 24;
    const vis = showAllEdges || selectedIp ? filtered : filtered.slice(0, MAX_DEFAULT);
    return {
      visibleEdges: vis,
      totalFilteredEdges: filtered.length,
      hiddenEdgeCount: Math.max(0, filtered.length - vis.length),
    };
  }, [edges, filterMode, selectedIp, showAllEdges]);

  // Compute Semantic 3-Zone Swimlane Coordinates:
  // Col 0 (Left) = Internal Targets / DB / DNS
  // Col 1 (Center) = Active Internal Sources (Spotlight — fans Left to LAN, Right to Internet!)
  // Col 2 (Right) = External Public Internet Targets
  const { nodeList, nodeByIp, canvasH, zoneCounts } = useMemo(() => {
    const participatingIps = new Set<string>();
    const outEdgeCount = new Map<string, number>();
    const inEdgeCount = new Map<string, number>();

    for (const e of visibleEdges) {
      participatingIps.add(e.srcIp);
      participatingIps.add(e.dstIp);
      outEdgeCount.set(e.srcIp, (outEdgeCount.get(e.srcIp) || 0) + 1);
      inEdgeCount.set(e.dstIp, (inEdgeCount.get(e.dstIp) || 0) + 1);
    }

    const colBuckets: [PcapHostSummary[], PcapHostSummary[], PcapHostSummary[]] = [[], [], []];
    for (const ip of participatingIps) {
      const h = hostMap.get(ip);
      if (!h) continue;
      if (h.zone === 'public') {
        colBuckets[2].push(h);
      } else if (h.role === 'DNS 服务器') {
        colBuckets[0].push(h);
      } else {
        const outs = outEdgeCount.get(ip) || 0;
        const ins = inEdgeCount.get(ip) || 0;
        // Active initiators go to Center Spotlight (Col 1); passive internal targets go to Left LAN column (Col 0)
        if (outs > 0 && (ins === 0 || outs >= ins || h.bytesSent >= h.bytesRecv)) {
          colBuckets[1].push(h);
        } else {
          colBuckets[0].push(h);
        }
      }
    }

    // Sort each swimlane: highest alerts first, then total traffic volume
    for (const col of colBuckets) {
      col.sort((a, b) => b.alertCount - a.alertCount || b.totalBytes - a.totalBytes);
    }

    const maxRows = Math.max(1, colBuckets[0].length, colBuckets[1].length, colBuckets[2].length);
    const gapY = 14;
    const rowStep = CARD_H + gapY;
    const topMargin = 54;
    const bottomMargin = 30;
    const computedH = Math.max(460, topMargin + maxRows * rowStep + bottomMargin);
    const usableH = computedH - topMargin - bottomMargin;

    const list: PositionedHost[] = [];
    const byIp = new Map<string, PositionedHost>();

    colBuckets.forEach((bucket, colIdx) => {
      const totalColH = bucket.length * CARD_H + Math.max(0, bucket.length - 1) * gapY;
      const startY = topMargin + Math.max(0, (usableH - totalColH) / 2);
      bucket.forEach((host, rowIdx) => {
        const off = dragOffsets[host.ip] || { dx: 0, dy: 0 };
        const pos: PositionedHost = {
          host,
          zoneCol: colIdx as 0 | 1 | 2,
          x: COL_X[colIdx] + off.dx,
          y: startY + rowIdx * rowStep + off.dy,
          w: CARD_W,
          h: CARD_H,
        };
        list.push(pos);
        byIp.set(host.ip, pos);
      });
    });

    return {
      nodeList: list,
      nodeByIp: byIp,
      canvasH: computedH,
      zoneCounts: [colBuckets[0].length, colBuckets[1].length, colBuckets[2].length] as [number, number, number],
    };
  }, [visibleEdges, hostMap, dragOffsets]);

  // Active inspect target (hover responds instantly; click pins)
  const activeInspect = useMemo(() => {
    if (hoveredEdgeId) return { kind: 'edge' as const, edgeId: hoveredEdgeId };
    if (hoveredHostIp) return { kind: 'host' as const, ip: hoveredHostIp };
    if (pinnedTarget) return pinnedTarget;
    if (selectedIp && nodeByIp.has(selectedIp)) return { kind: 'host' as const, ip: selectedIp };
    return null;
  }, [hoveredEdgeId, hoveredHostIp, pinnedTarget, selectedIp, nodeByIp]);

  const { highlightHosts, highlightEdges } = useMemo(() => {
    if (!activeInspect) return { highlightHosts: null, highlightEdges: null };
    const hSet = new Set<string>();
    const eSet = new Set<string>();
    if (activeInspect.kind === 'edge') {
      const edge = visibleEdges.find((e) => e.id === activeInspect.edgeId);
      if (edge) {
        eSet.add(edge.id);
        hSet.add(edge.srcIp);
        hSet.add(edge.dstIp);
      }
    } else {
      hSet.add(activeInspect.ip);
      for (const e of visibleEdges) {
        if (e.srcIp === activeInspect.ip || e.dstIp === activeInspect.ip) {
          eSet.add(e.id);
          hSet.add(e.srcIp);
          hSet.add(e.dstIp);
        }
      }
    }
    return { highlightHosts: hSet, highlightEdges: eSet };
  }, [activeInspect, visibleEdges]);

  // Smooth Bézier geometry — because Active Sources are in the CENTER,
  // Center -> Left (LAN) and Center -> Right (Internet) NEVER cross any cards!
  const edgeGeoms = useMemo(() => {
    return visibleEdges
      .map((edge) => {
        const src = nodeByIp.get(edge.srcIp);
        const dst = nodeByIp.get(edge.dstIp);
        if (!src || !dst) return null;

        let p0: { x: number; y: number };
        let p3: { x: number; y: number };
        let p1: { x: number; y: number };
        let p2: { x: number; y: number };

        if (src.zoneCol === dst.zoneCol) {
          // Same-column link (e.g., two active sources talking): curve gracefully on left/right side
          const goRight = src.zoneCol === 0;
          p0 = { x: goRight ? src.x + src.w : src.x, y: src.y + src.h / 2 };
          p3 = { x: goRight ? dst.x + dst.w : dst.x, y: dst.y + dst.h / 2 };
          const bulge = goRight ? 44 : -44;
          p1 = { x: p0.x + bulge, y: p0.y };
          p2 = { x: p3.x + bulge, y: p3.y };
        } else if (src.x < dst.x) {
          // Leftward-to-Rightward (e.g. Center Source -> Right Internet!)
          p0 = { x: src.x + src.w, y: src.y + src.h / 2 };
          p3 = { x: dst.x, y: dst.y + dst.h / 2 };
          const spanX = p3.x - p0.x;
          p1 = { x: p0.x + spanX * 0.45, y: p0.y };
          p2 = { x: p3.x - spanX * 0.45, y: p3.y };
        } else {
          // Rightward-to-Leftward (e.g. Center Source -> Left Internal LAN / DNS!)
          p0 = { x: src.x, y: src.y + src.h / 2 };
          p3 = { x: dst.x + dst.w, y: dst.y + dst.h / 2 };
          const spanX = p0.x - p3.x;
          p1 = { x: p0.x - spanX * 0.45, y: p0.y };
          p2 = { x: p3.x + spanX * 0.45, y: p3.y };
        }

        const d = `M ${p0.x} ${p0.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${p3.x} ${p3.y}`;
        const labelPt = cubicPointAt(p0, p1, p2, p3, 0.5);
        const strokeWidth = Number(Math.min(5.2, 2.0 + Math.log10(edge.totalBytes + 10) * 0.62).toFixed(2));
        const color = edge.suspicious
          ? '#ff3b30'
          : edge.direction === 'outbound'
            ? '#ff9500'
            : edge.protocols.includes('DNS')
              ? '#af52de'
              : '#007aff';
        const markerId = edge.suspicious
          ? 'arrow-red'
          : edge.direction === 'outbound'
            ? 'arrow-orange'
            : edge.protocols.includes('DNS')
              ? 'arrow-purple'
              : 'arrow-blue';

        return { edge, d, p0, p3, labelPt, strokeWidth, color, markerId, isHighVol: edge.totalBytes >= 40000 };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [visibleEdges, nodeByIp]);

  // Pointer handlers for smooth node dragging and canvas panning
  const onCanvasMouseDown = (e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest('[data-node-card="true"]')) return;
    dragStateRef.current = {
      mode: 'pan',
      startX: e.clientX,
      startY: e.clientY,
      origX: pan.x,
      origY: pan.y,
    };
  };

  const onNodeMouseDown = (e: React.MouseEvent, ip: string) => {
    e.stopPropagation();
    const cur = dragOffsets[ip] || { dx: 0, dy: 0 };
    dragStateRef.current = {
      mode: 'node',
      ip,
      startX: e.clientX,
      startY: e.clientY,
      origDx: cur.dx,
      origDy: cur.dy,
      moved: false,
    };
  };

  const onCanvasMouseMove = (e: React.MouseEvent) => {
    const st = dragStateRef.current;
    if (!st) return;
    if (st.mode === 'pan') {
      setPan({ x: st.origX + (e.clientX - st.startX), y: st.origY + (e.clientY - st.startY) });
    } else {
      const dx = (e.clientX - st.startX) / effectiveZoom;
      const dy = (e.clientY - st.startY) / effectiveZoom;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) st.moved = true;
      setDragOffsets((prev) => ({
        ...prev,
        [st.ip]: { dx: st.origDx + dx, dy: st.origDy + dy },
      }));
    }
  };

  const onCanvasMouseUp = () => {
    const st = dragStateRef.current;
    dragStateRef.current = null;
    if (st?.mode === 'node' && !st.moved) {
      setPinnedTarget((prev) =>
        prev?.kind === 'host' && prev.ip === st.ip ? null : { kind: 'host', ip: st.ip },
      );
    }
  };

  // Context inspector data
  const inspectedEdge =
    activeInspect?.kind === 'edge'
      ? visibleEdges.find((e) => e.id === activeInspect.edgeId) || null
      : null;
  const inspectedHost =
    activeInspect?.kind === 'host' ? hostMap.get(activeInspect.ip) || null : null;

  const inspectedEdgeFlows = useMemo(() => {
    if (!inspectedEdge) return [];
    return flows
      .filter((f) => f.srcIp === inspectedEdge.srcIp && f.dstIp === inspectedEdge.dstIp)
      .slice(0, 8);
  }, [inspectedEdge, flows]);

  const inspectedHostPeers = useMemo(() => {
    if (!inspectedHost) return { outbound: [] as PcapDirectedEdge[], inbound: [] as PcapDirectedEdge[] };
    return {
      outbound: edges.filter((e) => e.srcIp === inspectedHost.ip && e.direction !== 'local').slice(0, 8),
      inbound: edges.filter((e) => e.dstIp === inspectedHost.ip && e.direction !== 'local').slice(0, 8),
    };
  }, [inspectedHost, edges]);

  const inspectedHostFindings = useMemo(() => {
    if (!inspectedHost) return [];
    return findings.filter((f) => f.srcIp === inspectedHost.ip || f.dstIp === inspectedHost.ip);
  }, [inspectedHost, findings]);

  const resetViewport = () => {
    setUserZoom(1);
    setPan({ x: 0, y: 0 });
    setDragOffsets({});
  };

  const isDark = theme === 'dark';
  const scaledHeight = Math.round(canvasH * effectiveZoom);
  const frameHeight = Math.min(640, Math.max(490, scaledHeight + 18));

  return (
    <div className="space-y-3">
      {/* Top Interactive Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[11.5px] font-semibold inline-flex items-center gap-1" style={{ color: 'var(--text-secondary)' }}>
            <Filter className="w-3.5 h-3.5" />
            过滤:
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
                onClick={() => setFilterMode(f.id)}
                data-active={filterMode === f.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {f.label}
              </button>
            ))}
          </div>
          {hiddenEdgeCount > 0 && (
            <button
              onClick={() => setShowAllEdges(true)}
              className="px-2.5 py-1 rounded-lg text-[11.5px] font-medium cursor-pointer"
              style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
            >
              + 展开其余 {hiddenEdgeCount} 条流
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setAnimateFlow((v) => !v)}
            className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
            title="开启/暂停实时流量方向流动粒子动画"
          >
            {animateFlow ? <Pause className="w-3 h-3" style={{ color: 'var(--accent)' }} /> : <Play className="w-3 h-3" />}
            {animateFlow ? '流向动画' : '已暂停'}
          </button>
          <div className="inline-flex items-center rounded-lg overflow-hidden" style={{ border: '1px solid var(--border-strong)', backgroundColor: 'var(--bg-surface)' }}>
            <button
              onClick={() => setUserZoom((z) => Math.max(0.7, Number((z - 0.12).toFixed(2))))}
              className="p-1.5 hover:bg-[var(--bg-hover)] cursor-pointer"
              title="缩小"
            >
              <ZoomOut className="w-3.5 h-3.5" style={{ color: 'var(--text-secondary)' }} />
            </button>
            <span className="px-2 font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
              {Math.round(effectiveZoom * 100)}%
            </span>
            <button
              onClick={() => setUserZoom((z) => Math.min(1.5, Number((z + 0.12).toFixed(2))))}
              className="p-1.5 hover:bg-[var(--bg-hover)] cursor-pointer"
              title="放大"
            >
              <ZoomIn className="w-3.5 h-3.5" style={{ color: 'var(--text-secondary)' }} />
            </button>
          </div>
          <button
            onClick={resetViewport}
            className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
            title="重置缩放与拖拽位置"
          >
            <RotateCcw className="w-3 h-3" />
            重置布局
          </button>
        </div>
      </div>

      {/* Main Split Workspace: Left Interactive Flow Canvas + Right Live Inspector */}
      {visibleEdges.length === 0 ? (
        <div
          className="h-[300px] rounded-2xl flex items-center justify-center text-[13px]"
          style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
        >
          当前过滤条件下暂无可展示的网络流向（可切换筛选或清除聚焦）。
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
          {/* LEFT: Auto-Fitting Retina SVG + Interactive HTML Zone Flow Map */}
          <div
            ref={viewportRef}
            className="xl:col-span-8 2xl:col-span-9 rounded-2xl relative overflow-hidden select-none cursor-grab active:cursor-grabbing"
            style={{
              height: frameHeight,
              border: '1px solid var(--border)',
              backgroundColor: isDark ? '#141518' : '#f7f8fc',
              backgroundImage: isDark
                ? 'radial-gradient(rgba(255,255,255,0.06) 1px, transparent 1px)'
                : 'radial-gradient(rgba(0,0,0,0.07) 1px, transparent 1px)',
              backgroundSize: '20px 20px',
            }}
            onMouseDown={onCanvasMouseDown}
            onMouseMove={onCanvasMouseMove}
            onMouseUp={onCanvasMouseUp}
            onMouseLeave={() => {
              dragStateRef.current = null;
              setHoveredHostIp(null);
              setHoveredEdgeId(null);
            }}
          >
            {/* Auto-centered + Auto-scaled Transform Layer */}
            <div
              className="origin-top-left relative"
              style={{
                width: CANVAS_W,
                height: canvasH,
                transform: `translate(${Math.max(0, (viewportW - CANVAS_W * effectiveZoom) / 2) + pan.x}px, ${pan.y}px) scale(${effectiveZoom})`,
              }}
            >
              {/* ZONE 0 (LEFT): Internal Targets / Lateral Assets / DNS */}
              <div
                className="absolute top-3 bottom-3 rounded-2xl pointer-events-none"
                style={{
                  left: COL_X[0] - 10,
                  width: CARD_W + 20,
                  backgroundColor: isDark ? 'rgba(88, 86, 214, 0.05)' : 'rgba(88, 86, 214, 0.035)',
                  border: `1px solid ${isDark ? 'rgba(125,122,255,0.18)' : 'rgba(88,86,214,0.13)'}`,
                }}
              >
                <div className="px-3 pt-2.5 flex items-center justify-between text-[11px] font-semibold" style={{ color: 'var(--indigo)' }}>
                  <span className="inline-flex items-center gap-1.5">
                    <Database className="w-3.5 h-3.5" />
                    内网目标 / DNS ({zoneCounts[0]})
                  </span>
                  <span className="font-mono text-[9.5px] opacity-70">LAN</span>
                </div>
              </div>

              {/* ZONE 1 (CENTER SPOTLIGHT): Active Initiator / Compromised Sources */}
              <div
                className="absolute top-3 bottom-3 rounded-2xl pointer-events-none"
                style={{
                  left: COL_X[1] - 10,
                  width: CARD_W + 20,
                  backgroundColor: isDark ? 'rgba(0, 122, 255, 0.055)' : 'rgba(0, 122, 255, 0.038)',
                  border: `1px solid ${isDark ? 'rgba(10,132,255,0.2)' : 'rgba(0,122,255,0.14)'}`,
                }}
              >
                <div className="px-3 pt-2.5 flex items-center justify-between text-[11px] font-semibold" style={{ color: 'var(--accent)' }}>
                  <span className="inline-flex items-center gap-1.5">
                    <Server className="w-3.5 h-3.5" />
                    内网发起源 ({zoneCounts[1]})
                  </span>
                  <span className="font-mono text-[9.5px] opacity-70">SOURCES</span>
                </div>
              </div>

              {/* Clean Perimeter Firewall Dashed Divider (88px open corridor, ZERO overlap!) */}
              <div
                className="absolute top-4 bottom-4 pointer-events-none flex flex-col items-center -translate-x-1/2"
                style={{ left: PERIMETER_X }}
              >
                <span
                  className="px-2 py-0.5 rounded-full text-[9.5px] font-bold whitespace-nowrap inline-flex items-center gap-1 mb-1.5"
                  style={{
                    backgroundColor: isDark ? '#2c1c1e' : '#fff1f0',
                    color: 'var(--red)',
                    border: '1px solid var(--red-border)',
                  }}
                >
                  <Shield className="w-2.5 h-2.5" />
                  外网边界
                </span>
                <div
                  className="flex-1 w-[1.5px]"
                  style={{
                    backgroundImage: isDark
                      ? 'repeating-linear-gradient(to bottom, rgba(255,69,58,0.45) 0 6px, transparent 6px 12px)'
                      : 'repeating-linear-gradient(to bottom, rgba(255,59,48,0.38) 0 6px, transparent 6px 12px)',
                  }}
                />
              </div>

              {/* ZONE 2 (RIGHT): External Public Internet Destinations */}
              <div
                className="absolute top-3 bottom-3 rounded-2xl pointer-events-none"
                style={{
                  left: COL_X[2] - 10,
                  width: CARD_W + 20,
                  backgroundColor: isDark ? 'rgba(255, 59, 48, 0.055)' : 'rgba(255, 59, 48, 0.032)',
                  border: `1px solid ${isDark ? 'rgba(255,69,58,0.22)' : 'rgba(255,59,48,0.14)'}`,
                }}
              >
                <div className="px-3 pt-2.5 flex items-center justify-between text-[11px] font-semibold" style={{ color: 'var(--red)' }}>
                  <span className="inline-flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5" />
                    公网外部目标 ({zoneCounts[2]})
                  </span>
                  <span className="font-mono text-[9.5px] opacity-70">WAN</span>
                </div>
              </div>

              {/* SVG Directional Animated Flow Curves Layer */}
              <svg
                width={CANVAS_W}
                height={canvasH}
                className="absolute inset-0 pointer-events-none z-10"
                style={{ overflow: 'visible' }}
              >
                <defs>
                  {[
                    { id: 'arrow-red', fill: '#ff3b30' },
                    { id: 'arrow-orange', fill: '#ff9500' },
                    { id: 'arrow-blue', fill: '#007aff' },
                    { id: 'arrow-purple', fill: '#af52de' },
                  ].map((m) => (
                    <marker
                      key={m.id}
                      id={m.id}
                      viewBox="0 0 10 10"
                      refX="8.5"
                      refY="5"
                      markerWidth="5.2"
                      markerHeight="5.2"
                      orient="auto-start-reverse"
                    >
                      <path d="M 0 1.4 L 9 5 L 0 8.6 z" fill={m.fill} />
                    </marker>
                  ))}
                </defs>

                {edgeGeoms.map((g) => {
                  const isHighlighted = !highlightEdges || highlightEdges.has(g.edge.id);
                  const isExactEdge =
                    hoveredEdgeId === g.edge.id ||
                    (pinnedTarget?.kind === 'edge' && pinnedTarget.edgeId === g.edge.id);

                  return (
                    <g
                      key={g.edge.id}
                      style={{
                        opacity: isHighlighted ? 1 : 0.13,
                        transition: 'opacity 140ms ease',
                      }}
                    >
                      {/* Wide invisible hit-area for effortless hover & click */}
                      <path
                        d={g.d}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={16}
                        className="pointer-events-auto cursor-pointer"
                        onMouseEnter={() => setHoveredEdgeId(g.edge.id)}
                        onMouseLeave={() => setHoveredEdgeId(null)}
                        onClick={(e) => {
                          e.stopPropagation();
                          setPinnedTarget((prev) =>
                            prev?.kind === 'edge' && prev.edgeId === g.edge.id
                              ? null
                              : { kind: 'edge', edgeId: g.edge.id },
                          );
                        }}
                      />

                      {/* Soft glow track underneath */}
                      <path
                        d={g.d}
                        fill="none"
                        stroke={g.color}
                        strokeWidth={isExactEdge ? g.strokeWidth + 2.4 : g.strokeWidth}
                        strokeOpacity={isExactEdge ? 0.42 : 0.24}
                        strokeLinecap="round"
                        markerEnd={`url(#${g.markerId})`}
                      />

                      {/* Animated flowing directional dashes moving Src -> Dst! */}
                      <path
                        d={g.d}
                        fill="none"
                        stroke={g.color}
                        strokeWidth={Math.max(1.8, g.strokeWidth * 0.6)}
                        strokeOpacity={isExactEdge ? 1 : 0.85}
                        strokeLinecap="round"
                        className={
                          animateFlow
                            ? g.isHighVol || g.edge.suspicious
                              ? 'bloodog-flow-animated-fast'
                              : 'bloodog-flow-animated'
                            : undefined
                        }
                      />

                      <circle cx={g.p0.x} cy={g.p0.y} r={3} fill={g.color} opacity={0.85} />
                    </g>
                  );
                })}
              </svg>

              {/* Crisp Apple-HIG Interactive Host Cards Layer */}
              {nodeList.map((n) => {
                const h = n.host;
                const isLit = !highlightHosts || highlightHosts.has(h.ip);
                const isSelectedCard =
                  (pinnedTarget?.kind === 'host' && pinnedTarget.ip === h.ip) ||
                  selectedIp === h.ip;
                const isAlert = h.alertCount > 0;
                const total = Math.max(1, h.totalBytes);
                const sentPct = Math.round((h.bytesSent / total) * 100);
                const primaryDomain = h.domains[0];
                const IconComp =
                  h.role === 'DNS 服务器'
                    ? Radio
                    : h.zone === 'public'
                      ? Globe
                      : isAlert
                        ? ShieldAlert
                        : Server;
                const accentCol = isAlert
                  ? 'var(--red)'
                  : h.role === 'DNS 服务器'
                    ? 'var(--purple)'
                    : h.zone === 'public'
                      ? 'var(--orange)'
                      : 'var(--accent)';
                const softBg = isAlert
                  ? 'var(--red-soft)'
                  : h.role === 'DNS 服务器'
                    ? 'var(--purple-soft)'
                    : h.zone === 'public'
                      ? 'var(--orange-soft)'
                      : 'var(--accent-soft)';

                return (
                  <div
                    key={h.ip}
                    data-node-card="true"
                    onMouseDown={(e) => onNodeMouseDown(e, h.ip)}
                    onMouseEnter={() => setHoveredHostIp(h.ip)}
                    onMouseLeave={() => setHoveredHostIp(null)}
                    className={`absolute z-20 rounded-2xl p-2.5 flex flex-col justify-between transition-opacity duration-150 cursor-pointer ${
                      isAlert && isLit ? 'bloodog-alert-ring' : ''
                    }`}
                    style={{
                      left: n.x,
                      top: n.y,
                      width: n.w,
                      height: n.h,
                      opacity: isLit ? 1 : 0.22,
                      backgroundColor: 'var(--bg-surface)',
                      border: isSelectedCard
                        ? '2px solid var(--accent)'
                        : isAlert
                          ? '1.5px solid var(--red-solid)'
                          : '1px solid var(--border-strong)',
                      boxShadow: isSelectedCard
                        ? '0 8px 24px rgba(0,122,255,0.22)'
                        : isDark
                          ? '0 4px 14px rgba(0,0,0,0.4)'
                          : '0 4px 14px rgba(15,23,42,0.06)',
                    }}
                  >
                    <div className="flex items-start gap-2 min-w-0">
                      <div
                        className="w-6.5 h-6.5 rounded-lg flex items-center justify-center shrink-0 mt-0.5"
                        style={{ backgroundColor: softBg, color: accentCol }}
                      >
                        <IconComp className="w-3.5 h-3.5" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-1">
                          <span
                            className="font-mono text-[11.5px] font-bold truncate"
                            style={{ color: 'var(--text-primary)' }}
                            title={primaryDomain ? `${primaryDomain} (${h.ip})` : h.ip}
                          >
                            {h.zone === 'public' && primaryDomain ? primaryDomain : h.ip}
                          </span>
                          {isAlert && (
                            <span
                              className="px-1.5 rounded-full font-mono text-[9px] font-bold shrink-0"
                              style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}
                            >
                              {h.alertCount}告警
                            </span>
                          )}
                        </div>
                        <div className="font-mono text-[10px] truncate" style={{ color: 'var(--text-tertiary)' }}>
                          {h.zone === 'public' && primaryDomain
                            ? h.ip
                            : primaryDomain || `${h.role} · ${h.uniquePeers} 对端`}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between font-mono text-[9.8px]" style={{ color: 'var(--text-secondary)' }}>
                        <span>↑ {fmtBytes(h.bytesSent)}</span>
                        <span>↓ {fmtBytes(h.bytesRecv)}</span>
                      </div>
                      <div className="h-1.5 rounded-full overflow-hidden flex" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                        <div
                          style={{
                            width: `${sentPct}%`,
                            backgroundColor: isAlert ? '#ff3b30' : '#ff9500',
                          }}
                        />
                        <div
                          style={{
                            width: `${100 - sentPct}%`,
                            backgroundColor: '#007aff',
                          }}
                        />
                      </div>
                    </div>
                  </div>
                );
              })}

              {/* Top Overlay Layer (z-30): Crisp Edge Pills ALWAYS above cards, never clipped! */}
              <svg
                width={CANVAS_W}
                height={canvasH}
                className="absolute inset-0 pointer-events-none z-30"
                style={{ overflow: 'visible' }}
              >
                {edgeGeoms.map((g) => {
                  const isHighlighted = !highlightEdges || highlightEdges.has(g.edge.id);
                  const isExactEdge =
                    hoveredEdgeId === g.edge.id ||
                    (pinnedTarget?.kind === 'edge' && pinnedTarget.edgeId === g.edge.id);
                  const showPill =
                    isExactEdge ||
                    (highlightEdges && highlightEdges.has(g.edge.id)) ||
                    (!highlightEdges && (g.edge.direction === 'outbound' || g.isHighVol));
                  if (!showPill) return null;
                  const protoShort = compactProto(g.edge.protocols[0] || 'TCP');
                  const pillText = `${protoShort} · ${fmtBytes(g.edge.totalBytes)}`;
                  const pillW = Math.max(66, Math.round(pillText.length * 6.0 + 16));

                  return (
                    <g
                      key={`pill-${g.edge.id}`}
                      transform={`translate(${g.labelPt.x}, ${g.labelPt.y})`}
                      style={{ opacity: isHighlighted ? 1 : 0.15 }}
                      className="pointer-events-auto cursor-pointer"
                      onMouseEnter={() => setHoveredEdgeId(g.edge.id)}
                      onMouseLeave={() => setHoveredEdgeId(null)}
                      onClick={(e) => {
                        e.stopPropagation();
                        setPinnedTarget((prev) =>
                          prev?.kind === 'edge' && prev.edgeId === g.edge.id
                            ? null
                            : { kind: 'edge', edgeId: g.edge.id },
                        );
                      }}
                    >
                      <rect
                        x={-pillW / 2}
                        y={-9.5}
                        width={pillW}
                        height={19}
                        rx={9.5}
                        fill={
                          isExactEdge
                            ? g.color
                            : isDark
                              ? 'rgba(28,28,31,0.96)'
                              : 'rgba(255,255,255,0.98)'
                        }
                        stroke={g.color}
                        strokeWidth={isExactEdge ? 1.5 : 1}
                      />
                      <text
                        textAnchor="middle"
                        y={3.2}
                        fontSize="9.2"
                        fontWeight="700"
                        fontFamily='"SF Mono", ui-monospace, Menlo, monospace'
                        fill={isExactEdge ? '#ffffff' : g.edge.suspicious ? '#ff3b30' : 'var(--text-primary)'}
                      >
                        {pillText}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Floating Bottom-Left Hint */}
            <div
              className="absolute bottom-2.5 left-3 px-2.5 py-1 rounded-full text-[10.5px] pointer-events-none apple-glass z-30"
              style={{ color: 'var(--text-secondary)' }}
            >
              向左 = 内网横向/DNS · 向右越界 = 公网外联 · 点击任意卡片或流线锁定右侧详情
            </div>
          </div>

          {/* RIGHT: Integrated Apple-Glass Context Inspector Drawer */}
          <div
            className="xl:col-span-4 2xl:col-span-3 rounded-2xl p-4 flex flex-col gap-3 overflow-y-auto"
            style={{
              maxHeight: frameHeight,
              backgroundColor: 'var(--bg-surface-alt)',
              border: '1px solid var(--border)',
            }}
          >
            {inspectedEdge ? (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[11px] font-semibold uppercase tracking-wide" style={{ color: inspectedEdge.suspicious ? 'var(--red)' : 'var(--accent)' }}>
                      定向流量通道详情
                    </div>
                    <div className="font-mono text-[13px] font-bold flex items-center gap-1.5 flex-wrap" style={{ color: 'var(--text-primary)' }}>
                      <span>{inspectedEdge.srcIp}</span>
                      <ArrowRight className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--text-tertiary)' }} />
                      <span style={{ color: inspectedEdge.dstZone === 'public' ? 'var(--red)' : 'var(--accent)' }}>
                        {inspectedEdge.dstIp}
                      </span>
                    </div>
                    {inspectedEdge.dstDomain && (
                      <div className="font-mono text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                        目标域名：{inspectedEdge.dstDomain}
                      </div>
                    )}
                  </div>
                  {pinnedTarget && (
                    <button
                      onClick={() => setPinnedTarget(null)}
                      className="p-1 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                      style={{ color: 'var(--text-tertiary)' }}
                    >
                      <X className="w-4 h-4" />
                    </button>
                  )}
                </div>

                <div className="rounded-xl p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                  <div className="flex items-center justify-between text-[11.5px] font-mono">
                    <span style={{ color: 'var(--red)' }}>↑ 发送 {fmtBytes(inspectedEdge.bytesOut)}</span>
                    <span style={{ color: 'var(--accent)' }}>↓ 接收 {fmtBytes(inspectedEdge.bytesIn)}</span>
                  </div>
                  <div className="h-2 rounded-full overflow-hidden flex" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                    <div
                      style={{
                        width: `${Math.round((inspectedEdge.bytesOut / Math.max(1, inspectedEdge.totalBytes)) * 100)}%`,
                        backgroundColor: inspectedEdge.suspicious ? '#ff3b30' : '#ff9500',
                      }}
                    />
                    <div
                      style={{
                        width: `${Math.round((inspectedEdge.bytesIn / Math.max(1, inspectedEdge.totalBytes)) * 100)}%`,
                        backgroundColor: '#007aff',
                      }}
                    />
                  </div>
                  <div className="flex items-center justify-between text-[11px] font-mono" style={{ color: 'var(--text-tertiary)' }}>
                    <span>{inspectedEdge.flowCount} 会话 · {inspectedEdge.totalPackets} 包</span>
                    <span>上行比 {(inspectedEdge.bytesOut / Math.max(1, inspectedEdge.bytesIn)).toFixed(1)}x</span>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {inspectedEdge.protocols.map((p) => (
                    <span key={p} className="px-2 py-0.5 rounded-full font-mono text-[11px] font-semibold" style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}>
                      {p}
                    </span>
                  ))}
                  {inspectedEdge.ports.slice(0, 8).map((pt) => (
                    <span key={pt} className="px-2 py-0.5 rounded-full font-mono text-[11px]" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                      :{pt}
                    </span>
                  ))}
                </div>

                {inspectedEdge.reasons.length > 0 && (
                  <div className="space-y-1.5">
                    {inspectedEdge.reasons.map((r, i) => (
                      <div key={i} className="p-2.5 rounded-xl text-[11.5px] font-medium" style={{ backgroundColor: 'var(--red-soft)', color: 'var(--red)' }}>
                        ⚠ {r}
                      </div>
                    ))}
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    通道内会话明细 ({inspectedEdgeFlows.length})
                  </div>
                  {inspectedEdgeFlows.map((fl) => (
                    <div
                      key={fl.id}
                      className="p-2.5 rounded-xl font-mono text-[11px] space-y-1"
                      style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-semibold">{fl.appProtocol} :{fl.dstPort}</span>
                        <span style={{ color: 'var(--text-tertiary)' }}>↑{fmtBytes(fl.bytesOut)} ↓{fmtBytes(fl.bytesIn)}</span>
                      </div>
                      {fl.tlsSni && <div style={{ color: 'var(--accent)' }}>SNI: {fl.tlsSni}</div>}
                      {fl.ja3 && <div className="truncate" style={{ color: 'var(--text-tertiary)' }}>JA3: {fl.ja3}</div>}
                      {fl.httpUris?.[0] && (
                        <div className="truncate" style={{ color: 'var(--orange)' }}>
                          {fl.httpMethods?.[0]} {fl.httpUris[0]}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </>
            ) : inspectedHost ? (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[11px] font-semibold uppercase tracking-wide" style={{ color: inspectedHost.alertCount > 0 ? 'var(--red)' : 'var(--accent)' }}>
                      {inspectedHost.role} · 节点实时画像
                    </div>
                    <div className="font-mono text-[15px] font-bold break-all" style={{ color: 'var(--text-primary)' }}>
                      {inspectedHost.ip}
                    </div>
                    {inspectedHost.domains.length > 0 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {inspectedHost.domains.slice(0, 4).map((d) => (
                          <span key={d} className="px-2 py-0.5 rounded-full font-mono text-[10.5px]" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)', color: 'var(--text-secondary)' }}>
                            {d}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                  {pinnedTarget && (
                    <button
                      onClick={() => setPinnedTarget(null)}
                      className="p-1 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                      style={{ color: 'var(--text-tertiary)' }}
                    >
                      <X className="w-4 h-4" />
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap gap-1.5">
                  <button
                    onClick={() => onSelectIp(selectedIp === inspectedHost.ip ? null : inspectedHost.ip)}
                    className="apple-btn-primary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
                  >
                    <Focus className="w-3 h-3" />
                    {selectedIp === inspectedHost.ip ? '恢复全图' : '隔离该主机子图'}
                  </button>
                  <button
                    onClick={() => onHuntIoc(inspectedHost.ip)}
                    className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
                  >
                    <Crosshair className="w-3 h-3" style={{ color: 'var(--orange)' }} />
                    全库反查 IOC
                  </button>
                </div>

                <div className="rounded-xl p-3 space-y-2" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                  <div className="grid grid-cols-2 gap-2 text-[11.5px] font-mono">
                    <div>
                      <div className="text-[10px] font-sans" style={{ color: 'var(--text-tertiary)' }}>总发送 (上行)</div>
                      <div className="font-bold" style={{ color: 'var(--red)' }}>{fmtBytes(inspectedHost.bytesSent)}</div>
                    </div>
                    <div>
                      <div className="text-[10px] font-sans" style={{ color: 'var(--text-tertiary)' }}>总接收 (下行)</div>
                      <div className="font-bold" style={{ color: 'var(--accent)' }}>{fmtBytes(inspectedHost.bytesRecv)}</div>
                    </div>
                  </div>
                  <div className="text-[11px] font-mono flex items-center justify-between pt-1" style={{ borderTop: '1px solid var(--border-subtle)', color: 'var(--text-secondary)' }}>
                    <span>上行比 {inspectedHost.uploadRatio}x</span>
                    <span>{inspectedHost.uniquePeers} 对端 · {inspectedHost.uniqueDstPorts} 端口</span>
                  </div>
                  {inspectedHost.macs.length > 0 && (
                    <div className="text-[10.5px] font-mono" style={{ color: 'var(--text-tertiary)' }}>
                      MAC: {inspectedHost.macs[0]}
                    </div>
                  )}
                  {inspectedHost.ja3Hashes.length > 0 && (
                    <div className="text-[10.5px] font-mono truncate" style={{ color: 'var(--text-tertiary)' }}>
                      JA3: {inspectedHost.ja3Hashes[0]}
                    </div>
                  )}
                </div>

                {inspectedHostFindings.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11.5px] font-semibold flex items-center gap-1" style={{ color: 'var(--red)' }}>
                      <AlertTriangle className="w-3.5 h-3.5" />
                      关联威胁告警 ({inspectedHostFindings.length})
                    </div>
                    {inspectedHostFindings.slice(0, 4).map((f) => (
                      <div key={f.id} className="p-2.5 rounded-xl space-y-1 text-[11.5px]" style={{ backgroundColor: 'var(--red-soft)', border: '1px solid var(--red-border)' }}>
                        <div className="flex items-center gap-1.5">
                          <SeverityBadge severity={f.severity} />
                          <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>{f.category}</span>
                        </div>
                        <div style={{ color: 'var(--red)' }}>{f.title}</div>
                      </div>
                    ))}
                  </div>
                )}

                {inspectedHostPeers.outbound.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                      对外主动发起 ({inspectedHostPeers.outbound.length})
                    </div>
                    {inspectedHostPeers.outbound.map((e) => (
                      <button
                        key={e.id}
                        onClick={() => setPinnedTarget({ kind: 'edge', edgeId: e.id })}
                        className="w-full p-2 rounded-xl text-left font-mono text-[11px] flex items-center justify-between gap-2 cursor-pointer hover:bg-[var(--bg-hover)]"
                        style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}
                      >
                        <span className="truncate font-semibold" style={{ color: e.suspicious ? 'var(--red)' : 'var(--text-primary)' }}>
                          → {e.dstDomain || e.dstIp}
                        </span>
                        <span className="shrink-0" style={{ color: 'var(--text-tertiary)' }}>
                          {e.protocols[0]} · {fmtBytes(e.totalBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <>
                <div className="space-y-0.5">
                  <div className="text-[13px] font-bold flex items-center gap-1.5" style={{ color: 'var(--text-primary)' }}>
                    <Activity className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                    流向上下文检视器
                  </div>
                  <p className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                    悬停或点击左侧任意主机卡片、流动连线，即可在此查看双向字节比、TLS SNI/JA3 与告警明细。
                  </p>
                </div>

                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--red)' }}>
                    高危流向快速定位 ({visibleEdges.filter((e) => e.suspicious).length})
                  </div>
                  {visibleEdges
                    .filter((e) => e.suspicious)
                    .slice(0, 6)
                    .map((e) => (
                      <button
                        key={e.id}
                        onClick={() => setPinnedTarget({ kind: 'edge', edgeId: e.id })}
                        className="w-full p-2.5 rounded-xl text-left space-y-0.5 cursor-pointer transition hover:translate-y-[-1px]"
                        style={{ backgroundColor: 'var(--red-soft)', border: '1px solid var(--red-border)' }}
                      >
                        <div className="flex items-center justify-between gap-1 font-mono text-[11px] font-bold" style={{ color: 'var(--red)' }}>
                          <span className="truncate">{e.srcIp} → {e.dstDomain || e.dstIp}</span>
                          <span className="shrink-0">{fmtBytes(e.totalBytes)}</span>
                        </div>
                        <div className="text-[10.5px] truncate" style={{ color: 'var(--text-secondary)' }}>
                          {e.protocols.join('/')} · {e.reasons[0] || `${e.flowCount} 会话`}
                        </div>
                      </button>
                    ))}
                </div>

                <div className="space-y-1.5 pt-1">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    活跃主机速选 (点击聚焦)
                  </div>
                  <div className="space-y-1">
                    {hosts.slice(0, 5).map((h) => (
                      <button
                        key={h.ip}
                        onClick={() => setPinnedTarget({ kind: 'host', ip: h.ip })}
                        className="w-full px-2.5 py-2 rounded-xl text-left font-mono text-[11px] flex items-center justify-between gap-2 cursor-pointer hover:bg-[var(--bg-hover)]"
                        style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}
                      >
                        <span className="truncate font-semibold" style={{ color: h.alertCount > 0 ? 'var(--red)' : 'var(--text-primary)' }}>
                          {h.domains[0] ? `${h.domains[0]} (${h.ip})` : h.ip}
                        </span>
                        <span className="shrink-0" style={{ color: 'var(--text-tertiary)' }}>
                          {fmtBytes(h.totalBytes)}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* Footer Legend */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
        <span>
          展示 <strong className="font-mono">{visibleEdges.length}</strong> / {totalFilteredEdges} 条定向流向通道（流动虚线方向即真实流量发起方向，粗细按流量对数缩放）
        </span>
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff3b30' }} />高危/异常流</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff9500' }} />公网外联</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#007aff' }} />内网横向</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#af52de' }} />DNS 解析</span>
        </div>
      </div>
    </div>
  );
}
