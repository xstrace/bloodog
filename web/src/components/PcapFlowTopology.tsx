import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Database,
  Filter,
  Focus,
  Globe,
  Layers,
  Pause,
  Play,
  Radio,
  RotateCcw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  ipToSubnet24,
  type PcapDirectedEdge,
  type PcapFinding,
  type PcapFlow,
  type PcapHostSummary,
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
type GroupMode = 'auto' | 'subnet' | 'ip';
type SortMode = 'risk' | 'bytes' | 'peers';

interface TopoNode {
  id: string;
  kind: 'host' | 'subnet' | 'overflow';
  zoneCol: 0 | 1 | 2;
  label: string;
  sublabel: string;
  ip?: string;
  subnet?: string;
  members: PcapHostSummary[];
  zone: PcapHostSummary['zone'];
  role: string;
  bytesSent: number;
  bytesRecv: number;
  totalBytes: number;
  alertCount: number;
  uniquePeers: number;
  domains: string[];
}

interface PositionedNode {
  node: TopoNode;
  x: number;
  y: number;
  w: number;
  h: number;
}

interface TopoEdge {
  id: string;
  srcId: string;
  dstId: string;
  srcLabel: string;
  dstLabel: string;
  direction: PcapDirectedEdge['direction'];
  dstZone: PcapDirectedEdge['dstZone'];
  dstDomain?: string;
  protocols: string[];
  ports: number[];
  flowCount: number;
  bytesOut: number;
  bytesIn: number;
  totalBytes: number;
  totalPackets: number;
  suspicious: boolean;
  reasons: string[];
  rawEdges: PcapDirectedEdge[];
  isAggregated: boolean;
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

function compareTopoNodes(a: TopoNode, b: TopoNode, sortMode: SortMode): number {
  if (sortMode === 'bytes') {
    return b.totalBytes - a.totalBytes || b.alertCount - a.alertCount;
  }
  if (sortMode === 'peers') {
    return b.uniquePeers - a.uniquePeers || b.members.length - a.members.length || b.alertCount - a.alertCount;
  }
  // 'risk' (default): alert hosts first, then member count / traffic volume
  return (
    (b.alertCount > 0 ? 1 : 0) - (a.alertCount > 0 ? 1 : 0) ||
    b.alertCount - a.alertCount ||
    b.totalBytes - a.totalBytes ||
    b.members.length - a.members.length
  );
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
  const [groupMode, setGroupMode] = useState<GroupMode>('auto');
  const [sortMode, setSortMode] = useState<SortMode>('risk');
  const [perColLimit, setPerColLimit] = useState<number>(7);
  const [canvasQuery, setCanvasQuery] = useState('');
  const [drillSubnet, setDrillSubnet] = useState<string | null>(null);
  const [memberSearch, setMemberSearch] = useState('');
  const [memberPage, setMemberPage] = useState(0);
  const [animateFlow, setAnimateFlow] = useState(true);
  const [userZoom, setUserZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragOffsets, setDragOffsets] = useState<Record<string, { dx: number; dy: number }>>({});
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);
  const [pinnedTarget, setPinnedTarget] = useState<
    { kind: 'node'; nodeId: string } | { kind: 'edge'; edgeId: string } | null
  >(null);

  // Reset per-capture ephemeral drill-down when edges array changes drastically
  useEffect(() => {
    setDrillSubnet(null);
    setPinnedTarget(null);
    setDragOffsets({});
    setPan({ x: 0, y: 0 });
  }, [edges]);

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

  const MAX_FRAME_H = 680;
  const fitScaleW = Math.min(1, Math.max(0.62, (viewportW - 12) / CANVAS_W));

  const dragStateRef = useRef<
    | { mode: 'pan'; startX: number; startY: number; origX: number; origY: number }
    | { mode: 'node'; nodeId: string; startX: number; startY: number; origDx: number; origDy: number; moved: boolean }
    | null
  >(null);

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.ip, h])), [hosts]);

  // 1. Filter raw directed edges by direction, focus IP, drill-down subnet, and quick search query
  const filteredRawEdges = useMemo(() => {
    const q = canvasQuery.trim().toLowerCase();
    return edges.filter((e) => {
      if (e.direction === 'local') return false;
      if (selectedIp && e.srcIp !== selectedIp && e.dstIp !== selectedIp) return false;
      if (drillSubnet && ipToSubnet24(e.srcIp) !== drillSubnet && ipToSubnet24(e.dstIp) !== drillSubnet) {
        return false;
      }
      if (filterMode === 'outbound' && e.direction !== 'outbound' && e.direction !== 'inbound') return false;
      if (filterMode === 'internal' && e.direction !== 'internal') return false;
      if (filterMode === 'suspicious' && !e.suspicious) return false;
      if (q) {
        const srcDom = hostMap.get(e.srcIp)?.domains.join(' ') || '';
        const dstDom = e.dstDomain || hostMap.get(e.dstIp)?.domains.join(' ') || '';
        const hay = `${e.srcIp} ${e.dstIp} ${ipToSubnet24(e.srcIp)} ${ipToSubnet24(e.dstIp)} ${srcDom} ${dstDom} ${e.protocols.join(' ')} ${e.reasons.join(' ')}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [edges, selectedIp, drillSubnet, filterMode, canvasQuery, hostMap]);

  // 2. Build Semantic 3-Zone Graph with AUTOMATIC /24 Subnet Clustering + HARD Per-Column Top-K Overflow Folding!
  //    Guarantees smooth rendering and clear readability even for 500–10,000+ IPs!
  const graphModel = useMemo(() => {
    const participatingIps = new Set<string>();
    const outEdgeCount = new Map<string, number>();
    const inEdgeCount = new Map<string, number>();

    for (const e of filteredRawEdges) {
      participatingIps.add(e.srcIp);
      participatingIps.add(e.dstIp);
      outEdgeCount.set(e.srcIp, (outEdgeCount.get(e.srcIp) || 0) + 1);
      inEdgeCount.set(e.dstIp, (inEdgeCount.get(e.dstIp) || 0) + 1);
    }

    // Assign every participating IP into its semantic swimlane column
    const rawColHosts: [PcapHostSummary[], PcapHostSummary[], PcapHostSummary[]] = [[], [], []];
    const ipToCol = new Map<string, 0 | 1 | 2>();

    for (const ip of participatingIps) {
      const h = hostMap.get(ip);
      if (!h) continue;
      let col: 0 | 1 | 2;
      if (h.zone === 'public') {
        col = 2;
      } else if (h.role === 'DNS 服务器') {
        col = 0;
      } else {
        const outs = outEdgeCount.get(ip) || 0;
        const ins = inEdgeCount.get(ip) || 0;
        if (outs > 0 && (ins === 0 || outs >= ins || h.bytesSent >= h.bytesRecv)) {
          col = 1;
        } else {
          col = 0;
        }
      }
      rawColHosts[col].push(h);
      ipToCol.set(ip, col);
    }

    const totalRawHosts = participatingIps.size;
    const maxRawCol = Math.max(rawColHosts[0].length, rawColHosts[1].length, rawColHosts[2].length);
    // Auto-enable /24 subnet clustering whenever host density exceeds comfortable per-column readability
    const effectiveSubnetMode =
      !drillSubnet &&
      (groupMode === 'subnet' ||
        (groupMode === 'auto' && (totalRawHosts > 18 || maxRawCol > perColLimit + 1)));

    const ipToNodeId = new Map<string, string>();
    const colNodes: [TopoNode[], TopoNode[], TopoNode[]] = [[], [], []];
    let totalFoldedHosts = 0;

    const makeSingleHostNode = (h: PcapHostSummary, col: 0 | 1 | 2): TopoNode => ({
      id: `host:${h.ip}`,
      kind: 'host',
      zoneCol: col,
      label: h.zone === 'public' && h.domains[0] ? h.domains[0] : h.ip,
      sublabel:
        h.zone === 'public' && h.domains[0]
          ? h.ip
          : h.domains[0] || `${h.role} · ${h.uniquePeers} 对端`,
      ip: h.ip,
      members: [h],
      zone: h.zone,
      role: h.role,
      bytesSent: h.bytesSent,
      bytesRecv: h.bytesRecv,
      totalBytes: h.totalBytes,
      alertCount: h.alertCount,
      uniquePeers: h.uniquePeers,
      domains: h.domains,
    });

    const colNames: [string, string, string] = ['内网目标', '内网发起源', '公网目标'];

    ([0, 1, 2] as const).forEach((colIdx) => {
      const bucket = rawColHosts[colIdx];
      let candidates: TopoNode[] = [];

      if (effectiveSubnetMode) {
        // Group hosts by /24 CIDR, while preserving standout solo hosts:
        // - Currently focused IP
        // - High-alert initiators in Center column (e.g. the compromised scanner!)
        // - DNS servers & single-host /24 subnets (no pointless "1-host subnet" wrapper!)
        const bySubnet = new Map<string, PcapHostSummary[]>();
        const standalone: PcapHostSummary[] = [];

        for (const h of bucket) {
          const keepSolo =
            h.ip === selectedIp ||
            h.role === 'DNS 服务器' ||
            (colIdx === 1 && h.alertCount > 0) ||
            (colIdx === 2 && h.alertCount > 0 && h.totalBytes >= 10000);
          if (keepSolo) {
            standalone.push(h);
            continue;
          }
          const sub = ipToSubnet24(h.ip);
          const arr = bySubnet.get(sub) || [];
          arr.push(h);
          bySubnet.set(sub, arr);
        }

        for (const h of standalone) {
          candidates.push(makeSingleHostNode(h, colIdx));
        }

        for (const [sub, members] of bySubnet.entries()) {
          if (members.length === 1) {
            candidates.push(makeSingleHostNode(members[0], colIdx));
          } else {
            members.sort((a, b) => b.alertCount - a.alertCount || b.totalBytes - a.totalBytes);
            const sent = members.reduce((s, m) => s + m.bytesSent, 0);
            const recv = members.reduce((s, m) => s + m.bytesRecv, 0);
            const alerts = members.reduce((s, m) => s + m.alertCount, 0);
            const peers = members.reduce((s, m) => Math.max(s, m.uniquePeers), 0);
            const doms = Array.from(new Set(members.flatMap((m) => m.domains))).slice(0, 4);
            candidates.push({
              id: `subnet:${colIdx}:${sub}`,
              kind: 'subnet',
              zoneCol: colIdx,
              label: sub,
              sublabel: `${members.length} 台${colIdx === 2 ? '公网' : '内网'}主机 · 点击钻取`,
              subnet: sub,
              members,
              zone: colIdx === 2 ? 'public' : 'private',
              role: colIdx === 2 ? '公网网段聚合' : '内网网段聚合',
              bytesSent: sent,
              bytesRecv: recv,
              totalBytes: sent + recv,
              alertCount: alerts,
              uniquePeers: peers,
              domains: doms,
            });
          }
        }
      } else {
        candidates = bucket.map((h) => makeSingleHostNode(h, colIdx));
      }

      candidates.sort((a, b) => compareTopoNodes(a, b, sortMode));

      // HARD SAFETY CEILING per column: max `perColLimit` visible cards + 1 Overflow Cluster Card!
      // Prevents rendering 100–5,000 cards even in Single-IP mode or when focusing a mega-scanner!
      if (candidates.length > perColLimit) {
        const visible = candidates.slice(0, perColLimit);
        const overflowNodes = candidates.slice(perColLimit);
        const overflowMembers = overflowNodes.flatMap((n) => n.members);
        overflowMembers.sort((a, b) => b.alertCount - a.alertCount || b.totalBytes - a.totalBytes);
        totalFoldedHosts += overflowMembers.length;

        const overflowCard: TopoNode = {
          id: `overflow:${colIdx}`,
          kind: 'overflow',
          zoneCol: colIdx,
          label: `+ 其余 ${overflowMembers.length} 台${colNames[colIdx]}`,
          sublabel:
            overflowNodes.some((n) => n.kind === 'subnet')
              ? `含 ${overflowNodes.length} 个网段/主机 · 点击展开清单`
              : `点击右侧分页检索或展开更多`,
          members: overflowMembers,
          zone: colIdx === 2 ? 'public' : 'private',
          role: '长尾折叠聚合',
          bytesSent: overflowMembers.reduce((s, m) => s + m.bytesSent, 0),
          bytesRecv: overflowMembers.reduce((s, m) => s + m.bytesRecv, 0),
          totalBytes: overflowMembers.reduce((s, m) => s + m.totalBytes, 0),
          alertCount: overflowMembers.reduce((s, m) => s + m.alertCount, 0),
          uniquePeers: overflowMembers.reduce((s, m) => Math.max(s, m.uniquePeers), 0),
          domains: Array.from(new Set(overflowMembers.flatMap((m) => m.domains))).slice(0, 6),
        };

        for (const n of visible) {
          for (const m of n.members) ipToNodeId.set(m.ip, n.id);
        }
        for (const m of overflowMembers) ipToNodeId.set(m.ip, overflowCard.id);
        colNodes[colIdx] = [...visible, overflowCard];
      } else {
        for (const n of candidates) {
          for (const m of n.members) ipToNodeId.set(m.ip, n.id);
        }
        colNodes[colIdx] = candidates;
      }
    });

    // Build node lookup & positioned layout
    const maxRows = Math.max(1, colNodes[0].length, colNodes[1].length, colNodes[2].length);
    const gapY = 13;
    const rowStep = CARD_H + gapY;
    const topMargin = 54;
    const bottomMargin = 34;
    const canvasH = Math.max(460, topMargin + maxRows * rowStep + bottomMargin);
    const usableH = canvasH - topMargin - bottomMargin;

    const positionedList: PositionedNode[] = [];
    const nodeById = new Map<string, PositionedNode>();

    colNodes.forEach((col, colIdx) => {
      const totalColH = col.length * CARD_H + Math.max(0, col.length - 1) * gapY;
      const startY = topMargin + Math.max(0, (usableH - totalColH) / 2);
      col.forEach((node, rowIdx) => {
        const off = dragOffsets[node.id] || { dx: 0, dy: 0 };
        const pos: PositionedNode = {
          node,
          x: COL_X[colIdx] + off.dx,
          y: startY + rowIdx * rowStep + off.dy,
          w: CARD_W,
          h: CARD_H,
        };
        positionedList.push(pos);
        nodeById.set(node.id, pos);
      });
    });

    // Merge raw directed edges onto the active TopoNode graph (1 clean curve per TopoNode pair!)
    const mergedEdgeMap = new Map<
      string,
      {
        srcId: string;
        dstId: string;
        direction: PcapDirectedEdge['direction'];
        dstZone: PcapDirectedEdge['dstZone'];
        dstDomain?: string;
        protoSet: Set<string>;
        portSet: Set<number>;
        reasonSet: Set<string>;
        flowCount: number;
        bytesOut: number;
        bytesIn: number;
        totalBytes: number;
        totalPackets: number;
        suspicious: boolean;
        rawEdges: PcapDirectedEdge[];
      }
    >();

    for (const e of filteredRawEdges) {
      const srcId = ipToNodeId.get(e.srcIp);
      const dstId = ipToNodeId.get(e.dstIp);
      if (!srcId || !dstId || srcId === dstId) continue;
      const k = `${srcId}-->${dstId}`;
      let agg = mergedEdgeMap.get(k);
      if (!agg) {
        agg = {
          srcId,
          dstId,
          direction: e.direction,
          dstZone: e.dstZone,
          dstDomain: e.dstDomain,
          protoSet: new Set(),
          portSet: new Set(),
          reasonSet: new Set(),
          flowCount: 0,
          bytesOut: 0,
          bytesIn: 0,
          totalBytes: 0,
          totalPackets: 0,
          suspicious: false,
          rawEdges: [],
        };
        mergedEdgeMap.set(k, agg);
      }
      agg.flowCount += e.flowCount;
      agg.bytesOut += e.bytesOut;
      agg.bytesIn += e.bytesIn;
      agg.totalBytes += e.totalBytes;
      agg.totalPackets += e.totalPackets;
      e.protocols.forEach((p) => agg!.protoSet.add(p));
      e.ports.forEach((pt) => agg!.portSet.add(pt));
      if (e.suspicious) {
        agg.suspicious = true;
        e.reasons.forEach((r) => agg!.reasonSet.add(r));
      }
      agg.rawEdges.push(e);
    }

    // Cap visible merged curves at 48 (prioritizing suspicious & highest volume) so SVG stays silky smooth
    const topoEdges: TopoEdge[] = Array.from(mergedEdgeMap.values())
      .map((a, i) => {
        const srcN = nodeById.get(a.srcId)?.node;
        const dstN = nodeById.get(a.dstId)?.node;
        return {
          id: `te_${i}_${a.srcId}_${a.dstId}`,
          srcId: a.srcId,
          dstId: a.dstId,
          srcLabel: srcN?.label || a.srcId,
          dstLabel: dstN?.label || a.dstId,
          direction: a.direction,
          dstZone: a.dstZone,
          dstDomain: a.rawEdges.length === 1 ? a.dstDomain : undefined,
          protocols: Array.from(a.protoSet),
          ports: Array.from(a.portSet).sort((x, y) => x - y),
          flowCount: a.flowCount,
          bytesOut: a.bytesOut,
          bytesIn: a.bytesIn,
          totalBytes: a.totalBytes,
          totalPackets: a.totalPackets,
          suspicious: a.suspicious,
          reasons: Array.from(a.reasonSet),
          rawEdges: a.rawEdges,
          isAggregated:
            a.rawEdges.length > 1 || srcN?.kind !== 'host' || dstN?.kind !== 'host',
        };
      })
      .sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0) || b.totalBytes - a.totalBytes)
      .slice(0, 48);

    return {
      nodeList: positionedList,
      nodeById,
      topoEdges,
      canvasH,
      zoneRawCounts: [rawColHosts[0].length, rawColHosts[1].length, rawColHosts[2].length] as [number, number, number],
      totalRawHosts,
      totalRawEdges: filteredRawEdges.length,
      effectiveSubnetMode,
      totalFoldedHosts,
    };
  }, [filteredRawEdges, hostMap, groupMode, drillSubnet, perColLimit, sortMode, selectedIp, dragOffsets]);

  // Active inspect target (hover responds instantly; click pins)
  const activeInspect = useMemo(() => {
    if (hoveredEdgeId) return { kind: 'edge' as const, edgeId: hoveredEdgeId };
    if (hoveredNodeId) return { kind: 'node' as const, nodeId: hoveredNodeId };
    if (pinnedTarget) return pinnedTarget;
    if (selectedIp && graphModel.nodeById.has(`host:${selectedIp}`)) {
      return { kind: 'node' as const, nodeId: `host:${selectedIp}` };
    }
    return null;
  }, [hoveredEdgeId, hoveredNodeId, pinnedTarget, selectedIp, graphModel.nodeById]);

  const { highlightNodes, highlightEdges } = useMemo(() => {
    if (!activeInspect) return { highlightNodes: null, highlightEdges: null };
    const nSet = new Set<string>();
    const eSet = new Set<string>();
    if (activeInspect.kind === 'edge') {
      const edge = graphModel.topoEdges.find((e) => e.id === activeInspect.edgeId);
      if (edge) {
        eSet.add(edge.id);
        nSet.add(edge.srcId);
        nSet.add(edge.dstId);
      }
    } else {
      nSet.add(activeInspect.nodeId);
      for (const e of graphModel.topoEdges) {
        if (e.srcId === activeInspect.nodeId || e.dstId === activeInspect.nodeId) {
          eSet.add(e.id);
          nSet.add(e.srcId);
          nSet.add(e.dstId);
        }
      }
    }
    return { highlightNodes: nSet, highlightEdges: eSet };
  }, [activeInspect, graphModel.topoEdges]);

  // Smooth Bézier geometry between 3 columns
  const edgeGeoms = useMemo(() => {
    return graphModel.topoEdges
      .map((edge) => {
        const src = graphModel.nodeById.get(edge.srcId);
        const dst = graphModel.nodeById.get(edge.dstId);
        if (!src || !dst) return null;

        let p0: { x: number; y: number };
        let p3: { x: number; y: number };
        let p1: { x: number; y: number };
        let p2: { x: number; y: number };

        if (src.node.zoneCol === dst.node.zoneCol) {
          const goRight = src.node.zoneCol === 0;
          p0 = { x: goRight ? src.x + src.w : src.x, y: src.y + src.h / 2 };
          p3 = { x: goRight ? dst.x + dst.w : dst.x, y: dst.y + dst.h / 2 };
          const bulge = goRight ? 44 : -44;
          p1 = { x: p0.x + bulge, y: p0.y };
          p2 = { x: p3.x + bulge, y: p3.y };
        } else if (src.x < dst.x) {
          p0 = { x: src.x + src.w, y: src.y + src.h / 2 };
          p3 = { x: dst.x, y: dst.y + dst.h / 2 };
          const spanX = p3.x - p0.x;
          p1 = { x: p0.x + spanX * 0.45, y: p0.y };
          p2 = { x: p3.x - spanX * 0.45, y: p3.y };
        } else {
          p0 = { x: src.x, y: src.y + src.h / 2 };
          p3 = { x: dst.x + dst.w, y: dst.y + dst.h / 2 };
          const spanX = p0.x - p3.x;
          p1 = { x: p0.x - spanX * 0.45, y: p0.y };
          p2 = { x: p3.x + spanX * 0.45, y: p3.y };
        }

        const d = `M ${p0.x} ${p0.y} C ${p1.x} ${p1.y}, ${p2.x} ${p2.y}, ${p3.x} ${p3.y}`;
        const labelPt = cubicPointAt(p0, p1, p2, p3, 0.5);
        const strokeWidth = Number(Math.min(5.2, 2.0 + Math.log10(edge.totalBytes + 10) * 0.62).toFixed(2));
        const isOverflowLink = src.node.kind === 'overflow' || dst.node.kind === 'overflow';
        const color = edge.suspicious
          ? '#ff3b30'
          : isOverflowLink
            ? '#8e8e93'
            : edge.direction === 'outbound'
              ? '#ff9500'
              : edge.protocols.includes('DNS')
                ? '#af52de'
                : '#007aff';
        const markerId = edge.suspicious
          ? 'arrow-red'
          : isOverflowLink
            ? 'arrow-gray'
            : edge.direction === 'outbound'
              ? 'arrow-orange'
              : edge.protocols.includes('DNS')
                ? 'arrow-purple'
                : 'arrow-blue';

        return {
          edge,
          d,
          p0,
          p3,
          labelPt,
          strokeWidth,
          color,
          markerId,
          isHighVol: edge.totalBytes >= 40000,
          isOverflowLink,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [graphModel.topoEdges, graphModel.nodeById]);

  // Auto-throttle CSS animation when edge count is very high (>28 curves) to preserve 60fps
  const shouldAnimate = animateFlow && edgeGeoms.length <= 28;

  const fitScaleH = Math.min(1, Math.max(0.64, (MAX_FRAME_H - 20) / graphModel.canvasH));
  const fitScale = Math.min(fitScaleW, fitScaleH);
  const effectiveZoom = Number((fitScale * userZoom).toFixed(3));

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

  const onNodeMouseDown = (e: React.MouseEvent, nodeId: string) => {
    e.stopPropagation();
    const cur = dragOffsets[nodeId] || { dx: 0, dy: 0 };
    dragStateRef.current = {
      mode: 'node',
      nodeId,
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
        [st.nodeId]: { dx: st.origDx + dx, dy: st.origDy + dy },
      }));
    }
  };

  const onCanvasMouseUp = () => {
    const st = dragStateRef.current;
    dragStateRef.current = null;
    if (st?.mode === 'node' && !st.moved) {
      setMemberSearch('');
      setMemberPage(0);
      setPinnedTarget((prev) =>
        prev?.kind === 'node' && prev.nodeId === st.nodeId ? null : { kind: 'node', nodeId: st.nodeId },
      );
    }
  };

  // Context Inspector Target Resolution
  const inspectedEdge =
    activeInspect?.kind === 'edge'
      ? graphModel.topoEdges.find((e) => e.id === activeInspect.edgeId) || null
      : null;
  const inspectedNode =
    activeInspect?.kind === 'node'
      ? graphModel.nodeById.get(activeInspect.nodeId)?.node || null
      : null;
  const inspectedSingleHost =
    inspectedNode?.kind === 'host' && inspectedNode.ip ? hostMap.get(inspectedNode.ip) || null : null;

  const inspectedEdgeFlows = useMemo(() => {
    if (!inspectedEdge) return [];
    const pairSet = new Set(inspectedEdge.rawEdges.map((r) => `${r.srcIp}->${r.dstIp}`));
    return flows.filter((f) => pairSet.has(`${f.srcIp}->${f.dstIp}`)).slice(0, 12);
  }, [inspectedEdge, flows]);

  const inspectedHostPeers = useMemo(() => {
    if (!inspectedSingleHost) return { outbound: [] as PcapDirectedEdge[], inbound: [] as PcapDirectedEdge[] };
    return {
      outbound: edges.filter((e) => e.srcIp === inspectedSingleHost.ip && e.direction !== 'local').slice(0, 10),
      inbound: edges.filter((e) => e.dstIp === inspectedSingleHost.ip && e.direction !== 'local').slice(0, 10),
    };
  }, [inspectedSingleHost, edges]);

  const inspectedHostFindings = useMemo(() => {
    if (!inspectedSingleHost) return [];
    return findings.filter((f) => f.srcIp === inspectedSingleHost.ip || f.dstIp === inspectedSingleHost.ip);
  }, [inspectedSingleHost, findings]);

  // Paginated member browser for Subnet or Overflow Cluster cards
  const clusterMembersView = useMemo(() => {
    if (!inspectedNode || inspectedNode.kind === 'host') return { items: [] as PcapHostSummary[], total: 0, pages: 1 };
    const q = memberSearch.trim().toLowerCase();
    const list = q
      ? inspectedNode.members.filter(
          (m) =>
            m.ip.toLowerCase().includes(q) ||
            m.domains.some((d) => d.toLowerCase().includes(q)) ||
            m.protocols.some((p) => p.toLowerCase().includes(q)),
        )
      : inspectedNode.members;
    const PAGE = 15;
    const pages = Math.max(1, Math.ceil(list.length / PAGE));
    const safePage = Math.min(memberPage, pages - 1);
    return {
      items: list.slice(safePage * PAGE, (safePage + 1) * PAGE),
      total: list.length,
      pages,
      safePage,
    };
  }, [inspectedNode, memberSearch, memberPage]);

  const resetViewport = () => {
    setUserZoom(1);
    setPan({ x: 0, y: 0 });
    setDragOffsets({});
  };

  const isDark = theme === 'dark';
  const scaledHeight = Math.round(graphModel.canvasH * effectiveZoom);
  const frameHeight = Math.min(MAX_FRAME_H, Math.max(500, scaledHeight + 20));
  const isCompressed = graphModel.effectiveSubnetMode || graphModel.totalFoldedHosts > 0;

  return (
    <div className="space-y-3">
      {/* Row 1: Primary Filters + View Granularity + Controls */}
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

          {/* Granularity Mode Switcher (Crucial for 100-10,000 IP scale!) */}
          <div className="apple-segmented">
            {(
              [
                { id: 'auto', label: '智能聚合' },
                { id: 'subnet', label: '/24 网段' },
                { id: 'ip', label: '单机 IP' },
              ] as const
            ).map((g) => (
              <button
                key={g.id}
                onClick={() => {
                  setGroupMode(g.id);
                  setDrillSubnet(null);
                  setPinnedTarget(null);
                }}
                data-active={groupMode === g.id && !drillSubnet}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {g.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {/* Quick In-Canvas Search */}
          <div className="relative w-44 sm:w-52">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
            <input
              type="text"
              value={canvasQuery}
              onChange={(e) => setCanvasQuery(e.target.value)}
              placeholder="搜 IP / 域名 / 网段..."
              className="apple-input w-full pl-7 pr-6 py-1 text-[11.5px]"
            />
            {canvasQuery && (
              <button
                onClick={() => setCanvasQuery('')}
                className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
                style={{ color: 'var(--text-tertiary)' }}
              >
                <X className="w-3 h-3" />
              </button>
            )}
          </div>

          {/* Sort & Per-Column Cap */}
          <select
            value={sortMode}
            onChange={(e) => setSortMode(e.target.value as SortMode)}
            className="apple-input px-2 py-1 text-[11.5px] cursor-pointer"
            title="每列排序优先级"
          >
            <option value="risk">风险告警优先</option>
            <option value="bytes">流量字节优先</option>
            <option value="peers">扇出连接优先(扫描)</option>
          </select>

          <select
            value={perColLimit}
            onChange={(e) => setPerColLimit(Number(e.target.value))}
            className="apple-input px-2 py-1 text-[11.5px] cursor-pointer"
            title="每列最多独立展示的卡片数，超出自动折叠进汇聚卡"
          >
            <option value={6}>每列 Top 6</option>
            <option value={7}>每列 Top 7</option>
            <option value={10}>每列 Top 10</option>
            <option value={14}>每列 Top 14</option>
          </select>

          <button
            onClick={() => setAnimateFlow((v) => !v)}
            className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
            title="开启/暂停实时流量方向流动粒子动画"
          >
            {shouldAnimate ? <Pause className="w-3 h-3" style={{ color: 'var(--accent)' }} /> : <Play className="w-3 h-3" />}
            {shouldAnimate ? '流向动画' : animateFlow ? '高密静态' : '已暂停'}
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
            重置
          </button>
        </div>
      </div>

      {/* Extreme-Scale Smart Aggregation / Subnet Drill-Down Status Strip */}
      {(isCompressed || drillSubnet) && (
        <div
          className="px-3.5 py-2 rounded-xl text-[12px] flex flex-wrap items-center justify-between gap-2"
          style={{
            backgroundColor: drillSubnet ? 'var(--accent-soft)' : 'var(--indigo-soft)',
            border: `1px solid ${drillSubnet ? 'var(--accent-border)' : 'var(--indigo-border)'}`,
            color: drillSubnet ? 'var(--accent)' : 'var(--indigo)',
          }}
        >
          <div className="flex items-center gap-2 flex-wrap">
            <Layers className="w-3.5 h-3.5 shrink-0" />
            {drillSubnet ? (
              <span>
                已钻取网段 <strong className="font-mono">{drillSubnet}</strong>（共 {graphModel.totalRawHosts} 台关联主机 · {graphModel.totalRawEdges} 条边，每列上限 Top {perColLimit} 防卡顿）
              </span>
            ) : (
              <span>
                大规模流量保护已启用：共 <strong>{graphModel.totalRawHosts.toLocaleString()}</strong> 台活跃主机 / <strong>{graphModel.totalRawEdges.toLocaleString()}</strong> 条通信边
                {graphModel.effectiveSubnetMode ? '，已自动按 /24 网段聚类收敛' : ''}
                {graphModel.totalFoldedHosts > 0 ? `，另有 ${graphModel.totalFoldedHosts} 台长尾主机收拢至底部折叠卡` : ''}
                （点击任意网段卡或折叠卡可钻取排查）
              </span>
            )}
          </div>
          {drillSubnet ? (
            <button
              onClick={() => {
                setDrillSubnet(null);
                setPinnedTarget(null);
              }}
              className="apple-btn-secondary px-2.5 py-0.5 text-[11px] inline-flex items-center gap-1"
            >
              <ChevronLeft className="w-3 h-3" />
              返回全网聚合视图
            </button>
          ) : graphModel.effectiveSubnetMode ? (
            <button
              onClick={() => setGroupMode('ip')}
              className="apple-btn-secondary px-2.5 py-0.5 text-[11px]"
            >
              切换单机 Top-{perColLimit} 视图
            </button>
          ) : null}
        </div>
      )}

      {/* Main Split Workspace: Left Interactive Flow Canvas + Right Live Inspector */}
      {graphModel.nodeList.length === 0 ? (
        <div
          className="h-[300px] rounded-2xl flex items-center justify-center text-[13px]"
          style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
        >
          当前过滤或搜索条件下暂无可展示的网络流向（可清除搜索词、切换过滤条件或返回全网视图）。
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
              setHoveredNodeId(null);
              setHoveredEdgeId(null);
            }}
          >
            {/* Auto-centered + Auto-scaled Transform Layer */}
            <div
              className="origin-top-left relative"
              style={{
                width: CANVAS_W,
                height: graphModel.canvasH,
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
                    内网目标 / DNS ({graphModel.zoneRawCounts[0]})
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
                    内网发起源 ({graphModel.zoneRawCounts[1]})
                  </span>
                  <span className="font-mono text-[9.5px] opacity-70">SOURCES</span>
                </div>
              </div>

              {/* Clean Perimeter Firewall Dashed Divider (122px open corridor, ZERO overlap!) */}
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
                    公网外部目标 ({graphModel.zoneRawCounts[2]})
                  </span>
                  <span className="font-mono text-[9.5px] opacity-70">WAN</span>
                </div>
              </div>

              {/* SVG Directional Animated Flow Curves Layer */}
              <svg
                width={CANVAS_W}
                height={graphModel.canvasH}
                className="absolute inset-0 pointer-events-none z-10"
                style={{ overflow: 'visible' }}
              >
                <defs>
                  {[
                    { id: 'arrow-red', fill: '#ff3b30' },
                    { id: 'arrow-orange', fill: '#ff9500' },
                    { id: 'arrow-blue', fill: '#007aff' },
                    { id: 'arrow-purple', fill: '#af52de' },
                    { id: 'arrow-gray', fill: '#8e8e93' },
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

                      <path
                        d={g.d}
                        fill="none"
                        stroke={g.color}
                        strokeWidth={isExactEdge ? g.strokeWidth + 2.4 : g.strokeWidth}
                        strokeOpacity={isExactEdge ? 0.42 : g.isOverflowLink ? 0.22 : 0.24}
                        strokeDasharray={g.isOverflowLink ? '4 4' : undefined}
                        strokeLinecap="round"
                        markerEnd={`url(#${g.markerId})`}
                      />

                      <path
                        d={g.d}
                        fill="none"
                        stroke={g.color}
                        strokeWidth={Math.max(1.8, g.strokeWidth * 0.6)}
                        strokeOpacity={isExactEdge ? 1 : 0.85}
                        strokeLinecap="round"
                        className={
                          shouldAnimate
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

              {/* Crisp Apple-HIG Interactive Host / Subnet / Overflow Cards Layer */}
              {graphModel.nodeList.map((n) => {
                const nd = n.node;
                const isLit = !highlightNodes || highlightNodes.has(nd.id);
                const isSelectedCard =
                  (pinnedTarget?.kind === 'node' && pinnedTarget.nodeId === nd.id) ||
                  (nd.kind === 'host' && selectedIp === nd.ip);
                const isAlert = nd.alertCount > 0;
                const isSubnet = nd.kind === 'subnet';
                const isOverflow = nd.kind === 'overflow';
                const total = Math.max(1, nd.totalBytes);
                const sentPct = Math.round((nd.bytesSent / total) * 100);

                const IconComp = isOverflow || isSubnet
                  ? Layers
                  : nd.role === 'DNS 服务器'
                    ? Radio
                    : nd.zone === 'public'
                      ? Globe
                      : isAlert
                        ? ShieldAlert
                        : Server;
                const accentCol = isOverflow
                  ? 'var(--text-secondary)'
                  : isAlert
                    ? 'var(--red)'
                    : isSubnet
                      ? 'var(--indigo)'
                      : nd.role === 'DNS 服务器'
                        ? 'var(--purple)'
                        : nd.zone === 'public'
                          ? 'var(--orange)'
                          : 'var(--accent)';
                const softBg = isOverflow
                  ? 'var(--bg-subtle)'
                  : isAlert
                    ? 'var(--red-soft)'
                    : isSubnet
                      ? 'var(--indigo-soft)'
                      : nd.role === 'DNS 服务器'
                        ? 'var(--purple-soft)'
                        : nd.zone === 'public'
                          ? 'var(--orange-soft)'
                          : 'var(--accent-soft)';

                return (
                  <div
                    key={nd.id}
                    data-node-card="true"
                    data-node-kind={nd.kind}
                    onMouseDown={(e) => onNodeMouseDown(e, nd.id)}
                    onMouseEnter={() => setHoveredNodeId(nd.id)}
                    onMouseLeave={() => setHoveredNodeId(null)}
                    className={`absolute z-20 rounded-2xl p-2.5 flex flex-col justify-between transition-opacity duration-150 cursor-pointer ${
                      isAlert && isLit && !isOverflow ? 'bloodog-alert-ring' : ''
                    }`}
                    style={{
                      left: n.x,
                      top: n.y,
                      width: n.w,
                      height: n.h,
                      opacity: isLit ? 1 : 0.22,
                      backgroundColor: isOverflow ? 'var(--bg-surface-alt)' : 'var(--bg-surface)',
                      border: isSelectedCard
                        ? '2px solid var(--accent)'
                        : isOverflow
                          ? '1.5px dashed var(--border-strong)'
                          : isAlert
                            ? '1.5px solid var(--red-solid)'
                            : isSubnet
                              ? '1.5px solid var(--indigo-border)'
                              : '1px solid var(--border-strong)',
                      boxShadow: isSelectedCard
                        ? '0 8px 24px rgba(0,122,255,0.22)'
                        : isSubnet
                          ? isDark
                            ? '0 4px 12px rgba(0,0,0,0.45), 3px 3px 0 0 rgba(125,122,255,0.25)'
                            : '0 4px 12px rgba(15,23,42,0.06), 3px 3px 0 0 rgba(88,86,214,0.16)'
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
                            className="font-mono text-[11.2px] font-bold truncate"
                            style={{ color: 'var(--text-primary)' }}
                            title={nd.label}
                          >
                            {nd.label}
                          </span>
                          {isSubnet ? (
                            <span
                              className="px-1.5 rounded-full font-mono text-[9px] font-bold shrink-0"
                              style={{
                                backgroundColor: isAlert ? 'var(--red-solid)' : 'var(--indigo-soft)',
                                color: isAlert ? '#fff' : 'var(--indigo)',
                              }}
                            >
                              {nd.members.length}台
                            </span>
                          ) : isAlert && !isOverflow ? (
                            <span
                              className="px-1.5 rounded-full font-mono text-[9px] font-bold shrink-0"
                              style={{ backgroundColor: 'var(--red-solid)', color: '#fff' }}
                            >
                              {nd.alertCount}告警
                            </span>
                          ) : null}
                        </div>
                        <div className="font-mono text-[9.8px] truncate" style={{ color: 'var(--text-tertiary)' }}>
                          {nd.sublabel}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <div className="flex items-center justify-between font-mono text-[9.8px]" style={{ color: 'var(--text-secondary)' }}>
                        <span>↑ {fmtBytes(nd.bytesSent)}</span>
                        <span>↓ {fmtBytes(nd.bytesRecv)}</span>
                      </div>
                      <div className="h-1.5 rounded-full overflow-hidden flex" style={{ backgroundColor: 'var(--bg-subtle)' }}>
                        <div
                          style={{
                            width: `${sentPct}%`,
                            backgroundColor: isAlert ? '#ff3b30' : isSubnet ? '#5856d6' : '#ff9500',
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
                height={graphModel.canvasH}
                className="absolute inset-0 pointer-events-none z-30"
                style={{ overflow: 'visible' }}
              >
                {edgeGeoms.map((g) => {
                  const isHighlighted = !highlightEdges || highlightEdges.has(g.edge.id);
                  const isExactEdge =
                    hoveredEdgeId === g.edge.id ||
                    (pinnedTarget?.kind === 'edge' && pinnedTarget.edgeId === g.edge.id);
                  // Keep pills clean and uncluttered: show on exact focus, or top outbound / high-volume edges when edge count is modest
                  const showPill =
                    isExactEdge ||
                    (highlightEdges && highlightEdges.has(g.edge.id) && highlightEdges.size <= 6) ||
                    (!highlightEdges && edgeGeoms.length <= 18 && (g.edge.direction === 'outbound' || g.isHighVol));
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
              向左 = 内网横向/DNS · 向右越界 = 公网外联 · 点击网段/折叠卡可钻取全部长尾主机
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
                      {inspectedEdge.isAggregated ? '聚合流量通道详情' : '定向流量通道详情'}
                    </div>
                    <div className="font-mono text-[12.5px] font-bold flex items-center gap-1.5 flex-wrap" style={{ color: 'var(--text-primary)' }}>
                      <span>{inspectedEdge.srcLabel}</span>
                      <ArrowRight className="w-3.5 h-3.5 shrink-0" style={{ color: 'var(--text-tertiary)' }} />
                      <span style={{ color: inspectedEdge.dstZone === 'public' ? 'var(--red)' : 'var(--accent)' }}>
                        {inspectedEdge.dstLabel}
                      </span>
                    </div>
                    {inspectedEdge.dstDomain && (
                      <div className="font-mono text-[11px]" style={{ color: 'var(--text-secondary)' }}>
                        解析域名：{inspectedEdge.dstDomain}
                      </div>
                    )}
                  </div>
                  {pinnedTarget && (
                    <button
                      onClick={() => setPinnedTarget(null)}
                      className="p-1 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                      title="取消锁定"
                    >
                      <X className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                    </button>
                  )}
                </div>

                {/* Directional Byte Split Bar */}
                <div className="p-3 rounded-xl space-y-2" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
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

                {/* Protocols & Ports */}
                <div className="flex flex-wrap gap-1.5">
                  {inspectedEdge.protocols.map((p) => (
                    <span key={p} className="px-2 py-0.5 rounded-md font-mono text-[11px] font-semibold" style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}>
                      {p}
                    </span>
                  ))}
                  {inspectedEdge.ports.slice(0, 8).map((pt) => (
                    <span key={pt} className="px-2 py-0.5 rounded-md font-mono text-[11px]" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                      :{pt}
                    </span>
                  ))}
                </div>

                {/* Alerts on Edge */}
                {inspectedEdge.reasons.length > 0 && (
                  <div className="p-2.5 rounded-xl space-y-1" style={{ backgroundColor: 'var(--red-soft)', border: '1px solid var(--red-border)' }}>
                    {inspectedEdge.reasons.slice(0, 5).map((r, idx) => (
                      <div key={idx} className="text-[11.5px] font-semibold flex items-start gap-1.5" style={{ color: 'var(--red)' }}>
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                        <span>{r}</span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Sample Underlying Conversations */}
                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    通道内会话明细 ({inspectedEdgeFlows.length}{inspectedEdge.flowCount > inspectedEdgeFlows.length ? ` / 共 ${inspectedEdge.flowCount}` : ''})
                  </div>
                  <div className="space-y-1.5">
                    {inspectedEdgeFlows.map((fl) => (
                      <div key={fl.id} className="p-2.5 rounded-xl text-[11px] font-mono space-y-1" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold truncate" style={{ color: 'var(--text-primary)' }}>
                            {fl.dstIp}:{fl.dstPort} ({fl.appProtocol})
                          </span>
                          <span className="shrink-0" style={{ color: 'var(--text-secondary)' }}>
                            ↑{fmtBytes(fl.bytesOut)} ↓{fmtBytes(fl.bytesIn)}
                          </span>
                        </div>
                        {fl.tlsSni && <div className="truncate" style={{ color: 'var(--accent)' }}>SNI: {fl.tlsSni}</div>}
                        {fl.ja3 && <div className="truncate" style={{ color: 'var(--text-tertiary)' }}>JA3: {fl.ja3}</div>}
                        {fl.httpUris?.[0] && <div className="truncate" style={{ color: 'var(--orange)' }}>{fl.httpMethods?.[0]} {fl.httpUris[0]}</div>}
                      </div>
                    ))}
                  </div>
                </div>
              </>
            ) : inspectedNode && inspectedNode.kind !== 'host' ? (
              /* SUBNET CLUSTER OR OVERFLOW FOLDER DRILL-DOWN INSPECTOR */
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[11px] font-semibold uppercase tracking-wide" style={{ color: inspectedNode.alertCount > 0 ? 'var(--red)' : 'var(--indigo)' }}>
                      {inspectedNode.kind === 'subnet' ? '/24 网段聚合详情' : '长尾折叠主机清单'}
                    </div>
                    <div className="font-mono text-[14px] font-bold break-all" style={{ color: 'var(--text-primary)' }}>
                      {inspectedNode.label}
                    </div>
                    <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                      共包含 <strong>{inspectedNode.members.length}</strong> 台主机 · 总流量 {fmtBytes(inspectedNode.totalBytes)}
                      {inspectedNode.alertCount > 0 ? ` · ${inspectedNode.alertCount} 项告警` : ''}
                    </div>
                  </div>
                  {pinnedTarget && (
                    <button
                      onClick={() => setPinnedTarget(null)}
                      className="p-1 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                    </button>
                  )}
                </div>

                {/* Primary Drill-Down Action */}
                <div className="flex flex-wrap gap-1.5">
                  {inspectedNode.kind === 'subnet' && inspectedNode.subnet && (
                    <button
                      onClick={() => {
                        setDrillSubnet(inspectedNode.subnet!);
                        setPinnedTarget(null);
                      }}
                      className="apple-btn-primary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11.5px]"
                    >
                      <Focus className="w-3 h-3" />
                      钻取展开此网段单机视图
                    </button>
                  )}
                  {inspectedNode.kind === 'overflow' && perColLimit < 14 && (
                    <button
                      onClick={() => setPerColLimit((n) => Math.min(14, n + 4))}
                      className="apple-btn-primary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11.5px]"
                    >
                      画布多展开 4 台
                    </button>
                  )}
                </div>

                {/* Search & Paginate ALL Member IPs (handles 100-5000 IPs with zero lag!) */}
                <div className="relative">
                  <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
                  <input
                    type="text"
                    value={memberSearch}
                    onChange={(e) => {
                      setMemberSearch(e.target.value);
                      setMemberPage(0);
                    }}
                    placeholder={`在 ${inspectedNode.members.length} 台主机中检索 IP / 域名...`}
                    className="apple-input w-full pl-8 pr-3 py-1.5 text-[11.5px]"
                  />
                </div>

                <div className="space-y-1.5 flex-1 overflow-y-auto">
                  {clusterMembersView.items.map((m) => (
                    <button
                      key={m.ip}
                      onClick={() => {
                        onSelectIp(m.ip);
                        setPinnedTarget(null);
                      }}
                      className="w-full text-left p-2 rounded-xl flex items-center justify-between gap-2 text-[11.5px] font-mono cursor-pointer hover:bg-[var(--bg-hover)]"
                      style={{
                        backgroundColor: m.alertCount > 0 ? 'var(--red-soft)' : 'var(--bg-surface)',
                        border: `1px solid ${m.alertCount > 0 ? 'var(--red-border)' : 'var(--border)'}`,
                      }}
                    >
                      <div className="min-w-0">
                        <div className="font-semibold truncate" style={{ color: m.alertCount > 0 ? 'var(--red)' : 'var(--text-primary)' }}>
                          {m.ip}
                        </div>
                        <div className="text-[10px] truncate" style={{ color: 'var(--text-tertiary)' }}>
                          {m.domains[0] || `${m.protocols.slice(0, 3).join('/')} · ${m.uniquePeers} 对端`}
                        </div>
                      </div>
                      <div className="text-right shrink-0">
                        <div style={{ color: 'var(--text-secondary)' }}>{fmtBytes(m.totalBytes)}</div>
                        {m.alertCount > 0 && (
                          <div className="text-[9.5px] font-bold" style={{ color: 'var(--red)' }}>
                            {m.alertCount}告警
                          </div>
                        )}
                      </div>
                    </button>
                  ))}
                </div>

                {clusterMembersView.pages > 1 && (
                  <div className="flex items-center justify-between pt-1 text-[11px] font-mono" style={{ color: 'var(--text-secondary)' }}>
                    <button
                      disabled={(clusterMembersView.safePage || 0) <= 0}
                      onClick={() => setMemberPage((p) => Math.max(0, p - 1))}
                      className="apple-btn-secondary px-2 py-0.5 inline-flex items-center gap-0.5 disabled:opacity-40"
                    >
                      <ChevronLeft className="w-3 h-3" />
                      上一页
                    </button>
                    <span>
                      {(clusterMembersView.safePage || 0) + 1} / {clusterMembersView.pages} 页 (共 {clusterMembersView.total} 台)
                    </span>
                    <button
                      disabled={(clusterMembersView.safePage || 0) >= clusterMembersView.pages - 1}
                      onClick={() => setMemberPage((p) => p + 1)}
                      className="apple-btn-secondary px-2 py-0.5 inline-flex items-center gap-0.5 disabled:opacity-40"
                    >
                      下一页
                      <ChevronRight className="w-3 h-3" />
                    </button>
                  </div>
                )}
              </>
            ) : inspectedSingleHost ? (
              /* SINGLE HOST INSPECTOR */
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[11px] font-semibold uppercase tracking-wide" style={{ color: inspectedSingleHost.alertCount > 0 ? 'var(--red)' : 'var(--accent)' }}>
                      通信主机画像
                    </div>
                    <div className="font-mono text-[15px] font-bold break-all" style={{ color: 'var(--text-primary)' }}>
                      {inspectedSingleHost.ip}
                    </div>
                    <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                      {inspectedSingleHost.role} · {inspectedSingleHost.domains.slice(0, 2).join(', ') || '无解析域名'}
                    </div>
                  </div>
                  {pinnedTarget && (
                    <button
                      onClick={() => setPinnedTarget(null)}
                      className="p-1 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                    >
                      <X className="w-3.5 h-3.5" style={{ color: 'var(--text-tertiary)' }} />
                    </button>
                  )}
                </div>

                <div className="flex flex-wrap gap-1.5">
                  <button
                    onClick={() => onSelectIp(selectedIp === inspectedSingleHost.ip ? null : inspectedSingleHost.ip)}
                    className="apple-btn-primary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
                  >
                    <Focus className="w-3 h-3" />
                    {selectedIp === inspectedSingleHost.ip ? '取消隔离聚焦' : '隔离聚焦此主机'}
                  </button>
                  <button
                    onClick={() => onHuntIoc(inspectedSingleHost.ip)}
                    className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
                  >
                    <Crosshair className="w-3 h-3" style={{ color: 'var(--orange)' }} />
                    跨全库反查
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-2 text-[11.5px] font-mono">
                  <div className="p-2.5 rounded-xl" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                    <div className="font-sans text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>发送 / 接收</div>
                    <div className="font-bold mt-0.5" style={{ color: 'var(--text-primary)' }}>
                      ↑{fmtBytes(inspectedSingleHost.bytesSent)}
                    </div>
                    <div style={{ color: 'var(--text-secondary)' }}>↓{fmtBytes(inspectedSingleHost.bytesRecv)}</div>
                  </div>
                  <div className="p-2.5 rounded-xl" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                    <div className="font-sans text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>上行比 / 对端</div>
                    <div className="font-bold mt-0.5" style={{ color: inspectedSingleHost.uploadRatio >= 3.5 && inspectedSingleHost.zone === 'private' ? 'var(--red)' : 'var(--text-primary)' }}>
                      {inspectedSingleHost.uploadRatio}x
                    </div>
                    <div style={{ color: 'var(--text-secondary)' }}>{inspectedSingleHost.uniquePeers} 台 · {inspectedSingleHost.uniqueDstPorts} 端口</div>
                  </div>
                </div>

                {(inspectedSingleHost.macs.length > 0 || inspectedSingleHost.ja3Hashes.length > 0) && (
                  <div className="p-2.5 rounded-xl text-[11px] font-mono space-y-1" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                    {inspectedSingleHost.macs.length > 0 && (
                      <div style={{ color: 'var(--text-secondary)' }}>MAC: {inspectedSingleHost.macs.join(', ')}</div>
                    )}
                    {inspectedSingleHost.ja3Hashes.length > 0 && (
                      <div className="truncate" style={{ color: 'var(--text-secondary)' }}>JA3: {inspectedSingleHost.ja3Hashes[0]}</div>
                    )}
                  </div>
                )}

                {inspectedHostFindings.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11.5px] font-semibold" style={{ color: 'var(--red)' }}>
                      关联 NDR 告警 ({inspectedHostFindings.length})
                    </div>
                    {inspectedHostFindings.slice(0, 4).map((f) => (
                      <div key={f.id} className="p-2.5 rounded-xl text-[11.5px] space-y-1" style={{ backgroundColor: 'var(--red-soft)', border: '1px solid var(--red-border)' }}>
                        <div className="flex items-center gap-1.5">
                          <SeverityBadge severity={f.severity} />
                          <span className="font-semibold truncate" style={{ color: 'var(--text-primary)' }}>{f.category}</span>
                        </div>
                        <div className="text-[11px]" style={{ color: 'var(--text-secondary)' }}>{f.title}</div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    主动出站目标 Top ({inspectedHostPeers.outbound.length})
                  </div>
                  {inspectedHostPeers.outbound.length === 0 ? (
                    <div className="text-[11px]" style={{ color: 'var(--text-tertiary)' }}>无主动出站记录</div>
                  ) : (
                    inspectedHostPeers.outbound.map((e) => (
                      <div key={e.id} className="px-2.5 py-1.5 rounded-lg flex items-center justify-between gap-2 text-[11px] font-mono" style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}>
                        <span className="truncate font-semibold" style={{ color: e.suspicious ? 'var(--red)' : 'var(--text-primary)' }}>
                          → {e.dstDomain || e.dstIp}
                        </span>
                        <span className="shrink-0" style={{ color: 'var(--text-secondary)' }}>
                          {e.protocols[0]} · {fmtBytes(e.totalBytes)}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </>
            ) : (
              /* DEFAULT STATE: High-Risk Flow Quick-Jump + Subnet Summary */
              <>
                <div className="space-y-1">
                  <div className="text-[13px] font-bold flex items-center gap-1.5" style={{ color: 'var(--text-primary)' }}>
                    <ShieldAlert className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                    流向上下文检视器
                  </div>
                  <p className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                    悬停或点击左侧任意主机、网段或流动连线，即可查看双向字节比、网段成员清单、TLS SNI/JA3 与告警明细。
                  </p>
                </div>

                {/* High-Risk Channels Quick Launcher */}
                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--red)' }}>
                    高危流向快速定位 ({graphModel.topoEdges.filter((e) => e.suspicious).length})
                  </div>
                  {graphModel.topoEdges.filter((e) => e.suspicious).length === 0 ? (
                    <div className="p-3 rounded-xl text-[11.5px]" style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}>
                      当前视图内无高危告警通道。
                    </div>
                  ) : (
                    graphModel.topoEdges
                      .filter((e) => e.suspicious)
                      .slice(0, 6)
                      .map((e) => (
                        <button
                          key={e.id}
                          onClick={() => setPinnedTarget({ kind: 'edge', edgeId: e.id })}
                          className="w-full text-left p-2.5 rounded-xl space-y-1 cursor-pointer transition hover:opacity-90"
                          style={{ backgroundColor: 'var(--red-soft)', border: '1px solid var(--red-border)' }}
                        >
                          <div className="flex items-center justify-between gap-1 font-mono text-[11px] font-bold" style={{ color: 'var(--red)' }}>
                            <span className="truncate">{e.srcLabel} → {e.dstDomain || e.dstLabel}</span>
                            <span className="shrink-0">{fmtBytes(e.totalBytes)}</span>
                          </div>
                          <div className="text-[10.5px] truncate" style={{ color: 'var(--text-secondary)' }}>
                            {e.protocols.join('/')} · {e.reasons[0] || `${e.flowCount} 会话`}
                          </div>
                        </button>
                      ))
                  )}
                </div>

                {/* Active Hosts / Subnets Quick Jump */}
                <div className="space-y-1.5">
                  <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                    核心主机 / 网段速选 (点击聚焦)
                  </div>
                  <div className="space-y-1">
                    {graphModel.nodeList
                      .filter((n) => n.node.kind !== 'overflow')
                      .sort((a, b) => b.node.alertCount - a.node.alertCount || b.node.totalBytes - a.node.totalBytes)
                      .slice(0, 6)
                      .map((n) => (
                        <button
                          key={n.node.id}
                          onClick={() => setPinnedTarget({ kind: 'node', nodeId: n.node.id })}
                          className="w-full text-left px-2.5 py-1.5 rounded-lg flex items-center justify-between gap-2 text-[11.5px] font-mono cursor-pointer hover:bg-[var(--bg-hover)]"
                          style={{ backgroundColor: 'var(--bg-surface)', border: '1px solid var(--border)' }}
                        >
                          <span className="truncate font-semibold" style={{ color: n.node.alertCount > 0 ? 'var(--red)' : 'var(--text-primary)' }}>
                            {n.node.label}
                            {n.node.kind === 'subnet' ? ` (${n.node.members.length}台)` : ''}
                          </span>
                          <span className="shrink-0 text-[10.5px]" style={{ color: 'var(--text-tertiary)' }}>
                            {fmtBytes(n.node.totalBytes)}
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

      {/* Legend Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
        <span>
          展示 {graphModel.nodeList.length} 个视觉卡片（覆盖 {graphModel.totalRawHosts} 台主机）· {graphModel.topoEdges.length} 条聚合流向通道
        </span>
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff3b30' }} />NDR 告警流</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#ff9500' }} />公网外联</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#007aff' }} />内网横向</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: '#af52de' }} />DNS 解析</span>
          <span className="inline-flex items-center gap-1"><span className="w-2.5 h-2.5 rounded-sm border border-dashed border-current" />折叠汇聚</span>
        </div>
      </div>
    </div>
  );
}
