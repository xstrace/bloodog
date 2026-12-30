import React, { useEffect, useMemo, useRef, useState } from 'react';
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
// @ts-ignore
import dagre from 'cytoscape-dagre';
import { Filter, Maximize2 } from 'lucide-react';
import type { PcapDirectedEdge, PcapHostSummary } from '../engine/pcapAnalyzer';
import { getGraphPalette, type ThemeMode } from './uiTheme';

let dagreInitPcap = false;
if (!dagreInitPcap) {
  cytoscape.use(dagre);
  dagreInitPcap = true;
}

interface PcapFlowTopologyProps {
  edges: PcapDirectedEdge[];
  hosts: PcapHostSummary[];
  theme: ThemeMode;
  selectedIp: string | null;
  onSelectIp: (ip: string) => void;
}

type TopoLayout = 'dagre' | 'cose' | 'concentric';
type TopoFilter = 'all' | 'outbound' | 'internal' | 'suspicious';

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function getPcapGraphStylesheet(theme: ThemeMode): any[] {
  const p = getGraphPalette(theme);
  return [
    {
      selector: 'node',
      style: {
        shape: 'round-rectangle',
        width: 'label',
        height: 40,
        padding: '11px',
        'background-color': p.compoundBg,
        'border-width': 2.2,
        'border-color': 'data(color)',
        label: 'data(label)',
        color: p.labelColor,
        'font-size': 10.5,
        'font-weight': 600,
        'text-valign': 'center',
        'text-halign': 'center',
        'text-wrap': 'wrap',
        'font-family': '"SF Mono", ui-monospace, Menlo, sans-serif',
      },
    },
    {
      selector: 'node[zone = "public"]',
      style: {
        shape: 'diamond',
        width: 118,
        height: 64,
        'background-color': theme === 'dark' ? '#3a1a1d' : '#fff3f0',
      },
    },
    {
      selector: 'node[role = "DNS 服务器"]',
      style: {
        shape: 'hexagon',
        width: 108,
        height: 54,
        'background-color': theme === 'dark' ? '#2c1f3a' : '#f7f0ff',
      },
    },
    {
      selector: 'node[selectedFocus = "yes"]',
      style: {
        'border-width': 3.5,
        'border-color': '#007aff',
        'background-color': theme === 'dark' ? '#12294a' : '#e8f3ff',
      },
    },
    {
      selector: 'edge',
      style: {
        width: 'data(width)',
        'line-color': 'data(color)',
        'target-arrow-color': 'data(color)',
        'target-arrow-shape': 'triangle',
        'curve-style': 'bezier',
        'control-point-step-size': 32,
        label: 'data(label)',
        color: p.edgeLabelColor,
        'font-size': 9.5,
        'font-weight': 600,
        'font-family': '"SF Mono", ui-monospace, Menlo, monospace',
        'text-background-color': p.labelBg,
        'text-background-opacity': 0.94,
        'text-background-padding': '2.5px',
      },
    },
  ];
}

export function PcapFlowTopology({
  edges,
  hosts,
  theme,
  selectedIp,
  onSelectIp,
}: PcapFlowTopologyProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);
  const [layoutMode, setLayoutMode] = useState<TopoLayout>('dagre');
  const [filterMode, setFilterMode] = useState<TopoFilter>('all');
  const [showAllEdges, setShowAllEdges] = useState(false);

  const hostMap = useMemo(() => new Map(hosts.map((h) => [h.ip, h])), [hosts]);

  const { elements, totalEdges, shownEdges } = useMemo(() => {
    const filtered = edges.filter((e) => {
      if (e.direction === 'local') return false;
      if (selectedIp && e.srcIp !== selectedIp && e.dstIp !== selectedIp) return false;
      if (filterMode === 'outbound') return e.direction === 'outbound' || e.direction === 'inbound';
      if (filterMode === 'internal') return e.direction === 'internal';
      if (filterMode === 'suspicious') return e.suspicious;
      return true;
    });

    const MAX_DEFAULT = 28;
    const visible = showAllEdges || selectedIp ? filtered : filtered.slice(0, MAX_DEFAULT);
    const els: ElementDefinition[] = [];
    const addedNodes = new Set<string>();

    const ensureNode = (ip: string) => {
      if (addedNodes.has(ip)) return;
      addedNodes.add(ip);
      const h = hostMap.get(ip);
      const zone = h?.zone || 'private';
      const role = h?.role || '主机';
      const dom = h?.domains?.[0];
      const tag = dom && dom !== ip ? `\n${dom.length > 22 ? dom.slice(0, 20) + '…' : dom}` : h ? `\n${fmtBytes(h.totalBytes)}` : '';
      const color =
        h && h.alertCount > 0
          ? '#ff3b30'
          : role === 'DNS 服务器'
            ? '#af52de'
            : zone === 'public'
              ? '#ff9500'
              : '#007aff';
      els.push({
        group: 'nodes',
        data: {
          id: ip,
          ip,
          label: `${ip}${tag}`,
          zone,
          role,
          color,
          selectedFocus: selectedIp === ip ? 'yes' : 'no',
        },
      });
    };

    for (const e of visible) {
      ensureNode(e.srcIp);
      ensureNode(e.dstIp);
      const protoStr = e.protocols.slice(0, 2).join('/');
      const label = `${protoStr} · ${fmtBytes(e.totalBytes)}${e.flowCount > 1 ? ` (${e.flowCount})` : ''}`;
      const width = Number(Math.min(5.2, 1.6 + Math.log10(e.totalBytes + 10) * 0.68).toFixed(2));
      const color = e.suspicious
        ? '#ff3b30'
        : e.direction === 'outbound'
          ? '#ff9500'
          : e.protocols.includes('DNS')
            ? '#af52de'
            : '#007aff';
      els.push({
        group: 'edges',
        data: {
          id: e.id,
          source: e.srcIp,
          target: e.dstIp,
          label,
          width,
          color,
        },
      });
    }

    return { elements: els, totalEdges: filtered.length, shownEdges: visible.length };
  }, [edges, hostMap, filterMode, selectedIp, showAllEdges]);

  useEffect(() => {
    if (!containerRef.current) return;
    if (cyRef.current) {
      cyRef.current.destroy();
      cyRef.current = null;
    }
    if (elements.length === 0) return;

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: getPcapGraphStylesheet(theme),
      minZoom: 0.25,
      maxZoom: 2.6,
    });

    cy.on('tap', 'node', (ev) => {
      const ip = ev.target.data('ip');
      if (ip) onSelectIp(ip);
    });

    const layoutOpts: any =
      layoutMode === 'dagre'
        ? { name: 'dagre', rankDir: 'LR', rankSep: 165, nodeSep: 46, padding: 36, animate: false }
        : layoutMode === 'concentric'
          ? { name: 'concentric', padding: 36, minNodeSpacing: 52, animate: false }
          : { name: 'cose', padding: 40, nodeRepulsion: 9000, idealEdgeLength: 145, animate: false };

    cy.layout(layoutOpts).run();
    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [elements, layoutMode]);

  useEffect(() => {
    if (cyRef.current) cyRef.current.style(getPcapGraphStylesheet(theme));
  }, [theme]);

  return (
    <div className="space-y-3">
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
                { id: 'outbound', label: '公网外联' },
                { id: 'internal', label: '内网横向' },
                { id: 'suspicious', label: '仅异常流' },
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
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="apple-segmented">
            {(
              [
                { id: 'dagre', label: '分层流向' },
                { id: 'cose', label: '力导向图' },
                { id: 'concentric', label: '辐射聚焦' },
              ] as const
            ).map((l) => (
              <button
                key={l.id}
                onClick={() => setLayoutMode(l.id)}
                data-active={layoutMode === l.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {l.label}
              </button>
            ))}
          </div>
          {totalEdges > shownEdges && (
            <button
              onClick={() => setShowAllEdges(true)}
              className="px-2.5 py-1 rounded-lg text-[11.5px] font-medium cursor-pointer"
              style={{ backgroundColor: 'var(--orange-soft)', color: 'var(--orange)' }}
            >
              + 展开其余 {totalEdges - shownEdges} 条通信边
            </button>
          )}
          <button
            onClick={() => cyRef.current?.fit(undefined, 32)}
            className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11.5px]"
          >
            <Maximize2 className="w-3 h-3" />
            适配画面
          </button>
        </div>
      </div>

      {elements.length === 0 ? (
        <div
          className="h-[260px] rounded-xl flex items-center justify-center text-[13px]"
          style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
        >
          当前过滤条件下没有可展示的通信拓扑边。
        </div>
      ) : (
        <div className="space-y-1.5">
          <div
            ref={containerRef}
            className="w-full h-[430px] apple-freeform-grid rounded-xl"
            style={{ border: '1px solid var(--border)' }}
          />
          <div className="flex flex-wrap items-center justify-between text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
            <span>
              已聚合展示 <strong className="font-mono">{shownEdges}</strong> / {totalEdges} 条定向主干通信边（线条粗细按流量字节对数缩放 · 点击任意节点聚焦排查）
            </span>
            <span>矩形 = 内网主机 · 菱形 = 公网目标 · 六边形 = DNS 服务器 · 红边 = NDR 异常告警</span>
          </div>
        </div>
      )}
    </div>
  );
}
