import React, { useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Search, X } from 'lucide-react';
import {
  ipToSubnet24,
  type PcapDirectedEdge,
  type PcapHostSummary,
} from '../engine/pcapAnalyzer';

interface PcapTrafficMatrixProps {
  edges: PcapDirectedEdge[];
  hosts: PcapHostSummary[];
  onSelectIp: (ip: string) => void;
}

type MatrixSort = 'risk' | 'fanout' | 'bytes';
type MatrixGranularity = 'auto' | 'subnet' | 'ip';

interface MatrixCell {
  srcKey: string;
  dstKey: string;
  dstDomain?: string;
  dstZone: PcapDirectedEdge['dstZone'];
  direction: PcapDirectedEdge['direction'];
  bytesOut: number;
  bytesIn: number;
  totalBytes: number;
  flowCount: number;
  protocols: string[];
  suspicious: boolean;
  reasons: string[];
  singleDstIp?: string;
  memberPairs: number;
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n}B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / (1024 * 1024)).toFixed(1)}M`;
}

const PAGE_SIZE = 12;

/**
 * Arkime / Datadog NetFlow-Style Source × Destination Communication Heatmap Matrix.
 * Extreme-scale hardened:
 * - Risk & Fan-out sorting (so low-byte SYN scanners NEVER hide below top byte talkers!)
 * - Automatic /24 Subnet Matrix mode for 100–10,000+ IP captures
 * - Paginated Rows & Columns + Instant Search Filter
 */
export function PcapTrafficMatrix({ edges, hosts, onSelectIp }: PcapTrafficMatrixProps) {
  const [hoverCell, setHoverCell] = useState<MatrixCell | null>(null);
  const [sortMode, setSortMode] = useState<MatrixSort>('risk');
  const [granularity, setGranularity] = useState<MatrixGranularity>('auto');
  const [query, setQuery] = useState('');
  const [rowPage, setRowPage] = useState(0);
  const [colPage, setColPage] = useState(0);

  const model = useMemo(() => {
    const hMap = new Map(hosts.map((h) => [h.ip, h]));
    const q = query.trim().toLowerCase();
    const nonLocal = edges.filter((e) => {
      if (e.direction === 'local') return false;
      if (!q) return true;
      const srcDom = hMap.get(e.srcIp)?.domains.join(' ') || '';
      const dstDom = e.dstDomain || hMap.get(e.dstIp)?.domains.join(' ') || '';
      const hay = `${e.srcIp} ${e.dstIp} ${ipToSubnet24(e.srcIp)} ${ipToSubnet24(e.dstIp)} ${srcDom} ${dstDom} ${e.protocols.join(' ')}`.toLowerCase();
      return hay.includes(q);
    });

    const rawSrcSet = new Set<string>();
    const rawDstSet = new Set<string>();
    for (const e of nonLocal) {
      rawSrcSet.add(e.srcIp);
      rawDstSet.add(e.dstIp);
    }

    const useSubnets =
      granularity === 'subnet' ||
      (granularity === 'auto' && (rawSrcSet.size > 18 || rawDstSet.size > 18));

    type AxisStat = {
      key: string;
      singleIp?: string;
      domain?: string;
      zone: PcapDirectedEdge['dstZone'];
      totalBytes: number;
      fanout: Set<string>;
      alertEdges: number;
      memberIps: Set<string>;
    };

    const srcStats = new Map<string, AxisStat>();
    const dstStats = new Map<string, AxisStat>();
    const cellMap = new Map<string, MatrixCell & { protoSet: Set<string>; reasonSet: Set<string> }>();
    let maxBytes = 1;

    for (const e of nonLocal) {
      const sKey = useSubnets ? ipToSubnet24(e.srcIp) : e.srcIp;
      const dKey = useSubnets ? ipToSubnet24(e.dstIp) : e.dstIp;

      let ss = srcStats.get(sKey);
      if (!ss) {
        const sh = hMap.get(e.srcIp);
        ss = {
          key: sKey,
          singleIp: useSubnets ? undefined : e.srcIp,
          domain: useSubnets ? undefined : sh?.domains[0],
          zone: e.srcZone,
          totalBytes: 0,
          fanout: new Set(),
          alertEdges: 0,
          memberIps: new Set(),
        };
        srcStats.set(sKey, ss);
      }
      ss.totalBytes += e.totalBytes;
      ss.fanout.add(e.dstIp);
      ss.memberIps.add(e.srcIp);
      if (e.suspicious) ss.alertEdges += 1;

      let ds = dstStats.get(dKey);
      if (!ds) {
        const dh = hMap.get(e.dstIp);
        ds = {
          key: dKey,
          singleIp: useSubnets ? undefined : e.dstIp,
          domain: useSubnets ? undefined : e.dstDomain || dh?.domains[0],
          zone: e.dstZone,
          totalBytes: 0,
          fanout: new Set(),
          alertEdges: 0,
          memberIps: new Set(),
        };
        dstStats.set(dKey, ds);
      }
      ds.totalBytes += e.totalBytes;
      ds.fanout.add(e.srcIp);
      ds.memberIps.add(e.dstIp);
      if (e.suspicious) ds.alertEdges += 1;

      const ck = `${sKey}->${dKey}`;
      let cell = cellMap.get(ck);
      if (!cell) {
        cell = {
          srcKey: sKey,
          dstKey: dKey,
          dstDomain: useSubnets ? undefined : e.dstDomain,
          dstZone: e.dstZone,
          direction: e.direction,
          bytesOut: 0,
          bytesIn: 0,
          totalBytes: 0,
          flowCount: 0,
          protocols: [],
          suspicious: false,
          reasons: [],
          singleDstIp: useSubnets ? undefined : e.dstIp,
          memberPairs: 0,
          protoSet: new Set(),
          reasonSet: new Set(),
        };
        cellMap.set(ck, cell);
      }
      cell.bytesOut += e.bytesOut;
      cell.bytesIn += e.bytesIn;
      cell.totalBytes += e.totalBytes;
      cell.flowCount += e.flowCount;
      cell.memberPairs += 1;
      e.protocols.forEach((p) => cell!.protoSet.add(p));
      if (e.suspicious) {
        cell.suspicious = true;
        e.reasons.forEach((r) => cell!.reasonSet.add(r));
      }
      if (cell.totalBytes > maxBytes) maxBytes = cell.totalBytes;
    }

    const sortAxis = (a: AxisStat, b: AxisStat) => {
      if (sortMode === 'fanout') {
        return b.fanout.size - a.fanout.size || b.alertEdges - a.alertEdges || b.totalBytes - a.totalBytes;
      }
      if (sortMode === 'bytes') {
        return b.totalBytes - a.totalBytes || b.alertEdges - a.alertEdges;
      }
      // 'risk' (default): alert hosts/scanners FIRST so low-byte SYN scans are immediately exposed!
      return (
        (b.alertEdges > 0 ? 1 : 0) - (a.alertEdges > 0 ? 1 : 0) ||
        b.alertEdges - a.alertEdges ||
        b.fanout.size - a.fanout.size ||
        b.totalBytes - a.totalBytes
      );
    };

    const allRows = Array.from(srcStats.values()).sort(sortAxis);
    const allCols = Array.from(dstStats.values()).sort(sortAxis);
    const finalizedCells = new Map<string, MatrixCell>();
    for (const [k, v] of cellMap.entries()) {
      finalizedCells.set(k, {
        ...v,
        protocols: Array.from(v.protoSet),
        reasons: Array.from(v.reasonSet),
      });
    }

    const rowPages = Math.max(1, Math.ceil(allRows.length / PAGE_SIZE));
    const colPages = Math.max(1, Math.ceil(allCols.length / PAGE_SIZE));
    const safeRowPage = Math.min(rowPage, rowPages - 1);
    const safeColPage = Math.min(colPage, colPages - 1);

    return {
      rows: allRows.slice(safeRowPage * PAGE_SIZE, (safeRowPage + 1) * PAGE_SIZE),
      cols: allCols.slice(safeColPage * PAGE_SIZE, (safeColPage + 1) * PAGE_SIZE),
      totalRows: allRows.length,
      totalCols: allCols.length,
      rowPages,
      colPages,
      safeRowPage,
      safeColPage,
      cellMap: finalizedCells,
      maxBytes,
      useSubnets,
      rawSrcCount: rawSrcSet.size,
      rawDstCount: rawDstSet.size,
    };
  }, [edges, hosts, sortMode, granularity, query, rowPage, colPage]);

  return (
    <div className="space-y-3">
      {/* Matrix Controls: Granularity + Sort (Anti-Scan Blindspot) + Quick Filter */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="apple-segmented">
            {(
              [
                { id: 'auto', label: '智能聚合' },
                { id: 'subnet', label: '/24 网段矩阵' },
                { id: 'ip', label: '单机 IP 矩阵' },
              ] as const
            ).map((g) => (
              <button
                key={g.id}
                onClick={() => {
                  setGranularity(g.id);
                  setRowPage(0);
                  setColPage(0);
                }}
                data-active={granularity === g.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {g.label}
              </button>
            ))}
          </div>

          <div className="apple-segmented">
            {(
              [
                { id: 'risk', label: '风险告警优先' },
                { id: 'fanout', label: '扇出对端最多(扫描)' },
                { id: 'bytes', label: '流量字节最大' },
              ] as const
            ).map((s) => (
              <button
                key={s.id}
                onClick={() => {
                  setSortMode(s.id);
                  setRowPage(0);
                  setColPage(0);
                }}
                data-active={sortMode === s.id}
                className="apple-segmented-item px-2.5 py-1 text-[11.5px]"
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        <div className="relative w-52">
          <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2" style={{ color: 'var(--text-tertiary)' }} />
          <input
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setRowPage(0);
              setColPage(0);
            }}
            placeholder="过滤源/目标 IP 或网段..."
            className="apple-input w-full pl-7 pr-6 py-1 text-[11.5px]"
          />
          {query && (
            <button
              onClick={() => setQuery('')}
              className="absolute right-2 top-1/2 -translate-y-1/2 cursor-pointer"
              style={{ color: 'var(--text-tertiary)' }}
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>
      </div>

      {/* Live Hover Info & Scale Notice */}
      <div
        className="px-3.5 py-2 rounded-xl text-[12px] font-mono flex flex-wrap items-center justify-between gap-2 min-h-[36px]"
        style={{
          backgroundColor: hoverCell?.suspicious ? 'var(--red-soft)' : 'var(--bg-surface-alt)',
          border: `1px solid ${hoverCell?.suspicious ? 'var(--red-border)' : 'var(--border)'}`,
          color: hoverCell?.suspicious ? 'var(--red)' : 'var(--text-secondary)',
        }}
      >
        <span>
          {hoverCell
            ? `${hoverCell.srcKey}  ──▶  ${hoverCell.dstKey}${hoverCell.dstDomain ? ` (${hoverCell.dstDomain})` : ''}  ·  ${hoverCell.protocols.join('/')}  ·  ↑${fmtBytes(hoverCell.bytesOut)} / ↓${fmtBytes(hoverCell.bytesIn)} (${hoverCell.flowCount} 会话${hoverCell.memberPairs > 1 ? ` · ${hoverCell.memberPairs} 主机对` : ''})${hoverCell.suspicious ? `  [⚠ ${hoverCell.reasons[0]}]` : ''}`
            : model.useSubnets
              ? `当前为 /24 网段聚合矩阵（原始 ${model.rawSrcCount} 源 × ${model.rawDstCount} 目标 → 汇聚为 ${model.totalRows} 源网段 × ${model.totalCols} 目标网段）· 整行点亮 = 跨网段扫描`
              : `纵轴 = 源主机 (${model.totalRows}) · 横轴 = 目标主机 (${model.totalCols}) · 整行点亮 = 扫描/横向探测 · 红格 = NDR 告警`}
        </span>
      </div>

      {model.rows.length === 0 || model.cols.length === 0 ? (
        <div
          className="h-[240px] rounded-xl flex items-center justify-center text-[13px]"
          style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
        >
          当前过滤条件下暂无可用于构建通信热力矩阵的会话数据。
        </div>
      ) : (
        <>
          <div className="rounded-xl overflow-x-auto" style={{ border: '1px solid var(--border)', backgroundColor: 'var(--bg-surface-alt)' }}>
            <table className="w-full text-[11px] font-mono border-collapse">
              <thead>
                <tr style={{ borderBottom: '1px solid var(--border)', backgroundColor: 'var(--bg-subtle)' }}>
                  <th className="py-2.5 px-3 text-left font-sans font-semibold sticky left-0 z-10" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                    {model.useSubnets ? '源网段 \\ 目标网段' : '源 IP \\ 目标 IP'}
                  </th>
                  {model.cols.map((col) => (
                    <th
                      key={col.key}
                      onClick={() => {
                        if (col.singleIp) onSelectIp(col.singleIp);
                        else if (col.memberIps.size === 1) onSelectIp(Array.from(col.memberIps)[0]);
                      }}
                      className="py-2 px-2 text-center cursor-pointer hover:underline min-w-[94px]"
                      style={{ color: col.zone === 'public' ? 'var(--red)' : 'var(--text-primary)' }}
                      title={col.domain ? `${col.domain} (${col.key})` : `${col.key} (${col.memberIps.size} 台)`}
                    >
                      <div className="truncate max-w-[108px] mx-auto">{col.domain || col.key}</div>
                      <div className="text-[9.5px] font-normal" style={{ color: 'var(--text-tertiary)' }}>
                        {col.domain
                          ? col.key
                          : model.useSubnets
                            ? `${col.memberIps.size} 台 · ${col.fanout.size} 源`
                            : `${col.fanout.size} 源`}
                      </div>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {model.rows.map((row) => (
                  <tr key={row.key} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                    <td
                      onClick={() => {
                        if (row.singleIp) onSelectIp(row.singleIp);
                        else if (row.memberIps.size === 1) onSelectIp(Array.from(row.memberIps)[0]);
                      }}
                      className="py-2 px-3 font-semibold whitespace-nowrap sticky left-0 z-10 cursor-pointer hover:underline"
                      style={{
                        backgroundColor: 'var(--bg-surface)',
                        color: row.alertEdges > 0 ? 'var(--red)' : 'var(--text-primary)',
                        borderRight: '1px solid var(--border)',
                      }}
                    >
                      <div>{row.key}</div>
                      <div className="text-[9.5px] font-normal" style={{ color: 'var(--text-tertiary)' }}>
                        {model.useSubnets ? `${row.memberIps.size} 台 · ` : ''}连 {row.fanout.size} 目标
                      </div>
                    </td>
                    {model.cols.map((col) => {
                      const cell = model.cellMap.get(`${row.key}->${col.key}`);
                      if (!cell) {
                        return (
                          <td key={col.key} className="p-1 text-center" style={{ color: 'var(--text-tertiary)', opacity: 0.25 }}>
                            ·
                          </td>
                        );
                      }
                      const intensity = Math.max(
                        0.2,
                        Math.min(0.92, Math.log10(cell.totalBytes + 10) / Math.log10(model.maxBytes + 10)),
                      );
                      const bg = cell.suspicious
                        ? `rgba(255, 59, 48, ${(intensity * 0.84).toFixed(2)})`
                        : cell.direction === 'outbound'
                          ? `rgba(255, 149, 0, ${(intensity * 0.72).toFixed(2)})`
                          : `rgba(0, 122, 255, ${(intensity * 0.72).toFixed(2)})`;
                      const fg = intensity > 0.48 || cell.suspicious ? '#ffffff' : 'var(--text-primary)';
                      return (
                        <td key={col.key} className="p-1">
                          <button
                            onMouseEnter={() => setHoverCell(cell)}
                            onMouseLeave={() => setHoverCell(null)}
                            onClick={() => {
                              if (cell.singleDstIp) onSelectIp(cell.singleDstIp);
                            }}
                            className="w-full py-1.5 px-1 rounded-lg font-mono text-[10.5px] font-bold transition hover:scale-[1.03] cursor-pointer"
                            style={{ backgroundColor: bg, color: fg }}
                          >
                            <div>{cell.memberPairs > 1 ? `${cell.memberPairs}对` : fmtBytes(cell.totalBytes)}</div>
                            <div className="text-[9px] font-normal opacity-90 truncate">
                              {cell.protocols[0]} · {cell.memberPairs > 1 ? fmtBytes(cell.totalBytes) : `${cell.flowCount}流`}
                            </div>
                          </button>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Row / Column Pagination Controls for Huge Matrices */}
          {(model.rowPages > 1 || model.colPages > 1) && (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11.5px] font-mono" style={{ color: 'var(--text-secondary)' }}>
              <div className="flex items-center gap-2">
                <span>源行页：</span>
                <button
                  disabled={model.safeRowPage <= 0}
                  onClick={() => setRowPage((p) => Math.max(0, p - 1))}
                  className="apple-btn-secondary px-2 py-0.5 inline-flex items-center gap-0.5 disabled:opacity-40"
                >
                  <ChevronLeft className="w-3 h-3" />
                  上一页
                </button>
                <span>{model.safeRowPage + 1} / {model.rowPages} (共 {model.totalRows})</span>
                <button
                  disabled={model.safeRowPage >= model.rowPages - 1}
                  onClick={() => setRowPage((p) => p + 1)}
                  className="apple-btn-secondary px-2 py-0.5 inline-flex items-center gap-0.5 disabled:opacity-40"
                >
                  下一页
                  <ChevronRight className="w-3 h-3" />
                </button>
              </div>
              <div className="flex items-center gap-2">
                <span>目标列页：</span>
                <button
                  disabled={model.safeColPage <= 0}
                  onClick={() => setColPage((p) => Math.max(0, p - 1))}
                  className="apple-btn-secondary px-2 py-0.5 inline-flex items-center gap-0.5 disabled:opacity-40"
                >
                  <ChevronLeft className="w-3 h-3" />
                  上一页
                </button>
                <span>{model.safeColPage + 1} / {model.colPages} (共 {model.totalCols})</span>
                <button
                  disabled={model.safeColPage >= model.colPages - 1}
                  onClick={() => setColPage((p) => p + 1)}
                  className="apple-btn-secondary px-2 py-0.5 inline-flex items-center gap-0.5 disabled:opacity-40"
                >
                  下一页
                  <ChevronRight className="w-3 h-3" />
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
