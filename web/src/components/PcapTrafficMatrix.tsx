import React, { useMemo, useState } from 'react';
import type { PcapDirectedEdge, PcapHostSummary } from '../engine/pcapAnalyzer';

interface PcapTrafficMatrixProps {
  edges: PcapDirectedEdge[];
  hosts: PcapHostSummary[];
  onSelectIp: (ip: string) => void;
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n}B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / (1024 * 1024)).toFixed(1)}M`;
}

/**
 * Arkime / Datadog NetFlow-Style Source × Destination Communication Heatmap Matrix.
 * Instantly exposes scanners (entire row lit up), C2 fan-in, and high-volume exfiltration hotspots.
 */
export function PcapTrafficMatrix({ edges, hosts, onSelectIp }: PcapTrafficMatrixProps) {
  const [hoverCell, setHoverCell] = useState<PcapDirectedEdge | null>(null);

  const { rowIps, colIps, cellMap, maxBytes, hostMap } = useMemo(() => {
    const hMap = new Map(hosts.map((h) => [h.ip, h]));
    const nonLocal = edges.filter((e) => e.direction !== 'local');
    const srcTotals = new Map<string, number>();
    const dstTotals = new Map<string, number>();
    const cMap = new Map<string, PcapDirectedEdge>();
    let maxB = 1;

    for (const e of nonLocal) {
      srcTotals.set(e.srcIp, (srcTotals.get(e.srcIp) || 0) + e.totalBytes);
      dstTotals.set(e.dstIp, (dstTotals.get(e.dstIp) || 0) + e.totalBytes);
      cMap.set(`${e.srcIp}->${e.dstIp}`, e);
      if (e.totalBytes > maxB) maxB = e.totalBytes;
    }

    const rIps = Array.from(srcTotals.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 14)
      .map(([ip]) => ip);
    const cIps = Array.from(dstTotals.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 14)
      .map(([ip]) => ip);

    return { rowIps: rIps, colIps: cIps, cellMap: cMap, maxBytes: maxB, hostMap: hMap };
  }, [edges, hosts]);

  if (rowIps.length === 0 || colIps.length === 0) {
    return (
      <div
        className="h-[240px] rounded-xl flex items-center justify-center text-[13px]"
        style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}
      >
        暂无可用于构建通信热力矩阵的非本地会话数据。
      </div>
    );
  }

  return (
    <div className="space-y-3">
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
            ? `${hoverCell.srcIp}  ──▶  ${hoverCell.dstIp}${hoverCell.dstDomain ? ` (${hoverCell.dstDomain})` : ''}  ·  ${hoverCell.protocols.join('/')}  ·  ↑${fmtBytes(hoverCell.bytesOut)} / ↓${fmtBytes(hoverCell.bytesIn)} (${hoverCell.flowCount} 会话)${hoverCell.suspicious ? `  [⚠ ${hoverCell.reasons[0]}]` : ''}`
            : '纵轴 = 源主机 (Source) · 横轴 = 目标主机 (Destination) · 整行点亮 = 扫描/横向探测 · 红格 = NDR 告警'}
        </span>
      </div>

      <div className="rounded-xl overflow-x-auto" style={{ border: '1px solid var(--border)', backgroundColor: 'var(--bg-surface-alt)' }}>
        <table className="w-full text-[11px] font-mono border-collapse">
          <thead>
            <tr style={{ borderBottom: '1px solid var(--border)', backgroundColor: 'var(--bg-subtle)' }}>
              <th className="py-2.5 px-3 text-left font-sans font-semibold sticky left-0 z-10" style={{ backgroundColor: 'var(--bg-subtle)', color: 'var(--text-secondary)' }}>
                源 IP \ 目标 IP
              </th>
              {colIps.map((cip) => {
                const h = hostMap.get(cip);
                const dom = h?.domains[0];
                return (
                  <th
                    key={cip}
                    onClick={() => onSelectIp(cip)}
                    className="py-2 px-2 text-center cursor-pointer hover:underline min-w-[92px]"
                    style={{ color: h?.zone === 'public' ? 'var(--red)' : 'var(--text-primary)' }}
                    title={dom ? `${dom} (${cip})` : cip}
                  >
                    <div className="truncate max-w-[104px] mx-auto">{dom || cip}</div>
                    {dom && <div className="text-[9.5px] font-normal" style={{ color: 'var(--text-tertiary)' }}>{cip}</div>}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {rowIps.map((rip) => {
              const rh = hostMap.get(rip);
              return (
                <tr key={rip} style={{ borderBottom: '1px solid var(--border-subtle)' }}>
                  <td
                    onClick={() => onSelectIp(rip)}
                    className="py-2 px-3 font-semibold whitespace-nowrap sticky left-0 z-10 cursor-pointer hover:underline"
                    style={{
                      backgroundColor: 'var(--bg-surface)',
                      color: rh && rh.alertCount > 0 ? 'var(--red)' : 'var(--text-primary)',
                      borderRight: '1px solid var(--border)',
                    }}
                  >
                    {rip}
                  </td>
                  {colIps.map((cip) => {
                    const cell = cellMap.get(`${rip}->${cip}`);
                    if (!cell) {
                      return (
                        <td key={cip} className="p-1 text-center" style={{ color: 'var(--text-tertiary)', opacity: 0.25 }}>
                          ·
                        </td>
                      );
                    }
                    const intensity = Math.max(0.18, Math.min(0.92, Math.log10(cell.totalBytes + 10) / Math.log10(maxBytes + 10)));
                    const bg = cell.suspicious
                      ? `rgba(255, 59, 48, ${(intensity * 0.82).toFixed(2)})`
                      : cell.direction === 'outbound'
                        ? `rgba(255, 149, 0, ${(intensity * 0.72).toFixed(2)})`
                        : `rgba(0, 122, 255, ${(intensity * 0.72).toFixed(2)})`;
                    const fg = intensity > 0.52 ? '#ffffff' : 'var(--text-primary)';
                    return (
                      <td key={cip} className="p-1">
                        <button
                          onMouseEnter={() => setHoverCell(cell)}
                          onMouseLeave={() => setHoverCell(null)}
                          onClick={() => onSelectIp(cell.dstIp)}
                          className="w-full py-1.5 px-1 rounded-lg font-mono text-[10.5px] font-bold transition hover:scale-[1.03] cursor-pointer"
                          style={{ backgroundColor: bg, color: fg }}
                        >
                          <div>{fmtBytes(cell.totalBytes)}</div>
                          <div className="text-[9px] font-normal opacity-90 truncate">
                            {cell.protocols[0]}
                          </div>
                        </button>
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
