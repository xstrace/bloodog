import React, { useState } from 'react';
import type { PcapTimeBucket } from '../engine/pcapAnalyzer';

interface PcapTimelineChartProps {
  buckets: PcapTimeBucket[];
}

function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtClock(ms: number): string {
  if (!ms || !Number.isFinite(ms)) return '—';
  return new Date(ms).toISOString().slice(11, 19);
}

export function PcapTimelineChart({ buckets }: PcapTimelineChartProps) {
  const [mode, setMode] = useState<'bytes' | 'packets'>('bytes');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  if (buckets.length === 0) return null;

  const maxVal = Math.max(
    1,
    ...buckets.map((b) => (mode === 'bytes' ? b.totalBytes : b.packets)),
  );
  const hovered = hoverIdx !== null ? buckets[hoverIdx] : null;

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-3 text-[11.5px]">
          <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
            流量时序波峰与方向分布
          </span>
          <span className="inline-flex items-center gap-1 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            <span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: '#ff3b30' }} />
            公网出站 (外传)
          </span>
          <span className="inline-flex items-center gap-1 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            <span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: '#007aff' }} />
            公网入站
          </span>
          <span className="inline-flex items-center gap-1 text-[11px]" style={{ color: 'var(--text-secondary)' }}>
            <span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: '#5856d6' }} />
            内网横向
          </span>
        </div>

        <div className="apple-segmented">
          <button
            onClick={() => setMode('bytes')}
            data-active={mode === 'bytes'}
            className="apple-segmented-item px-2.5 py-0.5 text-[11px]"
          >
            按字节
          </button>
          <button
            onClick={() => setMode('packets')}
            data-active={mode === 'packets'}
            className="apple-segmented-item px-2.5 py-0.5 text-[11px]"
          >
            按包数
          </button>
        </div>
      </div>

      {/* Stacked Bar Timeline */}
      <div
        className="rounded-xl p-3 space-y-2"
        style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
      >
        <div className="h-[116px] flex items-end gap-[3px]">
          {buckets.map((b, i) => {
            const total = mode === 'bytes' ? b.totalBytes : b.packets;
            const totalPct = total > 0 ? Math.max(4, Math.round((total / maxVal) * 100)) : 0;
            const outPct =
              mode === 'bytes' && b.totalBytes > 0 ? (b.bytesOutbound / b.totalBytes) * 100 : 0;
            const inPct =
              mode === 'bytes' && b.totalBytes > 0 ? (b.bytesInbound / b.totalBytes) * 100 : 0;
            const intPct = Math.max(0, 100 - outPct - inPct);
            const isHover = hoverIdx === i;

            return (
              <div
                key={b.index}
                onMouseEnter={() => setHoverIdx(i)}
                onMouseLeave={() => setHoverIdx(null)}
                className="flex-1 h-full flex flex-col justify-end cursor-pointer"
                style={{ opacity: hoverIdx === null || isHover ? 1 : 0.45 }}
              >
                {totalPct > 0 ? (
                  <div
                    className="w-full rounded-t-[3px] overflow-hidden flex flex-col justify-end transition-all"
                    style={{ height: `${totalPct}%` }}
                  >
                    {mode === 'bytes' ? (
                      <>
                        {outPct > 0 && <div style={{ height: `${outPct}%`, backgroundColor: '#ff3b30' }} />}
                        {inPct > 0 && <div style={{ height: `${inPct}%`, backgroundColor: '#007aff' }} />}
                        {intPct > 0 && <div style={{ height: `${intPct}%`, backgroundColor: '#5856d6' }} />}
                      </>
                    ) : (
                      <div className="h-full w-full" style={{ backgroundColor: 'var(--accent)' }} />
                    )}
                  </div>
                ) : (
                  <div className="w-full h-[2px] rounded" style={{ backgroundColor: 'var(--border)' }} />
                )}
              </div>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono" style={{ color: 'var(--text-tertiary)' }}>
          <span>{fmtClock(buckets[0].startMs)} UTC</span>
          <span style={{ color: hovered ? 'var(--text-primary)' : 'var(--text-tertiary)' }}>
            {hovered
              ? `${fmtClock(hovered.startMs)}–${fmtClock(hovered.endMs)} · 总计 ${fmtBytes(hovered.totalBytes)} (${hovered.packets} 包) · 出站 ${fmtBytes(hovered.bytesOutbound)} · 入站 ${fmtBytes(hovered.bytesInbound)} · 内网 ${fmtBytes(hovered.bytesInternal)}`
              : `悬停柱状条查看时间窗精确流向（可直观识别定时心跳与外泄波峰）`}
          </span>
          <span>{fmtClock(buckets[buckets.length - 1].endMs)} UTC</span>
        </div>
      </div>
    </div>
  );
}
