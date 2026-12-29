import React from 'react';
import { Loader2, Lock } from 'lucide-react';

interface LoadingProgressOverlayProps {
  visible: boolean;
  title: string;
  fileName?: string;
  fileSize?: number;
  stage: string;
  percent?: number;
}

function fmtSize(bytes?: number): string {
  if (!bytes || bytes <= 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function LoadingProgressOverlay({
  visible,
  title,
  fileName,
  fileSize,
  stage,
  percent,
}: LoadingProgressOverlayProps) {
  if (!visible) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-[6px]"
      style={{ backgroundColor: 'rgba(0, 0, 0, 0.24)' }}
    >
      <div
        className="w-full max-w-md rounded-2xl p-6 space-y-4"
        style={{
          backgroundColor: 'var(--bg-surface)',
          border: '1px solid var(--border-strong)',
          boxShadow: 'var(--shadow-elevated)',
        }}
      >
        <div className="flex items-center gap-3">
          <div
            className="w-10 h-10 rounded-xl flex items-center justify-center shrink-0"
            style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
          >
            <Loader2 className="w-5 h-5 animate-spin" />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
              {title}
            </div>
            {fileName && (
              <div
                className="text-[12px] font-mono truncate mt-0.5"
                style={{ color: 'var(--text-secondary)' }}
              >
                {fileName}
                {fileSize ? ` · ${fmtSize(fileSize)}` : ''}
              </div>
            )}
          </div>
          {percent !== undefined && (
            <span
              className="text-[14px] font-mono font-bold tabular-nums shrink-0"
              style={{ color: 'var(--accent)' }}
            >
              {percent}%
            </span>
          )}
        </div>

        <div
          className="h-2 rounded-full overflow-hidden"
          style={{ backgroundColor: 'var(--bg-subtle)' }}
        >
          <div
            className="h-full rounded-full transition-all duration-200"
            style={{
              width: `${Math.max(8, Math.min(100, percent ?? 45))}%`,
              backgroundColor: 'var(--accent)',
            }}
          />
        </div>

        <div className="flex items-center justify-between text-[12px]">
          <span style={{ color: 'var(--text-secondary)' }}>{stage}</span>
          <span
            className="inline-flex items-center gap-1 text-[11px] shrink-0"
            style={{ color: 'var(--green)' }}
          >
            <Lock className="w-3 h-3" />
            纯本地计算
          </span>
        </div>
      </div>
    </div>
  );
}
