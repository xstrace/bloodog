import React, { useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Eye,
  FileUp,
  Play,
  ShieldCheck,
  Terminal,
  X,
  Zap,
} from 'lucide-react';
import {
  buildTerminalOneLiner,
  downloadCollectorScript,
  EMBEDDED_COLLECTORS,
  type CollectorId,
} from '../engine/embeddedCollectors';

interface CollectorGuidePanelProps {
  mode: 'host' | 'ad';
  compact?: boolean;
  onUploadFiles?: (files: FileList) => Promise<void>;
  onLoadDemo?: () => void;
  onClose?: () => void;
}

export function CollectorGuidePanel({
  mode,
  compact = false,
  onUploadFiles,
  onLoadDemo,
  onClose,
}: CollectorGuidePanelProps) {
  const [selectedOs, setSelectedOs] = useState<CollectorId>(mode === 'ad' ? 'ad' : 'macos');
  const [runMethod, setRunMethod] = useState<'paste' | 'download'>(mode === 'ad' ? 'download' : 'paste');
  const [useSudo, setUseSudo] = useState(true);
  const [copiedOneLiner, setCopiedOneLiner] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const activeId: CollectorId = mode === 'ad' ? 'ad' : selectedOs;
  const spec = EMBEDDED_COLLECTORS[activeId];
  const oneLiner = useMemo(
    () => buildTerminalOneLiner(activeId, { useSudo }),
    [activeId, useSudo],
  );

  const copyText = (text: string, setter: (v: boolean) => void) => {
    navigator.clipboard?.writeText(text);
    setter(true);
    setTimeout(() => setter(false), 1800);
  };

  return (
    <div
      className={
        compact
          ? 'space-y-4'
          : 'min-h-[calc(100vh-24px)] flex items-center justify-center p-6 lg:p-8'
      }
    >
      <div className={`w-full ${compact ? '' : 'max-w-4xl'} space-y-5`}>
        <div className="apple-card rounded-2xl p-6 space-y-5">
          {/* Header */}
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                <h2
                  className="text-[17px] font-semibold tracking-tight"
                  style={{ color: 'var(--text-primary)' }}
                >
                  {mode === 'host'
                    ? '主机应急取证 — 复制命令直跑或下载脚本'
                    : 'AD 域安全评估 — 获取只读采集器并导入快照'}
                </h2>
              </div>
              <p className="text-[12.5px]" style={{ color: 'var(--text-secondary)' }}>
                {mode === 'host'
                  ? '无需提前下载脚本！直接点击复制压缩后的终端命令，切到目标机器终端粘贴回车即可自动采集并生成 .zip 包。'
                  : '采集器已内置在当前页面中，下载单个只读 Python 脚本执行后，拖入生成的快照文件即可分析。'}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {onLoadDemo && (
                <button
                  onClick={onLoadDemo}
                  className="apple-btn-secondary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px]"
                >
                  <Play className="w-3.5 h-3.5" style={{ color: 'var(--accent)' }} />
                  {mode === 'host' ? '加载 3 台主机演练数据' : '加载模拟 AD 域数据'}
                </button>
              )}
              {onClose && (
                <button
                  onClick={onClose}
                  className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                  style={{ color: 'var(--text-secondary)' }}
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
          </div>

          {/* OS + Execution Mode Selector */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            {mode === 'host' ? (
              <div className="apple-segmented">
                {(['macos', 'linux', 'windows'] as const).map((os) => (
                  <button
                    key={os}
                    onClick={() => {
                      setSelectedOs(os);
                      setPreviewOpen(false);
                    }}
                    data-active={selectedOs === os}
                    className="apple-segmented-item px-4 py-1.5 text-[12.5px]"
                  >
                    {EMBEDDED_COLLECTORS[os].platform}
                  </button>
                ))}
              </div>
            ) : (
              <div className="text-[12px] font-mono font-semibold" style={{ color: 'var(--accent)' }}>
                {spec.fileName} · {spec.requirements}
              </div>
            )}

            <div className="apple-segmented">
              <button
                onClick={() => setRunMethod('paste')}
                data-active={runMethod === 'paste'}
                className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
              >
                <Zap className="w-3.5 h-3.5" />
                终端直接粘贴执行
              </button>
              <button
                onClick={() => setRunMethod('download')}
                data-active={runMethod === 'download'}
                className="apple-segmented-item inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
              >
                <Download className="w-3.5 h-3.5" />
                下载脚本文件运行
              </button>
            </div>
          </div>

          {/* MODE A: 1-Click Terminal Copy-Paste Runner */}
          {runMethod === 'paste' && (
            <div
              className="rounded-xl p-4 space-y-3"
              style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-[11.5px] font-mono font-bold" style={{ color: 'var(--accent)' }}>
                    STEP 1 · 一键复制并在终端粘贴运行
                  </span>
                  <span
                    className="px-2 py-0.5 rounded-full font-mono text-[10.5px] font-semibold"
                    style={{ backgroundColor: 'var(--green-soft)', color: 'var(--green)' }}
                  >
                    gzip 压缩后仅 {oneLiner.sizeKb} KB · {oneLiner.lineCount} 行折行
                  </span>
                </div>

                <div className="flex items-center gap-2 flex-wrap">
                  {(activeId === 'linux' || activeId === 'macos') && (
                    <label
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11.5px] font-medium cursor-pointer select-none"
                      style={{
                        backgroundColor: 'var(--bg-subtle)',
                        color: 'var(--text-secondary)',
                        border: '1px solid var(--border)',
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={useSudo}
                        onChange={(e) => setUseSudo(e.target.checked)}
                        className="accent-[var(--accent)] cursor-pointer"
                      />
                      使用 sudo（推荐，信息最全）
                    </label>
                  )}

                  <button
                    onClick={() => copyText(oneLiner.command, setCopiedOneLiner)}
                    className="apple-btn-primary inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[12px]"
                  >
                    {copiedOneLiner ? (
                      <>
                        <Check className="w-3.5 h-3.5" />
                        已复制！直接去终端粘贴回车
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        一键复制完整终端命令
                      </>
                    )}
                  </button>
                </div>
              </div>

              <pre
                className="p-3 rounded-lg font-mono text-[11.5px] overflow-x-auto leading-relaxed"
                style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
              >
                <code>{oneLiner.preview}</code>
              </pre>

              <div className="flex flex-wrap items-start justify-between gap-2 text-[11.5px]">
                <div className="flex items-start gap-1.5 flex-1" style={{ color: 'var(--text-secondary)' }}>
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0 mt-0.5" style={{ color: 'var(--green)' }} />
                  <span>
                    {oneLiner.note} 运行完成后将在当前目录生成{' '}
                    <code className="font-mono font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {spec.outputPattern}
                    </code>
                    。
                  </span>
                </div>
                <button
                  onClick={() => setPreviewOpen((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11.5px] font-medium cursor-pointer hover:underline shrink-0"
                  style={{ color: 'var(--accent)' }}
                >
                  <Eye className="w-3.5 h-3.5" />
                  {previewOpen ? '收起脚本源码' : '核验明文源码'}
                </button>
              </div>
            </div>
          )}

          {/* MODE B: Download Single-File Script */}
          {runMethod === 'download' && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
              <div
                className="rounded-xl p-4 space-y-3 flex flex-col justify-between"
                style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
              >
                <div className="space-y-1.5">
                  <div className="text-[11px] font-mono font-bold" style={{ color: 'var(--accent)' }}>
                    STEP 1 · 下载单文件采集器
                  </div>
                  <div className="text-[14px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                    {spec.fileName}
                  </div>
                  <div className="text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                    {spec.requirements} · 约 {spec.sizeKb} KB
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5 pt-1">
                  <button
                    onClick={() => downloadCollectorScript(spec.id)}
                    className="apple-btn-primary inline-flex items-center gap-1.5 px-3 py-1.5 text-[12px]"
                  >
                    <Download className="w-3.5 h-3.5" />
                    直接下载脚本
                  </button>
                  <button
                    onClick={() => copyText(spec.content, setCopiedScript)}
                    className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1.5 text-[11.5px]"
                  >
                    {copiedScript ? (
                      <Check className="w-3 h-3" style={{ color: 'var(--green)' }} />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    {copiedScript ? '已复制' : '复制全文'}
                  </button>
                  <button
                    onClick={() => setPreviewOpen((v) => !v)}
                    className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
                    style={{ color: 'var(--text-secondary)' }}
                    title="预览脚本源码核验只读安全性"
                  >
                    <Eye className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div
                className="md:col-span-2 rounded-xl p-4 space-y-2.5"
                style={{ backgroundColor: 'var(--bg-surface-alt)', border: '1px solid var(--border)' }}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-[11px] font-mono font-bold" style={{ color: 'var(--accent)' }}>
                    STEP 2 · 在目标机器运行（严格只读，不修改系统配置）
                  </div>
                  <button
                    onClick={() => copyText(spec.runCommand, setCopiedCmd)}
                    className="apple-btn-secondary inline-flex items-center gap-1 px-2.5 py-1 text-[11px]"
                  >
                    {copiedCmd ? (
                      <Check className="w-3 h-3" style={{ color: 'var(--green)' }} />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                    {copiedCmd ? '已复制命令' : '复制命令'}
                  </button>
                </div>
                <pre
                  className="p-3 rounded-lg font-mono text-[12px] overflow-x-auto"
                  style={{ backgroundColor: 'var(--bg-code)', color: 'var(--text-primary)' }}
                >
                  <code>{spec.runCommand}</code>
                </pre>
                {spec.altCommand && (
                  <div className="font-mono text-[11px]" style={{ color: 'var(--text-tertiary)' }}>
                    {spec.altCommand}
                  </div>
                )}
                <div className="flex items-start gap-1.5 text-[11.5px]" style={{ color: 'var(--text-secondary)' }}>
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0 mt-0.5" style={{ color: 'var(--green)' }} />
                  <span>
                    {spec.summary} 运行完成后将在当前目录生成{' '}
                    <code className="font-mono">{spec.outputPattern}</code>。
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* Optional Source Preview */}
          {previewOpen && (
            <div className="space-y-1.5">
              <div className="text-[11.5px] font-semibold" style={{ color: 'var(--text-secondary)' }}>
                明文脚本源码核验（{spec.fileName} · 前 80 行）
              </div>
              <pre
                className="p-3.5 rounded-xl font-mono text-[11px] overflow-x-auto max-h-60 overflow-y-auto"
                style={{
                  backgroundColor: 'var(--bg-code)',
                  color: 'var(--text-primary)',
                  border: '1px solid var(--border)',
                }}
              >
                {spec.content.split('\n').slice(0, 80).join('\n')}
              </pre>
            </div>
          )}

          {/* Generous Centered Upload Dropzone (shown in empty state) */}
          {onUploadFiles && !compact && (
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setDragging(true);
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setDragging(false);
                if (e.dataTransfer.files?.length) onUploadFiles(e.dataTransfer.files);
              }}
              onClick={() => fileRef.current?.click()}
              className="rounded-2xl px-8 py-10 text-center cursor-pointer transition"
              style={{
                border: `2px dashed ${dragging ? 'var(--accent)' : 'var(--border-strong)'}`,
                backgroundColor: dragging ? 'var(--accent-soft)' : 'var(--bg-surface-alt)',
              }}
            >
              <input
                ref={fileRef}
                type="file"
                multiple
                accept=".zip,.json,.gz,.json.gz"
                className="hidden"
                onChange={(e) => {
                  if (e.target.files?.length) onUploadFiles(e.target.files);
                  e.target.value = '';
                }}
              />
              <div
                className="w-12 h-12 mx-auto mb-3 rounded-2xl flex items-center justify-center"
                style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
              >
                <FileUp className="w-6 h-6" />
              </div>
              <div className="text-[11px] font-mono font-bold mb-1" style={{ color: 'var(--accent)' }}>
                导入采集结果 · 随时可拖入屏幕任意位置
              </div>
              <div className="text-[15px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                {mode === 'host'
                  ? '拖入一个或多个主机取证包 (.zip)，或点击选择文件'
                  : '拖入 AD 域只读采集快照 (.json.gz / .json)，或点击选择文件'}
              </div>
              <div className="text-[12px] mt-1.5" style={{ color: 'var(--text-secondary)' }}>
                多机包自动开启 Stacking 稀有度对比 · 100% 本地浏览器解析，绝不上传至任何服务器
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
